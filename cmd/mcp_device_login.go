package cmd

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

type mcpDeviceLogin struct {
	db      *redis.Client
	prefix  string
	allowed map[string]struct{}
	aead    cipher.AEAD
	console *ConsoleOAuthClient
	feishu  *feishuClient
}

// Only pending device codes or short-lived STS credentials are retained.
type deviceGrant struct {
	Expires    time.Time
	STS        *STSCredentials
	DeviceCode string
	NextPoll   time.Time
	Interval   time.Duration
	Failures   int
}

func newMCPDeviceLogin(o mcpCommandOptions, db *redis.Client) (*mcpDeviceLogin, error) {
	if o.Transport != mcpTransportStreamableHTTP || o.Profile != "" || len(o.ConfirmAllowRequesters) == 0 {
		return nil, errors.New("--user-device-login requires streamable-http, a nonempty requester allowlist and no explicit profile")
	}
	key, err := base64.StdEncoding.DecodeString(os.Getenv("VOLCENGINE_MCP_DEVICE_KEY"))
	if err != nil || len(key) != 32 {
		return nil, errors.New("VOLCENGINE_MCP_DEVICE_KEY must be 32 bytes encoded as base64")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &mcpDeviceLogin{
		db:      db,
		prefix:  strings.TrimSuffix(o.RedisKeyPrefix, ":") + ":device:v1:" + o.FeishuAppID + ":",
		allowed: requesterAllowlist(o.ConfirmAllowRequesters),
		aead:    aead,
		console: NewConsoleOAuthClient(nil),
		feishu:  newFeishuClient(o.FeishuAppID, o.FeishuAppSecret, o.FeishuCallbackNs),
	}, nil
}

var (
	errDeviceStore   = errors.New("device login state unavailable; API call blocked")
	errDevicePending = errors.New("device login required: ask the user to authorize via their private Feishu message, then retry call_api; do not automatically retry")
	errDeviceBusy    = errors.New("device login in progress; wait before retrying call_api")
)

// Compare-and-swap the same Redis key for both the short work lease and
// the encrypted result. A late worker cannot overwrite a newer login.
var replaceDeviceState = redis.NewScript(`
if redis.call('GET', KEYS[1]) ~= ARGV[1] then return 0 end
if ARGV[2] == '' then return redis.call('DEL', KEYS[1]) end
redis.call('PSETEX', KEYS[1], ARGV[3], ARGV[2])
return 1`)

func (d *mcpDeviceLogin) replace(ctx context.Context, key, old, next string, ttl time.Duration) error {
	n, err := replaceDeviceState.Run(ctx, d.db, []string{key}, old, next, ttl.Milliseconds()).Int()
	if err != nil {
		return errDeviceStore
	}
	if n != 1 {
		return errDeviceBusy
	}
	return nil
}

func (d *mcpDeviceLogin) authorize(ctx context.Context, id string) (*deviceGrant, error) {
	if _, ok := d.allowed[id]; !ok || id == "" {
		return nil, errors.New("device login requires an allowlisted requester from the trusted gateway")
	}
	key := fmt.Sprintf("%s%x", d.prefix, sha256.Sum256([]byte(id)))
	raw, err := d.db.Get(ctx, key).Result()
	if err != nil && err != redis.Nil {
		return nil, errDeviceStore
	}
	var g deviceGrant
	if err == nil {
		if strings.HasPrefix(raw, "busy:") {
			return nil, errDeviceBusy
		}
		size := d.aead.NonceSize()
		if len(raw) <= size || raw[0] != '1' {
			return nil, errDeviceStore
		}
		data, err := d.aead.Open(nil, []byte(raw[1:1+size]), []byte(raw[1+size:]), []byte(key))
		if err != nil || json.Unmarshal(data, &g) != nil {
			return nil, errDeviceStore
		}
		if time.Now().Before(g.Expires) {
			if g.STS != nil {
				return &g, nil
			}
			if time.Now().Before(g.NextPoll) {
				return nil, errDevicePending
			}
		} else {
			g = deviceGrant{}
		}
	}

	token, err := newConfirmToken()
	if err != nil {
		return nil, errDeviceStore
	}
	lease := "busy:" + token
	const ttl = 90 * time.Second
	if raw == "" {
		ok, err := d.db.SetNX(ctx, key, lease, ttl).Result()
		if err != nil {
			return nil, errDeviceStore
		}
		if !ok {
			return nil, errDeviceBusy
		}
	} else if err := d.replace(ctx, key, raw, lease, ttl); err != nil {
		return nil, err
	}

	result := d.advance(ctx, id, &g)
	if (result != nil && result != errDevicePending) || time.Until(g.Expires) < time.Millisecond {
		if err := d.replace(ctx, key, lease, "", 0); err != nil {
			return nil, err
		}
		if result == nil || result == errDevicePending {
			return nil, errors.New("device login expired; retry call_api")
		}
		return nil, result
	}
	data, err := json.Marshal(g)
	if err != nil {
		return nil, errDeviceStore
	}
	nonce := make([]byte, d.aead.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return nil, errDeviceStore
	}
	sealed := d.aead.Seal(nonce, nonce, data, []byte(key))
	if err := d.replace(ctx, key, lease, "1"+string(sealed), time.Until(g.Expires)); err != nil {
		return nil, err
	}
	if result != nil {
		return nil, result
	}
	return &g, nil
}

// Advance at most one poll per tool retry, without holding an HTTP request
// open while the user is in the browser. Never surface raw provider errors.
func (d *mcpDeviceLogin) advance(ctx context.Context, id string, g *deviceGrant) error {
	now := time.Now()
	if g.DeviceCode == "" {
		a, err := d.console.StartDeviceAuthorization(ctx, &ConsoleDeviceAuthorizationRequest{ClientID: ConsoleClientIDCrossDevice, Scope: scopeAllAll, DeviceInfo: consoleDeviceInfo})
		if err != nil {
			return errors.New("could not start Volcano Engine device login")
		}
		g.DeviceCode = a.DeviceCode
		g.Expires = now.Add(time.Duration(a.ExpiresIn) * time.Second)
		g.Interval = newDeviceCodePollControl(a.Interval).interval
		g.NextPoll = time.Now().Add(g.Interval)
		msg := fmt.Sprintf("火山引擎 MCP 登录。仅在你本人发起调用时授权，请勿转发。授权后 MCP 可在临时凭证有效期内以你选择的云账号权限调用 API。\n打开 %s\n输入授权码 %s（%d 秒内有效）。完成后请重试原调用。", a.VerificationURI, a.UserCode, a.ExpiresIn)
		if err := d.feishu.sendMessage(ctx, id, "text", map[string]string{"text": msg}); err != nil {
			return errors.New("could not deliver device login via Feishu")
		}
		return errDevicePending
	}
	token, err := d.console.exchangeToken(ctx, &ConsoleTokenRequest{GrantType: deviceCodeGrantType, DeviceCode: g.DeviceCode, ClientID: ConsoleClientIDCrossDevice, Scope: scopeAllAll}, 1)
	if err != nil {
		poll := deviceCodePollControl{interval: g.Interval, transientErrors: g.Failures}
		if poll.handleTokenError(err) != nil {
			return errors.New("device login denied, expired or failed; API call blocked")
		}
		g.Interval, g.Failures = poll.interval, poll.transientErrors
		g.NextPoll = time.Now().Add(g.Interval)
		return errDevicePending
	}
	sts, err := ParseSTSCredentials(token.AccessToken)
	if err != nil || token.ExpiresIn <= 0 {
		return errors.New("invalid device login credentials")
	}
	*g = deviceGrant{STS: sts, Expires: now.Add(time.Duration(token.ExpiresIn) * time.Second)}
	return nil
}
