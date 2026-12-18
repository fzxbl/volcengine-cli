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
	"net/url"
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
	store   *redisPendingStore
}

// Device codes stay in the waiting goroutine. Only cache verified STS credentials.
type deviceGrant struct {
	Expires time.Time
	STS     *STSCredentials
}

func newMCPDeviceLogin(o mcpCommandOptions, runtime *strongConfirmRuntime) (*mcpDeviceLogin, error) {
	if o.Transport != mcpTransportStreamableHTTP || o.Profile != "" {
		return nil, errors.New("--user-device-login requires streamable-http and no explicit profile")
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
		db:      runtime.redis,
		prefix:  strings.TrimSuffix(o.RedisKeyPrefix, ":") + ":device:v1:" + o.FeishuAppID + ":",
		allowed: requesterAllowlist(o.ConfirmAllowRequesters),
		aead:    aead,
		console: NewConsoleOAuthClient(nil),
		feishu:  runtime.feishu,
		store:   runtime.store,
	}, nil
}

var (
	errDeviceStore = errors.New("device login state unavailable; API call blocked")
	errDeviceBusy  = errors.New("device login in progress; wait before retrying call_api")
)

const maxDeviceLoginWait = 5 * time.Minute

// Compare-and-swap the same Redis key for both the login lease and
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
	if _, ok := d.allowed[id]; strings.TrimSpace(id) == "" || (d.allowed != nil && !ok) {
		return nil, errors.New("device login requires an authorized requester from the trusted gateway")
	}
	recipient, binding := id, id
	if d.feishu.identityType != "" {
		recipient = mcpRequestMetadataFromContext(ctx).Recipient
		if !validTrustedID(recipient) {
			return nil, errors.New("trusted Feishu recipient required")
		}
		data, err := json.Marshal([]string{id, d.feishu.identityType, recipient})
		if err != nil {
			return nil, err
		}
		binding = string(data)
	}
	key := fmt.Sprintf("%s%x", d.prefix, sha256.Sum256([]byte(binding)))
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
		// Legacy pending codes have no interactive card. Replace them under CAS.
		if g.STS != nil && time.Now().Before(g.Expires) {
			return &g, nil
		}
	}

	token, err := newConfirmToken()
	if err != nil {
		return nil, errDeviceStore
	}
	lease := "busy:" + token
	const ttl = maxDeviceLoginWait + pendingTTLMargin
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

	// Release even when the MCP client disconnects. CAS protects a newer login.
	committed := false
	defer func() {
		if !committed {
			cleanup, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = d.replace(cleanup, key, lease, "", 0)
		}
	}()
	grant, err := d.login(ctx, id, recipient)
	if err != nil {
		return nil, err
	}
	g = *grant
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
	committed = true
	return &g, nil
}

func deviceLoginURL(raw, code string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || code == "" {
		return "", errors.New("invalid device authorization URL")
	}
	q := u.Query()
	q.Set("user_code", code)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func (d *mcpDeviceLogin) login(parent context.Context, id, recipient string) (*deviceGrant, error) {
	started := time.Now()
	ctx, cancel := context.WithDeadline(parent, started.Add(maxDeviceLoginWait))
	defer cancel()
	a, err := d.console.StartDeviceAuthorization(ctx, &ConsoleDeviceAuthorizationRequest{ClientID: ConsoleClientIDCrossDevice, Scope: scopeAllAll, DeviceInfo: consoleDeviceInfo})
	if err != nil {
		return nil, errors.New("could not start Volcano Engine device login")
	}
	ctx, stop := context.WithDeadline(ctx, started.Add(time.Duration(a.ExpiresIn)*time.Second))
	defer stop()
	deadline, _ := ctx.Deadline()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	uri := a.VerificationURIComplete
	if uri == "" {
		uri = a.VerificationURI
	}
	link, err := deviceLoginURL(uri, a.UserCode)
	if err != nil {
		return nil, err
	}
	poll := newDeviceCodePollControl(a.Interval)
	next := time.Now().Add(poll.interval)
	token, err := newConfirmToken()
	if err != nil {
		return nil, errDeviceStore
	}
	rec := pendingRecord{DeviceLogin: true, Requester: id, Recipient: recipient, IdentityType: d.feishu.recipientType(), Product: "Console", Action: "DeviceLogin"}
	if err := d.store.CreatePending(ctx, token, rec, time.Until(deadline)+pendingTTLMargin); err != nil {
		return nil, errDeviceStore
	}
	card := buildDeviceLoginCard(token, d.feishu.ns, link, deadline)
	deliveryError := errors.New("could not deliver device login via Feishu")
	decision, err := d.store.waitAfterSubscribe(ctx, token, time.Until(deadline), func() error {
		if err := d.feishu.sendMessage(ctx, recipient, "interactive", card); err != nil {
			return deliveryError
		}
		return nil
	})
	if err != nil {
		if err == deliveryError {
			return nil, err
		}
		if parent.Err() != nil {
			return nil, parent.Err()
		}
		if !time.Now().Before(deadline) {
			return nil, errors.New("device login timed out; API call blocked")
		}
		return nil, errDeviceStore
	}
	if !decision.Approved || decision.Operator != recipient {
		return nil, errors.New("device login rejected; API call blocked")
	}

	// A card click alone never grants access. Respect the OAuth polling interval
	// even when the user clicks before completing the browser flow.
	for {
		if sleepWithContext(ctx, time.Until(next)) != nil || ctx.Err() != nil {
			return nil, fmt.Errorf("device login interrupted: %w", ctx.Err())
		}
		now := time.Now()
		resp, err := d.console.exchangeToken(ctx, &ConsoleTokenRequest{GrantType: deviceCodeGrantType, DeviceCode: a.DeviceCode, ClientID: ConsoleClientIDCrossDevice, Scope: scopeAllAll}, 1)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			if poll.handleTokenError(err) != nil {
				return nil, errors.New("device login denied, expired or failed; API call blocked")
			}
			next = time.Now().Add(poll.interval)
			continue
		}
		sts, err := ParseSTSCredentials(resp.AccessToken)
		expires := now.Add(time.Duration(resp.ExpiresIn) * time.Second)
		if err != nil || time.Until(expires) < time.Millisecond {
			return nil, errors.New("invalid device login credentials")
		}
		return &deviceGrant{STS: sts, Expires: expires}, nil
	}
}
