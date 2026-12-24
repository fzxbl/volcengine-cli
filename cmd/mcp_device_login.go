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

	"github.com/fzxbl/mcp-toolify/confirmclient"
	"github.com/redis/go-redis/v9"
)

type mcpDeviceLogin struct {
	db           *redis.Client
	prefix       string
	allowed      map[string]struct{}
	aead         cipher.AEAD
	console      *ConsoleOAuthClient
	managed      *confirmclient.Client
	identityType string
	maxAge       time.Duration
}

// Only the encrypted Redis value contains refresh material. Device codes
// stay in the waiting goroutine. LoginID binds approvals to this login.
type deviceGrant struct {
	Expires         time.Time // STS expiry, capped at SessionExpires
	STS             *STSCredentials
	LoginID         string
	SessionExpires  time.Time
	MaxExpires      time.Time // Immutable ceiling from first login. Zero on older grants.
	cacheKey        string    // Derived locally, never loaded from Redis.
	RefreshToken    string    `json:",omitempty"`
	RefreshingUntil time.Time
}

const (
	deviceSessionLifetime = 24 * time.Hour
	defaultDeviceMaxAge   = 7 * deviceSessionLifetime
	deviceRefreshAhead    = 30 * time.Second
)

// A refresh JWT's unverified exp can only shorten a session. Opaque tokens
// keep the configured limits and are checked by the provider on refresh.
func (g *deviceGrant) sessionDeadline(until time.Time) time.Time {
	if !g.MaxExpires.IsZero() && g.MaxExpires.Before(until) {
		until = g.MaxExpires
	}
	parts := strings.Split(g.RefreshToken, ".")
	if len(parts) != 3 {
		return until
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return until
	}
	var claims struct {
		Exp *int64 `json:"exp"`
	}
	if json.Unmarshal(payload, &claims) == nil && claims.Exp != nil {
		if exp := time.Unix(*claims.Exp, 0); exp.Before(until) {
			return exp
		}
	}
	return until
}

// An omitted refresh_token keeps the previous one. A rotated token replaces it.
// Refresh alone does not count as use. Only a successful API call can renew the session.
func (g *deviceGrant) setCredentials(resp *ConsoleTokenResponse, issued time.Time) error {
	sts, err := ParseSTSCredentials(resp.AccessToken)
	if err != nil || resp.ExpiresIn <= 0 {
		return errors.New("invalid device login credentials")
	}
	if g.SessionExpires.IsZero() {
		g.SessionExpires = issued.Add(deviceSessionLifetime)
	}
	if strings.TrimSpace(resp.RefreshToken) != "" {
		g.RefreshToken = resp.RefreshToken
	}
	g.SessionExpires = g.sessionDeadline(g.SessionExpires)
	g.Expires = g.SessionExpires
	if resp.ExpiresIn < int(deviceSessionLifetime/time.Second) {
		if until := issued.Add(time.Duration(resp.ExpiresIn) * time.Second); until.Before(g.Expires) {
			g.Expires = until
		}
	}
	if !issued.Before(g.Expires) || time.Until(g.Expires) < time.Millisecond {
		return errors.New("expired device login credentials")
	}
	if g.RefreshToken == "" {
		g.SessionExpires = g.Expires
	}
	g.STS = sts
	return nil
}

func newMCPDeviceLogin(o mcpCommandOptions, runtime *strongConfirmRuntime) (*mcpDeviceLogin, error) {
	if o.Transport != mcpTransportStreamableHTTP || o.Profile != "" {
		return nil, errors.New("--user-device-login requires streamable-http and no explicit profile")
	}
	maxAge := defaultDeviceMaxAge
	if v, ok := os.LookupEnv("VOLCENGINE_MCP_DEVICE_MAX_AGE"); ok {
		var err error
		maxAge, err = time.ParseDuration(v)
		if err != nil || maxAge < deviceSessionLifetime {
			return nil, errors.New("VOLCENGINE_MCP_DEVICE_MAX_AGE must be a duration of at least 24h")
		}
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
	prefix := strings.TrimSuffix(o.RedisKeyPrefix, ":") + ":device:"
	if o.confirmClient != nil {
		prefix += "a2a:v1:"
	} else if o.RequesterMetaKey == "identity_id" && o.FeishuIdentityType == "" {
		// Never reuse a legacy recipient-bound or header-derived grant.
		prefix += "identity:v1:" + o.FeishuAppID + ":"
	} else {
		prefix += "v1:" + o.FeishuAppID + ":"
	}
	return &mcpDeviceLogin{
		db:           runtime.redis,
		prefix:       prefix,
		managed:      o.confirmClient,
		allowed:      requesterAllowlist(o.ConfirmAllowRequesters),
		aead:         aead,
		console:      NewConsoleOAuthClient(nil),
		identityType: o.FeishuIdentityType,
		maxAge:       maxAge,
	}, nil
}

var (
	errDeviceExpired = errors.New("device login expired or replaced; retry call_api")
	errDeviceStore   = errors.New("device login state unavailable; API call blocked")
	errDeviceBusy    = errors.New("device login in progress; wait before retrying call_api")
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
	return d.resolveGrant(ctx, id, "")
}

// A pinned login can refresh STS during a human approval, but must never
// start a new login or use another cloud account for the approved action.
func (d *mcpDeviceLogin) resolveGrant(ctx context.Context, id, pinnedLogin string) (*deviceGrant, error) {
	if _, ok := d.allowed[id]; strings.TrimSpace(id) == "" || (d.allowed != nil && !ok) {
		return nil, errors.New("device login requires an authorized requester from the trusted gateway")
	}
	metadata := mcpRequestMetadataFromContext(ctx)
	binding := id
	var identities []string
	if c := d.managed; c != nil {
		// Authenticate even a cache hit or an STS refresh. A signed open_id
		// without a tenant-scoped user_id cannot identify a managed grant.
		signed := metadata.delegation
		if signed == nil || !validTrustedID(signed.LocalUserID()) || signed.LocalUserID() != id ||
			signed.IdentityID() != id || metadata.Recipient != id || metadata.Requester != id {
			return nil, errors.New("managed device login requires a signed user_id")
		}
		identities = []string{c.Issuer, c.AgentID, c.Service, signed.TenantKey(), id}
	} else if metadata.delegation != nil {
		return nil, errors.New("standalone device login cannot accept a delegation")
	} else if d.identityType != "" {
		recipient := metadata.Recipient
		if !validTrustedID(recipient) {
			return nil, errors.New("trusted Feishu recipient required")
		}
		identities = []string{id, d.identityType, recipient}
	}
	if identities != nil {
		data, err := json.Marshal(identities)
		if err != nil {
			return nil, err
		}
		binding = string(data)
	}
	key := fmt.Sprintf("%s%x", d.prefix, sha256.Sum256([]byte(binding)))
	grant, err := d.resolveKey(ctx, key, pinnedLogin)
	if err == nil {
		grant.cacheKey = key
	}
	return grant, err
}

func (d *mcpDeviceLogin) resolveKey(ctx context.Context, key, pinnedLogin string) (*deviceGrant, error) {
	for {
		raw, g, err := d.readGrant(ctx, key)
		if err != nil {
			return nil, err
		}
		if pinnedLogin != "" && pinnedLogin != g.LoginID {
			return nil, errDeviceExpired
		}
		now := time.Now()
		if g.STS == nil || !now.Before(g.SessionExpires) {
			if pinnedLogin != "" {
				return nil, errDeviceExpired
			}
			return d.loginAndStore(ctx, key, raw)
		}
		// If STS covers the rest of the session, never refresh near the
		// hard deadline. Older and STS-only grants also take this path.
		if !g.Expires.Before(g.SessionExpires) || g.Expires.Sub(now) > deviceRefreshAhead {
			return &g, nil
		}
		grant, err := d.refresh(ctx, key, raw, g)
		if err == errDeviceBusy {
			// A different replica owns the refresh. Read its rotated grant.
			if err := sleepWithContext(ctx, 100*time.Millisecond); err != nil {
				return nil, err
			}
			continue
		}
		if err == errDeviceExpired && pinnedLogin == "" {
			continue // rejected refresh token was removed under CAS
		}
		return grant, err
	}
}

// Renew only the login used by a completed operation. Re-read under CAS so
// an older call cannot roll back rotated tokens or revive a replaced login.
// A cache error after a successful write must never cause a cloud retry.
func (d *mcpDeviceLogin) recordUse(ctx context.Context, used *deviceGrant) {
	if used == nil || used.cacheKey == "" || used.LoginID == "" || used.MaxExpires.IsZero() || used.RefreshToken == "" {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	usedAt := time.Now()
	for {
		raw, g, err := d.readGrant(ctx, used.cacheKey)
		if err != nil || g.LoginID != used.LoginID || g.RefreshToken == "" ||
			g.MaxExpires.IsZero() || !time.Now().Before(g.SessionExpires) {
			return
		}
		next := g.sessionDeadline(usedAt.Add(deviceSessionLifetime))
		if !next.After(g.SessionExpires) {
			return
		}
		if !time.Now().Before(g.RefreshingUntil) {
			g.SessionExpires = next
			if _, err = d.saveGrant(ctx, used.cacheKey, raw, &g); err != errDeviceBusy {
				return
			}
		}
		if sleepWithContext(ctx, 50*time.Millisecond) != nil {
			return
		}
	}
}

func (d *mcpDeviceLogin) readGrant(ctx context.Context, key string) (string, deviceGrant, error) {
	var g deviceGrant
	raw, err := d.db.Get(ctx, key).Result()
	if err == redis.Nil {
		return "", g, nil
	}
	if err != nil {
		return "", g, errDeviceStore
	}
	if strings.HasPrefix(raw, "busy:") {
		return "", g, errDeviceBusy
	}
	size := d.aead.NonceSize()
	if len(raw) <= size || raw[0] != '1' {
		return "", g, errDeviceStore
	}
	data, err := d.aead.Open(nil, []byte(raw[1:1+size]), []byte(raw[1+size:]), []byte(key))
	if err != nil || json.Unmarshal(data, &g) != nil {
		return "", g, errDeviceStore
	}
	if g.SessionExpires.IsZero() || g.RefreshToken == "" {
		g.SessionExpires = g.Expires // legacy or STS-only grant
	}
	// Older replicas could renew a grant beyond the refresh token's lifetime.
	g.SessionExpires = g.sessionDeadline(g.SessionExpires)
	if g.Expires.After(g.SessionExpires) {
		g.Expires = g.SessionExpires
	}
	return raw, g, nil
}

func (d *mcpDeviceLogin) loginAndStore(ctx context.Context, key, raw string) (*deviceGrant, error) {
	token := rand.Text()
	lease := "busy:" + token
	const ttl = maxDeviceLoginWait + 30*time.Second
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
	grant, err := d.login(ctx)
	if err != nil {
		return nil, err
	}
	grant.LoginID = token
	if _, err := d.saveGrant(ctx, key, lease, grant); err != nil {
		return nil, err
	}
	committed = true
	return grant, nil
}

// Keep the grant encrypted and recoverable if a refresher exits. A fresh AEAD
// nonce makes each lease unique, so a late owner cannot overwrite a newer one.
func (d *mcpDeviceLogin) refresh(ctx context.Context, key, raw string, g deviceGrant) (*deviceGrant, error) {
	now := time.Now()
	if now.Before(g.RefreshingUntil) {
		return nil, errDeviceBusy
	}
	g.RefreshingUntil = now.Add(consoleTokenRequestTimeout + 5*time.Second)
	lease, err := d.saveGrant(ctx, key, raw, &g)
	if err != nil {
		return nil, err
	}
	// Do not replay a rotating refresh token on network errors.
	reqCtx, cancel := context.WithDeadline(ctx, g.SessionExpires)
	defer cancel()
	issued := time.Now()
	resp, err := d.console.exchangeToken(reqCtx, &ConsoleTokenRequest{
		GrantType: "refresh_token", ClientID: ConsoleClientIDCrossDevice,
		Scope: scopeAllAll, RefreshToken: g.RefreshToken,
	}, 1)

	// Finish the CAS even if the client disconnected during token rotation.
	commit, done := context.WithTimeout(context.Background(), 2*time.Second)
	defer done()
	if err != nil {
		if time.Until(g.SessionExpires) < time.Millisecond {
			return nil, errDeviceExpired
		}
		var apiErr *ConsoleOAuthAPIError
		if errors.As(err, &apiErr) && !apiErr.IsRetryable() {
			switch apiErr.Response.Error {
			case "invalid_grant", "expired_token", "invalid_token", "invalid_refresh_token", "access_denied":
				if err := d.replace(commit, key, lease, "", 0); err != nil {
					return nil, err
				}
				return nil, errDeviceExpired
			}
		}
		// Preserve the original grant on transient failures. Never expose
		// upstream error bodies or continue with expired credentials.
		if restoreErr := d.replace(commit, key, lease, raw, time.Until(g.SessionExpires)); restoreErr != nil {
			return nil, restoreErr
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("device login refresh failed; retry call_api")
	}
	if err := g.setCredentials(resp, issued); err != nil {
		if dropErr := d.replace(commit, key, lease, "", 0); dropErr != nil {
			return nil, dropErr
		}
		return nil, err
	}
	g.RefreshingUntil = time.Time{}
	if _, err := d.saveGrant(commit, key, lease, &g); err != nil {
		return nil, err
	}
	return &g, nil
}

func (d *mcpDeviceLogin) saveGrant(ctx context.Context, key, old string, g *deviceGrant) (string, error) {
	data, err := json.Marshal(g)
	if err != nil {
		return "", errDeviceStore
	}
	nonce := make([]byte, d.aead.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return "", errDeviceStore
	}
	sealed := "1" + string(d.aead.Seal(nonce, nonce, data, []byte(key)))
	ttl := time.Until(g.SessionExpires)
	if ttl < time.Millisecond {
		return "", errDeviceExpired
	}
	return sealed, d.replace(ctx, key, old, sealed, ttl)
}

func deviceLoginURL(raw, code string, managed bool) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || strings.TrimSpace(code) == "" {
		return "", errors.New("invalid device authorization URL")
	}
	q, err := url.ParseQuery(u.RawQuery)
	if managed {
		// Never forward arbitrary parameters from verification_uri_complete.
		if err != nil || u.Host != "signin.volcengine.com" || u.EscapedPath() != "/authorize/oauth/device" || u.Fragment != "" {
			return "", errors.New("invalid managed device authorization URL")
		}
		for name, values := range q {
			if (name != "user_code" && name != "trace_id") || len(values) != 1 {
				return "", errors.New("invalid managed device authorization parameter")
			}
		}
	}
	q.Set("user_code", code)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func (d *mcpDeviceLogin) login(parent context.Context) (*deviceGrant, error) {
	started := time.Now()
	ctx, cancel := context.WithDeadline(parent, started.Add(maxDeviceLoginWait))
	defer cancel()
	a, err := d.console.StartDeviceAuthorization(ctx, &ConsoleDeviceAuthorizationRequest{ClientID: ConsoleClientIDCrossDevice, Scope: scopeAllAll, DeviceInfo: consoleDeviceInfo})
	if err != nil {
		return nil, errors.New("could not start Volcano Engine device login")
	}
	ctx, stop := context.WithDeadline(ctx, started.Add(time.Duration(a.ExpiresIn)*time.Second))
	defer stop()

	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	uri := a.VerificationURIComplete
	if uri == "" {
		uri = a.VerificationURI
	}
	link, err := deviceLoginURL(uri, a.UserCode, d.managed != nil)
	if err != nil {
		return nil, err
	}
	poll := newDeviceCodePollControl(a.Interval)
	next := time.Now().Add(poll.interval)
	if d.managed != nil {
		delegation := mcpRequestMetadataFromContext(ctx).delegation
		err = delegation.ElicitURL(ctx, link)
	} else {
		err = confirmclient.RequestLogin(ctx, link)
	}
	if err != nil {
		return nil, err
	}
	return d.pollDeviceGrant(ctx, a.DeviceCode, poll, next)
}

// Accepting a URL alone never grants access. Respect the OAuth polling interval
// even when the user clicks before completing the browser flow.
func (d *mcpDeviceLogin) pollDeviceGrant(ctx context.Context, code string, poll deviceCodePollControl, next time.Time) (*deviceGrant, error) {
	for {
		if sleepWithContext(ctx, time.Until(next)) != nil || ctx.Err() != nil {
			return nil, fmt.Errorf("device login interrupted: %w", ctx.Err())
		}
		now := time.Now()
		resp, err := d.console.exchangeToken(ctx, &ConsoleTokenRequest{GrantType: deviceCodeGrantType, DeviceCode: code, ClientID: ConsoleClientIDCrossDevice, Scope: scopeAllAll}, 1)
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
		grant := deviceGrant{MaxExpires: now.Add(d.maxAge)}
		if err := grant.setCredentials(resp, now); err != nil {
			return nil, err
		}
		return &grant, nil
	}
}
