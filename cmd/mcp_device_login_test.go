package cmd

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/fzxbl/mcp-toolify/confirmclient"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/redis/go-redis/v9"
	"github.com/volcengine/volcengine-cli/internal/safety"
)

func TestMCPDeviceLoginIsolation(t *testing.T) {
	for _, proxy := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
		t.Setenv(proxy, "")
	}
	_, cleanup := withTestConfigDir(t)
	defer cleanup()
	t.Setenv("VOLCENGINE_MCP_DEVICE_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	t.Setenv("VOLCENGINE_ACCESS_KEY", "ambient")
	t.Setenv("VOLCENGINE_SECRET_KEY", "ambient-secret")
	t.Setenv("VOLCENGINE_LOGIN_HEADERS", "")
	mr := miniredis.RunT(t)
	var starts, polls, calls int32
	delivered, decision := make(chan string, 1), make(chan string, 1)
	session := testElicitor(func(ctx context.Context, p *mcp.ElicitParams) (*mcp.ElicitResult, error) {
		if p.Mode != "url" || p.ElicitationID == "" || strings.Contains(p.URL, "private") {
			t.Error("invalid login request")
		}
		delivered <- p.URL
		select {
		case action := <-decision:
			return &mcp.ElicitResult{Action: action}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case consoleDeviceAuthorizationPath:
			n := atomic.AddInt32(&starts, 1)
			fmt.Fprintf(w, `{"device_code":"private-%d","user_code":"human-%d","verification_uri":"https://signin.volcengine.com/authorize/oauth/device?trace_id=sample","expires_in":120,"interval":1}`, n, n)
		case consoleTokenPath:
			if atomic.AddInt32(&polls, 1) == 1 {
				w.WriteHeader(400)
				fmt.Fprint(w, `{"error":"authorization_pending"}`)
				return
			}
			code := r.FormValue("device_code")
			if code == "private-3" {
				w.WriteHeader(400)
				fmt.Fprint(w, `{"error":"access_denied","error_description":"sensitive"}`)
				return
			}
			data, _ := json.Marshal(STSCredentials{AccessKeyID: "ak-" + code, SecretAccessKey: "secret", SessionToken: "token-" + code})
			json.NewEncoder(w).Encode(ConsoleTokenResponse{AccessToken: string(data), ExpiresIn: 60, RefreshToken: "refresh-" + code})
		case "/":
			atomic.AddInt32(&calls, 1)

			auth := r.Header.Get("Authorization")
			expected := "private-1"
			if strings.Contains(auth, "/cn-shanghai/") {
				expected = "private-2"
			}
			if !strings.Contains(auth, "Credential=ak-"+expected+"/") || r.Header.Get("X-Security-Token") != "token-"+expected {
				t.Errorf("wrong identity: %s", auth)
			}
			fmt.Fprint(w, `{"ResponseMetadata":{"RequestId":"req","Action":"GetCallerIdentity","Service":"sts"},"Result":{"AccountId":"test"}}`)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	t.Setenv("VOLCENGINE_ENDPOINT", server.URL)
	replica := func(ids []string) *volcengineMCPInvoker {
		return deviceTestReplica(t, mr, server.URL, ids)
	}
	a, b := replica(nil), replica(nil)
	restricted := replica([]string{"alice"})
	call := func(i *volcengineMCPInvoker, id string) error {
		ctx := context.WithValue(context.Background(), mcpRequestMetadataContextKey{}, mcpRequestMetadata{Requester: id, Recipient: "ou_" + id, Credentials: &mcpCredentials{AccessKeyID: "header", SecretAccessKey: "header"}})
		ctx = confirmclient.WithSession(ctx, session)
		region := "cn-beijing"
		if id == "bob" {
			region = "cn-shanghai"
		}
		_, err := i.CallAPI(ctx, "sts", "GetCallerIdentity", region, nil)
		return err
	}
	if call(restricted, "mallory") == nil || call(replica([]string{}), "alice") == nil {
		t.Fatal("explicit allowlist not enforced")
	}
	for _, id := range []string{"", " "} {
		if err := call(a, id); err == nil {
			t.Fatal("missing requester check")
		}
	}
	start := func(id string) <-chan error {
		done := make(chan error, 1)
		go func() { done <- call(a, id) }()
		return done
	}
	receive := func(n int, done <-chan error) {
		t.Helper()
		select {
		case link := <-delivered:
			if !strings.HasSuffix(link, fmt.Sprintf("user_code=human-%d", n)) {
				t.Fatal("wrong login URL")
			}
		case err := <-done:
			t.Fatalf("early return %v", err)
		case <-time.After(3 * time.Second):
			t.Fatal("missing login URL")
		}
	}
	wait := func(done <-chan error) error {
		t.Helper()
		select {
		case err := <-done:
			return err
		case <-time.After(5 * time.Second):
			t.Fatal("call blocked")
			return nil
		}
	}
	for n, id := range []string{"alice", "bob"} {
		done := start(id)
		receive(n+1, done)
		if err := call(b, id); err != errDeviceBusy {
			t.Fatalf("parallel login: %v", err)
		}
		if n == 0 && (atomic.LoadInt32(&polls) != 0 || atomic.LoadInt32(&calls) != 0) {
			t.Fatal("ran before decision")
		}
		decision <- "accept"
		if err := wait(done); err != nil {
			t.Fatal(err)
		}
	}
	var wg sync.WaitGroup
	for _, i := range []*volcengineMCPInvoker{b, a} {
		for _, id := range []string{"alice", "bob"} {
			wg.Add(1)
			go func(id string) {
				defer wg.Done()
				if err := call(i, id); err != nil {
					t.Error(err)
				}
			}(id)
		}
		wg.Wait()
	}
	if _, err := b.deviceLogin.authorize(context.Background(), "alice"); err == nil {
		t.Fatal("reused cache without recipient")
	}
	if calls != 6 || polls != 3 || starts != 2 {
		t.Fatalf("calls=%d polls=%d", calls, polls)
	}
	var keys []string
	for _, key := range mr.Keys() {
		if strings.Contains(key, "device:v1:") {
			keys = append(keys, key)
		}
	}
	if len(keys) != 2 {
		t.Fatal(keys)
	}
	for _, key := range keys {
		if ttl := mr.TTL(key); ttl > 24*time.Hour || ttl < 24*time.Hour-10*time.Second {
			t.Fatalf("initial session TTL: %v", ttl)
		}
	}
	v, _ := mr.Get(keys[0])
	if strings.Contains(v, "private") || strings.Contains(v, "secret") || strings.Contains(v, "refresh-") {
		t.Fatal("unencrypted grant")
	}
	mr.Set(keys[1], v)
	mr.SetTTL(keys[1], 60*time.Second)
	if err1, err2 := call(a, "alice"), call(b, "bob"); err1 != errDeviceStore && err2 != errDeviceStore {
		t.Fatal("accepted a copied grant")
	}
	mr.FastForward(24 * time.Hour)
	if mr.Exists(keys[0]) || mr.Exists(keys[1]) {
		t.Fatal("credentials persisted beyond login window")
	}
	done := start("alice")
	receive(3, done)
	decision <- "accept"
	if err := wait(done); err == nil || !strings.Contains(err.Error(), "denied") || strings.Contains(err.Error(), "sensitive") {
		t.Fatalf("denial: %v", err)
	}
	done = start("alice")
	receive(4, done)
	decision <- "decline"
	if err := wait(done); err == nil {
		t.Fatal("declined login accepted")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	ctx = confirmclient.WithSession(ctx, session)
	timed := make(chan error, 1)
	go func() {
		_, err := a.deviceLogin.authorize(context.WithValue(ctx, mcpRequestMetadataContextKey{}, mcpRequestMetadata{Recipient: "ou_alice"}), "alice")
		timed <- err
	}()
	receive(5, timed)
	if err := wait(timed); err == nil {
		t.Fatal("accepted timeout")
	}
	if polls != 4 || mr.Exists(keys[0]) || mr.Exists(keys[1]) {
		t.Fatal("unexpected poll or retained lease")
	}
	mr.Close()
	if err := call(a, "bob"); err != errDeviceStore {
		t.Fatalf("Redis failure: %v", err)
	}
	if calls != 7 {
		t.Fatalf("unexpected cloud calls: %d", calls)
	}
}

func deviceTestReplica(t *testing.T, mr *miniredis.Miniredis, endpoint string, ids []string) *volcengineMCPInvoker {
	t.Helper()
	db := redis.NewClient(&redis.Options{Addr: mr.Addr(), MaxRetries: -1})
	t.Cleanup(func() { db.Close() })
	d, err := newMCPDeviceLogin(mcpCommandOptions{Transport: mcpTransportStreamableHTTP, ConfirmAllowRequesters: ids, FeishuIdentityType: "open_id"}, &strongConfirmRuntime{redis: db})
	if err != nil {
		t.Fatal(err)
	}
	d.console = NewConsoleOAuthClient(&ConsoleOAuthClientConfig{EndpointURL: endpoint})
	return &volcengineMCPInvoker{deviceLogin: d, reloadConfig: func() *Configure { panic("accessed shared profile") }}
}

func TestDeviceGrantLifetimes(t *testing.T) {
	issued := time.Now()
	access, _ := json.Marshal(STSCredentials{AccessKeyID: "example", SecretAccessKey: "example", SessionToken: "example"})
	for _, test := range []struct {
		name                  string
		refresh               string
		seconds               int
		accessTTL, sessionTTL time.Duration
	}{
		{"with refresh", "rt", 900, 15 * time.Minute, 24 * time.Hour},
		{"STS only", "", 900, 15 * time.Minute, 15 * time.Minute},
		{"long STS", "rt", 86400, 24 * time.Hour, 24 * time.Hour},
	} {
		t.Run(test.name, func(t *testing.T) {
			var g deviceGrant
			err := g.setCredentials(&ConsoleTokenResponse{AccessToken: string(access), ExpiresIn: test.seconds, RefreshToken: test.refresh}, issued)
			if err != nil || g.Expires.Sub(issued) != test.accessTTL || g.SessionExpires.Sub(issued) != test.sessionTTL || g.RefreshToken != test.refresh {
				t.Fatalf("unexpected lifetimes: %v, %v, err=%v", g.Expires.Sub(issued), g.SessionExpires.Sub(issued), err)
			}
		})
	}
}

func deviceTestRefreshToken(until time.Time) string {
	payload := fmt.Sprintf(`{"exp":%d}`, until.Unix())
	return "eyJhbGciOiJSUzI1NiJ9." + base64.RawURLEncoding.EncodeToString([]byte(payload)) + ".test"
}

func TestDeviceGrantRefreshDeadline(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	access, _ := json.Marshal(STSCredentials{AccessKeyID: "ak", SecretAccessKey: "sk", SessionToken: "sts"})
	resp := &ConsoleTokenResponse{AccessToken: string(access), ExpiresIn: 900}
	var g deviceGrant
	for _, tc := range []struct {
		name  string
		token string
		want  time.Duration
	}{
		{"initial", deviceTestRefreshToken(now.Add(time.Hour)), time.Hour},
		{"omitted", "", time.Hour},
		{"shorter rotation", deviceTestRefreshToken(now.Add(time.Minute)), time.Minute},
		{"longer rotation alone cannot renew", deviceTestRefreshToken(now.Add(48 * time.Hour)), time.Minute},
	} {
		resp.RefreshToken = tc.token
		if err := g.setCredentials(resp, now); err != nil || !g.SessionExpires.Equal(now.Add(tc.want)) || g.Expires.After(g.SessionExpires) {
			t.Fatalf("%s: session=%v STS=%v err=%v", tc.name, g.SessionExpires, g.Expires, err)
		}
	}
	resp.RefreshToken = deviceTestRefreshToken(now.Add(-time.Minute))
	if err := g.setCredentials(resp, now); err == nil {
		t.Fatal("accepted an already expired refresh token")
	}
}

func TestDeviceGrantExpiredRefreshInLegacyCache(t *testing.T) {
	t.Setenv("VOLCENGINE_MCP_DEVICE_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	mr := miniredis.RunT(t)
	var logins, refreshes atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case consoleDeviceAuthorizationPath:
			logins.Add(1)
		case consoleTokenPath:
			refreshes.Add(1)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer server.Close()
	d := deviceTestReplica(t, mr, server.URL, nil).deviceLogin
	ctx := t.Context()
	now := time.Now()
	const key = "old-grant"
	old := deviceGrant{LoginID: "old", STS: &STSCredentials{AccessKeyID: "old"},
		Expires: now.Add(-6 * time.Hour), SessionExpires: now.Add(17 * time.Hour), MaxExpires: now.Add(4 * 24 * time.Hour),
		RefreshToken: deviceTestRefreshToken(now.Add(-5 * time.Hour))}
	mr.Set(key, "seed")
	if _, err := d.saveGrant(ctx, key, "seed", &old); err != nil {
		t.Fatal(err)
	}
	if _, err := d.resolveKey(ctx, key, old.LoginID); err != errDeviceExpired || logins.Load() != 0 || refreshes.Load() != 0 {
		t.Fatalf("expired approval must stop without switching login: %v", err)
	}
	if _, err := d.resolveKey(ctx, key, ""); err == nil || logins.Load() != 1 || refreshes.Load() != 0 || mr.Exists(key) {
		t.Fatalf("expected fresh device authorization without refresh, got logins=%d refreshes=%d err=%v", logins.Load(), refreshes.Load(), err)
	}
}

func TestRefreshAloneDoesNotExtendSession(t *testing.T) {
	issued := time.Now()
	access, _ := json.Marshal(STSCredentials{AccessKeyID: "ak", SecretAccessKey: "sk", SessionToken: "sts"})
	resp := &ConsoleTokenResponse{AccessToken: string(access), ExpiresIn: 900, RefreshToken: "rt"}
	var g deviceGrant
	for _, offset := range []time.Duration{0, 51 * time.Minute, 24*time.Hour - time.Minute} {
		if err := g.setCredentials(resp, issued.Add(offset)); err != nil {
			t.Fatal(err)
		}
		if !g.SessionExpires.Equal(issued.Add(24 * time.Hour)) {
			t.Fatal("refresh moved deadline")
		}
	}
	if !g.Expires.Equal(g.SessionExpires) {
		t.Fatal("last STS outlives the login")
	}
	if err := g.setCredentials(resp, g.SessionExpires); err == nil {
		t.Fatal("refresh accepted at 24-hour cutoff")
	}
}

func TestMCPDeviceLoginRefresh(t *testing.T) {
	t.Setenv("VOLCENGINE_MCP_DEVICE_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	t.Setenv("VOLCENGINE_LOGIN_HEADERS", "")
	mr := miniredis.RunT(t)
	var refreshes, logins int32
	started, release := make(chan struct{}), make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == consoleDeviceAuthorizationPath {
			atomic.AddInt32(&logins, 1)
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, `{"error":"test_stop"}`)
			return
		}
		if r.URL.Path != consoleTokenPath || r.FormValue("grant_type") != "refresh_token" || r.FormValue("client_id") != ConsoleClientIDCrossDevice || r.FormValue("scope") != scopeAllAll || r.FormValue("device_code") != "" {
			t.Error("unexpected refresh request")
			w.WriteHeader(400)
			return
		}
		n := atomic.AddInt32(&refreshes, 1)
		rt := r.FormValue("refresh_token")
		if (n == 1 && rt != "original-refresh") || (n > 1 && rt != "rotated-refresh") {
			t.Error("wrong refresh token")
		}
		resp := ConsoleTokenResponse{ExpiresIn: 900}
		switch n {
		case 1:
			close(started)
			select {
			case <-release:
			case <-time.After(3 * time.Second):
				t.Error("refresh blocked")
			}
			resp.RefreshToken = "rotated-refresh"
		case 2:
			// A transport/service failure must not discard the usable refresh token.
			w.WriteHeader(503)
			fmt.Fprint(w, `{"error":"server_error","error_description":"sensitive"}`)
			return
		case 3:
			// OAuth may omit refresh_token; retain the rotated one.
		case 4:
			w.WriteHeader(400)
			fmt.Fprint(w, `{"error":"invalid_grant","error_description":"sensitive"}`)
			return
		default:
			t.Error("unexpected additional refresh")
			w.WriteHeader(500)
			return
		}
		access, _ := json.Marshal(STSCredentials{AccessKeyID: fmt.Sprintf("new-%d", n), SecretAccessKey: "example", SessionToken: "sample-session"})
		resp.AccessToken = string(access)
		json.NewEncoder(w).Encode(resp)
	}))
	defer server.Close()
	a, b := deviceTestReplica(t, mr, server.URL, nil).deviceLogin, deviceTestReplica(t, mr, server.URL, nil).deviceLogin
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	ctx = context.WithValue(ctx, mcpRequestMetadataContextKey{}, mcpRequestMetadata{Recipient: "ou_alice"})
	key := fmt.Sprintf("%s%x", a.prefix, sha256.Sum256([]byte(`["alice","open_id","ou_alice"]`)))
	// A second session arrives 51 minutes after the initial 15-minute STS.
	const remaining = 24*time.Hour - 51*time.Minute
	until := time.Now().Add(remaining)
	g := deviceGrant{LoginID: "login-a", SessionExpires: until, STS: &STSCredentials{AccessKeyID: "old"}, RefreshToken: "original-refresh"}
	mr.Set(key, "seed")
	expireSTS := func(grant deviceGrant) {
		t.Helper()
		grant.Expires = time.Now().Add(-36 * time.Minute)
		old, err := mr.Get(key)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = a.saveGrant(ctx, key, old, &grant); err != nil {
			t.Fatal(err)
		}
	}
	expireSTS(g)
	if _, err := a.resolveGrant(ctx, "alice", "other-login"); err != errDeviceExpired {
		t.Fatal("approval accepted under another login")
	}

	type result struct {
		grant *deviceGrant
		err   error
	}
	results := make(chan result, 2)
	run := func(d *mcpDeviceLogin, pin string) {
		grant, err := d.resolveGrant(ctx, "alice", pin)
		results <- result{grant, err}
	}
	go run(a, g.LoginID)
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("refresh did not start")
	}
	go run(b, "")
	// Exercise a cancelled waiter without cancelling the original refresh.
	short, stop := context.WithTimeout(ctx, 30*time.Millisecond)
	defer stop()
	if _, err := b.authorize(short, "alice"); err != context.DeadlineExceeded {
		t.Fatalf("waiter: %v", err)
	}
	close(release)
	for j := 0; j < 2; j++ {
		r := <-results
		if r.err != nil || r.grant.STS.AccessKeyID != "new-1" || r.grant.RefreshToken != "rotated-refresh" || !r.grant.SessionExpires.Equal(until) || r.grant.LoginID != g.LoginID {
			t.Fatalf("replicas did not share the refreshed grant: %v", r.err)
		}
		g = *r.grant
	}
	if atomic.LoadInt32(&refreshes) != 1 || atomic.LoadInt32(&logins) != 0 {
		t.Fatal("duplicate refresh or login")
	}
	ciphertext, _ := mr.Get(key)
	if strings.Contains(ciphertext, "rotated-refresh") || strings.Contains(ciphertext, "sample-session") {
		t.Fatal("plaintext Redis credentials")
	}
	if ttl := mr.TTL(key); ttl > remaining || ttl < remaining-10*time.Second {
		t.Fatalf("sliding session TTL: %v", ttl)
	}

	expireSTS(g)
	if _, err := a.authorize(ctx, "alice"); err == nil || strings.Contains(err.Error(), "sensitive") || !mr.Exists(key) {
		t.Fatal("transient failure leaked details, lost grant or used stale credentials")
	}
	next, err := b.authorize(ctx, "alice")
	if err != nil || next.RefreshToken != "rotated-refresh" || next.STS.AccessKeyID != "new-3" || !next.SessionExpires.Equal(until) {
		t.Fatalf("refresh retry or token retention failed: %v", err)
	}
	expireSTS(*next)
	if _, err := a.authorize(ctx, "alice"); err == nil || !strings.Contains(err.Error(), "could not start") || strings.Contains(err.Error(), "sensitive") || mr.Exists(key) || atomic.LoadInt32(&logins) != 1 {
		t.Fatalf("invalid_grant should start fresh device login: %v", err)
	}
	if _, err := a.resolveGrant(ctx, "alice", g.LoginID); err != errDeviceExpired || atomic.LoadInt32(&logins) != 1 {
		t.Fatal("missing pinned grant prompted for new login during approval")
	}
}

func managedDeviceReplica(t *testing.T, mr *miniredis.Miniredis, endpoint, effect string) *volcengineMCPInvoker {
	t.Helper()
	o := managedTestOptions(t, endpoint, effect)
	o.UserDeviceLogin, o.FeishuIdentityType, o.RedisAddr = true, "user_id", mr.Addr()
	// Even stale standalone settings must never activate local delivery.
	runtime, err := newStrongConfirmRuntime(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(runtime.close)
	d, err := newMCPDeviceLogin(o, runtime)
	if err != nil {
		t.Fatal(err)
	}
	d.console = NewConsoleOAuthClient(&ConsoleOAuthClientConfig{EndpointURL: endpoint})
	return &volcengineMCPInvoker{deviceLogin: d, confirmer: runtime.confirmer, reloadConfig: func() *Configure { panic("accessed shared profile") }}
}

type deviceApproval func()

func (approve deviceApproval) Confirm(context.Context, confirmOperation) (bool, error) {
	approve()
	return true, nil
}

func TestMCPDeviceLoginDuringManagedApproval(t *testing.T) {
	_, cleanup := withTestConfigDir(t)
	defer cleanup()
	t.Setenv("VOLCENGINE_MCP_DEVICE_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	t.Setenv("VOLCENGINE_LOGIN_HEADERS", "")
	for _, proxy := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
		t.Setenv(proxy, "")
	}
	var refreshes, calls int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case consoleTokenPath:
			atomic.AddInt32(&refreshes, 1)
			if r.FormValue("refresh_token") != "original" {
				t.Error("wrong refresh token")
			}
			data, _ := json.Marshal(STSCredentials{AccessKeyID: "renewed", SecretAccessKey: "test", SessionToken: "renewed-session"})
			json.NewEncoder(w).Encode(ConsoleTokenResponse{AccessToken: string(data), ExpiresIn: 900})
		case "/":
			atomic.AddInt32(&calls, 1)
			if !strings.Contains(r.Header.Get("Authorization"), "Credential=renewed/") || r.Header.Get("X-Security-Token") != "renewed-session" {
				t.Error("cloud call did not use renewed STS")
			}
			fmt.Fprint(w, `{"ResponseMetadata":{"RequestId":"req","Action":"DescribeInstances","Service":"ecs"},"Result":{"Instances":[]}}`)
		default:
			t.Error("unexpected login during approval")
			w.WriteHeader(400)
		}
	}))
	defer server.Close()
	t.Setenv("VOLCENGINE_ENDPOINT", server.URL)
	mr := miniredis.RunT(t)
	inv := managedDeviceReplica(t, mr, server.URL, "write")
	d := inv.deviceLogin
	key := fmt.Sprintf("%s%x", d.prefix, sha256.Sum256([]byte(`["ve","ops","cloud","tenant","alice"]`)))
	requestContext := func(tenant, userID, openID string) context.Context {
		t.Helper()
		req := managedTestRequestForUser(managedTestArgs, "write", tenant, userID, openID)
		delegation, err := d.managed.Verify("call_api", req.RawArguments, req.Meta)
		if err != nil {
			t.Fatal(err)
		}
		return context.WithValue(context.Background(), mcpRequestMetadataContextKey{}, mcpRequestMetadata{Requester: "alice", Recipient: "alice", delegation: delegation})
	}
	ctx := requestContext("tenant", "alice", "ou_alice")
	for _, replace := range []bool{false, true} {
		g := deviceGrant{LoginID: "first", STS: &STSCredentials{AccessKeyID: "old"}, RefreshToken: "original", Expires: time.Now().Add(time.Hour), SessionExpires: time.Now().Add(2 * time.Hour)}
		mr.Set(key, "seed")
		raw, err := d.saveGrant(ctx, key, "seed", &g)
		if err != nil {
			t.Fatal(err)
		}
		for _, other := range []context.Context{
			context.Background(),
			requestContext("tenant", "", "alice"), // Same allowlisted ID, but only open_id was signed.
			requestContext("tenant", "bob", "ou_bob"),
			requestContext("other-tenant", "alice", "ou_alice"),
		} {
			if _, err := d.resolveGrant(other, "alice", g.LoginID); err == nil {
				t.Fatal("grant was reused outside its signed user and tenant")
			}
		}
		inv.confirmer = deviceApproval(func() {
			if replace {
				g.LoginID = "different"
			} else {
				g.Expires = time.Now().Add(-time.Minute)
			}
			if _, err := d.saveGrant(ctx, key, raw, &g); err != nil {
				t.Fatal(err)
			}
		})
		_, err = inv.CallAPI(ctx, "ecs", "DescribeInstances", "cn-beijing", map[string]any{"MaxResults": 1})
		if (!replace && err != nil) || (replace && err != errDeviceExpired) || atomic.LoadInt32(&refreshes) != 1 || atomic.LoadInt32(&calls) != 1 {
			t.Fatalf("replaced=%v: err=%v refreshes=%d calls=%d", replace, err, refreshes, calls)
		}
	}
}

func TestManagedDeviceLogin(t *testing.T) {
	for _, proxy := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
		t.Setenv(proxy, "")
	}
	_, cleanup := withTestConfigDir(t)
	defer cleanup()
	t.Setenv("VOLCENGINE_MCP_DEVICE_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	t.Setenv("VOLCENGINE_LOGIN_HEADERS", "")
	const baseURL = "https://signin.volcengine.com/authorize/oauth/device"
	for _, tc := range []struct{ name, want string }{
		{"approved", "start url poll poll confirm cloud"},
		{"personal", "start url poll form cloud"},
		{"personal count", "start url poll form cloud cloud"},
		{"personal declined", "start url poll form"},
		{"personal denied by policy", ""},
		{"form denied", "start url poll form"},
		{"managed read", "start url poll cloud"},
		{"managed count", "start url poll cloud cloud"},
		{"managed sensitive read", "start url poll form cloud"},
		{"managed write", "start url poll form cloud"},
		{"managed ambiguous write", "start url poll form cloud"},
		{"managed local confirm", "start url poll form cloud"},
		{"managed form denied", "start url poll form"},
		{"managed local deny", ""},
		{"unsafe link", "start"},
		{"undelivered", "start url"},
		{"declined", "start url"},
		{"timeout", "start url"},
		{"canceled", "start url"},
		{"provider denied", "start url poll"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			timeout := 8 * time.Second
			if tc.name == "timeout" {
				timeout = 600 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()
			args := managedTestArgs
			effect := "write"
			if strings.HasPrefix(tc.name, "managed ") {
				effect = "managed"
				t.Setenv(safety.EnvPolicyEnabled, "true")
				t.Setenv(safety.EnvPolicyRules, "*:*=allow")
				t.Setenv(safety.EnvSkipConfirm, "true")
			}
			switch tc.name {
			case "personal":
				args = `{"api":"DescribeImages","region":"cn-shanghai","service":"ecs"}`
			case "personal count", "managed count":
				args = `{"api":"DescribeInstances","countAllPages":true,"parameters":{"MaxResults":1,"ProjectName":"payments"},"region":"cn-shanghai","service":"ecs"}`
			case "managed sensitive read":
				args = `{"api":"DescribeInstanceVncUrl","region":"cn-beijing","service":"ecs"}`
			case "managed write", "managed ambiguous write", "managed form denied":
				args = `{"api":"DeleteInstance","region":"cn-beijing","service":"ecs"}`
			case "managed local confirm":
				t.Setenv(safety.EnvPolicyRules, "*:*=confirm")
			case "personal denied by policy", "managed local deny":
				t.Setenv(safety.EnvPolicyEnabled, "true")
				t.Setenv(safety.EnvPolicyRules, "*:*=deny")
			}
			req := managedTestRequest(args, effect)
			var mu sync.Mutex
			var trace []string
			session := testElicitor(func(ctx context.Context, p *mcp.ElicitParams) (*mcp.ElicitResult, error) {
				mu.Lock()
				if p.Mode == "form" {
					trace = append(trace, "form")
					mu.Unlock()
					if strings.HasSuffix(tc.name, "form denied") {
						return &mcp.ElicitResult{Action: "cancel"}, nil
					}
					if tc.name == "personal declined" {
						return &mcp.ElicitResult{Action: "decline"}, nil
					}
					return &mcp.ElicitResult{Action: "accept", Content: map[string]any{"approve": true}}, nil
				}
				trace = append(trace, "url")
				mu.Unlock()
				if p.Mode != "url" || p.ElicitationID == "" || p.URL != baseURL+"?trace_id=sample&user_code=human" || p.RequestedSchema != nil {
					t.Error("unexpected device login payload")
				}
				switch tc.name {
				case "undelivered":
					return nil, fmt.Errorf("sensitive")
				case "declined":
					return &mcp.ElicitResult{Action: "decline"}, nil
				case "canceled":
					cancel()
					fallthrough
				case "timeout":
					<-ctx.Done()
					return nil, ctx.Err()
				}
				return &mcp.ElicitResult{Action: "accept"}, nil
			})
			firstPoll := true
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				switch r.Method + " " + r.URL.Path {
				case "POST " + consoleDeviceAuthorizationPath:
					trace = append(trace, "start")
					uri := baseURL + "?trace_id=sample"
					if tc.name == "unsafe link" {
						uri += "&device_code=private"
					}
					fmt.Fprintf(w, `{"device_code":"private","user_code":"human","verification_uri":%q,"expires_in":120,"interval":1}`, uri)
				case "POST " + consoleTokenPath:
					trace = append(trace, "poll")
					if r.FormValue("device_code") != "private" {
						t.Error("wrong device code")
					}
					if tc.name == "provider denied" {
						http.Error(w, `{"error":"access_denied","error_description":"sensitive"}`, http.StatusBadRequest)
						return
					}
					if tc.name == "approved" && firstPoll {
						firstPoll = false
						http.Error(w, `{"error":"authorization_pending"}`, http.StatusBadRequest)
						return
					}
					data, _ := json.Marshal(STSCredentials{AccessKeyID: "signed", SecretAccessKey: "secret", SessionToken: "session"})
					json.NewEncoder(w).Encode(ConsoleTokenResponse{AccessToken: string(data), ExpiresIn: 900, RefreshToken: "private-refresh"})
				case "POST /", "GET /":
					trace = append(trace, "cloud")
					if !strings.Contains(r.Header.Get("Authorization"), "Credential=signed/") || r.Header.Get("X-Security-Token") != "session" {
						t.Error("cloud call did not use the authenticated session")
					}
					if tc.name == "managed ambiguous write" {
						w.WriteHeader(http.StatusServiceUnavailable)
						fmt.Fprint(w, `{"ResponseMetadata":{"Error":{"Code":"ServiceUnavailable","Message":"try later"}}}`)
						return
					}
					if tc.name == "personal" {
						if r.FormValue("Action") != "DescribeImages" || !strings.Contains(r.Header.Get("Authorization"), "/cn-shanghai/ecs/") {
							t.Error("personal call ignored the signed target")
						}
						fmt.Fprint(w, `{"ResponseMetadata":{"RequestId":"req"},"Result":{"Images":[]}}`)
						return
					}
					if tc.name == "personal count" || tc.name == "managed count" {
						if r.FormValue("Action") != "DescribeInstances" || r.FormValue("ProjectName") != "payments" || r.FormValue("MaxResults") != "1" {
							t.Error("personal scan changed the signed query")
						}
						switch r.FormValue("NextToken") {
						case "":
							fmt.Fprint(w, `{"ResponseMetadata":{"RequestId":"req1"},"Result":{"Instances":[{"InstanceId":"private-1"}],"NextToken":"private-cursor"}}`)
						case "private-cursor":
							fmt.Fprint(w, `{"ResponseMetadata":{"RequestId":"req2"},"Result":{"Instances":[{"InstanceId":"private-2"}]}}`)
						default:
							t.Error("unexpected cursor")
							w.WriteHeader(http.StatusBadRequest)
						}
						return
					}
					fmt.Fprint(w, `{"ResponseMetadata":{"RequestId":"req","Action":"DescribeInstances","Service":"ecs"},"Result":{"Instances":[]}}`)
				default:
					t.Error("unexpected request")
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer server.Close()
			t.Setenv("VOLCENGINE_ENDPOINT", server.URL)
			mr := miniredis.RunT(t)
			inv := managedDeviceReplica(t, mr, server.URL, effect)
			personal := strings.HasPrefix(tc.name, "personal") || tc.name == "form denied"
			audit := &fakeConfirmAuditor{}
			inv.confirmer.(*elicitationConfirmer).auditor = audit
			if personal {
				inv.deviceLogin.managed.Scopes[0].Bindings = map[string]string{}
			} else if effect != "managed" {
				inv.confirmer = deviceApproval(func() {
					mu.Lock()
					defer mu.Unlock()
					trace = append(trace, "confirm")
				})
			}
			reg := &recordingMCPRegistrar{}
			registerMCPTools(reg, rootSupport, inv, nil, nil, nil, defaultMCPRequesterMetaKey, "user_id")
			d := inv.deviceLogin
			handler := (mcpServerRegistrar{client: d.managed, allowed: d.allowed}).verifyCall("call_api", reg.handlers["call_api"])
			result, err := handler(confirmclient.WithSession(ctx, session), req)
			mu.Lock()
			defer mu.Unlock()
			success := strings.HasSuffix(tc.want, "cloud") && tc.name != "managed ambiguous write"
			if err != nil || result.IsError == success || strings.Join(trace, " ") != tc.want {
				t.Fatalf("trace=%v, want %q, err=%v", trace, tc.want, err)
			}
			if effect == "managed" && strings.Contains(tc.want, "form") && (len(audit.events) != 1 || audit.events[0].Purpose != "核对资源" || audit.events[0].Requester != "alice") {
				t.Fatalf("expected verified user and purpose in confirmation audit: %+v", audit.events)
			}
			out, _ := json.Marshal(result)
			for _, value := range []string{"https://", "human", "private", "sensitive"} {
				if strings.Contains(string(out), value) {
					t.Error("login material or raw upstream errors reached the model")
				}
			}
			keys := mr.Keys()
			if success || strings.Contains(tc.want, "form") {
				if len(keys) != 1 || mr.TTL(keys[0]) < deviceSessionLifetime-10*time.Second || mr.TTL(keys[0]) > deviceSessionLifetime {
					t.Fatal("expected exactly one 12-hour grant")
				}
				if value, _ := mr.Get(keys[0]); strings.Contains(value, "private") || strings.Contains(value, "session") {
					t.Error("plaintext session in Redis")
				}
			} else if len(keys) != 0 {
				t.Error("grant or lease remained after failed login")
			}
		})
	}
}

func TestManagedDeviceLoginURL(t *testing.T) {
	const base = "https://signin.volcengine.com/authorize/oauth/device"
	for _, raw := range []string{
		"https://signin.volcengine.com.example.com/authorize/oauth/device",
		"https://signin.volcengine.com:8443/authorize/oauth/device",
		base + "/other",
		base + "#fragment",
		base + "?trace_id=1&trace_id=2",
		base + "?device_code=private",
	} {
		if _, err := deviceLoginURL(raw, "new", true); err == nil {
			t.Fatal("managed login accepted an untrusted link")
		}
	}
	if link, err := deviceLoginURL(base+"?user_code=old", "new", true); err != nil || link != base+"?user_code=new" {
		t.Fatal("expected the authoritative user code")
	}
}

func TestScheduledCallReusesOnlyCreatorGrant(t *testing.T) {
	t.Setenv("VOLCENGINE_MCP_DEVICE_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	mr := miniredis.RunT(t)
	db := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer db.Close()
	opts := mcpCommandOptions{Transport: mcpTransportStreamableHTTP, RequesterMetaKey: "identity_id"}
	login, err := newMCPDeviceLogin(opts, &strongConfirmRuntime{redis: db})
	if err != nil {
		t.Fatal(err)
	}
	key := fmt.Sprintf("%s%x", login.prefix, sha256.Sum256([]byte("alice")))
	mr.Set(key, "seed")
	ctx := t.Context()
	grant := deviceGrant{LoginID: "login", Expires: time.Now().Add(time.Hour), SessionExpires: time.Now().Add(time.Hour), STS: &STSCredentials{AccessKeyID: "test"}}
	if _, err := login.saveGrant(ctx, key, "seed", &grant); err != nil {
		t.Fatal(err)
	}
	for _, recipient := range []string{"", "ou_other"} {
		c := context.WithValue(ctx, mcpRequestMetadataContextKey{}, mcpRequestMetadata{Recipient: recipient})
		if g, err := login.authorize(c, "alice"); err != nil || g.LoginID != grant.LoginID {
			t.Fatalf("creator grant lost: %v", err)
		}
	}
	if _, err := login.resolveGrant(ctx, "bob", grant.LoginID); err != errDeviceExpired {
		t.Fatal("grant crossed identities")
	}
}

func TestDeviceGrantSlidingUse(t *testing.T) {
	t.Setenv("VOLCENGINE_MCP_DEVICE_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	mr := miniredis.RunT(t)
	db := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer db.Close()
	opts := mcpCommandOptions{Transport: mcpTransportStreamableHTTP, RequesterMetaKey: "identity_id"}
	for _, v := range []string{"", "-1h", "23h", "oops", "48h"} {
		t.Setenv("VOLCENGINE_MCP_DEVICE_MAX_AGE", v)
		d, err := newMCPDeviceLogin(opts, &strongConfirmRuntime{redis: db})
		if (v == "48h") != (err == nil) || err == nil && d.maxAge != 48*time.Hour {
			t.Fatalf("invalid max age handling for %q", v)
		}
	}
	d, err := newMCPDeviceLogin(opts, &strongConfirmRuntime{redis: db})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	now := time.Now()
	refreshUntil := now.Add(2 * time.Hour).Truncate(time.Second)
	for _, tc := range []struct {
		name, token string
		cap, want   time.Duration
	}{
		{"active", "new-token", 40 * time.Hour, 24 * time.Hour},
		{"at limit", deviceTestRefreshToken(now.Add(48 * time.Hour)), 4 * time.Hour, 4 * time.Hour},
		{"refresh expires first", deviceTestRefreshToken(refreshUntil), 40 * time.Hour, refreshUntil.Sub(now)},
		{"legacy", "new-token", 0, time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const key = "test"
			g := deviceGrant{LoginID: "alice", cacheKey: key, SessionExpires: now.Add(time.Hour),
				RefreshToken: tc.token, Expires: now.Add(10 * time.Minute), STS: &STSCredentials{AccessKeyID: "test"}}
			if tc.cap > 0 {
				g.MaxExpires = now.Add(tc.cap)
			}
			mr.Set(key, "seed")
			if _, err := d.saveGrant(ctx, key, "seed", &g); err != nil {
				t.Fatal(err)
			}
			stale := g
			stale.LoginID = "previous"
			d.recordUse(ctx, &stale)
			if mr.TTL(key) > time.Hour {
				t.Fatal("extended another login")
			}
			g.RefreshToken = "old-token"
			d.recordUse(ctx, &g)
			_, got, err := d.readGrant(ctx, key)
			if err != nil || got.RefreshToken != tc.token || !got.Expires.Equal(g.Expires) || !got.MaxExpires.Equal(g.MaxExpires) ||
				mr.TTL(key) < tc.want-time.Second || mr.TTL(key) > tc.want ||
				got.SessionExpires.Sub(now) < tc.want || got.SessionExpires.Sub(now) > tc.want+time.Second {
				t.Fatalf("unexpected renewal: ttl=%v err=%v", mr.TTL(key), err)
			}
			mr.FastForward(tc.want)
			d.recordUse(ctx, &g)
			if mr.Exists(key) {
				t.Fatal("revived expired login")
			}
		})
	}
}
