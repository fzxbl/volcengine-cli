package cmd

import (
	"context"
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
	"github.com/redis/go-redis/v9"
)

func TestMCPDeviceLoginIsolation(t *testing.T) {
	_, cleanup := withTestConfigDir(t)
	defer cleanup()
	t.Setenv("VOLCENGINE_MCP_DEVICE_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	t.Setenv("VOLCENGINE_ACCESS_KEY", "ambient")
	t.Setenv("VOLCENGINE_SECRET_KEY", "ambient-secret")
	t.Setenv("VOLCENGINE_LOGIN_HEADERS", "")
	mr := miniredis.RunT(t)
	var starts, polls, calls int32
	delivered := make(chan map[string]string, 8)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case consoleDeviceAuthorizationPath:
			n := atomic.AddInt32(&starts, 1)
			fmt.Fprintf(w, `{"device_code":"private-%d","user_code":"human-%d","verification_uri":"https://signin.volcengine.com/authorize/oauth/device?trace_id=sample","expires_in":120,"interval":1}`, n, n)
		case "/open-apis/auth/v3/tenant_access_token/internal":
			fmt.Fprint(w, `{"tenant_access_token":"test","expire":3600}`)
		case "/open-apis/im/v1/messages":
			if r.URL.Query().Get("receive_id_type") != "open_id" {
				t.Error("wrong delivery type")
			}
			var msg map[string]string
			if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
				t.Error(err)
			}
			delivered <- msg
			fmt.Fprint(w, `{"code":0}`)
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
			json.NewEncoder(w).Encode(ConsoleTokenResponse{AccessToken: string(data), ExpiresIn: 60, RefreshToken: "never-store"})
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
		db := redis.NewClient(&redis.Options{Addr: mr.Addr(), MaxRetries: -1})
		t.Cleanup(func() { db.Close() })
		d, err := newMCPDeviceLogin(mcpCommandOptions{Transport: mcpTransportStreamableHTTP, ConfirmAllowRequesters: ids}, &strongConfirmRuntime{redis: db, store: newRedisPendingStore(db, "test:"), feishu: newFeishuClient("", "", "vecli")})
		if err != nil {
			t.Fatal(err)
		}
		d.console = NewConsoleOAuthClient(&ConsoleOAuthClientConfig{EndpointURL: server.URL})
		d.feishu.baseURL = server.URL
		d.feishu.identityType = "open_id"
		return &volcengineMCPInvoker{deviceLogin: d, reloadConfig: func() *Configure { panic("accessed shared profile") }}
	}
	a, b := replica(nil), replica(nil)
	restricted := replica([]string{"alice"})
	call := func(i *volcengineMCPInvoker, id string) error {
		ctx := context.WithValue(context.Background(), mcpRequestMetadataContextKey{}, mcpRequestMetadata{Requester: id, Recipient: "ou_" + id, Credentials: &mcpCredentials{AccessKeyID: "header", SecretAccessKey: "header"}})
		region := "cn-beijing"
		if id == "bob" {
			region = "cn-shanghai"
		}
		_, err := i.CallAPI(ctx, "sts", "GetCallerIdentity", region, nil, true)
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
	receive := func(id string, n int, done <-chan error) string {
		t.Helper()
		var msg map[string]string
		select {
		case msg = <-delivered:
		case err := <-done:
			t.Fatalf("returned before feedback: %v", err)
		case <-time.After(3 * time.Second):
			t.Fatal("missing card")
		}
		var card struct {
			Elements []struct {
				Actions []struct {
					URL   string
					Value struct{ Token, Action, Ns string }
					Text  struct{ Content string }
				}
			}
		}
		if msg["receive_id"] != "ou_"+id || msg["msg_type"] != "interactive" || strings.Contains(msg["content"], "private") || json.Unmarshal([]byte(msg["content"]), &card) != nil || len(card.Elements) != 3 {
			t.Fatalf("incorrect delivery: %v", msg)
		}
		link := card.Elements[1].Actions[0].URL
		if link != fmt.Sprintf("https://signin.volcengine.com/authorize/oauth/device?trace_id=sample&user_code=human-%d", n) {
			t.Fatal(link)
		}
		buttons := card.Elements[2].Actions
		token := buttons[0].Value.Token
		if token == "" || buttons[1].Value.Token != token || buttons[0].Value.Ns != "vecli" || buttons[1].Value.Ns != "vecli" || buttons[0].Text.Content != "已授权" || buttons[1].Text.Content != "拒绝授权" || buttons[0].Value.Action != "approve" || buttons[1].Value.Action != "reject" {
			t.Fatal(buttons)
		}
		channel := "test:confirm:" + token
		for until := time.Now().Add(time.Second); mr.PubSubNumSub(channel)[channel] == 0; {
			if time.Now().After(until) {
				t.Fatal("call did not wait")
			}
			time.Sleep(time.Millisecond)
		}
		select {
		case err := <-done:
			t.Fatalf("early return: %v", err)
		default:
		}
		return token
	}
	click := func(token, id, action, want string) {
		t.Helper()
		h := newFeishuCallbackHandler(b.deviceLogin.store, cbKey, nil)
		rr := cbRun(h, cbReq(encBody(t, event2(action, token, "ou_"+id)), ""))
		if rr.Code != 200 || !strings.Contains(rr.Body.String(), want) || strings.Contains(rr.Body.String(), "user_code") {
			t.Fatal(rr.Body.String())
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
		token := receive(id, n+1, done)
		if err := call(b, id); err != errDeviceBusy {
			t.Fatalf("parallel login: %v", err)
		}
		if n == 0 && (atomic.LoadInt32(&polls) != 0 || atomic.LoadInt32(&calls) != 0) {
			t.Fatal("ran before decision")
		}
		click(token, id, "approve", "验证授权")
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
	v, _ := mr.Get(keys[0])
	if strings.Contains(v, "private") || strings.Contains(v, "secret") {
		t.Fatal("unencrypted grant")
	}
	mr.Set(keys[1], v)
	mr.SetTTL(keys[1], 60*time.Second)
	if err1, err2 := call(a, "alice"), call(b, "bob"); err1 != errDeviceStore && err2 != errDeviceStore {
		t.Fatal("accepted a copied grant")
	}
	mr.FastForward(61 * time.Second)
	if mr.Exists(keys[0]) || mr.Exists(keys[1]) {
		t.Fatal("credentials persisted beyond STS expiration")
	}
	done := start("alice")
	click(receive("alice", 3, done), "alice", "approve", "验证授权")
	if err := wait(done); err == nil || !strings.Contains(err.Error(), "denied") || strings.Contains(err.Error(), "sensitive") {
		t.Fatalf("denial: %v", err)
	}
	done = start("alice")
	click(receive("alice", 4, done), "alice", "reject", "已拒绝授权")
	if err := wait(done); err == nil || !strings.Contains(err.Error(), "rejected") {
		t.Fatal(err)
	}
	done = start("alice")
	click(receive("alice", 5, done), "mallory", "approve", "已拒绝授权")
	if err := wait(done); err == nil || !strings.Contains(err.Error(), "rejected") {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	timed := make(chan error, 1)
	go func() {
		_, err := a.deviceLogin.authorize(context.WithValue(ctx, mcpRequestMetadataContextKey{}, mcpRequestMetadata{Recipient: "ou_alice"}), "alice")
		timed <- err
	}()
	late := receive("alice", 6, timed)
	if err := wait(timed); err == nil {
		t.Fatal("accepted timeout")
	}
	click(late, "alice", "approve", "已超时")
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
