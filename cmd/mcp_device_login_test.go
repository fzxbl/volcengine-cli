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
			fmt.Fprintf(w, `{"device_code":"private-%d","user_code":"human-%d","verification_uri":"https://example.org/login","expires_in":120,"interval":1}`, n, n)
		case "/open-apis/auth/v3/tenant_access_token/internal":
			fmt.Fprint(w, `{"tenant_access_token":"test","expire":3600}`)
		case "/open-apis/im/v1/messages":
			var msg map[string]string
			if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
				t.Error(err)
			}
			delivered <- msg
			fmt.Fprint(w, `{"code":0}`)
		case consoleTokenPath:
			atomic.AddInt32(&polls, 1)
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
	replica := func() *volcengineMCPInvoker {
		db := redis.NewClient(&redis.Options{Addr: mr.Addr(), MaxRetries: -1})
		t.Cleanup(func() { db.Close() })
		d, err := newMCPDeviceLogin(mcpCommandOptions{Transport: mcpTransportStreamableHTTP, ConfirmAllowRequesters: []string{"alice", "bob"}}, db)
		if err != nil {
			t.Fatal(err)
		}
		d.console = NewConsoleOAuthClient(&ConsoleOAuthClientConfig{EndpointURL: server.URL})
		d.feishu.baseURL = server.URL
		return &volcengineMCPInvoker{deviceLogin: d, reloadConfig: func() *Configure { panic("accessed shared profile") }}
	}
	a, b := replica(), replica()
	call := func(i *volcengineMCPInvoker, id string) error {
		ctx := context.WithValue(context.Background(), mcpRequestMetadataContextKey{}, mcpRequestMetadata{Requester: id, Credentials: &mcpCredentials{AccessKeyID: "header", SecretAccessKey: "header"}})
		region := "cn-beijing"
		if id == "bob" {
			region = "cn-shanghai"
		}
		_, err := i.CallAPI(ctx, "sts", "GetCallerIdentity", region, nil, true)
		return err
	}
	for _, id := range []string{"", "mallory"} {
		if err := call(a, id); err == nil || err == errDevicePending {
			t.Fatal("missing requester check")
		}
	}
	var wg sync.WaitGroup
	for _, i := range []*volcengineMCPInvoker{a, b, a, b} {
		wg.Add(1)
		go func(i *volcengineMCPInvoker) {
			defer wg.Done()
			if err := call(i, "alice"); err != errDevicePending && err != errDeviceBusy {
				t.Errorf("login: %v", err)
			}
		}(i)
	}
	wg.Wait()
	if err := call(b, "bob"); err != errDevicePending {
		t.Fatal(err)
	}
	if len(delivered) != 2 || starts != 2 || polls != 0 || calls != 0 {
		t.Fatalf("starts=%d polls=%d calls=%d", starts, polls, calls)
	}
	for n, id := range []string{"alice", "bob"} {
		msg := <-delivered
		if msg["receive_id"] != id || !strings.Contains(msg["content"], fmt.Sprintf("human-%d", n+1)) || strings.Contains(msg["content"], "private") {
			t.Fatalf("incorrect delivery: %v", msg)
		}
	}
	time.Sleep(1100 * time.Millisecond)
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
	if calls != 4 || polls != 2 {
		t.Fatalf("calls=%d polls=%d", calls, polls)
	}
	keys := mr.Keys()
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
	if len(mr.Keys()) != 0 {
		t.Fatal("credentials persisted beyond STS expiration")
	}
	if err := call(b, "alice"); err != errDevicePending {
		t.Fatal(err)
	}
	time.Sleep(1100 * time.Millisecond)
	if err := call(a, "alice"); err == nil || !strings.Contains(err.Error(), "denied") || strings.Contains(err.Error(), "sensitive") {
		t.Fatalf("denial: %v", err)
	}
	mr.Close()
	if err := call(a, "bob"); err != errDeviceStore {
		t.Fatalf("Redis failure: %v", err)
	}
	if calls != 5 {
		t.Fatalf("unexpected cloud calls: %d", calls)
	}
}
