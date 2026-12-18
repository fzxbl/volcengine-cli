package cmd

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	mcpclient "github.com/ThinkInAIXYZ/go-mcp/client"
	"github.com/ThinkInAIXYZ/go-mcp/protocol"
	"github.com/ThinkInAIXYZ/go-mcp/transport"
	"github.com/fzxbl/mcp-toolify/confirmclient"
	"github.com/volcengine/volcengine-cli/internal/safety"
)

const (
	managedTestSecret = "not-a-real-signing-secret-for-testing"
	managedTestArgs   = `{"api":"DescribeInstances","parameters":{"MaxResults":1},"region":"cn-beijing","service":"ecs"}`
)

func managedTestOptions(t *testing.T, origin, effect string) mcpCommandOptions {
	t.Helper()
	o := mcpCommandOptions{
		Transport: mcpTransportStreamableHTTP, StaticToken: strings.Repeat("b", 32),
		ConfirmTimeout: 2 * time.Second, ConfirmAllowRequesters: []string{"alice"},
	}
	t.Setenv("VE_TEST_SECRET", managedTestSecret)
	t.Setenv("MCP_CONFIRM_CONFIG", fmt.Sprintf(`{"issuer":"ve","agent_id":"ops","url":%q,"secret_env":"VE_TEST_SECRET","service":"cloud","scopes":[{"skill_id":"vm","tool":"call_api","resource":"prod","effect":%q,"bindings":{"service":"ecs","api":"DescribeInstances","region":"cn-beijing"}}]}`, origin, effect))
	var err error
	o.confirmClient, err = confirmclient.FromEnv(o.StaticToken)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func managedTestRequest(args, effect string) *protocol.CallToolRequest {
	return managedTestRequestForUser(args, effect, "tenant", "alice", "ou_alice")
}

func managedTestRequestForUser(args, effect, tenant, userID, openID string) *protocol.CallToolRequest {
	id := userID
	if id == "" {
		id = openID
	}
	digest := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(args)))
	token := fmt.Sprintf(`{"iss":"ve","aud":"confirm","agentId":"ops","entryAgentId":"entry","rootTaskId":"root","operationId":"op","identityId":%q,"tenantKey":%q,"senderTenantKey":%q,"openId":%q,"userId":%q,"tool":"call_api","service":"cloud","resource":"prod","skillId":"vm","effect":%q,"taskId":"task","argsDigest":%q,"exp":%d}`, id, tenant, tenant, openID, userID, effect, digest, time.Now().Add(time.Minute).Unix())
	payload := base64.RawURLEncoding.EncodeToString([]byte(token))
	mac := hmac.New(sha256.New, []byte(managedTestSecret))
	mac.Write([]byte(payload))
	envelope := payload + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return &protocol.CallToolRequest{Name: "call_api", RawArguments: []byte(args), Meta: map[string]any{
		confirmclient.MetaKey: map[string]any{"context": envelope},
		"feishu_user_id":      "spoof", "volcengine.com/requester": "spoof",
	}}
}

func TestManagedConfirmBeforeCloud(t *testing.T) {
	_, cleanup := withTestConfigDir(t)
	defer cleanup()
	t.Setenv("VOLCENGINE_ACCESS_KEY", "ak-test")
	t.Setenv("VOLCENGINE_SECRET_KEY", "sk-test")
	t.Setenv("VOLCENGINE_SESSION_TOKEN", "test-session")
	t.Setenv("VOLCENGINE_PROFILE", "ambient")
	t.Setenv("VOLCENGINE_DISABLE_DEFAULT_CREDENTIALS", "true")
	for _, proxy := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
		t.Setenv(proxy, "")
	}
	t.Setenv(safety.EnvPolicyEnabled, "true")
	t.Setenv(safety.EnvSkipConfirm, "true")
	for _, tc := range []struct{ name, effect, rule, want string }{
		{"write", "write", "allow", "create wait claim cloud"},
		{"ambiguous cloud result", "write", "allow", "create wait claim cloud"},
		{"read", "read", "allow", "cloud"},
		{"read requiring approval", "read", "confirm", "create wait claim cloud"},
		{"sensitive read", "read", "allow", "create wait"},
		{"deny", "write", "deny", ""},
		{"credentials removed", "write", "allow", ""},
		{"redacted field", "write", "allow", ""},
		{"redacted query", "write", "allow", ""},
		{"decline", "write", "allow", "create wait"},
		{"ambiguous claim", "write", "allow", "create wait claim"},
		{"timeout", "write", "allow", "create wait cancel"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(safety.EnvPolicyRules, "*:*="+tc.rule)
			var mu sync.Mutex
			var trace []string
			record := func(s string) { mu.Lock(); defer mu.Unlock(); trace = append(trace, s) }
			expiry := time.Now().Add(time.Minute)
			args := managedTestArgs
			if tc.name == "redacted field" {
				args = strings.Replace(args, `"MaxResults":1`, `"Detail":{"SecretKey":"hidden"}`, 1)
			}
			if tc.name == "redacted query" {
				args = strings.Replace(args, `"MaxResults":1`, `"Url":"https://example.com/?SessionToken=hidden"`, 1)
			}
			if tc.name == "sensitive read" {
				args = strings.Replace(args, "DescribeInstances", "DescribeInstanceVncUrl", 1)
			}
			digest := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(args)))
			infra := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("X-Confirm-Context") == "" || r.Header.Get("Authorization") == "" {
					t.Error("missing confirmation credentials")
				}
				state := "CONFIRMED"
				switch r.Method + " " + r.URL.Path {
				case "POST /v1/confirmations":
					record("create")
					var req struct{ Fields map[string]string }
					if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Fields["arguments"] != args {
						t.Error("card did not receive signed arguments")
					}
					state = "PENDING"
				case "GET /v1/confirmations/cid":
					record("wait")
					if tc.name == "decline" || tc.name == "sensitive read" {
						state = "REJECTED"
					}
					if tc.name == "timeout" {
						<-r.Context().Done()
						return
					}
				case "POST /v1/confirmations/cid/claim":
					record("claim")
					if tc.name == "ambiguous claim" {
						w.WriteHeader(503)
						return
					}
				case "POST /v1/confirmations/cid/cancel":
					record("cancel")
					state = "CANCELLED"
				default:
					t.Errorf("unexpected infra route %s", r.URL.Path)
					w.WriteHeader(404)
					return
				}
				json.NewEncoder(w).Encode(map[string]any{"confirmationId": "cid", "operationId": "op", "effect": "EXECUTE", "digest": digest, "state": state, "expiresAt": expiry})
			}))
			defer infra.Close()
			cloud := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				record("cloud")
				if !strings.Contains(r.Header.Get("Authorization"), "Credential=ak-test/") || r.Header.Get("X-Security-Token") != "test-session" {
					t.Error("cloud call did not use the explicit managed credentials")
				}
				if tc.name == "ambiguous cloud result" {
					w.WriteHeader(http.StatusServiceUnavailable)
					fmt.Fprint(w, `{"ResponseMetadata":{"Error":{"Code":"ServiceUnavailable","Message":"try later"}}}`)
					return
				}
				_ = r.ParseForm()
				if r.Form.Get("Action") != "DescribeInstances" || r.Form.Get("MaxResults") != "1" {
					t.Errorf("unexpected cloud input %v", r.Form)
				}
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprint(w, `{"ResponseMetadata":{"RequestId":"req","Action":"DescribeInstances","Version":"2020-04-01","Service":"ecs","Region":"cn-beijing"},"Result":{"Instances":[]}}`)
			}))
			defer cloud.Close()
			t.Setenv("VOLCENGINE_ENDPOINT", cloud.URL)
			o := managedTestOptions(t, infra.URL, tc.effect)
			if tc.name == "sensitive read" {
				o.confirmClient.Scopes[0].Bindings["api"] = "DescribeInstanceVncUrl"
			}
			if tc.name == "timeout" {
				o.ConfirmTimeout = 200 * time.Millisecond
			}
			strong, err := newStrongConfirmRuntime(o)
			if err != nil {
				t.Fatal(err)
			}
			defer strong.close()
			if strong.feishu != nil || strong.redis != nil || strong.callback != nil {
				t.Fatal("managed static mode must not initialize legacy delivery")
			}
			audit := &fakeConfirmAuditor{}
			strong.confirmer.(*feishuConfirmer).auditor = audit
			invoker, err := newVolcengineMCPInvoker(&Configure{Profiles: map[string]*Profile{"ambient": {Name: "ambient", Mode: ModeConsoleLogin}}}, "", "")
			if err != nil {
				t.Fatal(err)
			}
			invoker.confirmer = strong.confirmer
			if tc.name == "credentials removed" {
				t.Setenv("VOLCENGINE_SECRET_KEY", "")
			}
			if tc.rule == "deny" {
				invoker.deviceLogin = &mcpDeviceLogin{} // Must not reach login.
			}
			rec := &recordingMCPRegistrar{}
			registerMCPTools(rec, rootSupport, invoker, nil, nil, nil, defaultMCPRequesterMetaKey, "user_id")
			handler := (mcpServerRegistrar{client: o.confirmClient, allowed: requesterAllowlist(o.ConfirmAllowRequesters)}).verifyCall("call_api", rec.handlers["call_api"])
			req := managedTestRequest(args, tc.effect)
			req.Arguments = map[string]any{"api": "DeleteInstance", "yes": true} // Ignore any alternative parsed input.
			result, err := handler(context.Background(), req)
			mu.Lock()
			defer mu.Unlock()
			executed := strings.HasSuffix(tc.want, "cloud")
			wantError := !executed || tc.name == "ambiguous cloud result"
			if err != nil || result.IsError != wantError || strings.Join(trace, " ") != tc.want {
				raw, _ := json.Marshal(result)
				t.Fatalf("calls %v, want %q, result %s, err %v", trace, tc.want, raw, err)
			}
			if strings.Contains(tc.want, "create") && (len(audit.events) != 1 || audit.events[0].Requester != "alice" || audit.events[0].EnforcedBy != "delegation" || (audit.events[0].Decision == "approved") != executed) {
				t.Fatalf("audit %+v", audit.events)
			}
		})
	}
}

func TestManagedDelegationRejectsBeforeDispatch(t *testing.T) {
	o := managedTestOptions(t, "http://127.0.0.1", "write")
	managed := mcpServerRegistrar{client: o.confirmClient, allowed: requesterAllowlist(o.ConfirmAllowRequesters)}
	check := func(r mcpServerRegistrar, ctx context.Context, req *protocol.CallToolRequest) {
		t.Helper()
		handler := r.verifyCall("call_api", func(context.Context, *protocol.CallToolRequest) (*protocol.CallToolResult, error) {
			t.Fatal("unexpected dispatch")
			return nil, nil
		})
		res, err := handler(ctx, req)
		if err != nil || !res.IsError {
			t.Fatalf("result %+v, err %v", res, err)
		}
	}
	ctx := context.Background()
	req := managedTestRequest(managedTestArgs, "write")
	check(mcpServerRegistrar{}, ctx, req)
	check(mcpServerRegistrar{client: o.confirmClient}, ctx, req)
	check(managed, ctx, &protocol.CallToolRequest{Name: "call_api", RawArguments: req.RawArguments})
	check(managed, context.WithValue(ctx, mcpRequestMetadataContextKey{}, mcpRequestMetadata{Credentials: &mcpCredentials{}}), req)
	for _, args := range []string{
		strings.Replace(managedTestArgs, "cn-beijing", "other", 1),
		strings.Replace(managedTestArgs, "DescribeInstances", "DeleteInstance", 1),
		strings.Replace(managedTestArgs, `{"MaxResults":1}`, `null`, 1),
		strings.Replace(managedTestArgs, `"MaxResults":1`, `"Action":"DeleteInstance"`, 1),
		strings.Replace(managedTestArgs, `"MaxResults":1`, `"regionId":"other"`, 1),
		strings.Replace(managedTestArgs, `"MaxResults":1`, `"MaxResults":null`, 1),
		strings.TrimSuffix(managedTestArgs, "}") + `,"yes":true}`,
		strings.Replace(managedTestArgs, `"parameters"`, `"byPass":true,"parameters"`, 1),
	} {
		check(managed, ctx, managedTestRequest(args, "write"))
	}
	req.RawArguments = []byte(strings.Replace(managedTestArgs, "Results\":1", "Results\":2", 1))
	check(managed, ctx, req)
}

func TestManagedStaticCredentialsRequired(t *testing.T) {
	o := managedTestOptions(t, "http://127.0.0.1", "read")
	t.Setenv("VOLCENGINE_ECS_METADATA", "true")
	t.Setenv("VOLCSTACK_ACCESS_KEY_ID", "other")
	t.Setenv("VOLCSTACK_SECRET_ACCESS_KEY", "other")
	for _, pair := range [][2]string{{"", ""}, {"  ", "sk"}, {"ak", ""}} {
		t.Setenv("VOLCENGINE_ACCESS_KEY", pair[0])
		t.Setenv("VOLCENGINE_SECRET_KEY", pair[1])
		if err := validateStrongConfirmOptions(o); err == nil || !strings.Contains(err.Error(), "VOLCENGINE_ACCESS_KEY") {
			t.Fatalf("missing managed credentials not rejected: %v", err)
		}
	}
	t.Setenv("VOLCENGINE_ACCESS_KEY", "ak")
	t.Setenv("VOLCENGINE_SECRET_KEY", "sk")
	o.Profile = "ambient"
	if err := validateStrongConfirmOptions(o); err == nil {
		t.Fatal("explicit --profile is not allowed")
	}
}

func TestManagedScopeAndDeviceLogin(t *testing.T) {
	t.Setenv("VOLCENGINE_ACCESS_KEY", "ak")
	t.Setenv("VOLCENGINE_SECRET_KEY", "sk")
	o := managedTestOptions(t, "http://127.0.0.1", "read")
	scope := &o.confirmClient.Scopes[0]
	for _, api := range []string{"DeleteInstance", "DescribeInstanceVncUrl", "DescribeInstances"} {
		scope.Bindings["api"] = api
		err := validateStrongConfirmOptions(o)
		if (err != nil) != (api == "DeleteInstance") {
			t.Fatalf("api %s, err %v", api, err)
		}
	}
	t.Setenv("VOLCENGINE_ACCESS_KEY", "")
	t.Setenv("VOLCENGINE_SECRET_KEY", "")
	o.UserDeviceLogin = true
	o.FeishuIdentityType = "open_id"
	if err := validateStrongConfirmOptions(o); err == nil || !strings.Contains(err.Error(), "user_id") {
		t.Fatal("app-scoped open_id must not be used across apps")
	}
	o.FeishuIdentityType = "user_id"
	if err := validateStrongConfirmOptions(o); err == nil {
		t.Fatal("managed device login without Redis")
	}
	o.RedisAddr = "localhost:6379"
	strong, err := newStrongConfirmRuntime(o)
	if err != nil {
		t.Fatal(err)
	}
	defer strong.close()
	if strong.redis == nil || strong.store != nil || strong.feishu != nil || strong.callback != nil || strong.confirmer.(*feishuConfirmer).feishu != nil {
		t.Fatal("managed device login requires Redis but must not initialize legacy delivery")
	}
	t.Setenv("VOLCENGINE_MCP_DEVICE_KEY", "")
	if _, err := newMCPDeviceLogin(o, strong); err == nil {
		t.Fatal("managed device login without encryption key")
	}
}

func TestManagedStreamableHTTP(t *testing.T) {
	o := managedTestOptions(t, "http://127.0.0.1", "read")
	deps, err := newMCPToolDependencies(context.Background(), o, nil)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	url := "http://" + listener.Addr().String()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	done := make(chan error, 1)
	calls := make(chan recordedMCPCall, 1)
	go func() { done <- runMCPHTTP(ctx, listener, url, o, recordingMCPInvoker{calls: calls}, deps) }()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("MCP shutdown timeout")
		}
	}()
	resp, err := http.Post(url+"/mcp", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected bearer challenge, got %d", resp.StatusCode)
	}
	tr, err := transport.NewStreamableHTTPClientTransport(url+"/mcp", transport.WithStreamableHTTPClientOptionHeader(map[string]string{"Authorization": "Bearer " + o.StaticToken, defaultMCPRequesterHeader: "spoof"}))
	if err != nil {
		t.Fatal(err)
	}
	c, err := mcpclient.NewClient(tr, mcpclient.WithInitTimeout(5*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	list, err := c.ListTools(ctx)
	if err != nil || len(list.Tools) != 1 || list.Tools[0].Name != "call_api" {
		t.Fatalf("tools %v, err %v", list, err)
	}
	req := managedTestRequest(managedTestArgs, "read")
	result, err := c.CallTool(ctx, req)
	if err != nil || result.IsError {
		t.Fatalf("signed call failed, result %v, err %v", result, err)
	}
	got := <-calls
	if got.metadata.Requester != "alice" || got.metadata.Recipient != "alice" || got.metadata.delegation == nil {
		t.Fatal("unsigned actor information used")
	}
	req.Meta = nil
	result, err = c.CallTool(ctx, req)
	if err != nil || !result.IsError || len(calls) != 0 {
		t.Fatalf("unsigned call was accepted: %v, err %v", result, err)
	}
}
