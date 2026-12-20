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
	"os"
	"os/exec"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ThinkInAIXYZ/go-mcp/protocol"
	"github.com/fzxbl/mcp-toolify/confirmclient"
	"github.com/modelcontextprotocol/go-sdk/mcp"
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
	scope := fmt.Sprintf(`{"skill_id":"vm","tool":"call_api","resource":"prod","effect":%q,"bindings":{"service":"ecs","api":"DescribeInstances","region":"cn-beijing"}}`, effect)
	if effect == "managed" {
		scope = `{"skill_id":"*","tool":"*","resource":"*","effect":"managed","bindings":{}}`
	}
	t.Setenv("MCP_CONFIRM_CONFIG", fmt.Sprintf(`{"issuer":"ve","agent_id":"ops","url":%q,"secret_env":"VE_TEST_SECRET","service":"cloud","scopes":[%s]}`, origin, scope))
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
	return managedTestRequestForTool("call_api", args, effect, tenant, userID, openID)
}

func managedTestRequestForTool(tool, args, effect, tenant, userID, openID string) *protocol.CallToolRequest {
	id := userID
	if id == "" {
		id = openID
	}
	digest := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(args)))
	token := fmt.Sprintf(`{"iss":"ve","aud":"confirm","agentId":"ops","entryAgentId":"entry","rootTaskId":"root","operationId":"op","identityId":%q,"tenantKey":%q,"senderTenantKey":%q,"openId":%q,"userId":%q,"tool":%q,"service":"cloud","resource":"prod","skillId":"vm","effect":%q,"taskId":"task","argsDigest":%q,"exp":%d}`, id, tenant, tenant, openID, userID, tool, effect, digest, time.Now().Add(time.Minute).Unix())
	meta := map[string]any{"feishu_user_id": "spoof", "volcengine.com/requester": "spoof"}
	if effect == "managed" {
		meta["purpose"] = "核对资源"
		token = strings.TrimSuffix(token, "}") + `,"purpose":"核对资源"}`
	}
	payload := base64.RawURLEncoding.EncodeToString([]byte(token))
	mac := hmac.New(sha256.New, []byte(managedTestSecret))
	mac.Write([]byte(payload))
	envelope := payload + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	meta[confirmclient.MetaKey] = map[string]any{"context": envelope}
	return &protocol.CallToolRequest{Name: tool, RawArguments: []byte(args), Meta: meta}
}

type testElicitor func(context.Context, *mcp.ElicitParams) (*mcp.ElicitResult, error)

func (f testElicitor) Elicit(ctx context.Context, p *mcp.ElicitParams) (*mcp.ElicitResult, error) {
	return f(ctx, p)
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
		{"write", "write", "allow", "form cloud"},
		{"count all pages", "write", "allow", "form cloud cloud"},
		{"count with read grant", "read", "allow", ""},
		{"count with caller cursor", "write", "allow", ""},
		{"ambiguous cloud result", "write", "allow", "form cloud"},
		{"read", "read", "allow", "cloud"},
		{"read requiring approval", "read", "confirm", "form cloud"},
		{"sensitive read", "read", "allow", "form"},
		{"deny", "write", "deny", ""},
		{"credentials removed", "write", "allow", ""},
		{"redacted field", "write", "allow", ""},
		{"redacted query", "write", "allow", ""},
		{"decline", "write", "allow", "form"},
		{"cancel", "write", "allow", "form"},
		{"timeout", "write", "allow", "form"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(safety.EnvPolicyRules, "*:*="+tc.rule)
			var mu sync.Mutex
			var trace []string
			record := func(s string) { mu.Lock(); defer mu.Unlock(); trace = append(trace, s) }
			args := managedTestArgs
			switch tc.name {
			case "count all pages", "count with read grant", "count with caller cursor":
				args = `{"api":"DescribeInstances","countAllPages":true,"parameters":{"MaxResults":1,"ProjectName":"payments","Status":"RUNNING"},"region":"cn-beijing","service":"ecs"}`
				if tc.name == "count with caller cursor" {
					args = strings.Replace(args, `"ProjectName"`, `"NextToken":"external","ProjectName"`, 1)
				}
			}
			if tc.name == "redacted field" {
				args = strings.Replace(args, `"MaxResults":1`, `"Detail":{"SecretKey":"hidden"}`, 1)
			}
			if tc.name == "redacted query" {
				args = strings.Replace(args, `"MaxResults":1`, `"Url":"https://example.com/?SessionToken=hidden"`, 1)
			}
			if tc.name == "sensitive read" {
				args = strings.Replace(args, "DescribeInstances", "DescribeInstanceVncUrl", 1)
			}
			session := testElicitor(func(ctx context.Context, p *mcp.ElicitParams) (*mcp.ElicitResult, error) {
				record("form")
				if p.Mode != "form" || p.RequestedSchema == nil || p.URL != "" {
					t.Error("expected a form elicitation")
				}
				switch tc.name {
				case "decline", "sensitive read":
					return &mcp.ElicitResult{Action: "decline"}, nil
				case "cancel":
					return &mcp.ElicitResult{Action: "cancel"}, nil
				case "timeout":
					<-ctx.Done()
					return nil, ctx.Err()
				}
				return &mcp.ElicitResult{Action: "accept", Content: map[string]any{"approve": true}}, nil
			})
			infra := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				t.Error("unexpected HTTP approval request")
				w.WriteHeader(410)
			}))
			defer infra.Close()
			var page atomic.Int32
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
				const firstPage = `{"ResponseMetadata":{"RequestId":"req1"},"Result":{"Instances":[{"InstanceId":"private-1"}],"NextToken":"opaque+/=="}}`
				if tc.name == "read" {
					fmt.Fprint(w, firstPage)
					return
				}
				if tc.name == "count all pages" {
					if r.Form.Get("ProjectName") != "payments" || r.Form.Get("Status") != "RUNNING" || r.Form.Has("countAllPages") {
						t.Errorf("unexpected page filters %v", r.Form)
					}
					switch page.Add(1) {
					case 1:
						if r.Form.Has("NextToken") {
							t.Error("first page must not supply a cursor")
						}
						fmt.Fprint(w, firstPage)
					case 2:
						if r.Form.Get("NextToken") != "opaque+/==" {
							t.Error("second page must use the cloud cursor verbatim")
						}
						fmt.Fprint(w, `{"ResponseMetadata":{"RequestId":"req2"},"Result":{"Instances":[{"InstanceId":"private-2"}]}}`)
					default:
						t.Error("unexpected extra page")
						w.WriteHeader(http.StatusBadRequest)
					}
					return
				}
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
			if strong.redis != nil {
				t.Fatal("managed static mode must not initialize legacy delivery")
			}
			audit := &fakeConfirmAuditor{}
			strong.confirmer.(*elicitationConfirmer).auditor = audit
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
			result, err := handler(confirmclient.WithSession(t.Context(), session), req)
			mu.Lock()
			defer mu.Unlock()
			executed := strings.HasSuffix(tc.want, "cloud")
			wantError := !executed || tc.name == "ambiguous cloud result"
			if err != nil || result.IsError != wantError || strings.Join(trace, " ") != tc.want {
				raw, _ := json.Marshal(result)
				t.Fatalf("calls %v, want %q, result %s, err %v", trace, tc.want, raw, err)
			}
			if tc.name == "count all pages" || tc.name == "read" {
				if len(result.Content) != 1 {
					t.Fatalf("expected one JSON result, got %d content blocks", len(result.Content))
				}
				text := result.Content[0].(*protocol.TextContent).Text
				var got map[string]any
				if err := json.Unmarshal([]byte(text), &got); err != nil {
					t.Fatal(err)
				}
				if tc.name == "count all pages" {
					want := map[string]any{"Result": map[string]any{"TotalCount": float64(2), "Pages": float64(2)}}
					if !reflect.DeepEqual(got, want) {
						t.Fatalf("expected only the aggregate, got %+v", got)
					}
				} else {
					page, _ := got["Result"].(map[string]any)
					if page["HasMore"] != true || page["Instances"] == nil || strings.Contains(text, "NextToken") || strings.Contains(text, "opaque+/==") {
						t.Error("single-page result must keep instances and signal more pages without revealing the cursor")
					}
				}
			}
			if strings.Contains(tc.want, "form") && (len(audit.events) != 1 || audit.events[0].Requester != "alice" || audit.events[0].EnforcedBy != "delegation" || (audit.events[0].Decision == "approved") != executed) {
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
	if strong.redis == nil {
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
	headers := map[string]string{"Authorization": "Bearer " + o.StaticToken, defaultMCPRequesterHeader: "spoof"}
	client := mcp.NewClient(&mcp.Implementation{Name: "runtime", Version: "1"}, nil)
	c, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: url + "/mcp", HTTPClient: &http.Client{Transport: mcpHeaderRoundTripper{headers: headers}},
		DisableStandaloneSSE: true,
	}, &mcp.ClientSessionOptions{ProtocolVersion: "2025-11-25"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if c.ID() == "" {
		t.Fatal("managed calls require a stateful MCP session")
	}
	for _, tc := range []struct {
		token, credentials string
		status             int
	}{
		{"wrong", "", http.StatusUnauthorized},
		{o.StaticToken, testMCPCredentialHeader(), http.StatusBadRequest},
	} {
		r, err := http.NewRequestWithContext(ctx, http.MethodDelete, url+"/mcp", nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Mcp-Session-Id", c.ID())
		r.Header.Set("MCP-Protocol-Version", "2025-11-25")
		r.Header.Set("Authorization", "Bearer "+tc.token)
		if tc.credentials != "" {
			r.Header.Set(mcpCredentialsHeader, tc.credentials)
		}
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != tc.status {
			t.Fatalf("invalid session request returned %d, want %d", resp.StatusCode, tc.status)
		}
	}
	list, err := c.ListTools(ctx, nil)
	if err != nil || len(list.Tools) != 1 || list.Tools[0].Name != "call_api" {
		t.Fatalf("tools %v, err %v", list, err)
	}
	req := managedTestRequest(managedTestArgs, "read")
	params := &mcp.CallToolParams{Name: req.Name, Arguments: req.RawArguments, Meta: req.Meta}
	result, err := c.CallTool(ctx, params)
	if err != nil || result.IsError {
		t.Fatalf("signed call failed, result %v, err %v", result, err)
	}
	got := <-calls
	if got.metadata.Requester != "alice" || got.metadata.Recipient != "alice" || got.metadata.delegation == nil {
		t.Fatal("unsigned actor information used")
	}
	params.Meta = nil
	result, err = c.CallTool(ctx, params)
	if err != nil || !result.IsError || len(calls) != 0 {
		t.Fatalf("unsigned call was accepted: %v, err %v", result, err)
	}
}

func TestManagedPersonalScopes(t *testing.T) {
	t.Setenv("VOLCENGINE_ACCESS_KEY", "ambient")
	t.Setenv("VOLCENGINE_SECRET_KEY", "ambient-secret")
	policy := managedTestOptions(t, "http://127.0.0.1", "managed")
	if err := validateStrongConfirmOptions(policy); err == nil {
		t.Fatal("local policy must not fall back to static credentials")
	}
	o := managedTestOptions(t, "http://127.0.0.1", "write")
	o.FeishuIdentityType, o.RedisAddr = "user_id", "localhost:6379"
	for _, tc := range []struct {
		tool, effect string
		bindings     map[string]string
		device, ok   bool
	}{
		{"call_api", "write", nil, true, false},
		{"call_api", "write", map[string]string{}, false, false},
		{"call_api", "read", map[string]string{}, true, false},
		{"call_api", "write", map[string]string{"service": "ecs"}, true, false},
		{"call_api", "write", map[string]string{}, true, true},
		{"call_api", "managed", map[string]string{}, true, false},
		{"call_api", "managed", map[string]string{"service": "ecs", "api": "DescribeInstances", "region": "cn-beijing"}, true, false},
		{"list_services", "read", nil, true, true},
		{"list_services", "write", nil, true, false},
		{"run_script", "read", nil, true, false},
	} {
		scope := &o.confirmClient.Scopes[0]
		scope.Tool, scope.Effect, scope.Bindings = tc.tool, tc.effect, tc.bindings
		o.UserDeviceLogin = tc.device
		if err := validateStrongConfirmOptions(o); (err == nil) != tc.ok {
			t.Errorf("scope %+v err=%v", tc, err)
		}
	}
}

func TestManagedPersonalCallRejectsInvalidTargets(t *testing.T) {
	for _, effect := range []string{"write", "managed"} {
		t.Run(effect, func(t *testing.T) { checkInvalidManagedTargets(t, effect) })
	}
}

func checkInvalidManagedTargets(t *testing.T, effect string) {
	o := managedTestOptions(t, "http://127.0.0.1", effect)
	o.confirmClient.Scopes[0].Bindings = map[string]string{}
	reg := mcpServerRegistrar{client: o.confirmClient, allowed: requesterAllowlist([]string{"alice", "ou_alice"})}
	never := reg.verifyCall("call_api", func(context.Context, *protocol.CallToolRequest) (*protocol.CallToolResult, error) {
		t.Fatal("invalid personal call dispatched")
		return nil, nil
	})
	check := func(req *protocol.CallToolRequest) {
		t.Helper()
		if result, err := never(t.Context(), req); err != nil || !result.IsError {
			t.Fatalf("accepted %s", req.RawArguments)
		}
	}
	check(managedTestRequestForUser(managedTestArgs, effect, "tenant", "", "ou_alice"))
	check(managedTestRequest(managedTestArgs, "read"))
	altered := managedTestRequest(managedTestArgs, effect)
	altered.Meta["purpose"] = "different purpose"
	check(altered)
	for _, args := range []string{
		`{}`,
		`{"api":"DescribeInstances","service":"ecs"}`,
		`{"api":"DescribeInstances","region":null,"service":"ecs"}`,
		`{"api":"DescribeInstances","region":" cn-beijing ","service":"ecs"}`,
		`{"api":"DescribeInstances","region":"cn-beijing","service":42}`,
		`{"api":"Unknown","region":"cn-beijing","service":"ecs"}`,
		`{"api":"DescribeInstances","parameters":{"regionId":"other"},"region":"cn-beijing","service":"ecs"}`,
		`{"api":"DescribeInstances","region":"cn-beijing","service":"ecs","yes":true}`,
		`{"api":"DescribeImages","countAllPages":true,"region":"cn-beijing","service":"ecs"}`,
		`{"api":"DescribeInstances","countAllPages":true,"region":"cn-beijing","service":"kafka"}`,
		`{"api":"DescribeInstances","countAllPages":"true","region":"cn-beijing","service":"ecs"}`,
		`{"api":"DescribeInstances","parameters":{"NextToken":"untrusted"},"region":"cn-beijing","service":"ecs"}`,
		`{"api":"DescribeInstances","parameters":{"Filters":[{"SecretKey":"private"}]},"region":"cn-beijing","service":"ecs"}`,
		`{"api":"DescribeInstances","parameters":{"Link":"https://example.com/?SessionToken=private"},"region":"cn-beijing","service":"ecs"}`,
	} {
		check(managedTestRequest(args, effect))
	}
	req := managedTestRequest(managedTestArgs, effect)
	req.RawArguments = []byte(strings.Replace(managedTestArgs, "cn-beijing", "cn-shanghai", 1))
	check(req)
}

func TestManagedDiscoveryTools(t *testing.T) {
	for _, effect := range []string{"write", "managed"} {
		t.Run(effect, func(t *testing.T) { checkManagedDiscoveryTools(t, effect) })
	}
}

func checkManagedDiscoveryTools(t *testing.T, effect string) {
	args := map[string]string{
		"list_services":      `{}`,
		"search_api":         `{"limit":3,"query":"ecs"}`,
		"list_apis":          `{"service":"ecs"}`,
		"get_api_parameters": `{"api":"DescribeInstances","service":"ecs"}`,
		"search_docs":        `{"limit":2,"query":"ecs"}`,
		"fetch_docs":         `{"start_index":3,"url":"https://www.volcengine.com/docs/1/2"}`,
	}
	o := managedTestOptions(t, "http://127.0.0.1", effect)
	o.UserDeviceLogin, o.FeishuIdentityType, o.RedisAddr = true, "user_id", "localhost:6379"
	discoveryEffect := "managed"
	if effect == "write" {
		discoveryEffect = "read"
		o.confirmClient.Scopes[0].Bindings = map[string]string{}
		for tool := range args {
			scope := o.confirmClient.Scopes[0]
			scope.Tool, scope.Effect = tool, discoveryEffect
			o.confirmClient.Scopes = append(o.confirmClient.Scopes, scope)
		}
	}
	if err := validateStrongConfirmOptions(o); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	srv := mcp.NewServer(&mcp.Implementation{Name: "ve", Version: "1"}, nil)
	reg := mcpServerRegistrar{sdkServer: srv, client: o.confirmClient, allowed: requesterAllowlist(o.ConfirmAllowRequesters)}
	docs, search := &fakeDocsModule{}, &fakeAPISearchModule{}
	registerMCPTools(reg, rootSupport, nil, docs, search, nil, "", "user_id")
	st, ct := mcp.NewInMemoryTransports()
	ss, err := srv.Connect(ctx, st, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ss.Close()
	c, err := mcp.NewClient(&mcp.Implementation{Name: "runtime", Version: "1"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	list, err := c.ListTools(ctx, nil)
	if err != nil || len(list.Tools) != 7 {
		t.Fatalf("tools %v, err %v", list, err)
	}
	for _, tool := range list.Tools {
		if tool.Name == "call_api" {
			schema, _ := json.Marshal(tool.InputSchema)
			if !strings.Contains(string(schema), `"countAllPages"`) || strings.Contains(string(schema), `"yes"`) {
				t.Fatalf("unexpected managed call schema %s", schema)
			}
			continue
		}
		if _, ok := args[tool.Name]; !ok || tool.Annotations == nil || !tool.Annotations.ReadOnlyHint {
			t.Fatalf("unexpected tool %+v", tool)
		}
	}
	for tool, raw := range args {
		req := managedTestRequestForTool(tool, raw, discoveryEffect, "tenant", "alice", "ou_alice")
		params := &mcp.CallToolParams{Name: tool, Arguments: req.RawArguments, Meta: req.Meta}
		if result, err := c.CallTool(ctx, params); err != nil || result.IsError {
			t.Fatalf("signed %s: %v, err %v", tool, result, err)
		}
		params.Meta = nil
		if result, err := c.CallTool(ctx, params); err != nil || !result.IsError {
			t.Fatalf("unsigned %s: %v, err %v", tool, result, err)
		}
	}
	if docs.searchCalls != 1 || docs.fetchCalls != 1 || search.options.Limit != 3 {
		t.Fatal("discovery modules were not invoked with signed arguments")
	}
}

type policyInvoker struct{ *volcengineMCPInvoker }

func (i policyInvoker) CallAPI(ctx context.Context, product, action, region string, params map[string]any) (map[string]any, error) {
	err := i.enforceMCPSafety(ctx, testConfirmPolicy(), product, action, region, params)
	return map[string]any{"ok": err == nil}, err
}

func TestStandaloneMCPApproval(t *testing.T) {
	o := fullStrongConfirmOptions()
	o.RedisAddr = ""
	o.ConfirmAllowRequesters = []string{"alice"}
	strong, err := newStrongConfirmRuntime(o)
	if err != nil {
		t.Fatal(err)
	}
	defer strong.close()
	srv := mcp.NewServer(&mcp.Implementation{Name: "ve", Version: "1"}, nil)
	inv := policyInvoker{&volcengineMCPInvoker{confirmer: strong.confirmer}}
	registerMCPTools(mcpServerRegistrar{sdkServer: srv}, rootSupport, inv, nil, nil, nil, "identity_id", "open_id")
	mux := http.NewServeMux()
	mux.Handle("/mcp", mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, nil))
	endpoint := httptest.NewServer(newMCPSecuredMux(mux, "http://127.0.0.1", "", "/mcp", o, nil, nil, ""))
	defer endpoint.Close()
	var forms atomic.Int32
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, &mcp.ClientOptions{ElicitationHandler: func(_ context.Context, r *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
		if r.Params.Mode != "form" || !strings.Contains(r.Params.Message, "RunInstances") || !strings.Contains(r.Params.Message, "9007199254740993") {
			t.Error("lost request details")
		}
		if forms.Add(1) == 1 {
			return &mcp.ElicitResult{Action: "decline"}, nil
		}
		return &mcp.ElicitResult{Action: "accept", Content: map[string]any{"approve": true}}, nil
	}})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	sess, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: endpoint.URL + "/mcp", HTTPClient: &http.Client{Transport: mcpHeaderRoundTripper{headers: map[string]string{"Authorization": "Bearer " + o.StaticToken}}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	for _, tc := range []struct {
		user, action string
		ok           bool
	}{
		{"alice", "DescribeInstances", true}, {"alice", "DeleteInstance", false}, {"bob", "RunInstances", false}, {"alice", "RunInstances", false}, {"alice", "RunInstances", true},
	} {
		res, err := sess.CallTool(ctx, &mcp.CallToolParams{Name: "call_api", Meta: mcp.Meta{"identity_id": tc.user, "feishu_open_id": "ou_" + tc.user}, Arguments: map[string]any{"service": "ecs", "api": tc.action, "region": "cn-beijing", "parameters": map[string]any{"Id": int64(9007199254740993)}, "yes": true}})
		if err != nil || res.IsError == tc.ok {
			t.Fatalf("%+v: result=%+v error=%v", tc, res, err)
		}
	}
	if forms.Load() != 2 {
		t.Fatal("unexpected approval count", forms.Load())
	}
}

func TestLocalStdioMCPApproval(t *testing.T) {
	var calls, prompts atomic.Int32
	cloud := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"ResponseMetadata":{"Action":"DescribeInstances","Service":"ecs","Region":"cn-beijing"},"Result":{"Instances":[]}}`)
	}))
	defer cloud.Close()
	home := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^TestMCPStdioRunScriptAndCancellation$")
	cmd.Env = append(os.Environ(), "VOLCENGINE_MCP_SCRIPT_HELPER=1", "HOME="+home, "USERPROFILE="+home,
		"VOLCENGINE_CLI_CONFIG_FILE="+home+"/missing.json", "VOLCENGINE_ACCESS_KEY=ak-stdio", "VOLCENGINE_SECRET_KEY=sk-stdio",
		"VOLCENGINE_SESSION_TOKEN=", "VOLCENGINE_PROFILE=", "VOLCENGINE_REGION=cn-beijing", "VOLCENGINE_ENDPOINT="+cloud.URL,
		scriptPythonEnvironment+"="+scriptTestPython(t), safety.EnvPolicyEnabled+"=true", safety.EnvPolicyRules+"=*:*="+string(safety.ActionConfirm), safety.EnvSkipConfirm+"=true")
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	client := mcp.NewClient(&mcp.Implementation{Name: "stdio", Version: "1"}, &mcp.ClientOptions{
		ElicitationHandler: func(_ context.Context, r *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
			if r.Params.Mode != "form" {
				t.Error("expected form")
			}
			if prompts.Add(1)%2 == 1 {
				return &mcp.ElicitResult{Action: "decline"}, nil
			}
			return &mcp.ElicitResult{Action: "accept", Content: map[string]any{"approve": true}}, nil
		},
	})
	sess, err := client.Connect(ctx, &mcp.CommandTransport{Command: cmd}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	for _, tc := range []struct {
		name string
		args map[string]any
		want int32
	}{
		{"call_api", map[string]any{"service": "ecs", "api": "DescribeInstances", "yes": true}, 1},
		{"run_script", map[string]any{"code": "for i in range(2):\n    result = await call_api('ecs', 'DescribeInstances', {'MaxResults': 1})", "yes": true}, 2},
	} {
		for _, approve := range []bool{false, true} {
			prior, asked := calls.Load(), prompts.Load()
			res, err := sess.CallTool(ctx, &mcp.CallToolParams{Name: tc.name, Arguments: tc.args})
			want := prior
			if approve {
				want += tc.want
			}
			if err != nil || res.IsError == approve || calls.Load() != want || prompts.Load() != asked+1 {
				if res != nil {
					b, _ := json.Marshal(res.Content)
					t.Log(string(b))
				}
				t.Fatalf("%s approve=%t result=%+v err=%v calls=%d prompts=%d", tc.name, approve, res, err, calls.Load(), prompts.Load())
			}
		}
	}
}
