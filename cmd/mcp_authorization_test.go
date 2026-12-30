package cmd

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/fzxbl/mcp-toolify/confirmclient"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestMCPAuthorization(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	db := miniredis.RunT(t)
	o := fullStrongConfirmOptions()
	o.RedisAddr = db.Addr()
	o.ConfirmAllowRequesters = []string{"alice", "bob"}
	o.RequesterMetaKey = "identity_id"
	var grants, prompts atomic.Int32
	connect := func(o mcpCommandOptions) *mcp.ClientSession {
		t.Helper()
		strong, err := newStrongConfirmRuntime(o)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(strong.close)
		invoker := policyInvoker{&volcengineMCPInvoker{confirmer: strong.confirmer}}
		srv := newMCPServer(invoker, mcpToolDependencies{authorizations: strong.authorizations, requesterMetaKey: o.RequesterMetaKey})
		mux := http.NewServeMux()
		mux.Handle("/mcp", mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, nil))
		endpoint := httptest.NewServer(newMCPSecuredMux(mux, "http://127.0.0.1", "", "/mcp", o, nil, nil, ""))
		t.Cleanup(endpoint.Close)
		client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, &mcp.ClientOptions{ElicitationHandler: func(_ context.Context, req *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
			msg := req.Params.Message
			content := map[string]any{"authorization_hours": 168}
			switch {
			case strings.Contains(msg, "撤销本人"):
				content = map[string]any{"authorization_period": "确认撤销"}
			case strings.Contains(msg, "全局授权"):
				if strings.Contains(msg, "可以只授权部分工具") || !strings.Contains(msg, "火山引擎") || !strings.Contains(msg, "call_api") || !strings.Contains(msg, "写操作") {
					t.Error("missing scope or risk in authorization prompt")
				}
			default:
				prompts.Add(1)
				return &mcp.ElicitResult{Action: "decline"}, nil
			}
			grants.Add(1)
			return &mcp.ElicitResult{Action: "accept", Content: content}, nil
		}})
		session, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: endpoint.URL + "/mcp", HTTPClient: &http.Client{Transport: mcpHeaderRoundTripper{headers: map[string]string{"Authorization": "Bearer " + o.StaticToken}}}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { session.Close() })
		return session
	}
	a, b := connect(o), connect(o)
	o.StaticToken = "another"
	other := connect(o)
	call := func(session *mcp.ClientSession, id, tool string, args map[string]any, want bool) {
		t.Helper()
		res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: tool, Meta: mcp.Meta{"identity_id": id}, Arguments: args})
		if err != nil && strings.Contains(err.Error(), "invalid params") && !want && args["scope"] == "tools" {
			return
		}
		if err != nil || res.IsError == want {
			t.Fatalf("%s %s: result=%+v error=%v", id, tool, res, err)
		}
	}
	const auth = confirmclient.AuthorizationTool
	create := map[string]any{"service": "ecs", "api": "RunInstances", "region": "cn-beijing"}
	global := map[string]any{"scope": "global"}
	call(a, "outsider", auth, global, false)
	call(a, "system", auth, global, false)
	call(a, "alice", auth, map[string]any{"scope": "tools", "tools": []map[string]string{{"name": "call_api", "purpose": "创建实例"}}}, false)
	call(a, "alice", auth, global, true)
	call(b, "alice", "call_api", create, true)
	call(b, "bob", "call_api", create, false)
	call(other, "alice", "call_api", create, false)
	call(b, "alice", auth, map[string]any{"scope": "revoke"}, true)
	call(a, "alice", "call_api", create, false)
	call(a, "alice", auth, global, true)
	call(b, "alice", "call_api", map[string]any{"service": "ecs", "api": "DeleteInstance", "region": "cn-beijing"}, false)
	call(b, "alice", "call_api", create, true)
	db.FastForward(7 * 24 * time.Hour)
	call(a, "alice", "call_api", create, false)
	if grants.Load() != 3 || prompts.Load() != 4 {
		t.Fatalf("got %d authorization forms, %d operation prompts", grants.Load(), prompts.Load())
	}
}
