package cmd

import (
	"context"
	"strings"
	"testing"

	"github.com/ThinkInAIXYZ/go-mcp/protocol"
	"github.com/spf13/pflag"
)

type ctxCapturingInvoker struct {
	stubMCPInvoker
	requester chan string
}

func (i ctxCapturingInvoker) CallAPI(ctx context.Context, _, _, _ string, _ map[string]interface{}) (map[string]interface{}, error) {
	i.requester <- mcpRequestMetadataFromContext(ctx).Requester
	return map[string]interface{}{}, nil
}

func TestWithMCPRequesterOverridesAndKeepsCredentials(t *testing.T) {
	creds := &mcpCredentials{AccessKeyID: "ak"}
	base := context.WithValue(context.Background(), mcpRequestMetadataContextKey{}, mcpRequestMetadata{Credentials: creds, Requester: "hdr"})
	got := mcpRequestMetadataFromContext(withMCPRequester(base, "meta"))
	if got.Requester != "meta" || got.Credentials != creds {
		t.Fatalf("got %+v", got)
	}
	if mcpRequestMetadataFromContext(base).Requester != "hdr" {
		t.Fatal("parent context mutated")
	}
	if mcpRequestMetadataFromContext(withMCPRequester(context.Background(), "x")).Requester != "x" {
		t.Fatal("override on empty context failed")
	}
}

func TestCallAPIRequesterFromMeta(t *testing.T) {
	const key = "volcengine.com/requester"
	tests := []struct {
		name string
		meta map[string]interface{}
		want string
	}{
		{"meta wins over header", map[string]interface{}{key: "ou_meta"}, "ou_meta"},
		{"meta trimmed", map[string]interface{}{key: "  ou_meta "}, "ou_meta"},
		{"nil meta falls back", nil, "ou_header"},
		{"absent key falls back", map[string]interface{}{"other": "x"}, "ou_header"},
		{"empty falls back", map[string]interface{}{key: "  "}, "ou_header"},
		{"over-long falls back (not truncated)", map[string]interface{}{key: strings.Repeat("a", 257)}, "ou_header"},
		{"max length accepted", map[string]interface{}{key: strings.Repeat("a", 256)}, strings.Repeat("a", 256)},
		{"non-string falls back", map[string]interface{}{key: 42}, "ou_header"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ch := make(chan string, 1)
			registrar := &recordingMCPRegistrar{}
			registerMCPTools(registrar, rootSupport, ctxCapturingInvoker{requester: ch}, &fakeDocsModule{}, nil, nil, key, "")
			ctx := context.WithValue(context.Background(), mcpRequestMetadataContextKey{}, mcpRequestMetadata{Requester: "ou_header"})
			res, err := registrar.handlers["call_api"](ctx, &protocol.CallToolRequest{
				Arguments: map[string]interface{}{"service": "sts", "api": "GetCallerIdentity"},
				Meta:      tt.meta,
			})
			if err != nil || res.IsError {
				t.Fatalf("res=%#v err=%v", res, err)
			}
			if got := <-ch; got != tt.want {
				t.Fatalf("requester = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestCallAPIEmptyRequesterStaysEmpty(t *testing.T) {
	ch := make(chan string, 1)
	registrar := &recordingMCPRegistrar{}
	registerMCPTools(registrar, rootSupport, ctxCapturingInvoker{requester: ch}, &fakeDocsModule{}, nil, nil, "", "")
	// empty configured key defaults to volcengine.com/requester
	_, _ = registrar.handlers["call_api"](context.Background(), &protocol.CallToolRequest{
		Arguments: map[string]interface{}{"service": "sts", "api": "GetCallerIdentity"},
		Meta:      map[string]interface{}{"volcengine.com/requester": "ou_default_key"},
	})
	if got := <-ch; got != "ou_default_key" {
		t.Fatalf("default key not applied: %q", got)
	}
	_, _ = registrar.handlers["call_api"](context.Background(), &protocol.CallToolRequest{
		Arguments: map[string]interface{}{"service": "sts", "api": "GetCallerIdentity"},
	})
	if got := <-ch; got != "" {
		t.Fatalf("want empty requester, got %q", got)
	}
}

func TestRequesterMetaKeyFlagDefault(t *testing.T) {
	cmd := newMCPCommand()
	f := cmd.Flags().Lookup("requester-meta-key")
	if f == nil || f.DefValue != "volcengine.com/requester" || defaultMCPRequesterMetaKey != "volcengine.com/requester" {
		t.Fatalf("flag = %+v", f)
	}
}

func TestRequesterMetaKeyEnv(t *testing.T) {
	t.Setenv("VOLCENGINE_MCP_REQUESTER_META_KEY", " x/req ")
	flags := pflag.NewFlagSet("t", pflag.ContinueOnError)
	var o mcpCommandOptions
	flags.StringVar(&o.RequesterMetaKey, "requester-meta-key", defaultMCPRequesterMetaKey, "")
	if err := flags.Parse(nil); err != nil {
		t.Fatal(err)
	}
	if err := applyStrongConfirmEnvironment(flags, &o); err != nil {
		t.Fatal(err)
	}
	if o.RequesterMetaKey != "x/req" {
		t.Fatalf("got %q", o.RequesterMetaKey)
	}
	flags = pflag.NewFlagSet("t", pflag.ContinueOnError)
	flags.StringVar(&o.RequesterMetaKey, "requester-meta-key", defaultMCPRequesterMetaKey, "")
	_ = flags.Parse([]string{"--requester-meta-key", "flag/k"})
	_ = applyStrongConfirmEnvironment(flags, &o)
	if o.RequesterMetaKey != "flag/k" {
		t.Fatalf("flag must win, got %q", o.RequesterMetaKey)
	}
}

func TestDualIdentityRequiresBothMetaFields(t *testing.T) {
	for _, kind := range []string{"open_id", "user_id", "union_id"} {
		var options mcpCommandOptions
		t.Setenv("VOLCENGINE_MCP_FEISHU_IDENTITY_TYPE", kind)
		if err := applyStrongConfirmEnvironment(configFlagSet(&options), &options); err != nil || options.FeishuIdentityType != kind {
			t.Fatal(kind, err)
		}
		ch := make(chan string, 3)
		registrar := &recordingMCPRegistrar{}
		registerMCPTools(registrar, rootSupport, ctxCapturingInvoker{requester: ch}, &fakeDocsModule{}, nil, nil, "identity_id", kind)
		ctx := withMCPRequester(context.Background(), "header")
		for _, meta := range []map[string]interface{}{{"identity_id": "alice"}, {"feishu_" + kind: "receiver"}, {"identity_id": "alice", "feishu_" + kind: "receiver"}} {
			_, err := registrar.handlers["call_api"](ctx, &protocol.CallToolRequest{Arguments: map[string]interface{}{"service": "sts", "api": "GetCallerIdentity"}, Meta: meta})
			if err != nil {
				t.Fatal(err)
			}
		}
		if len(ch) != 1 || <-ch != "alice" {
			t.Fatal("missing identity accepted or principal lost", kind)
		}
	}
	t.Setenv("VOLCENGINE_MCP_FEISHU_IDENTITY_TYPE", "chat_id")
	var o mcpCommandOptions
	if applyStrongConfirmEnvironment(configFlagSet(&o), &o) == nil {
		t.Fatal("unsupported recipient type")
	}
}

func TestGatewayScheduleIdentity(t *testing.T) {
	ch := make(chan string, 10)
	r := &recordingMCPRegistrar{}
	registerMCPTools(r, rootSupport, ctxCapturingInvoker{requester: ch}, nil, nil, nil, "identity_id", "")
	ctx := withMCPRequester(context.Background(), "header")
	for _, id := range []any{nil, "", " alice", "alice ", 42, "system", "unattributed", "alice", "bob"} {
		meta := map[string]any{"identity_id": id}
		if id != "alice" {
			meta["feishu_open_id"] = "ou_alice"
		}
		res, err := r.handlers["call_api"](ctx, &protocol.CallToolRequest{
			Meta: meta, Arguments: map[string]any{"service": "emr", "api": "ListNodes"},
		})
		if err != nil || res.IsError == (id == "alice" || id == "bob") {
			t.Fatalf("identity %v: %v %v", id, res, err)
		}
	}
	if len(ch) != 2 || <-ch != "alice" || <-ch != "bob" {
		t.Fatal("unexpected requester")
	}
}
