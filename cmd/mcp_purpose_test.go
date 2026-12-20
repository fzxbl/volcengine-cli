package cmd

import (
	"context"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/ThinkInAIXYZ/go-mcp/protocol"
)

func TestMCPPurposeFromMeta(t *testing.T) {
	tests := []struct {
		name string
		meta map[string]interface{}
		want string
	}{
		{"absent", nil, ""},
		{"non-string", map[string]interface{}{"purpose": 1}, ""},
		{"blank", map[string]interface{}{"purpose": "  "}, ""},
		{"trimmed", map[string]interface{}{"purpose": " 扩容前查看实例规格 "}, "扩容前查看实例规格"},
	}
	for _, tt := range tests {
		if got := mcpPurposeFromMeta(tt.meta); got != tt.want {
			t.Errorf("%s: got %q, want %q", tt.name, got, tt.want)
		}
	}
	long := mcpPurposeFromMeta(map[string]interface{}{"purpose": strings.Repeat("目", mcpPurposeMaxBytes)})
	if len(long) > mcpPurposeMaxBytes || !utf8.ValidString(long) {
		t.Fatalf("bad truncation: len=%d valid=%v", len(long), utf8.ValidString(long))
	}
}

type purposeCapturingInvoker struct {
	stubMCPInvoker
	got chan mcpRequestMetadata
}

func (i purposeCapturingInvoker) CallAPI(ctx context.Context, _, _, _ string, _ map[string]interface{}) (map[string]interface{}, error) {
	i.got <- mcpRequestMetadataFromContext(ctx)
	return map[string]interface{}{}, nil
}

// call_api puts _meta.purpose into the request metadata without touching the requester.
func TestCallAPIPurposeFromMeta(t *testing.T) {
	ch := make(chan mcpRequestMetadata, 1)
	registrar := &recordingMCPRegistrar{}
	registerMCPTools(registrar, rootSupport, purposeCapturingInvoker{got: ch}, &fakeDocsModule{}, nil, nil, "", "")
	ctx := context.WithValue(context.Background(), mcpRequestMetadataContextKey{}, mcpRequestMetadata{Requester: "ou_header"})
	_, _ = registrar.handlers["call_api"](ctx, &protocol.CallToolRequest{
		Arguments: map[string]interface{}{"service": "ecs", "api": "DescribeInstances"},
		Meta:      map[string]interface{}{"purpose": " 查实例 ", "volcengine.com/requester": "ou_meta"},
	})
	if got := <-ch; got.Purpose != "查实例" || got.Requester != "ou_meta" {
		t.Fatalf("metadata = %+v", got)
	}
	_, _ = registrar.handlers["call_api"](ctx, &protocol.CallToolRequest{
		Arguments: map[string]interface{}{"service": "ecs", "api": "DescribeInstances"},
	})
	if got := <-ch; got.Purpose != "" || got.Requester != "ou_header" {
		t.Fatalf("metadata without purpose = %+v", got)
	}
}

func TestEnforceMCPSafetyPassesPurpose(t *testing.T) {
	f := &fakeMCPConfirmer{approve: true}
	inv := &volcengineMCPInvoker{confirmer: f}
	ctx := withMCPPurpose(withMCPRequester(context.Background(), "ou_1"), "开测试机")
	if err := inv.enforceMCPSafety(ctx, testConfirmPolicy(), "ecs", "RunInstances", "cn-beijing", nil); err != nil {
		t.Fatal(err)
	}
	if f.last.Purpose != "开测试机" || f.last.Requester != "ou_1" {
		t.Fatalf("op = %+v", f.last)
	}
}
