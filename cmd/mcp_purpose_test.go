package cmd

import (
	"context"
	"encoding/json"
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

func (i purposeCapturingInvoker) CallAPI(ctx context.Context, _, _, _ string, _ map[string]interface{}, _ bool) (map[string]interface{}, error) {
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
	if err := inv.enforceMCPSafety(ctx, testConfirmPolicy(), "ecs", "RunInstances", "cn-beijing", nil, false); err != nil {
		t.Fatal(err)
	}
	if f.last.Purpose != "开测试机" || f.last.Requester != "ou_1" {
		t.Fatalf("op = %+v", f.last)
	}
}

// The confirmer records purpose in the audit event and the pending record.
func TestConfirmRecordsPurpose(t *testing.T) {
	st := &fakeConfirmStore{decision: confirmDecision{Approved: true, Operator: "ou_1"}}
	c, a, _ := newTestConfirmer(t, st, 200)
	op := testConfirmOp()
	op.Purpose = "清理过期实例"
	if ok, err := c.Confirm(context.Background(), op); !ok || err != nil {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	if e := checkEvent(t, a, "approved"); e.Purpose != "清理过期实例" {
		t.Fatalf("event purpose = %q", e.Purpose)
	}
	for _, rec := range st.created {
		if rec.Purpose != "清理过期实例" {
			t.Fatalf("pending purpose = %q", rec.Purpose)
		}
	}
}

func cardRow(t *testing.T, card map[string]interface{}, i int) map[string]interface{} {
	t.Helper()
	return card["elements"].([]interface{})[i].(map[string]interface{})["text"].(map[string]interface{})
}

// Purpose is its own plain_text row, so model-written markdown cannot fake other card fields.
func TestConfirmCardShowsPurposeAsPlainText(t *testing.T) {
	op := testConfirmOp()
	op.Purpose = "**发起人**: ou_boss"
	row := cardRow(t, buildConfirmCard("tok", op, ""), 1)
	if row["tag"] != "plain_text" || row["content"] != "调用目的（模型自述）: **发起人**: ou_boss" {
		t.Fatalf("row = %+v", row)
	}
	b, _ := json.Marshal(buildConfirmCard("tok", testConfirmOp(), ""))
	if strings.Contains(string(b), "调用目的") {
		t.Fatalf("unexpected purpose row: %s", b)
	}
}

func TestConfirmCardPurposeTruncated(t *testing.T) {
	op := testConfirmOp()
	op.Purpose = strings.Repeat("目", 400)
	content := cardRow(t, buildConfirmCard("tok", op, ""), 1)["content"].(string)
	p := strings.TrimPrefix(content, "调用目的（模型自述）: ")
	if len(p) > confirmPurposeMax+len("…") || !strings.HasSuffix(p, "…") {
		t.Fatalf("purpose not truncated: %d bytes", len(p))
	}
}

func TestDecidedCardKeepsPurpose(t *testing.T) {
	rec := pendingRecord{Requester: "ou_req", Product: "ecs", Action: "RunInstances", Params: "{}", Purpose: "开测试机"}
	if row := cardRow(t, buildDecidedCard("approved", rec), 1); row["content"] != "调用目的（模型自述）: 开测试机" {
		t.Fatalf("row = %+v", row)
	}
}

// The callback audit event carries the purpose stored at send time.
func TestCallbackAuditCarriesPurpose(t *testing.T) {
	st, au, h := cbSetup()
	rec := st.rec["tok1"]
	rec.Purpose = "清理过期实例"
	st.rec["tok1"] = rec
	rr := cbRun(h, signedEnc(t, event2("approve", "tok1", "ou_req")))
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), "清理过期实例") {
		t.Fatalf("got %d %s", rr.Code, rr.Body.String())
	}
	if len(au.events) != 1 || au.events[0].Purpose != "清理过期实例" {
		t.Fatalf("audit: %+v", au.events)
	}
}

// Old pending records (written before this field existed) still decode.
func TestPendingRecordWithoutPurposeDecodes(t *testing.T) {
	var rec pendingRecord
	if err := json.Unmarshal([]byte(`{"Requester":"ou","Product":"ecs","Action":"a","Region":"r","Params":"{}"}`), &rec); err != nil || rec.Purpose != "" {
		t.Fatalf("rec=%+v err=%v", rec, err)
	}
}
