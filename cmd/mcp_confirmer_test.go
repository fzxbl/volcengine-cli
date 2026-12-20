package cmd

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fzxbl/mcp-toolify/confirmclient"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type fakeConfirmAuditor struct {
	mu     sync.Mutex
	events []confirmAuditEvent
}

func (f *fakeConfirmAuditor) Log(e confirmAuditEvent) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, e)
}

func testConfirmOp() confirmOperation {
	return confirmOperation{Product: "ecs", Action: "DeleteInstance", Region: "cn-beijing", Requester: "ou_1",
		Params: map[string]interface{}{"InstanceId": "i-1", "Password": "hunter2"}}
}

func TestConfirmMCP(t *testing.T) {
	for _, tt := range []struct {
		name     string
		ids      []string
		decision string
		ask      bool
	}{
		{"approved", []string{"ou_1"}, "approved", true},
		{"declined", []string{"ou_1"}, "rejected", true},
		{"timeout", nil, "timeout", true},
		{"cancel", nil, "rejected", true},
		{"no session", nil, "rejected", false},
		{"outsider", []string{"someone"}, "rejected", false},
		{"empty", []string{}, "rejected", false},
		{"no requester", nil, "rejected", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			audit := &fakeConfirmAuditor{}
			c := elicitationConfirmer{timeout: time.Second, auditor: audit, allowlist: requesterAllowlist(tt.ids)}
			op := testConfirmOp()
			op.Purpose = "核对资源"
			if tt.name == "no requester" {
				op.Requester = ""
			}
			asked := false
			ctx := t.Context()
			if tt.name != "no session" {
				ctx = confirmclient.WithSession(ctx, testElicitor(func(ctx context.Context, p *mcp.ElicitParams) (*mcp.ElicitResult, error) {
					asked = true
					if p.Mode != "form" || strings.Contains(p.Message, "hunter2") || !strings.Contains(p.Message, op.Purpose) || !strings.Contains(p.Message, "i-1") {
						t.Error("incorrect operation summary")
					}
					switch tt.name {
					case "approved":
						return &mcp.ElicitResult{Action: "accept", Content: map[string]any{"approve": true}}, nil
					case "timeout":
						return nil, context.DeadlineExceeded
					case "cancel":
						return &mcp.ElicitResult{Action: "cancel"}, nil
					}
					return &mcp.ElicitResult{Action: "decline"}, nil
				}))
			}
			ok, err := c.Confirm(ctx, op)
			if asked != tt.ask || ok != (tt.decision == "approved") || len(audit.events) != 1 {
				t.Fatalf("asked=%t ok=%t err=%v audit=%v", asked, ok, err, audit.events)
			}
			event := audit.events[0]
			if event.Decision != tt.decision || event.Purpose != op.Purpose || event.ParamsDigest == "" || event.Requester != op.Requester || event.DecidedAt.Before(event.RequestedAt) || ok && event.Operator != op.Requester {
				t.Fatal(event)
			}
		})
	}
}
