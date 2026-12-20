package cmd

import (
	"context"
	"errors"
	"testing"

	"github.com/volcengine/volcengine-cli/internal/safety"
)

type fakeMCPConfirmer struct {
	approve bool
	err     error
	calls   int
	last    confirmOperation
}

func (f *fakeMCPConfirmer) Confirm(_ context.Context, op confirmOperation) (bool, error) {
	f.calls++
	f.last = op
	return f.approve, f.err
}

func testConfirmPolicy() *safety.Policy {
	return &safety.Policy{Enabled: true, Rules: []safety.Rule{
		{Pattern: "ecs:DeleteInstance", Action: safety.ActionDeny},
		{Pattern: "ecs:RunInstances", Action: safety.ActionConfirm},
	}}
}

func TestEnforceMCPSafetyStrongConfirmApprovedProceeds(t *testing.T) {
	f := &fakeMCPConfirmer{approve: true}
	inv := &volcengineMCPInvoker{confirmer: f}
	if err := inv.enforceMCPSafety(context.Background(), testConfirmPolicy(), "ecs", "RunInstances", "cn-beijing", map[string]interface{}{"a": 1}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if f.calls != 1 || f.last.Product != "ecs" || f.last.Action != "RunInstances" || f.last.Region != "cn-beijing" {
		t.Fatalf("bad confirm op: calls=%d op=%+v", f.calls, f.last)
	}
}

func TestEnforceMCPSafetyStrongConfirmRejectedBlocks(t *testing.T) {
	f := &fakeMCPConfirmer{approve: false}
	inv := &volcengineMCPInvoker{confirmer: f}
	if err := inv.enforceMCPSafety(context.Background(), testConfirmPolicy(), "ecs", "RunInstances", "", nil); err == nil {
		t.Fatal("expected error")
	}
	f2 := &fakeMCPConfirmer{err: errors.New("boom")}
	inv = &volcengineMCPInvoker{confirmer: f2}
	if err := inv.enforceMCPSafety(context.Background(), testConfirmPolicy(), "ecs", "RunInstances", "", nil); err == nil {
		t.Fatal("expected error on confirmer failure")
	}
}

func TestEnforceMCPSafetyDenyStillHardDenied(t *testing.T) {
	f := &fakeMCPConfirmer{approve: true}
	inv := &volcengineMCPInvoker{confirmer: f}
	if err := inv.enforceMCPSafety(context.Background(), testConfirmPolicy(), "ecs", "DeleteInstance", "", nil); err == nil {
		t.Fatal("expected deny")
	}
	if f.calls != 0 {
		t.Fatalf("confirmer must not be called on deny, calls=%d", f.calls)
	}
}

func TestEnforceMCPSafetyLocalRequiresSession(t *testing.T) {
	inv := &volcengineMCPInvoker{}
	if err := inv.enforceMCPSafety(context.Background(), testConfirmPolicy(), "ecs", "RunInstances", "", nil); err == nil {
		t.Fatal("expected missing session to block the call")
	}
}
