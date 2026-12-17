package cmd

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeConfirmStore struct {
	mu        sync.Mutex
	created   map[string]pendingRecord
	decision  confirmDecision
	waitErr   error
	createErr error
}

func (f *fakeConfirmStore) CreatePending(_ context.Context, token string, rec pendingRecord, _ time.Duration) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.createErr != nil {
		return f.createErr
	}
	if f.created == nil {
		f.created = map[string]pendingRecord{}
	}
	f.created[token] = rec
	return nil
}
func (f *fakeConfirmStore) GetPending(context.Context, string) (pendingRecord, bool, error) {
	return pendingRecord{}, false, nil
}
func (f *fakeConfirmStore) Wait(context.Context, string, time.Duration) (confirmDecision, error) {
	return f.decision, f.waitErr
}
func (f *fakeConfirmStore) PublishResult(context.Context, string, confirmDecision) (int64, error) {
	return 1, nil
}

type fakeConfirmAuditor struct {
	mu     sync.Mutex
	events []confirmAuditEvent
}

func (f *fakeConfirmAuditor) Log(e confirmAuditEvent) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, e)
}

func newTestFeishu(t *testing.T, status int, sends *int32) *feishuClient {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(sends, 1)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"code":0}`))
	}))
	t.Cleanup(srv.Close)
	c := newFeishuClient("id", "secret", "")
	c.baseURL = srv.URL
	c.token = "tat"
	c.expiresAt = time.Now().Add(time.Hour)
	return c
}

func testConfirmOp() confirmOperation {
	return confirmOperation{Product: "ecs", Action: "DeleteInstance", Region: "cn-beijing", Requester: "ou_1",
		Params: map[string]interface{}{"InstanceId": "i-1", "Password": "hunter2"}}
}

func newTestConfirmer(t *testing.T, st *fakeConfirmStore, status int) (*feishuConfirmer, *fakeConfirmAuditor, *int32) {
	var sends int32
	a := &fakeConfirmAuditor{}
	return &feishuConfirmer{store: st, feishu: newTestFeishu(t, status, &sends), auditor: a, timeout: time.Second, replica: "r1"}, a, &sends
}

func checkEvent(t *testing.T, a *fakeConfirmAuditor, decision string) confirmAuditEvent {
	t.Helper()
	if len(a.events) != 1 {
		t.Fatalf("want 1 audit event, got %d", len(a.events))
	}
	e := a.events[0]
	if e.Decision != decision {
		t.Fatalf("decision = %q, want %q", e.Decision, decision)
	}
	if e.Requester != "ou_1" || e.Product != "ecs" || e.Action != "DeleteInstance" || e.Region != "cn-beijing" ||
		e.Replica != "r1" || e.Token == "" || e.RequestedAt.IsZero() || e.DecidedAt.IsZero() {
		t.Fatalf("incomplete event: %+v", e)
	}
	if e.ParamsDigest == "" || contains(e.ParamsDigest, "hunter2") {
		t.Fatalf("bad digest: %q", e.ParamsDigest)
	}
	return e
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestConfirmApproved(t *testing.T) {
	st := &fakeConfirmStore{decision: confirmDecision{Approved: true, Operator: "ou_1"}}
	c, a, sends := newTestConfirmer(t, st, 200)
	ok, err := c.Confirm(context.Background(), testConfirmOp())
	if err != nil || !ok {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	if *sends == 0 {
		t.Fatal("card not sent")
	}
	e := checkEvent(t, a, "approved")
	if e.Operator != "ou_1" {
		t.Fatalf("operator = %q", e.Operator)
	}
	rec, found := st.created[e.Token]
	if !found || rec.Requester != "ou_1" || rec.Product != "ecs" {
		t.Fatalf("pending not stored correctly: %+v", st.created)
	}
}

func TestConfirmRejected(t *testing.T) {
	st := &fakeConfirmStore{decision: confirmDecision{Approved: false, Operator: "ou_1"}}
	c, a, _ := newTestConfirmer(t, st, 200)
	ok, err := c.Confirm(context.Background(), testConfirmOp())
	if ok || err != nil {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	checkEvent(t, a, "rejected")
}

func TestConfirmTimeoutRejects(t *testing.T) {
	st := &fakeConfirmStore{waitErr: errors.New("confirmation wait timeout after 1s")}
	c, a, _ := newTestConfirmer(t, st, 200)
	ok, err := c.Confirm(context.Background(), testConfirmOp())
	if ok || err == nil {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	checkEvent(t, a, "timeout")
}

func TestConfirmMissingRequesterRejects(t *testing.T) {
	st := &fakeConfirmStore{decision: confirmDecision{Approved: true}}
	c, a, sends := newTestConfirmer(t, st, 200)
	op := testConfirmOp()
	op.Requester = ""
	ok, err := c.Confirm(context.Background(), op)
	if ok || err == nil {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	if *sends != 0 || len(st.created) != 0 {
		t.Fatal("card sent or pending created without requester")
	}
	if len(a.events) != 1 || a.events[0].Decision != "rejected" {
		t.Fatalf("events: %+v", a.events)
	}
}

func TestConfirmSendCardFailureRejects(t *testing.T) {
	st := &fakeConfirmStore{decision: confirmDecision{Approved: true}}
	c, a, _ := newTestConfirmer(t, st, 500)
	ok, err := c.Confirm(context.Background(), testConfirmOp())
	if ok || err == nil {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	e := checkEvent(t, a, "rejected")
	if e.APIError == "" {
		t.Fatal("APIError not recorded")
	}
}

func TestConfirmCreatePendingFailureRejects(t *testing.T) {
	st := &fakeConfirmStore{createErr: errors.New("redis down"), decision: confirmDecision{Approved: true}}
	c, a, sends := newTestConfirmer(t, st, 200)
	ok, err := c.Confirm(context.Background(), testConfirmOp())
	if ok || err == nil || *sends != 0 {
		t.Fatalf("ok=%v err=%v sends=%d", ok, err, *sends)
	}
	checkEvent(t, a, "rejected")
}

func TestConfirmUsesSeparateIdentity(t *testing.T) {
	st := &fakeConfirmStore{decision: confirmDecision{Approved: true, Operator: "recipient"}}
	c, _, sends := newTestConfirmer(t, st, 200)
	c.allowlist = map[string]struct{}{"employee": {}}
	c.feishu.identityType = "union_id"
	op := testConfirmOp()
	op.Requester = "employee"
	if _, err := c.Confirm(context.Background(), op); err == nil || *sends != 0 {
		t.Fatal("missing recipient accepted")
	}
	op.Recipient = "recipient"
	if ok, err := c.Confirm(context.Background(), op); err != nil || !ok {
		t.Fatal(err)
	}
	if len(st.created) != 1 {
		t.Fatal(st.created)
	}
	for _, rec := range st.created {
		if rec.Requester != "employee" || rec.Recipient != "recipient" || rec.IdentityType != "union_id" {
			t.Fatal(rec)
		}
	}
}
