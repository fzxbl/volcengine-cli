package cmd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type cbStore struct {
	mu        sync.Mutex
	rec       map[string]pendingRecord
	published []confirmDecision
	results   map[string]confirmDecision
}

func newCBStore() *cbStore {
	return &cbStore{rec: map[string]pendingRecord{}, results: map[string]confirmDecision{}}
}

func (s *cbStore) CreatePending(_ context.Context, token string, rec pendingRecord, _ time.Duration) error {
	s.rec[token] = rec
	return nil
}
func (s *cbStore) GetPending(_ context.Context, token string) (pendingRecord, bool, error) {
	r, ok := s.rec[token]
	return r, ok, nil
}
func (s *cbStore) Wait(context.Context, string, time.Duration) (confirmDecision, error) {
	return confirmDecision{}, nil
}
func (s *cbStore) PublishResult(_ context.Context, token string, d confirmDecision) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.published = append(s.published, d)
	if _, ok := s.results[token]; !ok { // SETNX semantics
		s.results[token] = d
	}
	return nil
}

type cbAuditor struct {
	mu     sync.Mutex
	events []confirmAuditEvent
}

func (a *cbAuditor) Log(e confirmAuditEvent) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = append(a.events, e)
}

const cbKey = "encrypt-key"

func cbSign(ts, nonce, body string) string {
	sum := sha256.Sum256([]byte(ts + nonce + cbKey + body))
	return hex.EncodeToString(sum[:])
}

func cbPost(h http.Handler, body, sig string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/feishu/callback", strings.NewReader(body))
	req.Header.Set("X-Lark-Request-Timestamp", "1700000000")
	req.Header.Set("X-Lark-Request-Nonce", "n1")
	req.Header.Set("X-Lark-Signature", sig)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

func cbBody(operator, action string) string {
	return `{"open_id":"` + operator + `","action":{"value":{"action":"` + action + `","token":"tok1"}}}`
}

func cbSetup() (*cbStore, *cbAuditor, http.Handler) {
	st := newCBStore()
	st.rec["tok1"] = pendingRecord{Requester: "ou_req"}
	au := &cbAuditor{}
	return st, au, newFeishuCallbackHandler(st, cbKey, au)
}

func TestCallbackChallenge(t *testing.T) {
	st, _, h := cbSetup()
	rr := cbPost(h, `{"type":"url_verification","challenge":"abc123"}`, "")
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), `"challenge":"abc123"`) {
		t.Fatalf("got %d %s", rr.Code, rr.Body.String())
	}
	if len(st.published) != 0 {
		t.Fatal("must not publish")
	}
}

func TestCallbackBadSignatureIgnored(t *testing.T) {
	st, _, h := cbSetup()
	body := cbBody("ou_req", "approve")
	rr := cbPost(h, body, "deadbeef")
	if rr.Code == 200 {
		t.Fatalf("want non-200, got %d", rr.Code)
	}
	if len(st.published) != 0 {
		t.Fatal("must not publish on bad signature")
	}
}

func TestCallbackOperatorMismatchRejects(t *testing.T) {
	st, au, h := cbSetup()
	body := cbBody("ou_other", "approve")
	cbPost(h, body, cbSign("1700000000", "n1", body))
	if len(st.published) != 1 || st.published[0].Approved {
		t.Fatalf("want one reject, got %+v", st.published)
	}
	if len(au.events) != 1 || au.events[0].Decision != "rejected" || au.events[0].Operator != "ou_other" || au.events[0].Requester != "ou_req" {
		t.Fatalf("audit: %+v", au.events)
	}
}

func TestCallbackMissingOperatorRejects(t *testing.T) {
	st, _, h := cbSetup()
	body := `{"action":{"value":{"action":"approve","token":"tok1"}}}`
	cbPost(h, body, cbSign("1700000000", "n1", body))
	if len(st.published) != 1 || st.published[0].Approved {
		t.Fatalf("want reject, got %+v", st.published)
	}
}

func TestCallbackApprovePublishes(t *testing.T) {
	st, au, h := cbSetup()
	body := cbBody("ou_req", "approve")
	rr := cbPost(h, body, cbSign("1700000000", "n1", body))
	if rr.Code != 200 {
		t.Fatalf("code %d", rr.Code)
	}
	if len(st.published) != 1 || !st.published[0].Approved || st.published[0].Operator != "ou_req" {
		t.Fatalf("got %+v", st.published)
	}
	if len(au.events) != 1 || au.events[0].Decision != "approved" {
		t.Fatalf("audit: %+v", au.events)
	}
}

func TestCallbackUnknownTokenNoPublish(t *testing.T) {
	st, _, h := cbSetup()
	body := `{"open_id":"ou_req","action":{"value":{"action":"approve","token":"nope"}}}`
	cbPost(h, body, cbSign("1700000000", "n1", body))
	if len(st.published) != 0 {
		t.Fatal("must not publish for unknown token")
	}
}

func TestCallbackDuplicateIdempotent(t *testing.T) {
	st, _, h := cbSetup()
	b1 := cbBody("ou_req", "approve")
	b2 := cbBody("ou_req", "reject")
	cbPost(h, b1, cbSign("1700000000", "n1", b1))
	cbPost(h, b2, cbSign("1700000000", "n1", b2))
	if !st.results["tok1"].Approved {
		t.Fatalf("first decision must stick: %+v", st.results["tok1"])
	}
}
