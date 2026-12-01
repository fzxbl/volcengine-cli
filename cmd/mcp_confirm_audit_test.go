package cmd

import (
	"bytes"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"
)

func sampleAuditEvent(token, decision string) confirmAuditEvent {
	return confirmAuditEvent{
		Token:        token,
		Requester:    "alice",
		Operator:     "bob",
		Product:      "ecs",
		Action:       "DeleteInstance",
		Region:       "cn-beijing",
		Decision:     decision,
		Replica:      "pod-1",
		APIError:     "",
		ParamsDigest: "sha256:abc",
		RequestedAt:  time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC),
		DecidedAt:    time.Date(2026, 12, 1, 10, 0, 5, 0, time.UTC),
	}
}

func TestJSONConfirmAuditorWritesLine(t *testing.T) {
	var buf bytes.Buffer
	a := newJSONConfirmAuditor(&buf)
	e1 := sampleAuditEvent("t1", "approved")
	e2 := sampleAuditEvent("t2", "timeout")
	a.Log(e1)
	a.Log(e2)

	out := buf.String()
	if !strings.HasSuffix(out, "\n") {
		t.Fatalf("output not newline-terminated: %q", out)
	}
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("want 2 lines, got %d: %q", len(lines), out)
	}

	var got confirmAuditEvent
	if err := json.Unmarshal([]byte(lines[0]), &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.Decision != "approved" || got.Token != "t1" || got.Requester != "alice" ||
		got.Operator != "bob" || got.Product != "ecs" || got.Action != "DeleteInstance" ||
		got.Region != "cn-beijing" || got.Replica != "pod-1" || got.ParamsDigest != "sha256:abc" ||
		!got.RequestedAt.Equal(e1.RequestedAt) || !got.DecidedAt.Equal(e1.DecidedAt) {
		t.Fatalf("round-trip mismatch: %+v", got)
	}

	var raw map[string]interface{}
	if err := json.Unmarshal([]byte(lines[1]), &raw); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"token", "requester", "operator", "product", "action", "region",
		"decision", "replica", "api_error", "params_digest", "requested_at", "decided_at"} {
		if _, ok := raw[k]; !ok {
			t.Errorf("missing field %q", k)
		}
	}
	if raw["decision"] != "timeout" {
		t.Errorf("decision = %v", raw["decision"])
	}
}

func TestJSONConfirmAuditorConcurrent(t *testing.T) {
	var buf bytes.Buffer
	a := newJSONConfirmAuditor(&buf)
	const n = 50
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			a.Log(sampleAuditEvent("tok", "rejected"))
		}()
	}
	wg.Wait()
	lines := strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n")
	if len(lines) != n {
		t.Fatalf("want %d lines, got %d", n, len(lines))
	}
	for _, l := range lines {
		var e confirmAuditEvent
		if err := json.Unmarshal([]byte(l), &e); err != nil || e.Decision != "rejected" {
			t.Fatalf("bad line %q: %v", l, err)
		}
	}
}
