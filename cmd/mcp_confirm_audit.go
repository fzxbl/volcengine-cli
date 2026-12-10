package cmd

import (
	"encoding/json"
	"io"
	"sync"
	"time"
)

// confirmAuditEvent is one strong-confirmation decision record.
// Decision is one of "approved", "rejected", "timeout" (written verbatim).
type confirmAuditEvent struct {
	Token     string `json:"token"`
	Requester string `json:"requester"`
	Operator  string `json:"operator"`
	Product   string `json:"product"`
	Action    string `json:"action"`
	Region    string `json:"region"`
	Decision  string `json:"decision"`
	Replica   string `json:"replica"`
	APIError  string `json:"api_error"`
	// EnforcedBy is "allowlist" when the requester allowlist rejected the
	// call before a card was sent; empty otherwise.
	EnforcedBy string `json:"enforced_by,omitempty"`
	// Purpose is the model's self-reported reason from _meta.purpose
	// (unverified); empty when the caller sent none.
	Purpose      string    `json:"purpose,omitempty"`
	ParamsDigest string    `json:"params_digest"`
	RequestedAt  time.Time `json:"requested_at"`
	DecidedAt    time.Time `json:"decided_at"`
}

type confirmAuditor interface {
	Log(e confirmAuditEvent)
}

type jsonConfirmAuditor struct {
	mu sync.Mutex
	w  io.Writer
}

// newJSONConfirmAuditor returns an auditor writing one JSON object per line
// to w. Log is safe for concurrent use.
func newJSONConfirmAuditor(w io.Writer) confirmAuditor {
	return &jsonConfirmAuditor{w: w}
}

func (a *jsonConfirmAuditor) Log(e confirmAuditEvent) {
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	b = append(b, '\n')
	a.mu.Lock()
	defer a.mu.Unlock()
	_, _ = a.w.Write(b)
}
