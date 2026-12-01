package cmd

import (
	"encoding/json"
	"io"
	"net/http"
	"time"
)

const maxFeishuCallbackBody = 1 << 20

type feishuCallbackPayload struct {
	Type      string `json:"type"`
	Challenge string `json:"challenge"`
	OpenID    string `json:"open_id"`
	Operator  struct {
		OpenID string `json:"open_id"`
	} `json:"operator"`
	Action feishuCallbackAction `json:"action"`
	Event  struct {
		OpenID   string `json:"open_id"`
		Operator struct {
			OpenID string `json:"open_id"`
		} `json:"operator"`
		Action feishuCallbackAction `json:"action"`
	} `json:"event"`
}

type feishuCallbackAction struct {
	Value json.RawMessage `json:"value"`
}

type feishuActionValue struct {
	Action string `json:"action"`
	Token  string `json:"token"`
}

// parse reads the button value, which may be a JSON object or a JSON-encoded string.
func (a feishuCallbackAction) parse() (v feishuActionValue) {
	if len(a.Value) == 0 {
		return
	}
	if json.Unmarshal(a.Value, &v) == nil && (v.Action != "" || v.Token != "") {
		return
	}
	var s string
	if json.Unmarshal(a.Value, &s) == nil {
		_ = json.Unmarshal([]byte(s), &v)
	}
	return
}

// newFeishuCallbackHandler handles Feishu card-callback POSTs. It fails closed:
// bad signature, unknown token or unrecognised choice never publishes, and an
// operator other than the stored requester is published as a rejection.
func newFeishuCallbackHandler(store pendingStore, encryptKey string, auditor confirmAuditor) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, maxFeishuCallbackBody))
		if err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		var p feishuCallbackPayload
		if err := json.Unmarshal(raw, &p); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}

		// URL verification handshake: echo the challenge, never decides anything.
		if p.Challenge != "" && (p.Type == "url_verification" || p.Type == "") {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"challenge": p.Challenge})
			return
		}

		if !verifyFeishuCardSignature(
			r.Header.Get("X-Lark-Request-Timestamp"),
			r.Header.Get("X-Lark-Request-Nonce"),
			encryptKey, string(raw),
			r.Header.Get("X-Lark-Signature")) {
			http.Error(w, "invalid signature", http.StatusUnauthorized)
			return
		}

		val := p.Action.parse()
		if val.Token == "" {
			val = p.Event.Action.parse()
		}
		operator := firstNonEmpty(p.OpenID, p.Operator.OpenID, p.Event.Operator.OpenID, p.Event.OpenID)
		if val.Token == "" || (val.Action != "approve" && val.Action != "reject") {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}

		ctx := r.Context()
		rec, ok, err := store.GetPending(ctx, val.Token)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		if !ok {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("{}"))
			return
		}

		// Only the original requester may approve; empty operator never matches.
		approved := val.Action == "approve" && operator != "" && operator == rec.Requester
		if err := store.PublishResult(ctx, val.Token, confirmDecision{Approved: approved, Operator: operator}); err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		decision := "rejected"
		if approved {
			decision = "approved"
		}
		if auditor != nil {
			auditor.Log(confirmAuditEvent{
				Token:     val.Token,
				Requester: rec.Requester,
				Operator:  operator,
				Product:   rec.Product,
				Action:    rec.Action,
				Region:    rec.Region,
				Decision:  decision,
				DecidedAt: time.Now(),
			})
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{}"))
	})
}
