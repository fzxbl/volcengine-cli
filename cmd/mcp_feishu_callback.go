package cmd

import (
	"encoding/json"
	"io"
	"net/http"
	"time"
)

const maxFeishuCallbackBody = 1 << 20

type feishuIDs struct {
	OpenID  string `json:"open_id"`
	UserID  string `json:"user_id"`
	UnionID string `json:"union_id"`
}

type feishuCallbackPayload struct {
	Encrypt   string `json:"encrypt"`
	Type      string `json:"type"`
	Challenge string `json:"challenge"`
	feishuIDs
	Operator feishuIDs            `json:"operator"`
	Action   feishuCallbackAction `json:"action"`
	Event    struct {
		feishuIDs
		Operator feishuIDs            `json:"operator"`
		Action   feishuCallbackAction `json:"action"`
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

// value 取按钮回传的业务 token/action：顶层优先，否则取 schema 2.0 的 event.action。
func (p feishuCallbackPayload) value() feishuActionValue {
	if v := p.Action.parse(); v.Token != "" {
		return v
	}
	return p.Event.Action.parse()
}

// Only compare the ID type used to send the card, never a different namespace.
func (p feishuCallbackPayload) operator(kind string) string {
	for _, ids := range []feishuIDs{p.Operator, p.feishuIDs, p.Event.Operator, p.Event.feishuIDs} {
		var id string
		switch kind {
		case "open_id":
			id = ids.OpenID
		case "user_id":
			id = ids.UserID
		case "union_id":
			id = ids.UnionID
		}
		if id != "" {
			return id
		}
	}
	return ""
}

// decodeFeishuPayload 解出回调明文：若 body 是 {"encrypt":...} 则用 encryptKey 解密后解析，
// 否则直接解析原始 body。encrypted 标明是否为加密信封（供防伪造判定）。
func decodeFeishuPayload(raw []byte, encryptKey string) (p feishuCallbackPayload, encrypted bool, err error) {
	var env feishuCallbackPayload
	if err = json.Unmarshal(raw, &env); err != nil {
		return
	}
	if env.Encrypt == "" {
		return env, false, nil
	}
	dec, derr := feishuDecrypt(env.Encrypt, encryptKey)
	if derr != nil {
		return p, true, derr
	}
	if err = json.Unmarshal([]byte(dec), &p); err != nil {
		return p, true, err
	}
	return p, true, nil
}

// newFeishuCallbackHandler handles Feishu card.action.trigger events (event subscription,
// schema 2.0). It fails closed: a present-but-bad signature, a decrypt failure, an
// unauthenticated (neither encrypted nor signed) card action, an unknown token or an
// operator other than the stored requester never approves. On success/rejection/timeout it
// returns a "card callback" response that both acks the event (so Feishu stops re-posting)
// and replaces the card in place with a status card.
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

		// 验签：飞书仅在加密模式下发签名。有签名则必须校验（覆盖原始 body），先于任何解析/决策。
		sig := r.Header.Get("X-Lark-Signature")
		if sig != "" && !verifyFeishuCardSignature(
			r.Header.Get("X-Lark-Request-Timestamp"),
			r.Header.Get("X-Lark-Request-Nonce"),
			encryptKey, string(raw), sig) {
			http.Error(w, "invalid signature", http.StatusUnauthorized)
			return
		}

		p, encrypted, err := decodeFeishuPayload(raw, encryptKey)
		if err != nil {
			// 含 encrypt 却解密失败（密钥不符/伪造），或 body 非法 JSON → 视为无效，不放行。
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}

		// URL 配置校验握手：原样回显 challenge，无副作用（加密模式解密后同形）。
		if p.Challenge != "" && (p.Type == "url_verification" || p.Type == "") {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"challenge": p.Challenge})
			return
		}

		// 防伪造闸（fail-closed）：card action 必须「加密（能用我们的 key 解出）」或「带已验签名」其一，
		// 既非加密、又无签名 → 拒绝，不决策、不放行。
		if !encrypted && sig == "" {
			http.Error(w, "unauthenticated card action", http.StatusBadRequest)
			return
		}

		val := p.value()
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
			// 取不到待批记录 → 已超时/失效，不放行，不审计；仍回状态卡 + ack 让飞书停止重投。
			writeCardCallback(w, "expired", pendingRecord{})
			return
		}

		// The stored delivery namespace controls the callback, not the button payload.
		idType, recipient := rec.IdentityType, rec.Recipient
		if idType == "" && recipient == "" {
			idType, recipient = "open_id", rec.Requester
		} // pre-upgrade record
		operator := p.operator(idType)
		approved := val.Action == "approve" && operator != "" && operator == recipient
		kind := "rejected"
		if approved {
			kind = "approved"
		}
		// 以决策是否真正落地为准：PublishResult 返回在线等待者数，0 表示等待者已超时离场（未落地），
		// 此时卡片必须显示「已超时」，不能谎报已同意/已拒绝。
		receivers, err := store.PublishResult(ctx, val.Token, confirmDecision{Approved: approved, Operator: operator})
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		if receivers == 0 {
			kind = "expired"
		}

		if auditor != nil {
			decision := kind
			if kind == "expired" {
				decision = "timeout"
			}
			auditor.Log(confirmAuditEvent{
				Token:     val.Token,
				Requester: rec.Requester,
				Operator:  operator,
				Product:   rec.Product,
				Action:    rec.Action,
				Region:    rec.Region,
				Purpose:   rec.Purpose,
				Decision:  decision,
				DecidedAt: time.Now(),
			})
		}
		writeCardCallback(w, kind, rec)
	})
}

// writeCardCallback 回「卡片回传交互」响应：原地替换为状态卡（保留原卡正文）并作为 ack。
// 序列化失败不该发生；决策已投递、不影响放行，退回空响应即可。
func writeCardCallback(w http.ResponseWriter, kind string, rec pendingRecord) {
	w.Header().Set("Content-Type", "application/json")
	if rec.DeviceLogin {
		switch kind {
		case "approved":
			kind = "login_received"
		case "rejected":
			kind = "login_rejected"
		}
	}
	body, err := cardCallbackResponse(kind, buildDecidedCard(kind, rec))
	if err != nil {
		_, _ = w.Write([]byte("{}"))
		return
	}
	_, _ = w.Write(body)
}
