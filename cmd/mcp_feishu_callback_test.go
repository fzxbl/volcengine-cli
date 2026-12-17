package cmd

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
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
	receivers int64 // PublishResult 返回的在线等待者数；0 表示决策未落地
}

func newCBStore() *cbStore {
	return &cbStore{rec: map[string]pendingRecord{}, results: map[string]confirmDecision{}, receivers: 1}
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
func (s *cbStore) PublishResult(_ context.Context, token string, d confirmDecision) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.published = append(s.published, d)
	if _, ok := s.results[token]; !ok { // SETNX semantics
		s.results[token] = d
	}
	return s.receivers, nil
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

// testEncrypt 用飞书方案把明文加密成 base64(IV+AES-256-CBC(PKCS7))，与 feishuDecrypt 互逆。
func testEncrypt(t *testing.T, plaintext, key string) string {
	t.Helper()
	sum := sha256.Sum256([]byte(key))
	block, err := aes.NewCipher(sum[:])
	if err != nil {
		t.Fatal(err)
	}
	pad := aes.BlockSize - len(plaintext)%aes.BlockSize
	data := append([]byte(plaintext), make([]byte, pad)...)
	for i := len(plaintext); i < len(data); i++ {
		data[i] = byte(pad)
	}
	iv := make([]byte, aes.BlockSize)
	if _, err := rand.Read(iv); err != nil {
		t.Fatal(err)
	}
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(data, data)
	return base64.StdEncoding.EncodeToString(append(iv, data...))
}

func cbSign(ts, nonce, body string) string {
	sum := sha256.Sum256([]byte(ts + nonce + cbKey + body))
	return hex.EncodeToString(sum[:])
}

func cbReq(body, sig string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/feishu/callback", strings.NewReader(body))
	req.Header.Set("X-Lark-Request-Timestamp", "1700000000")
	req.Header.Set("X-Lark-Request-Nonce", "n1")
	if sig != "" {
		req.Header.Set("X-Lark-Signature", sig)
	}
	return req
}

func cbRun(h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, r)
	return rr
}

// event2 产出 schema 2.0 的 card.action.trigger 明文事件（operator/action 在 event 下）。
func event2(action, token, openID string) string {
	return `{"schema":"2.0","header":{"event_type":"card.action.trigger","token":"vt"},` +
		`"event":{"operator":{"open_id":"` + openID + `"},` +
		`"action":{"tag":"button","value":{"action":"` + action + `","token":"` + token + `"}}}}`
}

// encBody 把明文事件按加密信封 {"encrypt":...} 包好。
func encBody(t *testing.T, plain string) string {
	return `{"encrypt":"` + testEncrypt(t, plain, cbKey) + `"}`
}

// signedEnc 产出加密信封请求，并对密文 body 签名（签名覆盖原始 body）。
func signedEnc(t *testing.T, plain string) *http.Request {
	body := encBody(t, plain)
	return cbReq(body, cbSign("1700000000", "n1", body))
}

func cbSetup() (*cbStore, *cbAuditor, http.Handler) {
	st := newCBStore()
	st.rec["tok1"] = pendingRecord{Requester: "ou_req", Product: "ecs", Action: "DeleteInstance", Region: "cn-beijing", Params: "{...}"}
	au := &cbAuditor{}
	return st, au, newFeishuCallbackHandler(st, cbKey, au)
}

func TestCallbackChallengePlaintext(t *testing.T) {
	st, _, h := cbSetup()
	// 明文 url_verification 无签名、无加密，应直接回显 challenge（非 card action，不过防伪造闸）。
	rr := cbRun(h, cbReq(`{"type":"url_verification","challenge":"abc123"}`, ""))
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), `"challenge":"abc123"`) {
		t.Fatalf("got %d %s", rr.Code, rr.Body.String())
	}
	if strings.Contains(rr.Body.String(), `"card"`) {
		t.Fatalf("challenge 不应回卡片: %s", rr.Body)
	}
	if len(st.published) != 0 {
		t.Fatal("must not publish")
	}
}

func TestCallbackChallengeEncrypted(t *testing.T) {
	st, _, h := cbSetup()
	rr := cbRun(h, signedEnc(t, `{"type":"url_verification","challenge":"c2"}`))
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), `"challenge":"c2"`) {
		t.Fatalf("got %d %s", rr.Code, rr.Body.String())
	}
	if len(st.published) != 0 {
		t.Fatal("must not publish")
	}
}

func TestCallbackBadSignature(t *testing.T) {
	st, _, h := cbSetup()
	body := encBody(t, event2("approve", "tok1", "ou_req"))
	rr := cbRun(h, cbReq(body, "deadbeef"))
	if rr.Code != 401 {
		t.Fatalf("want 401, got %d", rr.Code)
	}
	if strings.Contains(rr.Body.String(), "card") {
		t.Fatalf("验签失败不应回卡片: %s", rr.Body)
	}
	if len(st.published) != 0 {
		t.Fatal("must not publish on bad signature")
	}
}

func TestCallbackForgeryGuard(t *testing.T) {
	st, _, h := cbSetup()
	// 既非加密、又无签名的 card action → 拒绝，不决策、不放行。
	rr := cbRun(h, cbReq(event2("approve", "tok1", "ou_req"), ""))
	if rr.Code == 200 && strings.Contains(rr.Body.String(), "已同意") {
		t.Fatalf("unsigned plaintext card action must not approve: %d %s", rr.Code, rr.Body)
	}
	if len(st.published) != 0 {
		t.Fatal("must not publish a forged card action")
	}
}

func TestCallbackApprovePublishes(t *testing.T) {
	st, au, h := cbSetup()
	rr := cbRun(h, signedEnc(t, event2("approve", "tok1", "ou_req")))
	body := rr.Body.String()
	if rr.Code != 200 || !strings.Contains(body, "已同意") || strings.Contains(body, `"action":"approve"`) {
		t.Fatalf("got %d %s", rr.Code, body)
	}
	// 结果卡从 Redis 待批记录重建原卡正文（产品/操作/地域/发起人）。
	for _, s := range []string{"ecs", "DeleteInstance", "cn-beijing", "ou_req"} {
		if !strings.Contains(body, s) {
			t.Fatalf("card missing %q: %s", s, body)
		}
	}
	if len(st.published) != 1 || !st.published[0].Approved || st.published[0].Operator != "ou_req" {
		t.Fatalf("got %+v", st.published)
	}
	if len(au.events) != 1 || au.events[0].Decision != "approved" {
		t.Fatalf("audit: %+v", au.events)
	}
}

func TestCallbackOperatorMismatchRejects(t *testing.T) {
	st, au, h := cbSetup()
	rr := cbRun(h, signedEnc(t, event2("approve", "tok1", "ou_other")))
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), "已拒绝") {
		t.Fatalf("want rejected card: %d %s", rr.Code, rr.Body)
	}
	if len(st.published) != 1 || st.published[0].Approved {
		t.Fatalf("want one reject, got %+v", st.published)
	}
	if len(au.events) != 1 || au.events[0].Decision != "rejected" || au.events[0].Operator != "ou_other" || au.events[0].Requester != "ou_req" {
		t.Fatalf("audit: %+v", au.events)
	}
}

func TestCallbackMissingOperatorRejects(t *testing.T) {
	st, _, h := cbSetup()
	// event 里没有 operator → 空 operator 永不匹配发起人 → 拒绝。
	plain := `{"schema":"2.0","event":{"action":{"value":{"action":"approve","token":"tok1"}}}}`
	rr := cbRun(h, signedEnc(t, plain))
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), "已拒绝") {
		t.Fatalf("want rejected: %d %s", rr.Code, rr.Body)
	}
	if len(st.published) != 1 || st.published[0].Approved {
		t.Fatalf("want reject, got %+v", st.published)
	}
}

func TestCallbackUnknownTokenExpired(t *testing.T) {
	st, au, h := cbSetup()
	rr := cbRun(h, signedEnc(t, event2("approve", "nope", "ou_req")))
	b := rr.Body.String()
	if rr.Code != 200 || !strings.Contains(b, "已超时") || strings.Contains(b, "已处理") {
		t.Fatalf("want expired 200: %d %s", rr.Code, b)
	}
	if len(st.published) != 0 {
		t.Fatal("must not publish for unknown token")
	}
	if len(au.events) != 0 {
		t.Fatalf("unknown token must not audit: %+v", au.events)
	}
}

func TestCallbackNotLandedExpired(t *testing.T) {
	st, _, h := cbSetup()
	st.receivers = 0 // 等待者已超时离场：决策未落地
	rr := cbRun(h, signedEnc(t, event2("approve", "tok1", "ou_req")))
	b := rr.Body.String()
	if rr.Code != 200 || !strings.Contains(b, "已超时") || strings.Contains(b, "已同意") {
		t.Fatalf("未落地应显示已超时，不得谎报已同意: %d %s", rr.Code, b)
	}
}

func TestCallbackBadAction(t *testing.T) {
	st, _, h := cbSetup()
	rr := cbRun(h, signedEnc(t, event2("maybe", "tok1", "ou_req")))
	if rr.Code != 400 {
		t.Fatalf("code %d", rr.Code)
	}
	if len(st.published) != 0 {
		t.Fatal("must not publish on bad action")
	}
}

func TestCallbackDuplicateIdempotent(t *testing.T) {
	st, _, h := cbSetup()
	cbRun(h, signedEnc(t, event2("approve", "tok1", "ou_req")))
	cbRun(h, signedEnc(t, event2("reject", "tok1", "ou_req")))
	if !st.results["tok1"].Approved {
		t.Fatalf("first decision must stick: %+v", st.results["tok1"])
	}
}

func TestFeishuDecrypt(t *testing.T) {
	plain := `{"type":"url_verification","challenge":"abc","token":"vt"}`
	enc := testEncrypt(t, plain, "test-key")
	got, err := feishuDecrypt(enc, "test-key")
	if err != nil || got != plain {
		t.Fatalf("decrypt: got=%q err=%v, want %q", got, err, plain)
	}
	if bad, err := feishuDecrypt(enc, "wrong-key"); err == nil && bad == plain {
		t.Fatal("wrong key should not yield the plaintext")
	}
	for _, bad := range []string{"", "!!!notbase64!!!", base64.StdEncoding.EncodeToString([]byte("short"))} {
		if _, err := feishuDecrypt(bad, "test-key"); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
}

func TestBuildDecidedCard(t *testing.T) {
	rec := pendingRecord{Product: "ecs", Action: "DeleteInstance", Region: "cn-beijing", Requester: "ou_req", Params: "{...}"}
	cases := []struct {
		kind, wantTemplate, wantLabel string
	}{
		{"approved", "green", "已同意"},
		{"rejected", "red", "已拒绝"},
		{"expired", "grey", "已超时，未执行"},
	}
	for _, c := range cases {
		t.Run(c.kind, func(t *testing.T) {
			s := string(mustMarshalJSON(t, buildDecidedCard(c.kind, rec)))
			if !strings.Contains(s, "操作确认") || strings.Contains(s, "高危操作确认") {
				t.Fatalf("标题应为「操作确认」: %s", s)
			}
			if !strings.Contains(s, `"template":"`+c.wantTemplate+`"`) {
				t.Fatalf("want template %q: %s", c.wantTemplate, s)
			}
			if !strings.Contains(s, c.wantLabel) {
				t.Fatalf("want 状态文字 %q: %s", c.wantLabel, s)
			}
			for _, f := range []string{"ecs", "DeleteInstance", "cn-beijing", "ou_req"} {
				if !strings.Contains(s, f) {
					t.Fatalf("应保留原卡正文 %q: %s", f, s)
				}
			}
			if !strings.Contains(s, `"disabled":true`) {
				t.Fatalf("状态应为禁用按钮: %s", s)
			}
			if strings.Contains(s, `"action":"approve"`) || strings.Contains(s, `"action":"reject"`) {
				t.Fatalf("结果卡不应保留可点的 approve/reject value: %s", s)
			}
		})
	}
	// rec 为空（超时未命中）→ 只渲染标题 + 状态。
	empty := string(mustMarshalJSON(t, buildDecidedCard("expired", pendingRecord{})))
	if !strings.Contains(empty, "已超时，未执行") {
		t.Fatalf("空 rec 的 expired 卡应含状态: %s", empty)
	}
}

func TestCardCallbackResponse(t *testing.T) {
	for _, tc := range []struct{ kind, wantToast string }{
		{"approved", "已同意"},
		{"rejected", "已拒绝"},
		{"expired", "未执行"},
	} {
		b, err := cardCallbackResponse(tc.kind, buildDecidedCard(tc.kind, pendingRecord{}))
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]interface{}
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		card, ok := m["card"].(map[string]interface{})
		if !ok || card["type"] != "raw" {
			t.Fatalf("响应缺 raw card: %s", b)
		}
		if _, ok := card["data"].(map[string]interface{}); !ok {
			t.Fatalf("响应缺 card.data: %s", b)
		}
		toast, ok := m["toast"].(map[string]interface{})
		if !ok {
			t.Fatalf("响应缺 toast: %s", b)
		}
		content, _ := toast["content"].(string)
		if tc.kind == "expired" && strings.Contains(content, "已处理") {
			t.Fatalf("expired 的 toast 不应为「已处理」: %s", b)
		}
		if !strings.Contains(content, tc.wantToast) {
			t.Fatalf("toast 应含 %q: %s", tc.wantToast, b)
		}
	}
}

func mustMarshalJSON(t *testing.T, v interface{}) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestBoundCallbackIdentity(t *testing.T) {
	for _, kind := range []string{"open_id", "user_id", "union_id"} {
		for _, match := range []bool{false, true} {
			st, _, h := cbSetup()
			st.rec["tok1"] = pendingRecord{Requester: "employee", Recipient: "target", IdentityType: kind}
			field := kind
			if !match {
				field = "open_id"
				if kind == field {
					field = "user_id"
				}
			}
			payload := strings.Replace(event2("approve", "tok1", "target"), `"open_id"`, `"`+field+`"`, 1)
			rr := cbRun(h, signedEnc(t, payload))
			if rr.Code != 200 || len(st.published) != 1 || st.published[0].Approved != match {
				t.Fatal(kind, match, rr.Code, st.published)
			}
		}
	}
}
