package cmd

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	feishuDefaultBaseURL   = "https://open.feishu.cn"
	feishuParamsSummaryMax = 500
)

// confirmOperation 描述待用户确认的一次高危操作。
type confirmOperation struct {
	Product, Action, Region, Requester string
	Recipient                          string
	// Purpose 是 _meta.purpose 里模型自述的调用目的（未经校验），只供审批人参考与审计。
	Purpose string
	Params  map[string]interface{}
}

func (c *feishuClient) recipientType() string {
	if c.identityType == "" {
		return "open_id"
	}
	return c.identityType
}

type feishuClient struct {
	identityType     string
	appID, appSecret string
	ns               string // optional callback namespace tag written to card button values
	baseURL          string
	http             *http.Client

	mu        sync.Mutex
	token     string
	expiresAt time.Time
}

func newFeishuClient(appID, appSecret, ns string) *feishuClient {
	return &feishuClient{
		appID:     appID,
		appSecret: appSecret,
		ns:        ns,
		baseURL:   feishuDefaultBaseURL,
		http:      &http.Client{Timeout: 15 * time.Second},
	}
}

func (c *feishuClient) doJSON(ctx context.Context, path, bearer string, payload interface{}, out interface{}) error {
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		log.Printf("feishu_transport_failed path=%q error_type=%T", path, err)
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	// Do not log response bodies: they may contain credentials or card contents.
	var status struct {
		Code int `json:"code"`
	}
	if err := json.Unmarshal(body, &status); err != nil || resp.StatusCode/100 != 2 || status.Code != 0 {
		log.Printf("feishu_request_failed path=%q http=%d code=%d log_id=%.128q", path, resp.StatusCode, status.Code, resp.Header.Get("X-Tt-Logid"))
		if resp.StatusCode/100 != 2 {
			return fmt.Errorf("feishu %s: http %d code %d", path, resp.StatusCode, status.Code)
		}
		if err != nil {
			return err
		}
		return fmt.Errorf("feishu %s: code %d", path, status.Code)
	}
	return json.Unmarshal(body, out)
}

func (c *feishuClient) tenantToken(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && time.Now().Before(c.expiresAt) {
		return c.token, nil
	}
	var res struct {
		Token  string `json:"tenant_access_token"`
		Expire int    `json:"expire"`
	}
	err := c.doJSON(ctx, "/open-apis/auth/v3/tenant_access_token/internal", "",
		map[string]string{"app_id": c.appID, "app_secret": c.appSecret}, &res)
	if err != nil {
		return "", err
	}
	if res.Token == "" {
		return "", fmt.Errorf("feishu tenant_access_token: missing token")
	}
	// 提前 60 秒过期，避免边界时刻使用失效 token。
	ttl := time.Duration(res.Expire)*time.Second - 60*time.Second
	if ttl < 0 {
		ttl = 0
	}
	c.token = res.Token
	c.expiresAt = time.Now().Add(ttl)
	return c.token, nil
}

// paramsSummary 返回脱敏并截断后的参数摘要。
func paramsSummary(params map[string]interface{}) string {
	if len(params) == 0 {
		return "(无)"
	}
	b, err := json.Marshal(sanitizeDebugValue(params))
	if err != nil {
		return "(无法展示)"
	}
	return truncateDebugString(redactSensitiveText(string(b)), feishuParamsSummaryMax)
}

// confirmCardTitle 是待确认卡与结果卡共用的标题。
const confirmCardTitle = "操作确认"

// cardHeader 构造卡片标题栏，template 决定配色（red 待确认 / green 已同意 / red 已拒绝 / grey 已超时）。
func cardHeader(template string) map[string]interface{} {
	return map[string]interface{}{
		"title":    map[string]interface{}{"tag": "plain_text", "content": confirmCardTitle},
		"template": template,
	}
}

// confirmPurposeMax 是卡片上调用目的的展示上限（字节）。
const confirmPurposeMax = 300

// clipPurpose 去空白并截断调用目的，发卡与待批记录共用，保证结果卡与原卡一致。
func clipPurpose(purpose string) string {
	s := strings.TrimSpace(purpose)
	if len(s) <= confirmPurposeMax {
		return s
	}
	cut := confirmPurposeMax
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}

// confirmBodyElements 渲染操作详情（产品/操作/地域/发起人 + 可选调用目的 + 参数），待确认卡与结果卡共用，
// 保证点击后卡片正文内容不变。参数摘要与调用目的都用 plain_text，避免模型可控的内容注入 lark_md/@ 标记误导审批人。
// purpose 为空时省略该行。
func confirmBodyElements(product, action, region, requester, purpose, params string) []interface{} {
	md := fmt.Sprintf("**产品**: %s\n**操作**: %s\n**地域**: %s\n**发起人**: %s",
		product, action, region, requester)
	els := []interface{}{
		map[string]interface{}{"tag": "div", "text": map[string]interface{}{"tag": "lark_md", "content": md}},
	}
	if purpose != "" {
		els = append(els, map[string]interface{}{"tag": "div", "text": map[string]interface{}{"tag": "plain_text", "content": "调用目的（模型自述）: " + purpose}})
	}
	return append(els, map[string]interface{}{"tag": "div", "text": map[string]interface{}{"tag": "plain_text", "content": "参数: " + params}})
}

func decisionButtons(token, ns, approve, reject string) map[string]interface{} {
	button := func(text, typ, choice string) map[string]interface{} {
		value := map[string]interface{}{"token": token, "action": choice}
		if ns != "" {
			value["ns"] = ns
		}
		return map[string]interface{}{
			"tag":   "button",
			"text":  map[string]interface{}{"tag": "plain_text", "content": text},
			"type":  typ,
			"value": value,
		}
	}
	return map[string]interface{}{"tag": "action", "actions": []interface{}{
		button(approve, "primary", "approve"), button(reject, "danger", "reject"),
	}}
}

func deviceLoginCard(template string, elements ...interface{}) map[string]interface{} {
	return map[string]interface{}{
		"config":   map[string]interface{}{"update_multi": true, "enable_forward": false},
		"header":   map[string]interface{}{"template": template, "title": map[string]string{"tag": "plain_text", "content": "火山引擎 MCP 设备授权"}},
		"elements": elements,
	}
}

func buildDeviceLoginCard(token, ns, link string, deadline time.Time) map[string]interface{} {
	text := fmt.Sprintf("仅在你本人发起调用时授权，请勿转发链接。授权后，MCP 可在你的不同会话中以所选云账号的权限调用 API，并按需刷新临时凭证。授权最长有效 12 小时，从首次授权成功时起算。\n\n请在 %s 前打开链接，核对账号并完成授权，再返回此卡点击「已授权」。验证成功后将继续原调用。", deadline.In(time.FixedZone("CST", 8*3600)).Format("15:04:05（北京时间）"))
	return deviceLoginCard("blue",
		map[string]interface{}{"tag": "div", "text": map[string]string{"tag": "plain_text", "content": text}},
		map[string]interface{}{"tag": "action", "actions": []interface{}{
			map[string]interface{}{"tag": "button", "text": map[string]string{"tag": "plain_text", "content": "前往火山引擎授权"}, "url": link},
		}},
		decisionButtons(token, ns, "已授权", "拒绝授权"))
}

func buildConfirmCard(token string, op confirmOperation, ns string) map[string]interface{} {
	els := append(confirmBodyElements(op.Product, op.Action, op.Region, op.Requester, clipPurpose(op.Purpose), paramsSummary(op.Params)), decisionButtons(token, ns, "同意", "拒绝"))
	return map[string]interface{}{
		"config":   map[string]interface{}{"update_multi": true},
		"header":   cardHeader("red"),
		"elements": els,
	}
}

// resultMeta 把结果 kind 映射到卡片标题配色、状态文字、按钮样式与 toast 文案。
var resultMeta = map[string]struct{ template, label, btnType, toast string }{
	"login_received": {"blue", "已收到反馈，系统将向火山引擎验证授权。", "default", "已收到授权反馈"},
	"login_rejected": {"red", "已拒绝授权，未执行调用。", "danger", "已拒绝授权"},
	"approved":       {"green", "✅ 已同意", "primary", "已同意"},
	"rejected":       {"red", "❌ 已拒绝", "danger", "已拒绝"},
	"expired":        {"grey", "⏱ 已超时，未执行", "default", "已超时，未执行"},
}

// buildDecidedCard 构造审批后原地替换的卡片：保留原卡正文（产品/操作/地域/发起人/参数，来自 Redis 待批记录），
// 底部「同意/拒绝」按钮换成不可点的纯状态按钮（已同意/已拒绝/已超时，未执行），且不带 value，
// 即便某些客户端忽略 disabled 被点到，也无 token、不触发任何决策。
// rec 为空（如超时未命中，取不到待批记录）时只渲染标题 + 状态。kind 未知按 expired 处理（fail-safe）。
func buildDecidedCard(kind string, rec pendingRecord) map[string]interface{} {
	m, ok := resultMeta[kind]
	if !ok {
		m = resultMeta["expired"]
	}
	if rec.DeviceLogin {
		return deviceLoginCard(m.template, map[string]interface{}{"tag": "div", "text": map[string]string{"tag": "plain_text", "content": m.label}})
	}
	var els []interface{}
	if rec.Product != "" || rec.Action != "" || rec.Region != "" || rec.Requester != "" || rec.Params != "" || rec.Purpose != "" {
		els = append(els, confirmBodyElements(rec.Product, rec.Action, rec.Region, rec.Requester, rec.Purpose, rec.Params)...)
	}
	statusBtn := map[string]interface{}{
		"tag":      "button",
		"text":     map[string]interface{}{"tag": "plain_text", "content": m.label},
		"type":     m.btnType,
		"disabled": true,
		"width":    "fill", // 占满卡片宽度
	}
	els = append(els, map[string]interface{}{
		"tag": "action", "layout": "fill", "actions": []interface{}{statusBtn},
	})
	return map[string]interface{}{
		"config":   map[string]interface{}{"update_multi": true},
		"header":   cardHeader(m.template),
		"elements": els,
	}
}

// cardCallbackResponse 把结果卡包成飞书「卡片回传交互」的响应体
// {"toast":{...},"card":{"type":"raw","data":<卡片>}}，飞书据此把被点击的卡片原地替换，并作为 ack（否则会反复重投）。
// toast 文案随 kind 变化（超时弹「已超时，未执行」而非恒为「已处理」，避免误导点击人）。
func cardCallbackResponse(kind string, card map[string]interface{}) ([]byte, error) {
	m, ok := resultMeta[kind]
	if !ok {
		m = resultMeta["expired"]
	}
	return json.Marshal(map[string]interface{}{
		"toast": map[string]interface{}{"type": "info", "content": m.toast},
		"card":  map[string]interface{}{"type": "raw", "data": card},
	})
}

// feishuDecrypt 解飞书加密回调的 {"encrypt":...}：base64 解码后用 key=sha256(encryptKey) 的
// AES-256-CBC 解密，前 16 字节为 IV，其余密文须为块整数倍，末尾 PKCS7 填充。返回明文 JSON。
// 做完整 PKCS7 校验（末 n 字节须都等于 n），任何不合法一律报错、拒绝继续。
func feishuDecrypt(encrypt, key string) (string, error) {
	buf, err := base64.StdEncoding.DecodeString(encrypt)
	if err != nil {
		return "", fmt.Errorf("base64 解码: %w", err)
	}
	if len(buf) <= aes.BlockSize || (len(buf)-aes.BlockSize)%aes.BlockSize != 0 {
		return "", fmt.Errorf("密文长度非法: %d", len(buf))
	}
	sum := sha256.Sum256([]byte(key))
	block, err := aes.NewCipher(sum[:])
	if err != nil {
		return "", err
	}
	iv, data := buf[:aes.BlockSize], buf[aes.BlockSize:]
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(data, data)
	// 去 PKCS7 填充，完整校验末 n 字节都等于 n（防越界/伪造）。
	n := int(data[len(data)-1])
	if n <= 0 || n > aes.BlockSize || n > len(data) {
		return "", fmt.Errorf("PKCS7 填充非法")
	}
	for _, b := range data[len(data)-n:] {
		if int(b) != n {
			return "", fmt.Errorf("PKCS7 填充非法")
		}
	}
	return string(data[:len(data)-n]), nil
}

// SendConfirmCard 向 recipient 发送带同意/拒绝按钮的交互卡片，按钮 value 携带 token 与选择。
func (c *feishuClient) SendConfirmCard(ctx context.Context, recipient, token string, op confirmOperation) error {
	return c.sendMessage(ctx, recipient, "interactive", buildConfirmCard(token, op, c.ns))
}

func (c *feishuClient) sendMessage(ctx context.Context, recipient, kind string, body interface{}) error {
	tat, err := c.tenantToken(ctx)
	if err != nil {
		return err
	}
	content, err := json.Marshal(body)
	if err != nil {
		return err
	}
	var res struct{}
	err = c.doJSON(ctx, "/open-apis/im/v1/messages?receive_id_type="+c.recipientType(), tat, map[string]string{
		"receive_id": recipient,
		"msg_type":   kind,
		"content":    string(content),
	}, &res)
	if err != nil {
		return err
	}
	return nil
}

// verifyFeishuCardSignature 校验卡片回调 X-Lark-Signature：hex(sha256(timestamp+nonce+encryptKey+rawBody))。
func verifyFeishuCardSignature(timestamp, nonce, encryptKey, rawBody, signature string) bool {
	sum := sha256.Sum256([]byte(timestamp + nonce + encryptKey + rawBody))
	expected := hex.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(expected), []byte(signature)) == 1
}
