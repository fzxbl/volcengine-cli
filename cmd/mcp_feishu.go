package cmd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

const (
	feishuDefaultBaseURL   = "https://open.feishu.cn"
	feishuParamsSummaryMax = 500
)

// confirmOperation 描述待用户确认的一次高危操作。
type confirmOperation struct {
	Product, Action, Region, Requester string
	Params                             map[string]interface{}
}

// feishuClient 是最小飞书客户端，仅依赖标准库，并缓存 tenant_access_token。
type feishuClient struct {
	appID, appSecret string
	baseURL          string
	http             *http.Client

	mu        sync.Mutex
	token     string
	expiresAt time.Time
}

func newFeishuClient(appID, appSecret string) *feishuClient {
	return &feishuClient{
		appID:     appID,
		appSecret: appSecret,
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
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("feishu %s: http %d: %s", path, resp.StatusCode, truncateDebugString(string(body), 200))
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
		Code   int    `json:"code"`
		Msg    string `json:"msg"`
		Token  string `json:"tenant_access_token"`
		Expire int    `json:"expire"`
	}
	err := c.doJSON(ctx, "/open-apis/auth/v3/tenant_access_token/internal", "",
		map[string]string{"app_id": c.appID, "app_secret": c.appSecret}, &res)
	if err != nil {
		return "", err
	}
	if res.Code != 0 || res.Token == "" {
		return "", fmt.Errorf("feishu tenant_access_token: code %d: %s", res.Code, res.Msg)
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

func buildConfirmCard(token string, op confirmOperation) map[string]interface{} {
	button := func(text, typ, choice string) map[string]interface{} {
		return map[string]interface{}{
			"tag":   "button",
			"text":  map[string]interface{}{"tag": "plain_text", "content": text},
			"type":  typ,
			"value": map[string]interface{}{"token": token, "action": choice},
		}
	}
	md := fmt.Sprintf("**产品**: %s\n**操作**: %s\n**地域**: %s\n**发起人**: %s",
		op.Product, op.Action, op.Region, op.Requester)
	return map[string]interface{}{
		"config": map[string]interface{}{"update_multi": true},
		"header": map[string]interface{}{
			"title":    map[string]interface{}{"tag": "plain_text", "content": "高危操作确认"},
			"template": "red",
		},
		"elements": []interface{}{
			map[string]interface{}{"tag": "div", "text": map[string]interface{}{"tag": "lark_md", "content": md}},
			// 参数摘要由模型控制，必须用 plain_text 渲染，避免注入 lark_md/@ 标记误导审批人。
			map[string]interface{}{"tag": "div", "text": map[string]interface{}{"tag": "plain_text", "content": "参数: " + paramsSummary(op.Params)}},
			map[string]interface{}{"tag": "action", "actions": []interface{}{
				button("同意", "primary", "approve"),
				button("拒绝", "danger", "reject"),
			}},
		},
	}
}

// SendConfirmCard 向 openID 发送带同意/拒绝按钮的交互卡片，按钮 value 携带 token 与选择。
func (c *feishuClient) SendConfirmCard(ctx context.Context, openID, token string, op confirmOperation) error {
	tat, err := c.tenantToken(ctx)
	if err != nil {
		return err
	}
	content, err := json.Marshal(buildConfirmCard(token, op))
	if err != nil {
		return err
	}
	var res struct {
		Code int    `json:"code"`
		Msg  string `json:"msg"`
	}
	err = c.doJSON(ctx, "/open-apis/im/v1/messages?receive_id_type=open_id", tat, map[string]string{
		"receive_id": openID,
		"msg_type":   "interactive",
		"content":    string(content),
	}, &res)
	if err != nil {
		return err
	}
	if res.Code != 0 {
		return fmt.Errorf("feishu send message: code %d: %s", res.Code, res.Msg)
	}
	return nil
}

// verifyFeishuCardSignature 校验卡片回调 X-Lark-Signature：hex(sha256(timestamp+nonce+encryptKey+rawBody))。
func verifyFeishuCardSignature(timestamp, nonce, encryptKey, rawBody, signature string) bool {
	sum := sha256.Sum256([]byte(timestamp + nonce + encryptKey + rawBody))
	expected := hex.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(expected), []byte(signature)) == 1
}
