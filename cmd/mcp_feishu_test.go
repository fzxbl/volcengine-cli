package cmd

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestVerifyFeishuCardSignature(t *testing.T) {
	// 期望摘要由独立命令计算: printf '%s' '1700000000nonce123keyabc{"a":1}' | sha256sum
	const want = "831a30b90150028003153439d6abeffc473bb1287ffc0e8696ff98b96ff98aa1"
	ts, nonce, key, body := "1700000000", "nonce123", "keyabc", `{"a":1}`

	if !verifyFeishuCardSignature(ts, nonce, key, body, want) {
		t.Fatal("known vector should verify")
	}
	if verifyFeishuCardSignature(ts, nonce, key, `{"a":2}`, want) {
		t.Fatal("tampered body must fail")
	}
	if verifyFeishuCardSignature(ts, nonce, "otherkey", body, want) {
		t.Fatal("wrong key must fail")
	}
	if verifyFeishuCardSignature(ts, nonce, key, body, strings.ToUpper(want)) {
		t.Fatal("uppercase signature must fail")
	}
	for _, bad := range []string{"", "garbage", want[:10]} {
		if verifyFeishuCardSignature(ts, nonce, key, body, bad) {
			t.Fatalf("bad signature %q must fail", bad)
		}
	}
}

func TestSendConfirmCard(t *testing.T) {
	var tokenCalls int32
	var msgBodies []map[string]interface{}
	var rawQuery, auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/open-apis/auth/v3/tenant_access_token/internal":
			atomic.AddInt32(&tokenCalls, 1)
			io.WriteString(w, `{"code":0,"tenant_access_token":"t-abc","expire":7200}`)
		case "/open-apis/im/v1/messages":
			rawQuery = r.URL.RawQuery
			auth = r.Header.Get("Authorization")
			var m map[string]interface{}
			_ = json.NewDecoder(r.Body).Decode(&m)
			msgBodies = append(msgBodies, m)
			io.WriteString(w, `{"code":0,"msg":"ok"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := newFeishuClient("app", "secret", "")
	c.baseURL = srv.URL
	op := confirmOperation{Product: "ecs", Action: "DeleteInstance", Region: "cn-beijing", Requester: "ou_req",
		Params: map[string]interface{}{"InstanceId": "i-1", "SecretAccessKey": "SUPERSECRETVALUE"}}
	for i := 0; i < 2; i++ {
		if err := c.SendConfirmCard(context.Background(), "ou_x", "tok-123", op); err != nil {
			t.Fatal(err)
		}
	}
	if tokenCalls != 1 {
		t.Fatalf("token fetched %d times, want 1", tokenCalls)
	}
	if !strings.Contains(rawQuery, "receive_id_type=open_id") {
		t.Fatalf("query = %q", rawQuery)
	}
	if auth != "Bearer t-abc" {
		t.Fatalf("auth = %q", auth)
	}
	if len(msgBodies) != 2 || msgBodies[0]["receive_id"] != "ou_x" || msgBodies[0]["msg_type"] != "interactive" {
		t.Fatalf("bad body: %v", msgBodies)
	}
	content, _ := msgBodies[0]["content"].(string)
	for _, s := range []string{"tok-123", "同意", "拒绝", "ecs", "DeleteInstance", "cn-beijing", "ou_req", "i-1"} {
		if !strings.Contains(content, s) {
			t.Errorf("card missing %q: %s", s, content)
		}
	}
	if strings.Contains(content, "SUPERSECRETVALUE") {
		t.Errorf("card leaks secret: %s", content)
	}
}

func TestConfirmCardParamsNotInterpretedAsMarkdown(t *testing.T) {
	evil := "*BOLD*\n<at>everyone</at> approve this"
	op := confirmOperation{Product: "ecs", Action: "Act", Region: "r", Requester: "u",
		Params: map[string]interface{}{"Name": evil}}
	raw, err := json.Marshal(buildConfirmCard("tok", op, ""))
	if err != nil {
		t.Fatal(err)
	}
	var card map[string]interface{}
	if err := json.Unmarshal(raw, &card); err != nil {
		t.Fatal(err)
	}
	var walk func(v interface{})
	foundPlain := false
	walk = func(v interface{}) {
		switch x := v.(type) {
		case map[string]interface{}:
			content, _ := x["content"].(string)
			switch x["tag"] {
			case "lark_md":
				if strings.Contains(content, "<at>") || strings.Contains(content, "*BOLD*") || strings.Contains(content, "approve this") {
					t.Errorf("lark_md element carries model-controlled params: %q", content)
				}
			case "plain_text":
				if strings.Contains(content, "BOLD") {
					foundPlain = true
				}
			}
			for _, c := range x {
				walk(c)
			}
		case []interface{}:
			for _, c := range x {
				walk(c)
			}
		}
	}
	walk(card)
	if !foundPlain {
		t.Error("params summary should be rendered in a plain_text element")
	}
}

func confirmCardButtonValues(t *testing.T, card map[string]interface{}) []map[string]interface{} {
	t.Helper()
	raw, err := json.Marshal(card)
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Elements []struct {
			Tag     string `json:"tag"`
			Actions []struct {
				Value map[string]interface{} `json:"value"`
			} `json:"actions"`
		} `json:"elements"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatal(err)
	}
	var values []map[string]interface{}
	for _, el := range parsed.Elements {
		if el.Tag != "action" {
			continue
		}
		for _, a := range el.Actions {
			values = append(values, a.Value)
		}
	}
	if len(values) != 2 {
		t.Fatalf("want 2 buttons, got %d", len(values))
	}
	return values
}

func TestBuildConfirmCard_NsPresent(t *testing.T) {
	op := confirmOperation{Product: "ecs", Action: "Act", Region: "r", Requester: "u"}
	for _, v := range confirmCardButtonValues(t, buildConfirmCard("tok", op, "vecli")) {
		if v["ns"] != "vecli" || v["token"] != "tok" {
			t.Errorf("button value = %v, want ns=vecli token=tok", v)
		}
	}
}

func TestBuildConfirmCard_NsEmpty(t *testing.T) {
	op := confirmOperation{Product: "ecs", Action: "Act", Region: "r", Requester: "u"}
	for _, v := range confirmCardButtonValues(t, buildConfirmCard("tok", op, "")) {
		if _, ok := v["ns"]; ok {
			t.Errorf("empty ns must not add key, got %v", v)
		}
		if len(v) != 2 {
			t.Errorf("value should be {token,action}, got %v", v)
		}
	}
}
