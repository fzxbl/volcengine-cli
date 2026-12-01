package cmd

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestStrongConfirmWiringRejectsBadConfig(t *testing.T) {
	partial := mcpCommandOptions{Transport: mcpTransportStreamableHTTP, StaticToken: "tok", FeishuAppID: "id"}
	if _, err := newStrongConfirmRuntime(partial); err == nil {
		t.Fatal("expected error for partial strong-confirm config")
	}
	rt, err := newStrongConfirmRuntime(mcpCommandOptions{Transport: mcpTransportStreamableHTTP})
	if err != nil || rt != nil {
		t.Fatalf("unconfigured: rt=%v err=%v, want nil,nil", rt, err)
	}
}

func TestFeishuCallbackRouteRegisteredUnsecured(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	callback := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusTeapot) })
	options := mcpCommandOptions{
		Transport: mcpTransportStreamableHTTP, StaticToken: "tok", FeishuAppID: "a", FeishuAppSecret: "s",
		FeishuCardEncryptKey: "k", RedisAddr: "127.0.0.1:6379", RequesterHeader: defaultMCPRequesterHeader,
	}
	h := newMCPSecuredMux(mux, "http://127.0.0.1:8080", "", "/mcp", options, nil, nil, "", callback)

	do := func(path, auth string) int {
		req := httptest.NewRequest(http.MethodPost, path, nil)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := do("/feishu/callback", ""); code != http.StatusTeapot {
		t.Fatalf("callback without token = %d, want handler reached (418)", code)
	}
	if code := do("/mcp", ""); code != http.StatusUnauthorized {
		t.Fatalf("mcp without token = %d, want 401", code)
	}
	if code := do("/mcp", "Bearer tok"); code != http.StatusOK {
		t.Fatalf("mcp with token = %d, want 200", code)
	}
}
