package cmd

import (
	"strings"
	"testing"
)

func fullStrongConfirmOptions() mcpCommandOptions {
	return mcpCommandOptions{
		Transport:            mcpTransportStreamableHTTP,
		StaticToken:          "tok",
		FeishuAppID:          "app",
		FeishuAppSecret:      "secret",
		FeishuCardEncryptKey: "key",
		RedisAddr:            "127.0.0.1:6379",
	}
}

func TestStrongConfirmEnabled(t *testing.T) {
	if strongConfirmEnabled(mcpCommandOptions{}) {
		t.Fatal("empty options must not enable strong confirm")
	}
	if !strongConfirmEnabled(fullStrongConfirmOptions()) {
		t.Fatal("full options must enable strong confirm")
	}
	partial := fullStrongConfirmOptions()
	partial.RedisAddr = ""
	if strongConfirmEnabled(partial) {
		t.Fatal("missing redis must not enable strong confirm")
	}
}

func TestValidateStrongConfirmOptions(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(*mcpCommandOptions)
		wantErr string
	}{
		{"all configured", func(o *mcpCommandOptions) {}, ""},
		{"sse allowed", func(o *mcpCommandOptions) { o.Transport = mcpTransportSSE }, ""},
		{"nothing configured", func(o *mcpCommandOptions) { *o = mcpCommandOptions{Transport: mcpTransportStdio} }, ""},
		{"feishu without redis", func(o *mcpCommandOptions) { o.RedisAddr = "" }, "redis"},
		{"missing feishu secret", func(o *mcpCommandOptions) { o.FeishuAppSecret = "" }, "feishu-app-secret"},
		{"missing card key", func(o *mcpCommandOptions) { o.FeishuCardEncryptKey = "" }, "encrypt"},
		{"stdio", func(o *mcpCommandOptions) { o.Transport = mcpTransportStdio }, "stdio"},
		{"oauth conflict", func(o *mcpCommandOptions) { o.OAuth = true }, "oauth"},
		{"missing token", func(o *mcpCommandOptions) { o.StaticToken = "" }, "token"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := fullStrongConfirmOptions()
			tt.mutate(&o)
			err := validateStrongConfirmOptions(o)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(strings.ToLower(err.Error()), tt.wantErr) {
				t.Fatalf("error = %v, want containing %q", err, tt.wantErr)
			}
		})
	}
}
