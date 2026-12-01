package cmd

import (
	"github.com/spf13/pflag"
	"strings"
	"testing"
	"time"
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

func TestApplyStrongConfirmEnvironment(t *testing.T) {
	t.Setenv("VOLCENGINE_MCP_TOKEN", "envtok")
	t.Setenv("VOLCENGINE_MCP_FEISHU_APP_ID", " envapp ")
	t.Setenv("VOLCENGINE_MCP_REDIS_DB", "3")
	t.Setenv("VOLCENGINE_MCP_CONFIRM_TIMEOUT", "90s")
	t.Setenv("VOLCENGINE_MCP_REDIS_ADDR", "env:6379")

	flags := pflag.NewFlagSet("t", pflag.ContinueOnError)
	var o mcpCommandOptions
	flags.StringVar(&o.RedisAddr, "redis-addr", "", "")
	flags.StringVar(&o.StaticToken, "mcp-token", "", "")
	if err := flags.Parse([]string{"--redis-addr", "flag:6379"}); err != nil {
		t.Fatal(err)
	}
	if err := applyStrongConfirmEnvironment(flags, &o); err != nil {
		t.Fatal(err)
	}
	if o.StaticToken != "envtok" || o.FeishuAppID != "envapp" || o.RedisDB != 3 || o.ConfirmTimeout != 90*time.Second {
		t.Fatalf("env not applied: %+v", o)
	}
	if o.RedisAddr != "flag:6379" {
		t.Fatalf("flag must win over env, got %q", o.RedisAddr)
	}
	t.Setenv("VOLCENGINE_MCP_CONFIRM_TIMEOUT", "bogus")
	if err := applyStrongConfirmEnvironment(pflag.NewFlagSet("t", pflag.ContinueOnError), &mcpCommandOptions{}); err == nil {
		t.Fatal("expected error for invalid timeout")
	}
}
