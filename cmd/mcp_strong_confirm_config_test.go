package cmd

import (
	"encoding/json"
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

func configFlagSet(o *mcpCommandOptions, args ...string) *pflag.FlagSet {
	flags := pflag.NewFlagSet("t", pflag.ContinueOnError)
	flags.StringVar(&o.RequesterMetaKey, "requester-meta-key", defaultMCPRequesterMetaKey, "")
	flags.StringVar(&o.RequesterHeader, "requester-header", defaultMCPRequesterHeader, "")
	flags.StringVar(&o.RedisAddr, "redis-addr", "", "")
	flags.IntVar(&o.RedisDB, "redis-db", 0, "")
	flags.StringVar(&o.RedisKeyPrefix, "redis-key-prefix", "", "")
	flags.StringVar(&o.FeishuAppID, "feishu-app-id", "", "")
	flags.DurationVar(&o.ConfirmTimeout, "confirm-timeout", defaultMCPConfirmTimeout, "")
	if err := flags.Parse(args); err != nil {
		panic(err)
	}
	return flags
}

func clearMCPEnv(t *testing.T) {
	for _, name := range []string{
		"VOLCENGINE_MCP_REQUESTER_META_KEY", "VOLCENGINE_MCP_REQUESTER_HEADER", "VOLCENGINE_MCP_REDIS_ADDR",
		"VOLCENGINE_MCP_REDIS_DB", "VOLCENGINE_MCP_REDIS_KEY_PREFIX", "VOLCENGINE_MCP_FEISHU_APP_ID",
		"VOLCENGINE_MCP_CONFIRM_TIMEOUT",
	} {
		t.Setenv(name, "")
	}
}

func TestApplyStrongConfirmConfigUsedOverDefault(t *testing.T) {
	clearMCPEnv(t)
	o := mcpCommandOptions{}
	flags := configFlagSet(&o)
	cfg := &Configure{MCP: &MCPConfig{RequesterMetaKey: "cfg/key", ConfirmTimeout: "45s", RedisDB: 7, RedisAddr: "cfg:6379", FeishuAppID: "cfgapp"}}
	if err := applyStrongConfirmConfig(flags, &o, cfg); err != nil {
		t.Fatal(err)
	}
	if o.RequesterMetaKey != "cfg/key" || o.ConfirmTimeout != 45*time.Second || o.RedisDB != 7 || o.RedisAddr != "cfg:6379" || o.FeishuAppID != "cfgapp" {
		t.Fatalf("config not applied: %+v", o)
	}
}

func TestApplyStrongConfirmConfigNilIsNoop(t *testing.T) {
	clearMCPEnv(t)
	var o mcpCommandOptions
	flags := configFlagSet(&o)
	o.RedisAddr = "x"
	if err := applyStrongConfirmConfig(flags, &o, nil); err != nil {
		t.Fatal(err)
	}
	if err := applyStrongConfirmConfig(flags, &o, &Configure{}); err != nil || o.RedisAddr != "x" {
		t.Fatalf("err=%v o=%+v", err, o)
	}
}

func TestApplyStrongConfirmConfigEnvWins(t *testing.T) {
	clearMCPEnv(t)
	t.Setenv("VOLCENGINE_MCP_REQUESTER_META_KEY", "env/key")
	t.Setenv("VOLCENGINE_MCP_CONFIRM_TIMEOUT", "90s")
	t.Setenv("VOLCENGINE_MCP_REDIS_DB", "3")
	o := mcpCommandOptions{}
	flags := configFlagSet(&o)
	if err := applyStrongConfirmEnvironment(flags, &o); err != nil {
		t.Fatal(err)
	}
	cfg := &Configure{MCP: &MCPConfig{RequesterMetaKey: "cfg/key", ConfirmTimeout: "45s", RedisDB: 7}}
	if err := applyStrongConfirmConfig(flags, &o, cfg); err != nil {
		t.Fatal(err)
	}
	if o.RequesterMetaKey != "env/key" || o.ConfirmTimeout != 90*time.Second || o.RedisDB != 3 {
		t.Fatalf("env must win over config: %+v", o)
	}
}

func TestApplyStrongConfirmConfigFlagWins(t *testing.T) {
	clearMCPEnv(t)
	o := mcpCommandOptions{}
	// Explicit flag equal to the default must still beat config.
	flags := configFlagSet(&o, "--requester-meta-key", defaultMCPRequesterMetaKey, "--confirm-timeout", "10s", "--redis-db", "0")
	cfg := &Configure{MCP: &MCPConfig{RequesterMetaKey: "cfg/key", ConfirmTimeout: "45s", RedisDB: 7}}
	if err := applyStrongConfirmConfig(flags, &o, cfg); err != nil {
		t.Fatal(err)
	}
	if o.RequesterMetaKey != defaultMCPRequesterMetaKey || o.ConfirmTimeout != 10*time.Second || o.RedisDB != 0 {
		t.Fatalf("flag must win over config: %+v", o)
	}
}

func TestApplyStrongConfirmConfigMalformedTimeout(t *testing.T) {
	clearMCPEnv(t)
	o := mcpCommandOptions{}
	err := applyStrongConfirmConfig(configFlagSet(&o), &o, &Configure{MCP: &MCPConfig{ConfirmTimeout: "bogus"}})
	if err == nil {
		t.Fatal("expected error for malformed confirmTimeout")
	}
}

func TestStrongConfirmConfigIgnoresSecrets(t *testing.T) {
	clearMCPEnv(t)
	var cfg Configure
	raw := `{"mcp":{"requesterMetaKey":"k","staticToken":"s","mcp-token":"s","feishuAppSecret":"s","feishuCardEncryptKey":"s","redisPassword":"s"}}`
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		t.Fatal(err)
	}
	o := mcpCommandOptions{}
	if err := applyStrongConfirmConfig(configFlagSet(&o), &o, &cfg); err != nil {
		t.Fatal(err)
	}
	if o.RequesterMetaKey != "k" {
		t.Fatalf("non-secret key should apply: %+v", o)
	}
	if o.StaticToken != "" || o.FeishuAppSecret != "" || o.FeishuCardEncryptKey != "" || o.RedisPassword != "" {
		t.Fatalf("secrets must not come from config: %+v", o)
	}
}
