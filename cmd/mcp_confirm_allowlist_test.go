package cmd

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/spf13/pflag"
)

func TestParseConfirmAllowRequesters(t *testing.T) {
	got := parseConfirmAllowRequesters(" ou_a, ,ou_b,ou_a,")
	if !reflect.DeepEqual(got, []string{"ou_a", "ou_b"}) {
		t.Fatalf("got %v", got)
	}
	if got := parseConfirmAllowRequesters(" , "); got == nil || len(got) != 0 {
		t.Fatalf("separators only must yield a non-nil empty list, got %#v", got)
	}
}

func allowlistFlagSet(o *mcpCommandOptions, args ...string) *pflag.FlagSet {
	flags := pflag.NewFlagSet("t", pflag.ContinueOnError)
	flags.StringVar(&o.confirmAllowRequestersFlag, "confirm-allow-requesters", "", "")
	if err := flags.Parse(args); err != nil {
		panic(err)
	}
	return flags
}

func TestConfirmAllowRequestersPrecedence(t *testing.T) {
	cfgList := []string{"ou_cfg"}
	cfg := &Configure{MCP: &MCPConfig{ConfirmAllowRequesters: &cfgList}}
	resolve := func(args ...string) []string {
		o := mcpCommandOptions{}
		flags := allowlistFlagSet(&o, args...)
		if err := applyStrongConfirmEnvironment(flags, &o); err != nil {
			t.Fatal(err)
		}
		if err := applyStrongConfirmConfig(flags, &o, cfg); err != nil {
			t.Fatal(err)
		}
		return o.ConfirmAllowRequesters
	}

	t.Run("config used when flag and env unset", func(t *testing.T) {
		if got := resolve(); !reflect.DeepEqual(got, []string{"ou_cfg"}) {
			t.Fatalf("got %v", got)
		}
	})
	t.Run("env defined but empty beats config and rejects all", func(t *testing.T) {
		t.Setenv(confirmAllowRequestersEnvironment, "")
		if got := resolve(); got == nil || len(got) != 0 {
			t.Fatalf("got %#v", got)
		}
	})
	t.Run("flag beats env", func(t *testing.T) {
		t.Setenv(confirmAllowRequestersEnvironment, "ou_env")
		if got := resolve("--confirm-allow-requesters", "ou_flag"); !reflect.DeepEqual(got, []string{"ou_flag"}) {
			t.Fatalf("got %v", got)
		}
	})
	t.Run("nothing configured leaves allowlist off", func(t *testing.T) {
		o := mcpCommandOptions{}
		flags := allowlistFlagSet(&o)
		_ = applyStrongConfirmEnvironment(flags, &o)
		_ = applyStrongConfirmConfig(flags, &o, &Configure{MCP: &MCPConfig{}})
		if o.ConfirmAllowRequesters != nil {
			t.Fatalf("got %#v", o.ConfirmAllowRequesters)
		}
	})
}

func TestMCPConfigKeepsExplicitEmptyAllowlist(t *testing.T) {
	var cfg Configure
	if err := json.Unmarshal([]byte(`{"mcp":{"confirmAllowRequesters":[]}}`), &cfg); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(cfg)
	if err != nil || !strings.Contains(string(b), `"confirmAllowRequesters":[]`) {
		t.Fatalf("explicit empty allowlist lost on save: %s err=%v", b, err)
	}
}
