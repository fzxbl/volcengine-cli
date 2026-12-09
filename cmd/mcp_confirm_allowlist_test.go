package cmd

import (
	"context"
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

func TestConfirmAllowlistRejectsOutsider(t *testing.T) {
	st := &fakeConfirmStore{decision: confirmDecision{Approved: true, Operator: "ou_1"}}
	c, a, sends := newTestConfirmer(t, st, 200)
	c.allowlist = requesterAllowlist([]string{"ou_2"})
	ok, err := c.Confirm(context.Background(), testConfirmOp())
	if ok || err == nil || !strings.Contains(err.Error(), "allowlist") {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	if *sends != 0 || len(st.created) != 0 {
		t.Fatalf("outsider must not get a card or pending record: sends=%d created=%d", *sends, len(st.created))
	}
	if len(a.events) != 1 || a.events[0].Decision != "rejected" || a.events[0].EnforcedBy != "allowlist" || a.events[0].Requester != "ou_1" {
		t.Fatalf("bad audit: %+v", a.events)
	}
}

func TestConfirmAllowlistEmptyRejectsEveryone(t *testing.T) {
	c, a, sends := newTestConfirmer(t, &fakeConfirmStore{}, 200)
	c.allowlist = requesterAllowlist([]string{})
	if ok, err := c.Confirm(context.Background(), testConfirmOp()); ok || err == nil {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	if *sends != 0 || a.events[0].EnforcedBy != "allowlist" {
		t.Fatalf("sends=%d events=%+v", *sends, a.events)
	}
}

func TestConfirmAllowlistMemberStillNeedsApproval(t *testing.T) {
	st := &fakeConfirmStore{decision: confirmDecision{Approved: true, Operator: "ou_1"}}
	c, a, sends := newTestConfirmer(t, st, 200)
	c.allowlist = requesterAllowlist([]string{"ou_1"})
	ok, err := c.Confirm(context.Background(), testConfirmOp())
	if !ok || err != nil || *sends == 0 {
		t.Fatalf("ok=%v err=%v sends=%d", ok, err, *sends)
	}
	if e := checkEvent(t, a, "approved"); e.EnforcedBy != "" {
		t.Fatalf("EnforcedBy = %q", e.EnforcedBy)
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
