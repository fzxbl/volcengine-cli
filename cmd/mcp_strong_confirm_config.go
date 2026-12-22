package cmd

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/fzxbl/mcp-toolify/confirmclient"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/redis/go-redis/v9"
	"github.com/spf13/pflag"
	"github.com/volcengine/volcengine-cli/internal/safety"
)

const (
	defaultMCPRequesterHeader = "X-Volcengine-Requester"
	// defaultMCPRequesterMetaKey is the tools/call _meta key carrying the requester.
	defaultMCPRequesterMetaKey = "volcengine.com/requester"
	defaultMCPConfirmTimeout   = 300 * time.Second

	confirmAllowRequestersEnvironment = "VOLCENGINE_MCP_CONFIRM_ALLOW_REQUESTERS"
)

// parseConfirmAllowRequesters splits a comma-separated requester list, trims
// each entry, skips empty ones and removes duplicates. It never returns nil,
// so an empty input still enables an (empty) allowlist.
func parseConfirmAllowRequesters(raw string) []string {
	ids := []string{}
	seen := map[string]struct{}{}
	for _, id := range strings.Split(raw, ",") {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
	}
	return ids
}

// requesterAllowlist turns the configured list into a lookup set. nil means
// the allowlist is off.
func requesterAllowlist(ids []string) map[string]struct{} {
	if ids == nil {
		return nil
	}
	set := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		set[id] = struct{}{}
	}
	return set
}

func managedDiscoveryTool(name string) bool {
	switch name {
	case "search_api", "list_services", "list_apis", "get_api_parameters", "search_docs", "fetch_docs":
		return true
	}
	return false
}

func strongConfirmEnabled(o mcpCommandOptions) bool {
	return o.confirmClient != nil || o.StaticToken != ""
}

// validateStrongConfirmOptions returns nil when strong confirmation is entirely
// unconfigured or fully and consistently configured. A partial or conflicting
// configuration yields an error naming the missing or conflicting items.
func validateStrongConfirmOptions(o mcpCommandOptions) error {
	if o.confirmClient != nil {
		if o.Transport != mcpTransportStreamableHTTP || o.OAuth || len(o.StaticToken) < 32 ||
			len(o.ConfirmAllowRequesters) == 0 || o.ConfirmTimeout <= 0 {
			return fmt.Errorf("managed confirmation requires streamable-http, a static token (>=32 bytes), an allowlist and a positive timeout")
		}
		for _, scope := range o.confirmClient.Scopes {
			// The shared verifier admits only a single wildcard managed scope.
			// This service also requires personal credentials for every cloud API.
			if scope.Effect == "managed" {
				if !o.UserDeviceLogin || scope.Bindings == nil || len(scope.Bindings) != 0 ||
					scope.Tool != "*" || scope.SkillID != "*" || scope.Resource != "*" || len(o.confirmClient.Scopes) != 1 {
					return fmt.Errorf("managed policy requires a single wildcard scope, empty bindings and personal device login")
				}
				continue
			}
			if managedDiscoveryTool(scope.Tool) && scope.Effect == "read" && len(scope.Bindings) == 0 {
				continue
			}
			// Only an explicit empty object opts into signing a separate target
			// on every personal call. Missing/null bindings are a config error.
			if scope.Tool == "call_api" && scope.Bindings != nil && len(scope.Bindings) == 0 &&
				o.UserDeviceLogin && scope.Effect == "write" {
				continue
			}
			service, api := scope.Bindings["service"], scope.Bindings["api"]
			if scope.Tool != "call_api" || len(scope.Bindings) != 3 ||
				!mcpRegionPattern.MatchString(scope.Bindings["region"]) || !rootSupport.IsValidAction(service, api) {
				return fmt.Errorf("invalid managed %q scope: use read-only discovery, fixed service/api/region, or explicit empty bindings for personal call_api writes", scope.Tool)
			}
			info := safety.CommandInfo{Product: service, ProductAliases: safetyServiceAliases(service), Action: api}
			if scope.Effect == "read" && managedReadPolicy.Check(info).Action != safety.ActionAllow && !safety.IsSensitiveRead(info) {
				return fmt.Errorf("managed scope for %s %s requires write access", service, api)
			}
		}
		if !o.UserDeviceLogin {
			if o.Profile != "" {
				return fmt.Errorf("managed static mode does not support --profile")
			}
			_, err := managedStaticCredentials()
			return err
		}
		// The same person may enter from multiple apps. open_id is app-scoped.
		if o.FeishuIdentityType != "user_id" {
			return fmt.Errorf("managed device login requires VOLCENGINE_MCP_FEISHU_IDENTITY_TYPE=user_id")
		}
		if o.RedisAddr == "" {
			return fmt.Errorf("managed device login requires redis-addr (redis)")
		}
		return nil
	}
	if o.StaticToken == "" {
		if o.UserDeviceLogin || o.FeishuAppID != "" || o.RedisAddr != "" || o.ConfirmAllowRequesters != nil {
			return fmt.Errorf("strong confirmation requires mcp-token (static token)")
		}
		return nil
	}
	if o.ConfirmTimeout <= 0 {
		return fmt.Errorf("positive confirm-timeout required")
	}
	if o.UserDeviceLogin && o.RedisAddr == "" {
		return fmt.Errorf("device login requires redis-addr")
	}
	if o.Transport != mcpTransportStreamableHTTP && o.Transport != mcpTransportSSE {
		return fmt.Errorf("strong confirmation requires the %s or %s transport, not %s", mcpTransportStreamableHTTP, mcpTransportSSE, o.Transport)
	}
	if o.OAuth {
		return fmt.Errorf("strong confirmation uses a static token and conflicts with --oauth")
	}
	return nil
}

// applyStrongConfirmEnvironment fills strong-confirm options from VOLCENGINE_MCP_*
// environment variables for flags that were not passed on the command line.
func applyStrongConfirmEnvironment(flags *pflag.FlagSet, options *mcpCommandOptions) error {
	if kind, ok := os.LookupEnv("VOLCENGINE_MCP_FEISHU_IDENTITY_TYPE"); ok {
		switch kind {
		case "open_id", "user_id", "union_id":
			options.FeishuIdentityType = kind
		default:
			return fmt.Errorf("invalid VOLCENGINE_MCP_FEISHU_IDENTITY_TYPE")
		}
	}
	for _, setting := range []struct {
		flag, environment string
		target            *string
	}{
		{"mcp-token", "VOLCENGINE_MCP_TOKEN", &options.StaticToken},
		{"feishu-app-id", "VOLCENGINE_MCP_FEISHU_APP_ID", &options.FeishuAppID},
		{"requester-header", "VOLCENGINE_MCP_REQUESTER_HEADER", &options.RequesterHeader},
		{"requester-meta-key", "VOLCENGINE_MCP_REQUESTER_META_KEY", &options.RequesterMetaKey},
		{"redis-addr", "VOLCENGINE_MCP_REDIS_ADDR", &options.RedisAddr},
		{"redis-password", "VOLCENGINE_MCP_REDIS_PASSWORD", &options.RedisPassword},
		{"redis-key-prefix", "VOLCENGINE_MCP_REDIS_KEY_PREFIX", &options.RedisKeyPrefix},
		{"redis-username", "VOLCENGINE_MCP_REDIS_USERNAME", &options.RedisUsername},
	} {
		if !flags.Changed(setting.flag) {
			if value := os.Getenv(setting.environment); value != "" {
				*setting.target = value
			}
		}
		*setting.target = strings.TrimSpace(*setting.target)
	}
	if flags.Changed("confirm-allow-requesters") {
		options.ConfirmAllowRequesters = parseConfirmAllowRequesters(options.confirmAllowRequestersFlag)
	} else if value, ok := os.LookupEnv(confirmAllowRequestersEnvironment); ok {
		// Unlike the other settings, a defined but empty variable is meaningful:
		// it enables an empty allowlist that rejects everyone.
		options.ConfirmAllowRequesters = parseConfirmAllowRequesters(value)
	}
	if !flags.Changed("redis-db") {
		db, err := environmentIntOrDefault("VOLCENGINE_MCP_REDIS_DB", options.RedisDB)
		if err != nil {
			return err
		}
		options.RedisDB = db
	}
	if !flags.Changed("confirm-timeout") {
		if value := strings.TrimSpace(os.Getenv("VOLCENGINE_MCP_CONFIRM_TIMEOUT")); value != "" {
			timeout, err := time.ParseDuration(value)
			if err != nil {
				return fmt.Errorf("invalid VOLCENGINE_MCP_CONFIRM_TIMEOUT %q: %w", value, err)
			}
			options.ConfirmTimeout = timeout
		}
	}
	return nil
}

// applyStrongConfirmConfig fills non-secret strong-confirm options from the
// config.json mcp section. It only applies when the flag was not passed and the
// matching environment variable is unset, so config ranks below flag and env
// but above the built-in default. Secrets are never read from config.
func applyStrongConfirmConfig(flags *pflag.FlagSet, options *mcpCommandOptions, cfg *Configure) error {
	if cfg == nil || cfg.MCP == nil {
		return nil
	}
	m := cfg.MCP
	unset := func(flag, environment string) bool {
		return !flags.Changed(flag) && os.Getenv(environment) == ""
	}
	for _, setting := range []struct {
		flag, environment, value string
		target                   *string
	}{
		{"requester-meta-key", "VOLCENGINE_MCP_REQUESTER_META_KEY", m.RequesterMetaKey, &options.RequesterMetaKey},
		{"requester-header", "VOLCENGINE_MCP_REQUESTER_HEADER", m.RequesterHeader, &options.RequesterHeader},
		{"redis-addr", "VOLCENGINE_MCP_REDIS_ADDR", m.RedisAddr, &options.RedisAddr},
		{"redis-key-prefix", "VOLCENGINE_MCP_REDIS_KEY_PREFIX", m.RedisKeyPrefix, &options.RedisKeyPrefix},
		{"redis-username", "VOLCENGINE_MCP_REDIS_USERNAME", m.RedisUsername, &options.RedisUsername},
		{"feishu-app-id", "VOLCENGINE_MCP_FEISHU_APP_ID", m.FeishuAppID, &options.FeishuAppID},
	} {
		if value := strings.TrimSpace(setting.value); value != "" && unset(setting.flag, setting.environment) {
			*setting.target = value
		}
	}
	if m.ConfirmAllowRequesters != nil && !flags.Changed("confirm-allow-requesters") {
		if _, ok := os.LookupEnv(confirmAllowRequestersEnvironment); !ok {
			options.ConfirmAllowRequesters = parseConfirmAllowRequesters(strings.Join(*m.ConfirmAllowRequesters, ","))
		}
	}
	if m.RedisDB != 0 && unset("redis-db", "VOLCENGINE_MCP_REDIS_DB") {
		options.RedisDB = m.RedisDB
	}
	if value := strings.TrimSpace(m.ConfirmTimeout); value != "" && unset("confirm-timeout", "VOLCENGINE_MCP_CONFIRM_TIMEOUT") {
		timeout, err := time.ParseDuration(value)
		if err != nil {
			return fmt.Errorf("invalid mcp.confirmTimeout %q in config: %w", value, err)
		}
		options.ConfirmTimeout = timeout
	}
	return nil
}

// strongConfirmRuntime holds the components built when strong confirmation is
// enabled.
type strongConfirmRuntime struct {
	authorizations *confirmclient.Authorizations
	confirmer      mcpConfirmer
	redis          *redis.Client
}

func (r *strongConfirmRuntime) close() {
	if r.redis != nil {
		_ = r.redis.Close()
	}
}

func newStrongConfirmRuntime(o mcpCommandOptions) (*strongConfirmRuntime, error) {
	if err := validateStrongConfirmOptions(o); err != nil {
		return nil, err
	}
	if !strongConfirmEnabled(o) {
		return nil, nil
	}
	auditor := newJSONConfirmAuditor(os.Stderr)
	replica, _ := os.Hostname()
	allowlist := requesterAllowlist(o.ConfirmAllowRequesters)
	if allowlist != nil && len(allowlist) == 0 {
		fmt.Fprintln(os.Stderr, "WARNING: strong confirmation requester allowlist is empty; every call that needs confirmation will be rejected")
	}
	confirmer := &elicitationConfirmer{auditor: auditor, timeout: o.ConfirmTimeout, replica: replica, allowlist: allowlist, managed: o.confirmClient != nil}
	rt := &strongConfirmRuntime{confirmer: confirmer}
	if o.UserDeviceLogin || (!confirmer.managed && o.RedisAddr != "") {
		rt.redis = redis.NewClient(&redis.Options{Addr: o.RedisAddr, Username: o.RedisUsername, Password: o.RedisPassword, DB: o.RedisDB, ContextTimeoutEnabled: true})
	}
	if !confirmer.managed {
		// Switching requester identity sources or login mode requires new consent.
		confirmer.authorizationScope = fmt.Sprintf("%x:%t:%q:%q:%q:", sha256.Sum256([]byte(o.StaticToken)),
			o.UserDeviceLogin, o.Profile, o.RequesterMetaKey, o.FeishuIdentityType)
		confirmer.authorizations = newMCPAuthorizations(o, confirmer, rt.redis)
		rt.authorizations = confirmer.authorizations
	}
	return rt, nil
}

func newMCPAuthorizations(o mcpCommandOptions, c *elicitationConfirmer, db *redis.Client) *confirmclient.Authorizations {
	a := &confirmclient.Authorizations{
		Service: "火山引擎", Timeout: c.timeout,
		Notice:    "call_api 涵盖所有可调用的火山引擎 API，包括不同地域、资源和写操作。设备登录仍需本人完成。",
		KnownTool: func(name string) bool { return name == "call_api" },
		Identify: func(ctx context.Context, meta mcp.Meta) (string, string) {
			ctx, err := withMCPCaller(ctx, meta, o.RequesterMetaKey, o.FeishuIdentityType)
			caller := mcpRequestMetadataFromContext(ctx)
			if err != nil || caller.delegation != nil || caller.Credentials != nil || !validTrustedID(caller.Requester) || !c.requesterAllowed(caller.Requester) {
				return "", ""
			}
			return c.authorizationScope + caller.Recipient, caller.Requester
		},
	}
	if db != nil {
		prefix := o.RedisKeyPrefix + "volcengine:authorization:" + o.FeishuAppID + ":"
		a.Load = func(ctx context.Context, key string) ([]byte, error) {
			return db.Get(ctx, prefix+key).Bytes()
		}
		a.Save = func(ctx context.Context, key string, data []byte, ttl time.Duration) error {
			if ttl == 0 {
				return db.Del(ctx, prefix+key).Err()
			}
			return db.Set(ctx, prefix+key, data, ttl).Err()
		}
	}
	return a
}
