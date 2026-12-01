package cmd

import (
	"fmt"
	"strings"
	"time"
)

const (
	defaultMCPRequesterHeader = "X-Volcengine-Requester"
	defaultMCPConfirmTimeout  = 300 * time.Second
)

// strongConfirmEnabled reports whether all three configuration groups are set:
// feishu (app id, app secret, card encrypt key), redis (addr) and static token.
func strongConfirmEnabled(o mcpCommandOptions) bool {
	return o.StaticToken != "" &&
		o.FeishuAppID != "" && o.FeishuAppSecret != "" && o.FeishuCardEncryptKey != "" &&
		o.RedisAddr != ""
}

// validateStrongConfirmOptions returns nil when strong confirmation is entirely
// unconfigured or fully and consistently configured. A partial or conflicting
// configuration yields an error naming the missing or conflicting items.
func validateStrongConfirmOptions(o mcpCommandOptions) error {
	anyConfigured := o.StaticToken != "" || o.FeishuAppID != "" || o.FeishuAppSecret != "" ||
		o.FeishuCardEncryptKey != "" || o.RedisAddr != ""
	if !anyConfigured {
		return nil
	}
	var missing []string
	if o.FeishuAppID == "" {
		missing = append(missing, "feishu-app-id")
	}
	if o.FeishuAppSecret == "" {
		missing = append(missing, "feishu-app-secret")
	}
	if o.FeishuCardEncryptKey == "" {
		missing = append(missing, "feishu-card-encrypt-key")
	}
	if o.RedisAddr == "" {
		missing = append(missing, "redis-addr (redis)")
	}
	if o.StaticToken == "" {
		missing = append(missing, "mcp-token (static token)")
	}
	if len(missing) > 0 {
		return fmt.Errorf("strong confirmation is partially configured; missing: %s", strings.Join(missing, ", "))
	}
	if o.Transport != mcpTransportStreamableHTTP && o.Transport != mcpTransportSSE {
		return fmt.Errorf("strong confirmation requires the %s or %s transport, not %s", mcpTransportStreamableHTTP, mcpTransportSSE, o.Transport)
	}
	if o.OAuth {
		return fmt.Errorf("strong confirmation uses a static token and conflicts with --oauth")
	}
	return nil
}
