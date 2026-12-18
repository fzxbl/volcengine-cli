package cmd

import (
	"context"
	"fmt"

	"github.com/volcengine/volcengine-cli/internal/safety"
)

var managedReadPolicy = func() *safety.Policy {
	rules, _ := safety.PresetRules(safety.PresetConfirmWrites)
	return &safety.Policy{Enabled: true, Rules: rules}
}()

// enforceMCPSafety is the call_api safety gate. When a strong confirmer is
// configured, a confirm rule is approved only by the confirmer's decision and
// the model-supplied yes flag is ignored. Without a confirmer the legacy
// yes-based behavior is kept.
func (i *volcengineMCPInvoker) enforceMCPSafety(ctx context.Context, policy *safety.Policy, product, action, region string, params map[string]interface{}, yes bool) error {
	retry := tr("call the same MCP tool again with yes=true")
	denied := safetyDeniedForModel()
	info := safety.CommandInfo{Product: product, ProductAliases: safetyServiceAliases(product), Action: action}
	result := policy.Check(info)
	metadata := mcpRequestMetadataFromContext(ctx)
	if d := metadata.delegation; d != nil && result.Action != safety.ActionDeny {
		if i.confirmer == nil || d.Binding("service") != product || d.Binding("api") != action || d.Binding("region") != region {
			return fmt.Errorf("operation does not match signed scope")
		}
		// Even if a local allow rule is broader, a delegated read must never
		// silently execute a mutation. Reuse the official safety preset.
		if d.IsWrite() || managedReadPolicy.Check(info).Action != safety.ActionAllow {
			result.Action = safety.ActionConfirm
		}
	}
	switch result.Action {
	case safety.ActionDeny:
		// Never skippable: reuse the shared path with confirmation skipping off.
		return enforceGivenSafetyPolicy(policy, product, action, false, false, retry, denied)
	case safety.ActionConfirm:
		if i.confirmer == nil {
			return enforceGivenSafetyPolicy(policy, product, action, yes, false, retry, denied)
		}
		approved, err := i.confirmer.Confirm(ctx, confirmOperation{
			Product:   product,
			Action:    action,
			Region:    region,
			Requester: metadata.Requester,
			Recipient: metadata.Recipient,
			Purpose:   metadata.Purpose,
			Params:    params,
		})
		if err != nil {
			return fmt.Errorf("strong confirmation failed for %s %s: %v", product, action, err)
		}
		if !approved {
			return fmt.Errorf("strong confirmation required but not approved for %s %s; operation blocked", product, action)
		}
	}
	return nil
}
