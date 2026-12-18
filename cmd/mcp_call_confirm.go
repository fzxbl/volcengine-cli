package cmd

import (
	"context"
	"fmt"

	"github.com/volcengine/volcengine-cli/internal/safety"
)

// enforceMCPSafety is the call_api safety gate. When a strong confirmer is
// configured, a confirm rule is approved only by the confirmer's decision and
// the model-supplied yes flag is ignored. Without a confirmer the legacy
// yes-based behavior is kept.
func (i *volcengineMCPInvoker) enforceMCPSafety(ctx context.Context, policy *safety.Policy, product, action, region string, params map[string]interface{}, yes bool) error {
	retry := tr("call the same MCP tool again with yes=true")
	denied := safetyDeniedForModel()
	result := policy.Check(safety.CommandInfo{Product: product, ProductAliases: safetyServiceAliases(product), Action: action})
	switch result.Action {
	case safety.ActionDeny:
		// Never skippable: reuse the shared path with confirmation skipping off.
		return enforceGivenSafetyPolicy(policy, product, action, false, false, retry, denied)
	case safety.ActionConfirm:
		if i.confirmer == nil {
			return enforceGivenSafetyPolicy(policy, product, action, yes, false, retry, denied)
		}
		metadata := mcpRequestMetadataFromContext(ctx)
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
