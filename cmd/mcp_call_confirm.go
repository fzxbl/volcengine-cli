package cmd

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/fzxbl/mcp-toolify/confirmclient"
	"github.com/volcengine/volcengine-cli/internal/safety"
)

var managedReadPolicy = func() *safety.Policy {
	rules, _ := safety.PresetRules(safety.PresetConfirmWrites)
	return &safety.Policy{Enabled: true, Rules: rules}
}()

func mcpSafetyAction(policy *safety.Policy, info safety.CommandInfo, metadata mcpRequestMetadata) safety.Action {
	action := policy.Check(info).Action
	// Local deny and confirm always win. Only legacy write scopes force a
	// prompt for ordinary reads. Managed calls use the CLI's confirm-writes
	// preset as a minimum even if the host policy is disabled.
	if d := metadata.delegation; d != nil && action == safety.ActionAllow &&
		(d.IsWrite() || managedReadPolicy.Check(info).Action != safety.ActionAllow) {
		return safety.ActionConfirm
	}
	return action
}

func (i *volcengineMCPInvoker) enforceMCPSafety(ctx context.Context, policy *safety.Policy, product, action, region string, params map[string]interface{}) error {
	denied := safetyDeniedForModel()
	info := safety.CommandInfo{Product: product, ProductAliases: safetyServiceAliases(product), Action: action}
	metadata := mcpRequestMetadataFromContext(ctx)
	decision := mcpSafetyAction(policy, info, metadata)
	if d := metadata.delegation; d != nil && decision != safety.ActionDeny {
		// Verify already checked fixed scope bindings. Compare the effective
		// target against the signed arguments in both fixed and personal mode.
		var target struct {
			Service, API, Region string
			CountAllPages        bool
		}
		if i.confirmer == nil || d.Tool() != "call_api" || json.Unmarshal(d.Arguments(), &target) != nil ||
			target.Service != product || target.API != action || target.Region != region || target.CountAllPages != metadata.countAllPages {
			return fmt.Errorf("operation does not match signed scope")
		}
	}
	switch decision {
	case safety.ActionDeny:
		// Never skippable: reuse the shared path with confirmation skipping off.
		return enforceGivenSafetyPolicy(policy, product, action, false, false, "", denied)
	case safety.ActionConfirm:
		if i.confirmer == nil {
			return confirmclient.RequestApproval(ctx, defaultMCPConfirmTimeout, fmt.Sprintf("火山引擎 %s / %s · %s\n参数 %s", product, action, region, paramsSummary(params)))
		}
		approved, err := i.confirmer.Confirm(ctx, confirmOperation{
			Product:   product,
			Action:    action,
			Region:    region,
			Requester: metadata.Requester,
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
