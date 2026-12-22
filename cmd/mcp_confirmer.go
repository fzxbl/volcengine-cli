package cmd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"time"

	"github.com/fzxbl/mcp-toolify/confirmclient"
)

// mcpConfirmer asks a human to approve a high-risk operation.
// Implementations must fail closed: return true only on an explicit approval.
type mcpConfirmer interface {
	Confirm(ctx context.Context, op confirmOperation) (bool, error)
}

// confirmOperation 描述待用户确认的一次高危操作。
type confirmOperation struct {
	Product, Action, Region, Requester string

	// Purpose 是 _meta.purpose 里模型自述的调用目的（未经校验），只供审批人参考与审计。
	Purpose string
	Params  map[string]interface{}
}

// paramsSummary 返回脱敏并截断后的参数摘要。
func paramsSummary(params map[string]interface{}) string {
	if len(params) == 0 {
		return "(无)"
	}
	b, err := json.Marshal(sanitizeDebugValue(params))
	if err != nil {
		return "(无法展示)"
	}
	return truncateDebugString(redactSensitiveText(string(b)), 500)
}

type elicitationConfirmer struct {
	authorizations     *confirmclient.Authorizations
	authorizationScope string
	managed            bool
	auditor            confirmAuditor
	timeout            time.Duration
	replica            string
	// allowlist restricts who may request a confirmation. nil disables it;
	// a non-nil set (possibly empty) rejects requesters outside it before elicitation.
	allowlist map[string]struct{}
}

func (c *elicitationConfirmer) requesterAllowed(id string) bool {
	if c.allowlist == nil {
		return true
	}
	_, ok := c.allowlist[id]
	return ok
}

// paramsDigest is a short stable digest of the redacted parameter summary.
func paramsDigest(params map[string]interface{}) string {
	sum := sha256.Sum256([]byte(paramsSummary(params)))
	return hex.EncodeToString(sum[:8])
}

// Reject before requesting a personal login, and again at approval time.
func sensitiveManagedArguments(params map[string]any, signed []byte) bool {
	raw := string(signed)
	return len(params) != 0 && !reflect.DeepEqual(params, sanitizeDebugValue(params)) || redactSensitiveText(raw) != raw
}

func (c *elicitationConfirmer) Confirm(ctx context.Context, op confirmOperation) (bool, error) {
	ev := confirmAuditEvent{
		Requester:    op.Requester,
		Product:      op.Product,
		Action:       op.Action,
		Region:       op.Region,
		Purpose:      op.Purpose,
		Replica:      c.replica,
		ParamsDigest: paramsDigest(op.Params),
		RequestedAt:  time.Now(),
	}
	reject := func(decision string, err error) (bool, error) {
		ev.Decision = decision
		if err != nil {
			ev.APIError = err.Error()
		}
		ev.DecidedAt = time.Now()
		c.auditor.Log(ev)
		return false, err
	}

	if op.Requester == "" {
		return reject("rejected", errors.New("strong confirmation requires a trusted requester identity"))
	}
	if !c.requesterAllowed(op.Requester) {
		ev.EnforcedBy = "allowlist"
		return reject("rejected", fmt.Errorf("requester %s is not in the strong confirmation allowlist", op.Requester))
	}
	var err error
	if c.managed {
		d := mcpRequestMetadataFromContext(ctx).delegation
		if d == nil || d.IdentityID() != op.Requester {
			return reject("rejected", errors.New("missing signed confirmation context"))
		}
		ev.EnforcedBy = "delegation"
		// The generic template displays signed arguments in full.
		if sensitiveManagedArguments(op.Params, d.Arguments()) {
			return reject("rejected", errors.New("sensitive arguments cannot be displayed for confirmation"))
		}
		ev.Token = d.OperationID()
		err = d.Confirm(ctx, c.timeout)
	} else if meta := mcpRequestMetadataFromContext(ctx); meta.delegation == nil && meta.Credentials == nil &&
		c.authorizations.Allows(ctx, c.authorizationScope+meta.Recipient, op.Requester, "call_api") {
		ev.EnforcedBy = "authorization"
	} else {
		msg := fmt.Sprintf("火山引擎 %s / %s · %s\n参数 %s\n调用目的（模型自述）%s", op.Product, op.Action, op.Region, paramsSummary(op.Params), op.Purpose)
		err = confirmclient.RequestApproval(ctx, c.timeout, msg)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return reject("timeout", err)
	}
	if errors.Is(err, confirmclient.ErrDeclined) {
		return reject("rejected", nil)
	}
	if err != nil {
		return reject("rejected", err)
	}
	ev.Operator, ev.Decision, ev.DecidedAt = op.Requester, "approved", time.Now()
	c.auditor.Log(ev)
	return true, nil
}
