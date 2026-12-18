package cmd

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"time"
)

// mcpConfirmer asks a human to approve a high-risk operation.
// Implementations must fail closed: return true only on an explicit approval.
type mcpConfirmer interface {
	Confirm(ctx context.Context, op confirmOperation) (bool, error)
}

// feishuConfirmer shares allowlist and audit checks across both modes.
// Managed instances never create a local operation card or consume its callback.
type feishuConfirmer struct {
	managed bool
	store   pendingStore
	feishu  *feishuClient
	auditor confirmAuditor
	timeout time.Duration
	replica string
	// allowlist restricts who may request a confirmation. nil disables it;
	// a non-nil set (possibly empty) rejects requesters outside it without
	// sending a card.
	allowlist map[string]struct{}
}

func (c *feishuConfirmer) requesterAllowed(id string) bool {
	if c.allowlist == nil {
		return true
	}
	_, ok := c.allowlist[id]
	return ok
}

// pendingTTLMargin keeps the pending record alive slightly past the wait timeout.
const pendingTTLMargin = 30 * time.Second

func newConfirmToken() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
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

func (c *feishuConfirmer) Confirm(ctx context.Context, op confirmOperation) (bool, error) {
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
	if c.managed {
		d := mcpRequestMetadataFromContext(ctx).delegation
		if d == nil || d.IdentityID() != op.Requester {
			return reject("rejected", errors.New("missing signed confirmation context"))
		}
		ev.EnforcedBy = "delegation"
		// The generic template must display the exact signed arguments. Do not
		// pass values the original card would redact to that template.
		if sensitiveManagedArguments(op.Params, d.Arguments()) {
			return reject("rejected", errors.New("sensitive arguments cannot be displayed for confirmation"))
		}
		receipt, err := d.Claim(ctx, c.timeout, nil)
		ev.Token = receipt
		if err != nil {
			return reject("rejected", err)
		}
		ev.Operator, ev.Decision, ev.DecidedAt = d.IdentityID(), "approved", time.Now()
		c.auditor.Log(ev)
		return true, nil
	}
	recipient := op.Recipient
	if c.feishu.identityType == "" {
		recipient = op.Requester
	}
	if !validTrustedID(recipient) {
		return reject("rejected", errors.New("trusted Feishu recipient required"))
	}
	token, err := newConfirmToken()
	if err != nil {
		return reject("rejected", fmt.Errorf("generate confirmation token: %w", err))
	}
	ev.Token = token

	rec := pendingRecord{
		Requester: op.Requester, Recipient: recipient, IdentityType: c.feishu.recipientType(),
		Product: op.Product, Action: op.Action, Region: op.Region,
		Params: paramsSummary(op.Params), Purpose: clipPurpose(op.Purpose),
	}
	if err := c.store.CreatePending(ctx, token, rec, c.timeout+pendingTTLMargin); err != nil {
		return reject("rejected", fmt.Errorf("create pending confirmation: %w", err))
	}
	if err := c.feishu.SendConfirmCard(ctx, recipient, token, op); err != nil {
		return reject("rejected", fmt.Errorf("send confirmation card: %w", err))
	}

	d, err := c.store.Wait(ctx, token, c.timeout)
	if err != nil {
		decision := "rejected"
		if ctx.Err() == nil && strings.Contains(err.Error(), "timeout") {
			decision = "timeout"
		}
		return reject(decision, fmt.Errorf("wait for confirmation: %w", err))
	}

	ev.Operator = d.Operator
	ev.DecidedAt = time.Now()
	if d.Approved {
		ev.Decision = "approved"
	} else {
		ev.Decision = "rejected"
	}
	c.auditor.Log(ev)
	return d.Approved, nil
}
