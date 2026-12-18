package cmd

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/fzxbl/mcp-toolify/confirmclient"
)

const mcpRequesterMaxLength = 256

const (
	defaultMCPRegion = "cn-beijing"

	mcpCredentialsHeader = "X-Volcengine-Credentials"

	mcpTransportStdio          = "stdio"
	mcpTransportSSE            = "sse"
	mcpTransportStreamableHTTP = "streamable-http"
)

type mcpCredentials struct {
	AccessKeyID     string `json:"AccessKeyId"`
	SecretAccessKey string `json:"SecretAccessKey"`
	SessionToken    string `json:"SessionToken,omitempty"`
}

type mcpRequestMetadata struct {
	approvalClaimed bool // set solely after the confirmer redeems the user's decision
	countAllPages   bool // verified managed call_api option, never a request header
	delegation      *confirmclient.Delegation
	Credentials     *mcpCredentials
	// Requester is the trusted upstream-supplied requester identity (e.g. a
	// feishu open_id). It is default-trusted and empty when absent or invalid.
	Requester string
	// Recipient is the trusted Feishu ID, distinct from the business principal.
	Recipient string
	// Purpose is the caller's self-reported reason for the call, read from
	// tools/call _meta.purpose. It is written by the model and unverified:
	// it is shown to approvers and recorded in audit events, never used for
	// any authorization decision.
	Purpose string
}

type mcpRequestMetadataContextKey struct{}

var mcpRegionPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,127}$`)

func resolveMCPRegion(callRegion, startupRegion, profileRegion, environmentRegion string) string {
	for _, region := range []string{callRegion, startupRegion, profileRegion, environmentRegion} {
		if region = strings.TrimSpace(region); region != "" {
			return region
		}
	}
	return defaultMCPRegion
}

func normalizeMCPRegion(value string) (string, error) {
	region := strings.TrimSpace(value)
	if region != "" && !mcpRegionPattern.MatchString(region) {
		return "", fmt.Errorf("region contains an invalid value")
	}
	return region, nil
}

func parseMCPRequestMetadata(header http.Header, requesterHeader string) (mcpRequestMetadata, error) {
	metadata := mcpRequestMetadata{}
	if requesterHeader != "" {
		if requester := strings.TrimSpace(header.Get(requesterHeader)); len(requester) <= mcpRequesterMaxLength {
			metadata.Requester = requester
		}
	}
	encoded := strings.TrimSpace(header.Get(mcpCredentialsHeader))
	if encoded == "" {
		return metadata, nil
	}
	if len(encoded) > 16*1024 {
		return mcpRequestMetadata{}, fmt.Errorf("%s is too large", mcpCredentialsHeader)
	}

	payload, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return mcpRequestMetadata{}, fmt.Errorf("%s must be base64-encoded JSON", mcpCredentialsHeader)
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var credential mcpCredentials
	if err := decoder.Decode(&credential); err != nil {
		return mcpRequestMetadata{}, fmt.Errorf("%s must contain valid credential JSON", mcpCredentialsHeader)
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return mcpRequestMetadata{}, fmt.Errorf("%s must contain one JSON object", mcpCredentialsHeader)
	}
	credential.AccessKeyID = strings.TrimSpace(credential.AccessKeyID)
	credential.SecretAccessKey = strings.TrimSpace(credential.SecretAccessKey)
	credential.SessionToken = strings.TrimSpace(credential.SessionToken)
	if credential.AccessKeyID == "" || credential.SecretAccessKey == "" {
		return mcpRequestMetadata{}, fmt.Errorf("%s requires AccessKeyId and SecretAccessKey", mcpCredentialsHeader)
	}
	metadata.Credentials = &credential
	return metadata, nil
}

func mcpRequestMetadataMiddleware(next http.Handler, requesterHeader string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		metadata, err := parseMCPRequestMetadata(r.Header, requesterHeader)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		ctx := context.WithValue(r.Context(), mcpRequestMetadataContextKey{}, metadata)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func mcpRequestMetadataFromContext(ctx context.Context) mcpRequestMetadata {
	metadata, _ := ctx.Value(mcpRequestMetadataContextKey{}).(mcpRequestMetadata)
	return metadata
}

// withMCPRequester returns a child context whose request metadata carries
// requester, keeping any other metadata (such as credentials) intact.
func withMCPRequester(ctx context.Context, requester string) context.Context {
	metadata := mcpRequestMetadataFromContext(ctx)
	metadata.Requester = requester
	return context.WithValue(ctx, mcpRequestMetadataContextKey{}, metadata)
}

// mcpPurposeMetaKey is the tools/call _meta key carrying the call purpose.
const mcpPurposeMetaKey = "purpose"

// mcpPurposeMaxBytes caps the stored purpose; longer values are truncated on
// a UTF-8 boundary.
const mcpPurposeMaxBytes = 1024

// mcpPurposeFromMeta returns the trimmed, length-capped _meta.purpose, or ""
// when it is absent, not a string, or blank.
func mcpPurposeFromMeta(meta map[string]interface{}) string {
	s, _ := meta[mcpPurposeMetaKey].(string)
	s = strings.TrimSpace(s)
	if len(s) <= mcpPurposeMaxBytes {
		return s
	}
	cut := mcpPurposeMaxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// withMCPPurpose returns a child context whose request metadata carries
// purpose, keeping the other metadata intact.
func withMCPPurpose(ctx context.Context, purpose string) context.Context {
	metadata := mcpRequestMetadataFromContext(ctx)
	metadata.Purpose = purpose
	return context.WithValue(ctx, mcpRequestMetadataContextKey{}, metadata)
}

func resolveMCPTransport(value string, explicitlySet, oauth bool) (string, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		if oauth && !explicitlySet {
			return mcpTransportStreamableHTTP, nil
		}
		value = mcpTransportStdio
	}
	switch value {
	case mcpTransportStdio, mcpTransportSSE, mcpTransportStreamableHTTP:
	default:
		return "", fmt.Errorf("unsupported MCP transport %q; use stdio, sse, or streamable-http", value)
	}
	if oauth && value == mcpTransportStdio {
		return "", fmt.Errorf("OAuth is not supported with the stdio transport")
	}
	return value, nil
}
