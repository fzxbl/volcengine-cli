package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strings"

	"github.com/ThinkInAIXYZ/go-mcp/protocol"
	"github.com/fzxbl/mcp-toolify/confirmclient"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/volcengine/volcengine-cli/internal/apisearch"
	"github.com/volcengine/volcengine-cli/internal/docs"
)

type mcpToolHandler = func(context.Context, *protocol.CallToolRequest) (*protocol.CallToolResult, error)

type mcpToolRegistrar interface {
	RegisterTool(*protocol.Tool, mcpToolHandler)
}

type mcpServerRegistrar struct {
	sdkServer *mcp.Server
	client    *confirmclient.Client
	allowed   map[string]struct{}
}

func (r mcpServerRegistrar) RegisterTool(tool *protocol.Tool, handler mcpToolHandler) {
	if r.client != nil && !slices.ContainsFunc(r.client.Scopes, func(scope confirmclient.Scope) bool {
		return scope.Tool == tool.Name || (scope.Effect == "managed" && scope.Tool == "*")
	}) {
		return
	}
	schema := tool.RawInputSchema
	if r.client != nil {
		if tool.Name == "call_api" {
			schema = mcpCallAPIInputSchema(true)
		} else if !managedDiscoveryTool(tool.Name) {
			return
		}
	}
	// The official SDK owns the stateful transport and elicitation. Reuse
	// the existing signed-argument verifier and cloud policy unchanged.
	call := r.verifyCall(tool.Name, handler)
	r.sdkServer.AddTool(&mcp.Tool{
		Name: tool.Name, Title: tool.Annotations.Title, Description: tool.Description,
		InputSchema: schema,
		Annotations: &mcp.ToolAnnotations{
			ReadOnlyHint: managedDiscoveryTool(tool.Name), IdempotentHint: managedDiscoveryTool(tool.Name),
			OpenWorldHint: tool.Annotations.OpenWorldHint, DestructiveHint: tool.Annotations.DestructiveHint,
		},
	}, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		out, err := call(confirmclient.WithSession(ctx, req.Session), &protocol.CallToolRequest{
			Name: req.Params.Name, RawArguments: req.Params.Arguments, Meta: req.Params.Meta,
		})
		if err != nil {
			return nil, err
		}
		result := &mcp.CallToolResult{IsError: out.IsError}
		for _, item := range out.Content {
			text, ok := item.(*protocol.TextContent)
			if !ok {
				return nil, fmt.Errorf("unexpected %s response", tool.Name)
			}
			result.Content = append(result.Content, &mcp.TextContent{Text: text.Text})
		}
		return result, nil
	})
}

// Verify before evaluating the safety policy or initiating device login. Never
// forward a delegated call to a legacy service, even if it carries a valid token.
func (r mcpServerRegistrar) verifyCall(tool string, next mcpToolHandler) mcpToolHandler {
	return func(ctx context.Context, request *protocol.CallToolRequest) (*protocol.CallToolResult, error) {
		d, err := r.client.Verify(tool, request.RawArguments, request.Meta)
		if err != nil {
			return mcpErrorResult(fmt.Errorf("invalid MCP delegation")), nil
		}
		if d == nil {
			if request.Arguments == nil && len(request.RawArguments) > 0 {
				dec := json.NewDecoder(bytes.NewReader(request.RawArguments))
				if tool == "call_api" {
					dec.UseNumber()
				}
				if err := dec.Decode(&request.Arguments); err != nil {
					return mcpErrorResult(err), nil
				}
			}
			return next(ctx, request)
		}
		if _, ok := r.allowed[d.IdentityID()]; !ok || !validTrustedID(d.IdentityID()) {
			return mcpErrorResult(fmt.Errorf("requester is not in the managed allowlist")), nil
		}
		if mcpRequestMetadataFromContext(ctx).Credentials != nil {
			return mcpErrorResult(fmt.Errorf("managed calls forbid credential overrides")), nil
		}
		// Decode only the authenticated canonical object. Never trust an alternate
		// decoded map, per-request credential header, requester or recipient.
		input := &protocol.CallToolRequest{Name: tool, RawArguments: d.Arguments()}
		dec := json.NewDecoder(bytes.NewReader(input.RawArguments))
		if tool == "call_api" {
			dec.UseNumber() // Preserve signed cloud parameters, including large integers.
		} else if !managedDiscoveryTool(tool) || d.IsWrite() || d.LocalUserID() == "" {
			return mcpErrorResult(fmt.Errorf("invalid managed discovery scope")), nil
		}
		if err := dec.Decode(&input.Arguments); err != nil {
			return mcpErrorResult(fmt.Errorf("invalid signed arguments")), nil
		}
		meta := mcpRequestMetadata{delegation: d, Requester: d.IdentityID(), Recipient: d.UserID(), Purpose: mcpPurposeFromMeta(request.Meta)}
		if tool == "call_api" {
			if err := validateManagedAPIArguments(d, input.Arguments); err != nil {
				return mcpErrorResult(err), nil
			}
			meta.countAllPages, _ = input.Arguments["countAllPages"].(bool)
		}
		ctx, cancel := context.WithDeadline(ctx, d.Deadline())
		defer cancel()
		return next(context.WithValue(ctx, mcpRequestMetadataContextKey{}, meta), input)
	}
}

func validateManagedAPIArguments(d *confirmclient.Delegation, args map[string]any) error {
	if d.Binding("service") == "" && ((!d.IsWrite() && !d.IsManaged()) || d.LocalUserID() == "") {
		return fmt.Errorf("dynamic calls require a personal write or managed delegation")
	}
	service, _ := args["service"].(string)
	api, _ := args["api"].(string)
	region, _ := args["region"].(string)
	if !rootSupport.IsValidAction(service, api) || !mcpRegionPattern.MatchString(region) {
		return fmt.Errorf("signed service, api and region required")
	}
	// In personal mode the target comes from the signed arguments. Fixed
	// scopes have already been matched against those same arguments by Verify.
	instances := service == "ecs" && api == "DescribeInstances"
	for key, value := range args {
		switch key {
		case "service", "api", "region":
			// Already validated against the signed target.
		case "countAllPages":
			count, ok := value.(bool)
			if !ok {
				return fmt.Errorf("countAllPages must be boolean")
			}
			params, _ := args["parameters"].(map[string]any)
			if count && ((!d.IsWrite() && !d.IsManaged()) || !instances || !validCountParams(params)) {
				return fmt.Errorf("countAllPages requires authorized ECS DescribeInstances with supported filters and no cursor")
			}
		case "parameters":
			params, ok := value.(map[string]any)
			if !ok {
				return fmt.Errorf("parameters must be an object")
			}
			if sensitiveManagedArguments(params, d.Arguments()) {
				return fmt.Errorf("sensitive arguments cannot be displayed for confirmation")
			}
			// The SDK appends arbitrary parameter keys to the query and
			// cannot serialize null form values. Keep routing unambiguous.
			for field, param := range params {
				switch strings.ToLower(strings.TrimSpace(field)) {
				case "nexttoken":
					if instances {
						return fmt.Errorf("caller pagination cursors are not allowed for managed ECS")
					}
				case "action", "version":
					return fmt.Errorf("reserved API parameter")
				case "region", "regionid":
					if param != region {
						return fmt.Errorf("region differs from signed scope")
					}
				}
				if param == nil {
					return fmt.Errorf("null API parameter")
				}
			}
		default:
			return fmt.Errorf("unexpected managed argument")
		}
	}
	return nil
}

type mcpAPIInvoker interface {
	CallAPI(context.Context, string, string, string, map[string]interface{}) (map[string]interface{}, error)
}

func mcpCallAPIInputSchema(managed bool) json.RawMessage {
	type property struct {
		Type                 string `json:"type"`
		Description          string `json:"description,omitempty"`
		Pattern              string `json:"pattern,omitempty"`
		AdditionalProperties bool   `json:"additionalProperties,omitempty"`
	}
	schema := struct {
		Type       string              `json:"type"`
		Properties map[string]property `json:"properties"`
		Required   []string            `json:"required"`
	}{
		Type: "object",
		Properties: map[string]property{
			"service":    {Type: "string"},
			"api":        {Type: "string"},
			"region":     {Type: "string", Description: "Override the region for this API call.", Pattern: "^[A-Za-z0-9][A-Za-z0-9-]{0,127}$"},
			"parameters": {Type: "object", AdditionalProperties: true},
		},
		Required: []string{"service", "api"},
	}
	if managed {
		schema.Properties["countAllPages"] = property{Type: "boolean", Description: "Count all matching pages of ecs.DescribeInstances. Optional filters: ProjectName, Status, MaxResults. Returns only TotalCount and Pages."}
		schema.Required = append(schema.Required, "region")
	}
	// This closed type contains only strings, booleans, maps and slices, so
	// marshaling cannot fail. Descriptions are escaped by encoding/json.
	data, _ := json.Marshal(schema)
	return data
}

type mcpDocsModule interface {
	Search(context.Context, docs.SearchOptions) (docs.SearchResult, error)
	Fetch(context.Context, docs.FetchOptions) (docs.FetchResult, error)
}

type mcpAPISearchModule interface {
	Search(context.Context, apisearch.SearchOptions) (apisearch.SearchResult, error)
}

// mcpAPISearchItem is one search result with only the official identity,
// FullContent and upstream score, to save tokens. Parameters come from
// get_api_parameters.
type mcpAPISearchItem struct {
	Action      string  `json:"action"`
	Service     string  `json:"service"`
	Version     string  `json:"version"`
	FullContent string  `json:"FullContent"`
	Score       float64 `json:"score"`
}

type mcpAPISearchResult struct {
	Total      int                `json:"Total"`
	NextOffset *int               `json:"NextOffset,omitempty"`
	APIs       []mcpAPISearchItem `json:"APIs"`
}

const mcpDiscoveryFallbackHint = "fall back to list_services and list_apis"

func newMCPAPISearchResult(result apisearch.SearchResult) mcpAPISearchResult {
	compact := mcpAPISearchResult{Total: result.Total, NextOffset: result.NextOffset, APIs: make([]mcpAPISearchItem, 0, len(result.APIs))}
	for _, record := range result.APIs {
		compact.APIs = append(compact.APIs, mcpAPISearchItem{Action: record.Action, Service: record.ServiceCode, Version: record.Version, FullContent: record.FullContent, Score: record.Score})
	}
	return compact
}

// Use exactly the same identity resolution for authorization and execution.
func withMCPCaller(ctx context.Context, meta map[string]any, requesterMetaKey, identityType string) (context.Context, error) {
	requesterMetaKey = strings.TrimSpace(requesterMetaKey)
	if requesterMetaKey == "" {
		requesterMetaKey = defaultMCPRequesterMetaKey
	}
	requester, _ := meta[requesterMetaKey].(string)
	// The gateway authenticates a principal per call, including scheduled
	// turns. Never substitute a header or a shared runtime placeholder.
	if requesterMetaKey == "identity_id" && mcpRequestMetadataFromContext(ctx).delegation == nil &&
		(!validTrustedID(requester) || requester == "system" || requester == "unattributed" || strings.ContainsRune(requester, 0)) {
		return ctx, fmt.Errorf("trusted identity_id required")
	}
	if identityType != "" && mcpRequestMetadataFromContext(ctx).delegation == nil {
		recipient, _ := meta["feishu_"+identityType].(string)
		if !validTrustedID(requester) || !validTrustedID(recipient) {
			return ctx, fmt.Errorf("trusted business and Feishu identities required")
		}
		metadata := mcpRequestMetadataFromContext(ctx)
		metadata.Requester, metadata.Recipient = requester, recipient
		ctx = context.WithValue(ctx, mcpRequestMetadataContextKey{}, metadata)
	} else if requester = strings.TrimSpace(requester); validTrustedID(requester) {
		// Legacy mode also supports header-derived requester identity.
		ctx = withMCPRequester(ctx, requester)
	}
	return ctx, nil
}

// registerMCPTools registers the MCP tools. scriptRunner is nil unless
// trusted local script execution was explicitly enabled.
func registerMCPTools(registrar mcpToolRegistrar, support *RootSupport, invoker mcpAPIInvoker, docsModule mcpDocsModule, searchModule mcpAPISearchModule, scriptRunner mcpScriptRunner, requesterMetaKey, identityType string) {
	searchAPITool := protocol.NewToolWithRawSchema("search_api", "Start API discovery here. Searches the official public Volcano Engine API catalog (no credentials needed) and returns, per result, only action, service, version, FullContent and score as published by the catalog. Get the parameters this CLI sends with get_api_parameters; call_api uses the CLI's built-in version of the service. Use NextOffset as offset for more results. If the search fails or finds nothing useful, fall back to list_services and list_apis.", json.RawMessage(`{"type":"object","properties":{"query":{"type":"string","description":"Keywords or a natural-language task.","minLength":1,"maxLength":1000},"limit":{"type":"integer","description":"Page size.","minimum":1,"maximum":50,"default":10},"offset":{"type":"integer","description":"Number of records to skip; use NextOffset from the previous page.","minimum":0,"default":0}},"required":["query"],"additionalProperties":false}`))
	searchAPITool.Annotations = mcpExternalReadOnlyToolAnnotations("按关键词搜索火山引擎公开 API 目录，查找服务和操作名")
	registrar.RegisterTool(searchAPITool, func(ctx context.Context, request *protocol.CallToolRequest) (*protocol.CallToolResult, error) {
		if searchModule == nil {
			return mcpErrorResult(fmt.Errorf("API search is not available")), nil
		}
		query, err := mcpStringArgument(request.Arguments, "query", true)
		if err != nil {
			return mcpErrorResult(err), nil
		}
		limit, err := mcpPositiveIntArgument(request.Arguments, "limit", apisearch.DefaultLimit)
		if err != nil {
			return mcpErrorResult(err), nil
		}
		offset, err := mcpNonNegativeIntArgument(request.Arguments, "offset", 0)
		if err != nil {
			return mcpErrorResult(err), nil
		}
		result, err := searchModule.Search(ctx, apisearch.SearchOptions{Query: query, Limit: limit, Offset: offset})
		if err != nil {
			return mcpErrorResult(fmt.Errorf("%w; %s", err, mcpDiscoveryFallbackHint)), nil
		}
		return mcpCompactJSONResult(newMCPAPISearchResult(result))
	})

	listServicesTool := protocol.NewToolWithRawSchema("list_services", "Fallback discovery when search_api fails or finds nothing useful: list every Volcano Engine service code supported by this CLI. Use the returned service code with list_apis.", json.RawMessage(`{"type":"object","properties":{}}`))
	listServicesTool.Annotations = mcpReadOnlyToolAnnotations("列出火山引擎 CLI 支持的全部服务代码")
	registrar.RegisterTool(listServicesTool, func(_ context.Context, _ *protocol.CallToolRequest) (*protocol.CallToolResult, error) {
		return mcpJSONResult(listMCPServices(support))
	})

	listAPIsTool := protocol.NewToolWithRawSchema("list_apis", "Fallback discovery when search_api fails or finds nothing useful: list every supported API action for one Volcano Engine service code returned by list_services.", json.RawMessage(`{"type":"object","properties":{"service":{"type":"string"}},"required":["service"]}`))
	listAPIsTool.Annotations = mcpReadOnlyToolAnnotations("按服务代码列出火山引擎 CLI 支持的 API 操作")
	registrar.RegisterTool(listAPIsTool, func(_ context.Context, request *protocol.CallToolRequest) (*protocol.CallToolResult, error) {
		serviceName, err := mcpStringArgument(request.Arguments, "service", true)
		if err != nil {
			return mcpErrorResult(err), nil
		}
		result, err := listMCPAPIs(support, serviceName)
		if err != nil {
			return mcpErrorResult(err), nil
		}
		return mcpJSONResult(result)
	})

	getParametersTool := protocol.NewToolWithRawSchema("get_api_parameters", "Get request parameters, types, required fields, and an example for a Volcano Engine API.", json.RawMessage(`{"type":"object","properties":{"service":{"type":"string"},"api":{"type":"string"}},"required":["service","api"]}`))
	getParametersTool.Annotations = mcpReadOnlyToolAnnotations("查看火山引擎 API 的参数类型、必填项和请求示例")
	registrar.RegisterTool(getParametersTool, func(_ context.Context, request *protocol.CallToolRequest) (*protocol.CallToolResult, error) {
		serviceName, err := mcpStringArgument(request.Arguments, "service", true)
		if err != nil {
			return mcpErrorResult(err), nil
		}
		api, err := mcpStringArgument(request.Arguments, "api", true)
		if err != nil {
			return mcpErrorResult(err), nil
		}
		result, err := getMCPAPIParameters(support, serviceName, api)
		if err != nil {
			return mcpErrorResult(err), nil
		}
		return mcpJSONResult(result)
	})

	callAPITool := protocol.NewToolWithRawSchema("call_api", "Call any supported Volcano Engine API. Cloud IAM permissions and the local safety policy determine whether the call is allowed.", mcpCallAPIInputSchema(false))
	readOnly, destructive, idempotent, openWorld := false, true, false, true
	callAPITool.Annotations = &protocol.ToolAnnotations{
		Title:        "调用火山引擎 API 查询或变更资源，受 IAM 和本地策略限制",
		ReadOnlyHint: &readOnly, DestructiveHint: &destructive, IdempotentHint: &idempotent, OpenWorldHint: &openWorld,
	}
	registrar.RegisterTool(callAPITool, func(ctx context.Context, request *protocol.CallToolRequest) (*protocol.CallToolResult, error) {
		serviceName, err := mcpStringArgument(request.Arguments, "service", true)
		if err != nil {
			return mcpErrorResult(err), nil
		}
		api, err := mcpStringArgument(request.Arguments, "api", true)
		if err != nil {
			return mcpErrorResult(err), nil
		}
		region, err := mcpStringArgument(request.Arguments, "region", false)
		if err != nil {
			return mcpErrorResult(err), nil
		}
		region, err = normalizeMCPRegion(region)
		if err != nil {
			return mcpErrorResult(err), nil
		}
		parameters, err := mcpObjectArgument(request.Arguments, "parameters")
		if err != nil {
			return mcpErrorResult(err), nil
		}
		ctx, err = withMCPCaller(ctx, request.Meta, requesterMetaKey, identityType)
		if err != nil {
			return mcpErrorResult(err), nil
		}
		if purpose := mcpPurposeFromMeta(request.Meta); purpose != "" {
			ctx = withMCPPurpose(ctx, purpose)
		}
		result, err := invoker.CallAPI(ctx, serviceName, api, region, parameters)
		if err != nil {
			return mcpErrorResult(err), nil
		}
		return mcpJSONResult(result)
	})

	if scriptRunner != nil {
		registerMCPRunScriptTool(registrar, scriptRunner)
	}

	searchDocsTool := protocol.NewToolWithRawSchema("search_docs", "Search public Volcano Engine documentation and return matching titles, URLs, service codes, and text snippets.", json.RawMessage(`{"type":"object","properties":{"query":{"type":"string","description":"Text to search for.","minLength":1},"limit":{"type":"integer","description":"Maximum number of documents to return.","minimum":1,"default":10},"service_codes":{"type":"array","description":"Optional service codes used to filter results.","items":{"type":"string"}},"snippet_length":{"type":"integer","description":"Maximum number of Unicode characters per result snippet.","minimum":1,"default":600}},"required":["query"],"additionalProperties":false}`))
	searchDocsTool.Annotations = mcpExternalReadOnlyToolAnnotations("按关键词搜索火山引擎官方文档，返回链接和摘要")
	registrar.RegisterTool(searchDocsTool, func(ctx context.Context, request *protocol.CallToolRequest) (*protocol.CallToolResult, error) {
		if docsModule == nil {
			return mcpErrorResult(fmt.Errorf("documentation search is not configured")), nil
		}
		query, err := mcpStringArgument(request.Arguments, "query", true)
		if err != nil {
			return mcpErrorResult(err), nil
		}
		limit, err := mcpPositiveIntArgument(request.Arguments, "limit", docs.DefaultSearchLimit)
		if err != nil {
			return mcpErrorResult(err), nil
		}
		serviceCodes, err := mcpStringArrayArgument(request.Arguments, "service_codes")
		if err != nil {
			return mcpErrorResult(err), nil
		}
		snippetLength, err := mcpPositiveIntArgument(request.Arguments, "snippet_length", docs.DefaultSnippetLength)
		if err != nil {
			return mcpErrorResult(err), nil
		}
		result, err := docsModule.Search(ctx, docs.SearchOptions{
			Query: query, Limit: limit, ServiceCodes: serviceCodes, SnippetLength: snippetLength,
		})
		if err != nil {
			return mcpErrorResult(err), nil
		}
		return mcpJSONResult(result)
	})

	fetchDocsTool := protocol.NewToolWithRawSchema("fetch_docs", "Fetch a public Volcano Engine documentation article and return a Unicode-safe page of its cleaned text content.", json.RawMessage(`{"type":"object","properties":{"url":{"type":"string","description":"Volcano Engine documentation URL returned by search_docs.","minLength":1},"start_index":{"type":"integer","description":"Zero-based Unicode character index at which to start.","minimum":0,"default":0},"max_length":{"type":"integer","description":"Maximum number of Unicode characters to return.","minimum":1,"default":5000}},"required":["url"],"additionalProperties":false}`))
	fetchDocsTool.Annotations = mcpExternalReadOnlyToolAnnotations("按链接分页读取火山引擎官方文档正文")
	registrar.RegisterTool(fetchDocsTool, func(ctx context.Context, request *protocol.CallToolRequest) (*protocol.CallToolResult, error) {
		if docsModule == nil {
			return mcpErrorResult(fmt.Errorf("documentation fetch is not configured")), nil
		}
		url, err := mcpStringArgument(request.Arguments, "url", true)
		if err != nil {
			return mcpErrorResult(err), nil
		}
		startIndex, err := mcpNonNegativeIntArgument(request.Arguments, "start_index", 0)
		if err != nil {
			return mcpErrorResult(err), nil
		}
		maxLength, err := mcpPositiveIntArgument(request.Arguments, "max_length", docs.DefaultFetchLength)
		if err != nil {
			return mcpErrorResult(err), nil
		}
		result, err := docsModule.Fetch(ctx, docs.FetchOptions{
			URL: url, StartIndex: startIndex, MaxLength: maxLength,
		})
		if err != nil {
			return mcpErrorResult(err), nil
		}
		return mcpJSONResult(result)
	})
}

func mcpReadOnlyToolAnnotations(title string) *protocol.ToolAnnotations {
	readOnly, destructive, idempotent, openWorld := true, false, true, false
	return &protocol.ToolAnnotations{
		Title:        title,
		ReadOnlyHint: &readOnly, DestructiveHint: &destructive, IdempotentHint: &idempotent, OpenWorldHint: &openWorld,
	}
}

func mcpExternalReadOnlyToolAnnotations(title string) *protocol.ToolAnnotations {
	readOnly, destructive, idempotent, openWorld := true, false, true, true
	return &protocol.ToolAnnotations{
		Title:        title,
		ReadOnlyHint: &readOnly, DestructiveHint: &destructive, IdempotentHint: &idempotent, OpenWorldHint: &openWorld,
	}
}

func mcpStringArgument(arguments map[string]interface{}, name string, required bool) (string, error) {
	value, exists := arguments[name]
	if !exists || value == nil {
		if required {
			return "", fmt.Errorf("%s is required", name)
		}
		return "", nil
	}
	result, ok := value.(string)
	if !ok {
		return "", fmt.Errorf("%s must be a string", name)
	}
	if required && result == "" {
		return "", fmt.Errorf("%s is required", name)
	}
	return result, nil
}

func mcpObjectArgument(arguments map[string]interface{}, name string) (map[string]interface{}, error) {
	value, exists := arguments[name]
	if !exists || value == nil {
		return map[string]interface{}{}, nil
	}
	result, ok := value.(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("%s must be an object", name)
	}
	return result, nil
}

func mcpPositiveIntArgument(arguments map[string]interface{}, name string, defaultValue int) (int, error) {
	result, err := mcpIntArgument(arguments, name, defaultValue)
	if err != nil {
		return 0, err
	}
	if result <= 0 {
		return 0, fmt.Errorf("%s must be a positive integer", name)
	}
	return result, nil
}

func mcpNonNegativeIntArgument(arguments map[string]interface{}, name string, defaultValue int) (int, error) {
	result, err := mcpIntArgument(arguments, name, defaultValue)
	if err != nil {
		return 0, err
	}
	if result < 0 {
		return 0, fmt.Errorf("%s must be a non-negative integer", name)
	}
	return result, nil
}

func mcpIntArgument(arguments map[string]interface{}, name string, defaultValue int) (int, error) {
	value, exists := arguments[name]
	if !exists || value == nil {
		return defaultValue, nil
	}
	var result int
	switch number := value.(type) {
	case int:
		result = number
	case float64:
		if math.IsNaN(number) || math.IsInf(number, 0) || math.Trunc(number) != number {
			return 0, fmt.Errorf("%s must be an integer", name)
		}
		result = int(number)
		if float64(result) != number {
			return 0, fmt.Errorf("%s must be an integer", name)
		}
	default:
		return 0, fmt.Errorf("%s must be an integer", name)
	}
	return result, nil
}

func mcpStringArrayArgument(arguments map[string]interface{}, name string) ([]string, error) {
	value, exists := arguments[name]
	if !exists || value == nil {
		return nil, nil
	}
	switch values := value.(type) {
	case []string:
		return values, nil
	case []interface{}:
		result := make([]string, 0, len(values))
		for _, value := range values {
			text, ok := value.(string)
			if !ok {
				return nil, fmt.Errorf("%s must be an array of strings", name)
			}
			result = append(result, text)
		}
		return result, nil
	default:
		return nil, fmt.Errorf("%s must be an array of strings", name)
	}
}

func mcpJSONResult(value interface{}) (*protocol.CallToolResult, error) {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return nil, err
	}
	return &protocol.CallToolResult{Content: []protocol.Content{&protocol.TextContent{Type: "text", Text: string(data)}}}, nil
}

// mcpCompactJSONResult encodes without indentation to save tokens.
func mcpCompactJSONResult(value interface{}) (*protocol.CallToolResult, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	return &protocol.CallToolResult{Content: []protocol.Content{&protocol.TextContent{Type: "text", Text: string(data)}}}, nil
}

func mcpErrorResult(err error) *protocol.CallToolResult {
	return &protocol.CallToolResult{IsError: true, Content: []protocol.Content{&protocol.TextContent{Type: "text", Text: err.Error()}}}
}

func validTrustedID(id string) bool {
	return id != "" && id == strings.TrimSpace(id) && len(id) <= mcpRequesterMaxLength
}
