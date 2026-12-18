package cmd

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ThinkInAIXYZ/go-mcp/pkg"
	"github.com/ThinkInAIXYZ/go-mcp/protocol"
	"github.com/ThinkInAIXYZ/go-mcp/server"
	"github.com/ThinkInAIXYZ/go-mcp/transport"
	"github.com/fzxbl/mcp-toolify/confirmclient"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/spf13/cobra"
	"github.com/volcengine/volcengine-cli/internal/apisearch"
	"github.com/volcengine/volcengine-cli/internal/docs"
)

const (
	defaultMCPHost = "127.0.0.1"
	defaultMCPPort = 8888
)

type mcpCommandOptions struct {
	Transport   string
	Profile     string
	Region      string
	Host        string
	Port        int
	BaseURL     string
	OAuth       bool
	OAuthIssuer string
	// OAuthAuthorizationServer is where clients discover the authorization
	// server when its metadata is not served under the issuer.
	OAuthAuthorizationServer string
	OAuthAudience            string
	// OAuthUpstream makes ve mcp an OAuth proxy for an upstream OAuth
	// application with a fixed client, such as GitHub or a company SSO.
	OAuthUpstream mcpOAuthUpstreamOptions
	// OAuthAllowInsecureBaseURL accepts a plain HTTP base URL on a
	// non-loopback host for development deployments without TLS.
	OAuthAllowInsecureBaseURL bool
	OAuthScopes               []string
	// EnableRunScript registers run_script: trusted local Python execution.
	EnableRunScript bool
	ScriptPython    string

	// A managed instance requires a signed delegation for each tool call.
	confirmClient        *confirmclient.Client
	UserDeviceLogin      bool
	StaticToken          string
	FeishuAppID          string
	FeishuAppSecret      string
	FeishuCardEncryptKey string
	FeishuCallbackNs     string
	RequesterHeader      string
	RequesterMetaKey     string
	FeishuIdentityType   string
	RedisAddr            string
	RedisPassword        string
	RedisDB              int
	RedisKeyPrefix       string
	RedisUsername        string
	ConfirmTimeout       time.Duration
	// ConfirmAllowRequesters is the requester allowlist for strong
	// confirmation. nil means no allowlist; a non-nil empty slice rejects
	// every call that would need a confirmation card.
	ConfirmAllowRequesters []string
	// confirmAllowRequestersFlag is the raw --confirm-allow-requesters value.
	confirmAllowRequestersFlag string
}

func init() {
	rootCmd.AddCommand(newMCPCommand())
}

func newMCPCommand() *cobra.Command {
	options := mcpCommandOptions{}
	command := &cobra.Command{
		Use:   "mcp",
		Short: tr("Run the Volcano Engine MCP server"),
		Args:  cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			if !command.Flags().Changed("transport") {
				options.Transport = strings.TrimSpace(os.Getenv("VOLCENGINE_MCP_TRANSPORT"))
			}
			if !command.Flags().Changed("host") {
				options.Host = environmentOrDefault("VOLCENGINE_MCP_HOST", defaultMCPHost)
			}
			if !command.Flags().Changed("port") {
				port, err := environmentIntOrDefault("VOLCENGINE_MCP_PORT", defaultMCPPort)
				if err != nil {
					return err
				}
				options.Port = port
			}
			if !command.Flags().Changed("base-url") {
				options.BaseURL = strings.TrimSpace(os.Getenv("VOLCENGINE_MCP_BASE_URL"))
			}
			if !command.Flags().Changed("oauth") {
				oauth, err := environmentBool("VOLCENGINE_MCP_OAUTH", false)
				if err != nil {
					return err
				}
				options.OAuth = oauth
			}
			if !command.Flags().Changed("oauth-issuer") {
				options.OAuthIssuer = strings.TrimSpace(os.Getenv("VOLCENGINE_MCP_OAUTH_ISSUER"))
			}
			if !command.Flags().Changed("oauth-authorization-server") {
				options.OAuthAuthorizationServer = strings.TrimSpace(os.Getenv("VOLCENGINE_MCP_OAUTH_AUTHORIZATION_SERVER"))
			}
			for _, setting := range []struct {
				flag, environment string
				target            *string
			}{
				{"oauth-upstream-authorize-url", "VOLCENGINE_MCP_OAUTH_UPSTREAM_AUTHORIZE_URL", &options.OAuthUpstream.AuthorizeURL},
				{"oauth-upstream-token-url", "VOLCENGINE_MCP_OAUTH_UPSTREAM_TOKEN_URL", &options.OAuthUpstream.TokenURL},
				{"oauth-upstream-userinfo-url", "VOLCENGINE_MCP_OAUTH_UPSTREAM_USERINFO_URL", &options.OAuthUpstream.UserinfoURL},
				{"oauth-upstream-client-id", "VOLCENGINE_MCP_OAUTH_UPSTREAM_CLIENT_ID", &options.OAuthUpstream.ClientID},
				{"oauth-upstream-client-secret-file", "VOLCENGINE_MCP_OAUTH_UPSTREAM_CLIENT_SECRET_FILE", &options.OAuthUpstream.ClientSecretFile},
				{"oauth-upstream-token-auth-method", "VOLCENGINE_MCP_OAUTH_UPSTREAM_TOKEN_AUTH_METHOD", &options.OAuthUpstream.TokenAuthMethod},
			} {
				if !command.Flags().Changed(setting.flag) {
					*setting.target = os.Getenv(setting.environment)
				}
				*setting.target = strings.TrimSpace(*setting.target)
			}
			// The client secret is read from the environment or a file,
			// never from a flag, so it does not appear in process listings.
			options.OAuthUpstream.ClientSecret = strings.TrimSpace(os.Getenv("VOLCENGINE_MCP_OAUTH_UPSTREAM_CLIENT_SECRET"))
			if !command.Flags().Changed("oauth-upstream-scopes") {
				options.OAuthUpstream.Scopes = splitMCPScopes(os.Getenv("VOLCENGINE_MCP_OAUTH_UPSTREAM_SCOPES"))
			}
			if !command.Flags().Changed("oauth-redirect-uris") {
				options.OAuthUpstream.RedirectURIs = splitMCPScopes(os.Getenv("VOLCENGINE_MCP_OAUTH_REDIRECT_URIS"))
			}
			if !command.Flags().Changed("oauth-allow-insecure-base-url") {
				allowed, err := environmentBool("VOLCENGINE_MCP_OAUTH_ALLOW_INSECURE_BASE_URL", false)
				if err != nil {
					return err
				}
				options.OAuthAllowInsecureBaseURL = allowed
			}
			if !command.Flags().Changed("oauth-audience") {
				options.OAuthAudience = strings.TrimSpace(os.Getenv("VOLCENGINE_MCP_OAUTH_AUDIENCE"))
			}
			if !command.Flags().Changed("oauth-scopes") {
				options.OAuthScopes = splitMCPScopes(os.Getenv("VOLCENGINE_MCP_OAUTH_SCOPES"))
			}
			if !command.Flags().Changed("enable-run-script") {
				enabled, err := environmentBool("VOLCENGINE_MCP_ENABLE_RUN_SCRIPT", false)
				if err != nil {
					return err
				}
				options.EnableRunScript = enabled
			}
			if !command.Flags().Changed("script-python") {
				options.ScriptPython = strings.TrimSpace(os.Getenv(scriptPythonEnvironment))
			}

			if err := applyStrongConfirmEnvironment(command.Flags(), &options); err != nil {
				return err
			}

			if err := applyStrongConfirmConfig(command.Flags(), &options, runtimeConfig()); err != nil {
				return err
			}

			transportName, err := resolveMCPTransport(options.Transport, command.Flags().Changed("transport") || options.Transport != "", options.OAuth)
			if err != nil {
				return err
			}
			options.Transport = transportName
			options.confirmClient, err = confirmclient.FromEnv(options.StaticToken)
			if err != nil {
				return err
			}
			if err := validateStrongConfirmOptions(options); err != nil {
				return err
			}
			return runMCP(command.Context(), options)
		},
	}
	command.Flags().StringVar(&options.Transport, "transport", "", tr("Transport: stdio, sse, or streamable-http"))
	command.Flags().StringVar(&options.Profile, "profile", "", tr("Use a configured profile"))
	command.Flags().StringVar(&options.Region, "region", "", tr("Set the fallback region"))
	command.Flags().StringVar(&options.Host, "host", defaultMCPHost, tr("HTTP listen host"))
	command.Flags().IntVar(&options.Port, "port", defaultMCPPort, tr("HTTP listen port"))
	command.Flags().StringVar(&options.BaseURL, "base-url", "", tr("Public base URL used in MCP and OAuth metadata"))
	command.Flags().BoolVar(&options.OAuth, "oauth", false, tr("Require OAuth Bearer tokens"))
	command.Flags().StringVar(&options.OAuthIssuer, "oauth-issuer", "", tr("OAuth authorization server issuer"))
	command.Flags().StringVar(&options.OAuthAuthorizationServer, "oauth-authorization-server", "", tr("OAuth authorization server identifier for metadata discovery, when the metadata is not served under the issuer"))
	command.Flags().StringVar(&options.OAuthAudience, "oauth-audience", "", tr("Required access token audience"))
	command.Flags().StringVar(&options.OAuthUpstream.AuthorizeURL, "oauth-upstream-authorize-url", "", tr("Authorize URL of the upstream OAuth application the MCP server proxies logins to"))
	command.Flags().StringVar(&options.OAuthUpstream.TokenURL, "oauth-upstream-token-url", "", tr("Token URL of the upstream OAuth application"))
	command.Flags().StringVar(&options.OAuthUpstream.UserinfoURL, "oauth-upstream-userinfo-url", "", tr("Userinfo URL that validates upstream access tokens"))
	command.Flags().StringVar(&options.OAuthUpstream.ClientID, "oauth-upstream-client-id", "", tr("Client ID of the upstream OAuth application"))
	command.Flags().StringVar(&options.OAuthUpstream.ClientSecretFile, "oauth-upstream-client-secret-file", "", tr("File holding the upstream client secret (or set VOLCENGINE_MCP_OAUTH_UPSTREAM_CLIENT_SECRET)"))
	command.Flags().StringSliceVar(&options.OAuthUpstream.Scopes, "oauth-upstream-scopes", nil, tr("Scopes requested from the upstream OAuth application"))
	command.Flags().StringVar(&options.OAuthUpstream.TokenAuthMethod, "oauth-upstream-token-auth-method", "", tr("Client authentication at the upstream token URL: client_secret_post (default) or client_secret_basic"))
	command.Flags().StringSliceVar(&options.OAuthUpstream.RedirectURIs, "oauth-redirect-uris", nil, tr("Client redirect URIs the OAuth proxy allows besides loopback ones"))
	command.Flags().BoolVar(&options.OAuthAllowInsecureBaseURL, "oauth-allow-insecure-base-url", false, tr("Development only: allow a plain HTTP --base-url on a non-loopback host with OAuth; tokens then travel unencrypted"))
	command.Flags().StringSliceVar(&options.OAuthScopes, "oauth-scopes", nil, tr("Required OAuth scopes"))
	command.Flags().BoolVar(&options.EnableRunScript, "enable-run-script", false, tr("Enable run_script: trusted local Python execution with your OS privileges (stdio only, not a sandbox)"))
	command.Flags().StringVar(&options.ScriptPython, "script-python", "", tr("Absolute path of the CPython 3.9+ interpreter for run_script"))
	command.Flags().BoolVar(&options.UserDeviceLogin, "user-device-login", false, "Require per-requester Console device login via a trusted gateway and Redis (entry app in managed mode, local Feishu app in standalone mode)")
	command.Flags().StringVar(&options.StaticToken, "mcp-token", "", tr("Static Bearer token clients must present (strong confirmation)"))
	command.Flags().StringVar(&options.FeishuAppID, "feishu-app-id", "", tr("Feishu app ID for strong confirmation"))
	command.Flags().StringVar(&options.FeishuAppSecret, "feishu-app-secret", "", tr("Feishu app secret for strong confirmation (prefer VOLCENGINE_MCP_FEISHU_APP_SECRET)"))
	command.Flags().StringVar(&options.FeishuCallbackNs, "feishu-callback-ns", "", tr("Namespace tag written to confirm card value, for routing by an upstream single callback URL"))
	command.Flags().StringVar(&options.FeishuCardEncryptKey, "feishu-card-encrypt-key", "", tr("Feishu card callback encrypt key (prefer VOLCENGINE_MCP_FEISHU_CARD_ENCRYPT_KEY)"))
	command.Flags().StringVar(&options.RequesterHeader, "requester-header", defaultMCPRequesterHeader, tr("HTTP header carrying the requester identity"))
	command.Flags().StringVar(&options.RequesterMetaKey, "requester-meta-key", defaultMCPRequesterMetaKey, tr("tools/call _meta key carrying the requester identity (takes precedence over the header)"))
	command.Flags().StringVar(&options.RedisAddr, "redis-addr", "", tr("Redis address for strong confirmation state"))
	command.Flags().StringVar(&options.RedisPassword, "redis-password", "", tr("Redis password (prefer VOLCENGINE_MCP_REDIS_PASSWORD)"))
	command.Flags().IntVar(&options.RedisDB, "redis-db", 0, tr("Redis database number"))
	command.Flags().StringVar(&options.RedisKeyPrefix, "redis-key-prefix", "", tr("Redis key prefix"))
	command.Flags().StringVar(&options.RedisUsername, "redis-username", "", tr("Redis username (ACL account) for strong confirmation state"))
	command.Flags().DurationVar(&options.ConfirmTimeout, "confirm-timeout", defaultMCPConfirmTimeout, tr("How long to wait for a confirmation"))
	command.Flags().StringVar(&options.confirmAllowRequestersFlag, "confirm-allow-requesters", "", tr("Requester IDs allowed to get a confirmation card (comma-separated; empty rejects all)"))
	command.SetUsageTemplate(mcpUsageTemplate())
	return command
}

func mcpUsageTemplate() string {
	return tr("Usage:") + `
  {{.CommandPath}} [flags]{{if .HasAvailableLocalFlags}}

` + tr("Flags:") + `
{{.LocalFlags.FlagUsages | trimTrailingWhitespaces}}{{end}}
`
}

// mcpToolDependencies are optional tool backends.
type mcpToolDependencies struct {
	allowed       map[string]struct{}
	confirmClient *confirmclient.Client
	search        mcpAPISearchModule
	scriptRunner  mcpScriptRunner
	// feishuCallback serves the Feishu card callback when strong
	// confirmation is enabled.
	feishuCallback http.Handler
	// requesterMetaKey is the tools/call _meta key holding the requester.
	requesterMetaKey   string
	feishuIdentityType string
}

func runMCP(parent context.Context, options mcpCommandOptions) error {
	if err := validateMCPOAuthOptions(options); err != nil {
		return err
	}
	invoker, err := newReloadingVolcengineMCPInvoker(runtimeConfig(), options.Profile, options.Region)
	if err != nil {
		return err
	}
	dependencies, err := newMCPToolDependencies(parent, options, invoker)
	if err != nil {
		return err
	}
	strong, err := newStrongConfirmRuntime(options)
	if err != nil {
		return err
	}
	if options.UserDeviceLogin && strong == nil {
		return errors.New("--user-device-login requires strong confirmation (static gateway token, Feishu and Redis)")
	}
	if strong != nil {
		defer strong.close()
		if options.UserDeviceLogin {
			invoker.deviceLogin, err = newMCPDeviceLogin(options, strong)
			if err != nil {
				return err
			}
		}
		invoker.confirmer = strong.confirmer
		dependencies.feishuCallback = strong.callback
	}
	if options.Transport == mcpTransportStdio {
		return runMCPStdio(invoker, dependencies)
	}
	if options.Port < 0 || options.Port > 65535 {
		return fmt.Errorf("MCP port must be between 0 and 65535")
	}
	listener, err := net.Listen("tcp", net.JoinHostPort(options.Host, strconv.Itoa(options.Port)))
	if err != nil {
		return fmt.Errorf("listen for MCP: %w", err)
	}
	defer listener.Close()

	baseURL, err := resolveMCPBaseURL(options.BaseURL, options.Host, listener.Addr())
	if err != nil {
		return err
	}
	if options.OAuth && options.BaseURL == "" && isWildcardMCPHost(options.Host) {
		return fmt.Errorf("--base-url is required with OAuth when listening on a wildcard host")
	}
	if options.OAuth {
		parsedBaseURL, _ := url.Parse(baseURL)
		if parsedBaseURL.Scheme != "https" && !(parsedBaseURL.Scheme == "http" && isLoopbackMCPHostname(parsedBaseURL.Hostname())) {
			if !options.OAuthAllowInsecureBaseURL || parsedBaseURL.Scheme != "http" {
				return fmt.Errorf("--base-url must use HTTPS with OAuth unless it is loopback")
			}
			fmt.Fprintln(os.Stderr, "WARNING: --oauth-allow-insecure-base-url: OAuth access tokens are sent over plain HTTP; use this for development only")
		}
	}

	ctx, stop := signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runMCPHTTP(ctx, listener, baseURL, options, invoker, dependencies)
}

func newMCPToolDependencies(ctx context.Context, options mcpCommandOptions, invoker *volcengineMCPInvoker) (mcpToolDependencies, error) {
	dependencies := mcpToolDependencies{
		confirmClient: options.confirmClient, allowed: requesterAllowlist(options.ConfirmAllowRequesters),
		search: apisearch.New(clientUserAgent(os.LookupEnv)), requesterMetaKey: options.RequesterMetaKey, feishuIdentityType: options.FeishuIdentityType,
	}
	if !options.EnableRunScript {
		return dependencies, nil
	}
	// Trust boundary: local run_script executes Python with this user's
	// privileges. It is only offered to the local stdio client that started
	// the server, never to network transports.
	if options.Transport != mcpTransportStdio {
		return mcpToolDependencies{}, errors.New(tr("--enable-run-script is only supported with the stdio transport; network transports would expose local code execution"))
	}
	// Select the interpreter once at startup and reuse it for every run;
	// fail fast when none is usable. Nothing is downloaded.
	interpreter, err := resolveScriptPython(ctx, options.ScriptPython)
	if err != nil {
		return mcpToolDependencies{}, err
	}
	dependencies.scriptRunner = &localScriptRunner{invoker: invoker, interpreter: interpreter}
	return dependencies, nil
}

func runMCPStdio(invoker mcpAPIInvoker, dependencies mcpToolDependencies) error {
	serverTransport := transport.NewStdioServerTransport(transport.WithStdioServerOptionLogger(quietMCPLogger{}))
	mcpServer, err := newMCPServer(serverTransport, invoker, dependencies)
	if err != nil {
		return err
	}
	return mcpServer.Run()
}

func runMCPHTTP(ctx context.Context, listener net.Listener, baseURL string, options mcpCommandOptions, invoker mcpAPIInvoker, dependencies mcpToolDependencies) error {
	mux := http.NewServeMux()
	var serverTransport transport.ServerTransport
	var managed *mcp.Server
	endpoint := ""
	base, err := url.Parse(baseURL)
	if err != nil {
		return fmt.Errorf("invalid MCP base URL: %w", err)
	}
	basePath := base.Path

	switch options.Transport {
	case mcpTransportSSE:
		endpoint = "/sse"
		endpointRoute := joinMCPRoute(basePath, endpoint)
		messageRoute := joinMCPRoute(basePath, "/message")
		messageEndpoint := joinMCPURL(baseURL, "/message")
		createdTransport, handler, err := transport.NewSSEServerTransportAndHandler(messageEndpoint, transport.WithSSEServerTransportAndHandlerOptionLogger(quietMCPLogger{}))
		if err != nil {
			return err
		}
		serverTransport = createdTransport
		mux.Handle(endpointRoute, handler.HandleSSE())
		mux.Handle(messageRoute, handler.HandleMessage())
	case mcpTransportStreamableHTTP:
		endpoint = "/mcp"
		endpointRoute := joinMCPRoute(basePath, endpoint)
		if options.confirmClient != nil {
			// 2025-11-25 supports server-initiated URL and form elicitation.
			managed = mcp.NewServer(&mcp.Implementation{Name: "volcengine-cli", Version: clientVersion},
				&mcp.ServerOptions{SupportedProtocolVersions: []string{"2025-11-25"}})
			registrar := mcpServerRegistrar{managed: managed, client: options.confirmClient, allowed: dependencies.allowed}
			registerMCPTools(registrar, rootSupport, invoker, docs.New(docsUserAgent(os.LookupEnv)), dependencies.search, nil, dependencies.requesterMetaKey, dependencies.feishuIdentityType)
			mux.Handle(endpointRoute, confirmclient.ManagedHTTP(managed, options.StaticToken))
			break
		}
		createdTransport, handler, err := transport.NewStreamableHTTPServerTransportAndHandler(
			transport.WithStreamableHTTPServerTransportAndHandlerOptionLogger(quietMCPLogger{}),
			transport.WithStreamableHTTPServerTransportAndHandlerOptionStateMode(transport.Stateless),
		)
		if err != nil {
			return err
		}
		serverTransport = createdTransport
		mux.Handle(endpointRoute, handler.HandleMCP())
	default:
		return fmt.Errorf("HTTP server cannot use transport %q", options.Transport)
	}

	var mcpServer *server.Server
	if serverTransport != nil {
		mcpServer, err = newMCPServer(serverTransport, invoker, dependencies)
		if err != nil {
			return err
		}
	}

	resource := joinMCPURL(baseURL, endpoint)
	metadataURL, metadataPath, err := mcpProtectedResourceMetadataLocation(resource)
	if err != nil {
		return err
	}
	var oauthMiddleware func(http.Handler) http.Handler
	var oauthProxy *mcpOAuthProxy
	if options.OAuth {
		var verifier mcpTokenVerifier
		var authorizationServer string
		if options.OAuthUpstream.configured() {
			if options.OAuthIssuer != "" || options.OAuthAuthorizationServer != "" || options.OAuthAudience != "" || len(options.OAuthScopes) > 0 {
				return fmt.Errorf("the OAuth proxy (--oauth-upstream-*) cannot be combined with --oauth-issuer, --oauth-authorization-server, --oauth-audience or --oauth-scopes")
			}
			oauthProxy, err = newMCPOAuthProxy(options.OAuthUpstream, baseURL, nil)
			if err != nil {
				return err
			}
			verifier, authorizationServer = oauthProxy.verifier, oauthProxy.issuer
		} else {
			jwtVerifier, authorizationServerMetadata, err := newMCPJWTVerifier(mcpOAuthConfig{
				Issuer: options.OAuthIssuer, AuthorizationServer: options.OAuthAuthorizationServer,
				Audience: options.OAuthAudience, Resource: resource,
			})
			if err != nil {
				return err
			}
			verifier, authorizationServer = jwtVerifier, authorizationServerMetadata.Issuer
			if options.OAuthAuthorizationServer != "" {
				authorizationServer = options.OAuthAuthorizationServer
			}
		}
		oauthMiddleware = mcpOAuthMiddleware(verifier, metadataURL, options.OAuthScopes)
		mux.Handle(metadataPath, mcpProtectedResourceMetadataHandler(mcpProtectedResourceMetadata{
			Resource: resource, AuthorizationServers: []string{authorizationServer},
			ScopesSupported: options.OAuthScopes, BearerMethodsSupported: []string{"header"},
		}))
	}

	securedMux := newMCPSecuredMux(mux, baseURL, basePath, endpoint, options, oauthMiddleware, oauthProxy, metadataPath, dependencies.feishuCallback)

	httpServer := &http.Server{
		Handler:           securedMux,
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 * 1024,
	}
	var transportErr chan error
	if mcpServer != nil {
		transportErr = make(chan error, 1)
		go func() { transportErr <- mcpServer.Run() }()
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- httpServer.Serve(listener) }()
	fmt.Fprintf(os.Stderr, "Volcano Engine MCP server listening at %s\n", resource)

	var result error
	select {
	case <-ctx.Done():
	case err := <-serveErr:
		if err != nil && err != http.ErrServerClosed {
			result = err
		}
	case err := <-transportErr:
		if err != nil {
			result = err
		}
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	httpShutdownErr := make(chan error, 1)
	go func() { httpShutdownErr <- httpServer.Shutdown(shutdownCtx) }()
	if managed != nil {
		for session := range managed.Sessions() {
			session.Close()
		}
	} else if err := mcpServer.Shutdown(shutdownCtx); result == nil && err != nil {
		result = err
	}
	if err := <-httpShutdownErr; result == nil && err != nil {
		result = err
	}
	return result
}

// newMCPSecuredMux wraps the MCP routes with request metadata, authentication
// and HTTP security middleware. With strong confirmation enabled the routes
// require the static bearer token (instead of OAuth) and feishuCallback is
// registered unauthenticated: Feishu does not hold the token and the handler
// verifies the Feishu signature itself.
func newMCPSecuredMux(mux *http.ServeMux, baseURL, basePath, endpoint string, options mcpCommandOptions, oauthMiddleware func(http.Handler) http.Handler, oauthProxy *mcpOAuthProxy, metadataPath string, feishuCallback http.Handler) http.Handler {
	requesterHeader := strings.TrimSpace(options.RequesterHeader)
	if requesterHeader == "" {
		requesterHeader = defaultMCPRequesterHeader
	}
	if options.UserDeviceLogin || options.confirmClient != nil {
		// Only the authenticated gateway may populate the per-call _meta identity.
		requesterHeader = ""
	}
	authMiddleware := oauthMiddleware
	if strongConfirmEnabled(options) && options.confirmClient == nil {
		authMiddleware = mcpStaticTokenMiddleware(options.StaticToken)
	}
	securedMux := http.NewServeMux()
	for _, route := range []string{joinMCPRoute(basePath, endpoint), joinMCPRoute(basePath, "/message")} {
		if route == joinMCPRoute(basePath, "/message") && options.Transport != mcpTransportSSE {
			continue
		}
		handler := http.Handler(mux)
		if options.confirmClient != nil {
			// ManagedHTTP authenticates every request and binds its session
			// to the gateway. Never allow per-request cloud credentials.
			handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if len(r.Header.Values(mcpCredentialsHeader)) != 0 {
					http.Error(w, "credential override forbidden", http.StatusBadRequest)
					return
				}
				mux.ServeHTTP(w, r)
			})
		} else {
			handler = mcpRequestMetadataMiddleware(handler, requesterHeader)
		}
		if authMiddleware != nil {
			handler = authMiddleware(handler)
		}
		handler = mcpHTTPSecurityMiddleware(handler, baseURL)
		securedMux.Handle(route, handler)
	}
	if options.OAuth {
		// Protected Resource Metadata is public and read by browser-based
		// clients cross-origin.
		securedMux.Handle(metadataPath, mcpOAuthPublicMiddleware(mux))
	}
	if oauthProxy != nil {
		oauthProxy.register(securedMux, basePath)
	}
	if feishuCallback != nil {
		securedMux.Handle(joinMCPRoute(basePath, "/feishu/callback"), mcpHTTPSecurityMiddleware(feishuCallback, baseURL))
	}
	return securedMux
}

// validateMCPOAuthOptions rejects OAuth settings without --oauth: the
// server would otherwise start without any authentication although the
// operator meant to require it.
func validateMCPOAuthOptions(options mcpCommandOptions) error {
	if options.OAuth {
		return nil
	}
	if options.OAuthIssuer != "" || options.OAuthAuthorizationServer != "" || options.OAuthAudience != "" || len(options.OAuthScopes) > 0 ||
		options.OAuthUpstream.configured() || len(options.OAuthUpstream.RedirectURIs) > 0 || options.OAuthAllowInsecureBaseURL {
		return errors.New(tr("OAuth settings are configured but --oauth (VOLCENGINE_MCP_OAUTH) is not enabled; enable it or remove the OAuth settings"))
	}
	return nil
}

func newMCPServer(serverTransport transport.ServerTransport, invoker mcpAPIInvoker, dependencies mcpToolDependencies) (*server.Server, error) {
	if dependencies.confirmClient != nil {
		return nil, errors.New("managed confirmation requires streamable-http")
	}
	mcpServer, err := server.NewServer(
		serverTransport,
		server.WithServerInfo(protocol.Implementation{Name: "volcengine-cli", Version: clientVersion}),
		server.WithCapabilities(protocol.ServerCapabilities{Tools: &protocol.ToolsCapability{}}),
		server.WithLogger(quietMCPLogger{}),
	)
	if err != nil {
		return nil, err
	}
	registerMCPTools(mcpServerRegistrar{server: mcpServer}, rootSupport, invoker, docs.New(docsUserAgent(os.LookupEnv)), dependencies.search, dependencies.scriptRunner, dependencies.requesterMetaKey, dependencies.feishuIdentityType)
	return mcpServer, nil
}

func mcpHTTPSecurityMiddleware(next http.Handler, baseURL string) http.Handler {
	parsedBase, _ := url.Parse(baseURL)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
			parsedOrigin, err := url.Parse(origin)
			if err != nil || !strings.EqualFold(parsedOrigin.Scheme, parsedBase.Scheme) || !strings.EqualFold(parsedOrigin.Host, parsedBase.Host) {
				http.Error(w, "origin is not allowed", http.StatusForbidden)
				return
			}
		}
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, 4*1024*1024)
		}
		next.ServeHTTP(w, r)
	})
}

func resolveMCPBaseURL(configured, listenHost string, address net.Addr) (string, error) {
	if configured != "" {
		parsed, err := url.Parse(strings.TrimRight(configured, "/"))
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
			return "", fmt.Errorf("--base-url must be an absolute HTTP(S) URL")
		}
		return strings.TrimRight(parsed.String(), "/"), nil
	}
	port := ""
	if tcpAddress, ok := address.(*net.TCPAddr); ok {
		port = strconv.Itoa(tcpAddress.Port)
	} else {
		_, port, _ = net.SplitHostPort(address.String())
	}
	host := listenHost
	if host == "" {
		host = defaultMCPHost
	}
	return "http://" + net.JoinHostPort(host, port), nil
}

func joinMCPURL(baseURL, route string) string {
	parsed, err := url.Parse(baseURL)
	if err != nil {
		return strings.TrimRight(baseURL, "/") + "/" + strings.TrimLeft(route, "/")
	}
	parsed.Path = path.Join(parsed.Path, route)
	return parsed.String()
}

func joinMCPRoute(basePath, route string) string {
	joined := path.Join("/", basePath, route)
	if !strings.HasPrefix(joined, "/") {
		return "/" + joined
	}
	return joined
}

func mcpProtectedResourceMetadataLocation(resource string) (string, string, error) {
	parsed, err := url.Parse(resource)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return "", "", fmt.Errorf("invalid MCP resource URL")
	}
	resourcePath := strings.Trim(parsed.Path, "/")
	metadataPath := mcpOAuthMetadataPath
	if resourcePath != "" {
		metadataPath += "/" + resourcePath
	}
	metadata := &url.URL{Scheme: parsed.Scheme, Host: parsed.Host, Path: metadataPath}
	return metadata.String(), metadataPath, nil
}

func environmentOrDefault(name, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(name)); value != "" {
		return value
	}
	return fallback
}

func environmentIntOrDefault(name string, fallback int) (int, error) {
	value := strings.TrimSpace(os.Getenv(name))
	if value == "" {
		return fallback, nil
	}
	parsed, err := strconv.Atoi(value)
	if err != nil {
		return 0, fmt.Errorf("%s must be an integer", name)
	}
	return parsed, nil
}

func environmentBool(name string, fallback bool) (bool, error) {
	value := strings.TrimSpace(os.Getenv(name))
	if value == "" {
		return fallback, nil
	}
	parsed, err := strconv.ParseBool(value)
	if err != nil {
		return false, fmt.Errorf("%s must be true or false", name)
	}
	return parsed, nil
}

func splitMCPScopes(value string) []string {
	return strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' })
}

func isWildcardMCPHost(host string) bool {
	host = strings.Trim(host, "[]")
	return host == "" || host == "0.0.0.0" || host == "::"
}

func isLoopbackMCPHostname(host string) bool {
	host = strings.Trim(strings.ToLower(host), "[]")
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

type quietMCPLogger struct{}

func (quietMCPLogger) Debugf(string, ...interface{}) {}
func (quietMCPLogger) Infof(string, ...interface{})  {}
func (quietMCPLogger) Warnf(string, ...interface{})  {}
func (quietMCPLogger) Errorf(string, ...interface{}) {}

var _ pkg.Logger = quietMCPLogger{}
