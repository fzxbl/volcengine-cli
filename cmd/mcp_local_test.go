package cmd

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/fzxbl/mcp-toolify/confirmclient"
)

// TestLocalMCP runs the real managed MCP handlers against loopback fixtures.
// The cross-repository test starts this binary with -test.run=^TestLocalMCP$.
func TestLocalMCP(t *testing.T) {
	port := os.Getenv("VE_TEST_PORT")
	if port == "" {
		t.Skip("set VE_TEST_PORT for local A2A integration")
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		t.Fatal("invalid VE_TEST_PORT")
	}
	o := mcpCommandOptions{
		Transport: mcpTransportStreamableHTTP, StaticToken: os.Getenv("VOLCENGINE_MCP_TOKEN"),
		ConfirmAllowRequesters: parseConfirmAllowRequesters(os.Getenv(confirmAllowRequestersEnvironment)),
		ConfirmTimeout:         defaultMCPConfirmTimeout, FeishuIdentityType: "user_id",
		UserDeviceLogin: true, RedisAddr: miniredis.RunT(t).Addr(),
	}
	var err error
	o.confirmClient, err = confirmclient.FromEnv(o.StaticToken)
	if err != nil || o.confirmClient == nil {
		t.Fatal("valid MCP_CONFIRM_CONFIG required")
	}
	origin, err := url.Parse(o.confirmClient.URL)
	if err != nil || origin.Hostname() != "127.0.0.1" {
		t.Fatal("confirmation service must use 127.0.0.1")
	}
	for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy", "VOLCENGINE_LOGIN_HEADERS", "VOLCENGINE_ENDPOINT_RESOLVER", "VOLCENGINE_PROFILE"} {
		t.Setenv(name, "")
	}
	cloud := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case consoleDeviceAuthorizationPath:
			fmt.Fprint(w, `{"device_code":"ve-local-device","user_code":"VE-TEST","verification_uri":"https://signin.volcengine.com/authorize/oauth/device?trace_id=sample","expires_in":300,"interval":1}`)
		case consoleTokenPath:
			if r.FormValue("device_code") != "ve-local-device" {
				http.Error(w, `{"error":"access_denied"}`, http.StatusBadRequest)
				return
			}
			data, _ := json.Marshal(STSCredentials{AccessKeyID: "ve-local", SecretAccessKey: "test", SessionToken: "ve-local-session"})
			json.NewEncoder(w).Encode(ConsoleTokenResponse{AccessToken: string(data), ExpiresIn: 900, RefreshToken: "ve-local-refresh"})
		case "/":
			if r.FormValue("Action") != "DescribeInstances" || !strings.Contains(r.Header.Get("Authorization"), "Credential=ve-local/") || r.Header.Get("X-Security-Token") != "ve-local-session" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			fmt.Fprint(w, `{"ResponseMetadata":{"RequestId":"ve-entry-test","Action":"DescribeInstances","Service":"ecs"},"Result":{"Instances":[{"InstanceId":"i-ve-entry-test"}]}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer cloud.Close()
	t.Setenv("VOLCENGINE_ENDPOINT", cloud.URL)
	t.Setenv("VOLCENGINE_MCP_DEVICE_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	runtime, err := newStrongConfirmRuntime(o)
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.close()
	login, err := newMCPDeviceLogin(o, runtime)
	if err != nil {
		t.Fatal(err)
	}
	login.console = NewConsoleOAuthClient(&ConsoleOAuthClientConfig{EndpointURL: cloud.URL})
	invoker := &volcengineMCPInvoker{deviceLogin: login, confirmer: runtime.confirmer}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	deps, err := newMCPToolDependencies(ctx, o, invoker)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:"+port)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	fmt.Fprintln(os.Stderr, "VE_TEST_READY")
	if err := runMCPHTTP(ctx, listener, "http://"+listener.Addr().String(), o, invoker, deps); err != nil {
		t.Fatal(err)
	}
}
