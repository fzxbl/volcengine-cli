# ve mcp 飞书强确认（双重确认）Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 让 `ve mcp`（streamable-http）命中 `confirm` 规则的 `call_api` 操作，必须经发起人在飞书点确认才放行，模型用 `yes` 也绕不过。

**Architecture:** 在 MCP 专用路径的安全卡点注入一个 `mcpConfirmer`：命中 `ActionConfirm` 时同步阻塞，经飞书向发起人推交互卡片，用 Redis 发布订阅把放行信号跨副本送回被阻塞的 goroutine。发起人身份由可信上游经 header 传入；MCP 端点用静态 token 鉴权。全部 opt-in，未配齐则保持现有行为。

**Tech Stack:** Go 1.18；Redis 协调用 `github.com/redis/go-redis/v9`；飞书调用用标准库 `net/http`（不引 SDK）；测试用 `net/http/httptest` 与 `github.com/alicebob/miniredis/v2`。

**Spec:** [docs/superpowers/specs/2026-12-01-mcp-strong-confirm-feishu-design.md](../specs/2026-12-01-mcp-strong-confirm-feishu-design.md)

## Global Constraints

- **Opt-in**：飞书 app（app_id+app_secret+card encrypt key）、Redis、静态 token 三组都配齐才启用；缺齐则按现状运行，stdio 不受影响。
- 启用时**要求网络传输**（streamable-http / sse），拒绝 stdio；且**要求静态 token**；且**不得同时开 OAuth**（token 中间件与 OAuth 二选一）。配置不全或冲突一律**拒绝启动**并报明缺失项。
- 启用后 `yes` 参数对 `ActionConfirm` **彻底失效**，只走飞书确认。`ActionDeny` 仍是硬拒绝，**不经飞书**。
- **Fail closed**：超时、Redis/飞书错误、缺发起人身份、回调验签失败、点击人≠发起人 —— 一切不确定一律按**拒绝**返回。
- 强确认只覆盖 `call_api`；`run_script`（stdio-only）在范围外，不改其卡点。
- 不改 `ve` CLI 的交互式确认、不改 deny 语义、不改凭证/region 解析。
- 静态 token 比较用 `crypto/subtle.ConstantTimeCompare`。
- 飞书卡片回调验签算法：`sha256(timestamp + nonce + EncryptKey + rawBody)` 的 hex，与 `X-Lark-Signature` 常量时间比对。
- 发起人身份 header 默认名 `X-Volcengine-Requester`，值为飞书 **open_id**。
- confirm 超时默认 **300s**，可配。

## Review Focus

- `yes=true` 作用于 confirm 操作时，启用强确认后**必须不放行**（仍走飞书）→ Task 9 测试。
- 回调验签通过但**点击人 open_id ≠ 发起人** → 拒绝 → Task 8 测试。
- 回调**签名无效/伪造** → 丢弃、不放行 → Task 5（算法）+ Task 8（处理）测试。
- 审批**超时无人点** → 拒绝（绝不默认放行）→ Task 7 测试。
- confirm 操作**缺发起人 header** → 拒绝 → Task 7 测试。
- 回调**早于订阅建立**到达（竞态）→ 放行信号仍被收到 → Task 4 测试。

---

### Task 1: 配置项、flags 与启动校验

**Files:**
- Modify: `cmd/cmd_mcp.go`（`mcpCommandOptions` 结构与 flag/env 绑定段 `154-175` 附近）
- Create: `cmd/mcp_strong_confirm_config.go`
- Test: `cmd/mcp_strong_confirm_config_test.go`

**Interfaces:**
- Produces:
  - 在 `mcpCommandOptions` 增字段：`StaticToken string`、`FeishuAppID/FeishuAppSecret/FeishuCardEncryptKey string`、`RequesterHeader string`、`RedisAddr/RedisPassword string`、`RedisDB int`、`RedisKeyPrefix string`、`ConfirmTimeout time.Duration`。
  - `func strongConfirmEnabled(o mcpCommandOptions) bool` — 三组配置都非空时 true。
  - `func validateStrongConfirmOptions(o mcpCommandOptions) error` — 部分配置/传输非网络/缺 token/与 OAuth 冲突时返回带缺失项的错误。

- [ ] **Step 1: 写失败测试** `TestValidateStrongConfirmOptions`（表驱动）：全配齐 + streamable-http + token，无 OAuth → nil；只配飞书不配 Redis → err 含 "redis"；启用但 transport=stdio → err 含 "stdio"；启用但 `OAuth=true` → err 含 "oauth"；启用但 `StaticToken==""` → err 含 "token"。另 `TestStrongConfirmEnabled`：三组全空 → false；全配齐 → true。
- [ ] **Step 2: 运行测试确认失败** `go test ./cmd/ -run 'TestValidateStrongConfirmOptions|TestStrongConfirmEnabled' -v` → FAIL（未定义）。
- [ ] **Step 3: 实现** 两个函数于 `cmd/mcp_strong_confirm_config.go`，并在 `cmd/cmd_mcp.go` 增字段、绑定 flag（`--mcp-token`/`--feishu-app-id`/…/`--confirm-timeout`，默认 `RequesterHeader="X-Volcengine-Requester"`、`ConfirmTimeout=300s`）与对应 `VOLCENGINE_MCP_*` env 回退，风格对齐现有 `--oauth-*`。
- [ ] **Step 4: 运行测试确认通过**；再 `go build ./...`。
- [ ] **Step 5: Commit** `feat(mcp): strong-confirm config flags and startup validation`

---

### Task 2: 静态 token 鉴权中间件

**Files:**
- Create: `cmd/mcp_static_token.go`
- Test: `cmd/mcp_static_token_test.go`

**Interfaces:**
- Produces: `func mcpStaticTokenMiddleware(token string) func(http.Handler) http.Handler` — 校验 `Authorization: Bearer <token>`，`subtle.ConstantTimeCompare`，不符返回 401 并终止。

- [ ] **Step 1: 写失败测试** `TestMcpStaticTokenMiddleware`：无 header → 401 且未触达下游；错 token → 401；对 token → 200 且下游被调用。用 `httptest`。
- [ ] **Step 2: 运行确认失败**。
- [ ] **Step 3: 实现** 中间件。
- [ ] **Step 4: 运行确认通过**。
- [ ] **Step 5: Commit** `feat(mcp): static bearer token middleware`

---

### Task 3: 发起人身份 header 解析

**Files:**
- Modify: `cmd/mcp_config.go`（`mcpRequestMetadata` 结构、`parseMCPRequestMetadata`、`mcpRequestMetadataMiddleware`）
- Test: `cmd/mcp_config_test.go`

**Interfaces:**
- Produces: `mcpRequestMetadata` 增 `Requester string`；中间件按配置的 header 名读取（trim、设长度上限如 256），存入 metadata，经已有 `mcpRequestMetadataFromContext(ctx)` 读出。
- Consumes: 复用 Task 1 的 `RequesterHeader`。

- [ ] **Step 1: 写失败测试** `TestParseRequesterHeader`：给定 header 名与值 → `metadata.Requester` 等于 trim 后值；超长被截断/拒绝；缺失 → 空串。
- [ ] **Step 2: 运行确认失败**。
- [ ] **Step 3: 实现** 解析，注入 context（中间件需知道 header 名，构造时传入）。
- [ ] **Step 4: 运行确认通过**。
- [ ] **Step 5: Commit** `feat(mcp): parse trusted requester identity header`

---

### Task 4: Redis 待批协调

**Files:**
- Create: `cmd/mcp_confirm_store.go`
- Test: `cmd/mcp_confirm_store_test.go`
- Modify: `go.mod`/`go.sum`（加 `redis/go-redis/v9`、测试加 `alicebob/miniredis/v2`）

**Interfaces:**
- Produces:
  ```go
  type pendingRecord struct { Requester, Product, Action, Region string }
  type confirmDecision struct { Approved bool; Operator string }
  type pendingStore interface {
      CreatePending(ctx context.Context, token string, rec pendingRecord, ttl time.Duration) error
      GetPending(ctx context.Context, token string) (pendingRecord, bool, error)
      Wait(ctx context.Context, token string, timeout time.Duration) (confirmDecision, error)
      PublishResult(ctx context.Context, token string, d confirmDecision) error
  }
  type redisPendingStore struct { /* client, keyPrefix */ }
  ```
  `Wait`：先 `SUBSCRIBE confirm:<token>`，**订阅建立后再 GET 结果键**（防竞态），`select` 频道消息 / 超时 / `ctx.Done()`；超时与取消均返回 `confirmDecision{Approved:false}` 且 error 标明原因。`PublishResult`：`SET result:<token>`（`NX`、带 TTL）+ `PUBLISH confirm:<token>`。键名用 `RedisKeyPrefix`。

- [ ] **Step 1: 写失败测试**（用 miniredis）：`TestWaitReceivesPublishedApproval`（先 CreatePending，goroutine 延迟 PublishResult approve，Wait 得 Approved=true）；`TestWaitRaceResultBeforeSubscribe`（先 PublishResult 再 Wait，仍得到结果——验证订阅后补查键）；`TestWaitTimeoutReturnsReject`（无 publish，超时 → Approved=false + 超时 error）；`TestGetPendingRoundTrip`。
- [ ] **Step 2: 运行确认失败**。
- [ ] **Step 3: 实现** `redisPendingStore`。
- [ ] **Step 4: 运行确认通过** `go test ./cmd/ -run 'TestWait|TestGetPending' -v`。
- [ ] **Step 5: Commit** `feat(mcp): redis pending-confirmation store`

---

### Task 5: 飞书客户端与回调验签

**Files:**
- Create: `cmd/mcp_feishu.go`
- Test: `cmd/mcp_feishu_test.go`

**Interfaces:**
- Produces:
  ```go
  type confirmOperation struct { Product, Action, Region, Requester string; Params map[string]interface{} }
  type feishuClient struct { /* appID, appSecret, http client, token cache */ }
  func newFeishuClient(appID, appSecret string) *feishuClient
  func (c *feishuClient) SendConfirmCard(ctx context.Context, openID, token string, op confirmOperation) error
  func verifyFeishuCardSignature(timestamp, nonce, encryptKey, rawBody, signature string) bool
  ```
  `SendConfirmCard`：取/缓存 `tenant_access_token`，调消息接口发交互卡片（`receive_id_type=open_id`），按钮 `同意`/`拒绝`，action `value` 内含 `token` 与选择。卡片展示 product/action/region/参数摘要/发起人（参数**脱敏并截断**，不得含 AK/SK/敏感明文）。

- [ ] **Step 1: 写失败测试**：`TestVerifyFeishuCardSignature`（已知向量：给定 ts/nonce/key/body 算出期望签名，匹配 → true；篡改 body → false；大小写/空值 → false）；`TestSendConfirmCard`（用 httptest 顶替飞书域名，断言 token 获取被调用一次且被缓存、卡片请求体含 token 与按钮、`receive_id_type=open_id`）。
- [ ] **Step 2: 运行确认失败**。
- [ ] **Step 3: 实现**（飞书 base URL 可注入，供测试指向 httptest）。
- [ ] **Step 4: 运行确认通过**。
- [ ] **Step 5: Commit** `feat(mcp): feishu client and card-callback signature verify`

---

### Task 6: 审计日志

**Files:**
- Create: `cmd/mcp_confirm_audit.go`
- Test: `cmd/mcp_confirm_audit_test.go`

**Interfaces:**
- Produces:
  ```go
  type confirmAuditEvent struct {
      Token, Requester, Operator, Product, Action, Region, Decision, Replica, APIError string
      ParamsDigest string; RequestedAt, DecidedAt time.Time
  }
  type confirmAuditor interface { Log(e confirmAuditEvent) }
  func newJSONConfirmAuditor(w io.Writer) confirmAuditor
  ```
  每事件输出**一行结构化 JSON**，字段名稳定；`Decision ∈ {approved, rejected, timeout}`。

- [ ] **Step 1: 写失败测试** `TestJSONConfirmAuditorWritesLine`：写入一个 event → 输出可 `json.Unmarshal` 回、字段齐全、`Decision` 原样。
- [ ] **Step 2: 运行确认失败**。
- [ ] **Step 3: 实现**。
- [ ] **Step 4: 运行确认通过**。
- [ ] **Step 5: Commit** `feat(mcp): structured confirmation audit logger`

---

### Task 7: 确认器（组合 Redis + 飞书 + 审计）

**Files:**
- Create: `cmd/mcp_confirmer.go`
- Test: `cmd/mcp_confirmer_test.go`

**Interfaces:**
- Consumes: Task 4 `pendingStore`、Task 5 `feishuClient`/`confirmOperation`、Task 6 `confirmAuditor`。
- Produces:
  ```go
  type mcpConfirmer interface { Confirm(ctx context.Context, op confirmOperation) (bool, error) }
  type feishuConfirmer struct { store pendingStore; feishu *feishuClient; auditor confirmAuditor; timeout time.Duration; replica string }
  func (c *feishuConfirmer) Confirm(ctx context.Context, op confirmOperation) (bool, error)
  ```
  `Confirm`：`op.Requester==""` → 审计 rejected、返回 `(false, err)`；否则生成 token、`CreatePending`（含 Requester）、`SendConfirmCard`、`Wait`；按结果审计 approved/rejected/timeout；返回 `decision.Approved`。发卡失败 → fail closed（false）。

- [ ] **Step 1: 写失败测试**（用 fake `pendingStore` 与 fake/httptest 飞书）：`TestConfirmApproved`（Wait 返 approve → true 且审计 approved）；`TestConfirmRejected`；`TestConfirmTimeoutRejects`（Wait 超时 → false 且审计 timeout）；`TestConfirmMissingRequesterRejects`（Requester 空 → false，未发卡）；`TestConfirmSendCardFailureRejects`。
- [ ] **Step 2: 运行确认失败**。
- [ ] **Step 3: 实现**。
- [ ] **Step 4: 运行确认通过**。
- [ ] **Step 5: Commit** `feat(mcp): feishu strong-confirmation confirmer`

---

### Task 8: 飞书回调处理器

**Files:**
- Create: `cmd/mcp_feishu_callback.go`
- Test: `cmd/mcp_feishu_callback_test.go`

**Interfaces:**
- Consumes: Task 4 `pendingStore`、Task 5 `verifyFeishuCardSignature`、Task 6 `confirmAuditor`。
- Produces: `func newFeishuCallbackHandler(store pendingStore, encryptKey string, auditor confirmAuditor) http.Handler`
  - `challenge` 握手原样回；
  - 验签失败 → 丢弃（400/200 不放行）；
  - 解出 `token`、点击人 `operator open_id`、按钮选择；`GetPending` 取发起人；**operator≠Requester → 按 reject** 处理并审计；
  - `PublishResult`（approve/reject）；重复点击因 `SET NX` 幂等。

- [ ] **Step 1: 写失败测试**（httptest + miniredis 或 fake store）：`TestCallbackChallenge`；`TestCallbackBadSignatureIgnored`（不 publish、不放行）；`TestCallbackOperatorMismatchRejects`（验签过但 operator≠requester → publish reject）；`TestCallbackApprovePublishes`（operator==requester + 同意 → publish approve）；`TestCallbackDuplicateIdempotent`。
- [ ] **Step 2: 运行确认失败**。
- [ ] **Step 3: 实现**。
- [ ] **Step 4: 运行确认通过**。
- [ ] **Step 5: Commit** `feat(mcp): feishu card callback handler`

---

### Task 9: 把确认器接进 CallAPI 安全卡点

**Files:**
- Modify: `cmd/mcp_call.go`（`volcengineMCPInvoker` 结构、`CallAPI` 的 `enforceGivenSafetyPolicy` 段 `78-84`）
- Create: `cmd/mcp_call_confirm.go`（卡点分发辅助）
- Test: `cmd/mcp_call_confirm_test.go`

**Interfaces:**
- Consumes: Task 7 `mcpConfirmer`/`confirmOperation`、Task 3 `mcpRequestMetadata.Requester`。
- Produces: `volcengineMCPInvoker` 增 `confirmer mcpConfirmer`（nil=现状）。新辅助 `func (i *volcengineMCPInvoker) enforceMCPSafety(ctx, policy *safety.Policy, product, action, region string, params map[string]interface{}, yes bool) error`：`policy.Check` → deny 返回 denied 错误；confirm 且 `i.confirmer!=nil` → 用 `mcpRequestMetadataFromContext(ctx).Requester` 组 `confirmOperation`、`Confirm`，未放行返回确认错误（**忽略 `yes`**）；confirm 且 confirmer==nil → 走原 `enforceGivenSafetyPolicy`（保留 `yes` 旧语义）；allow → nil。`CallAPI` 改调此辅助。

- [ ] **Step 1: 写失败测试**（fake confirmer + 测试用 policy）：`TestCallAPIStrongConfirmApprovedProceeds`；`TestCallAPIStrongConfirmRejectedBlocks`；`TestCallAPIStrongConfirmYesDoesNotBypass`（confirmer 在场 + `yes=true` + confirm 规则 → 仍调 confirmer、拒绝即阻止）；`TestCallAPIDenyStillHardDenied`（不调 confirmer）；`TestCallAPINoConfirmerKeepsYesBehavior`。可对 SDK 调用打桩/用 unsupported-action 早返回隔离，只验卡点分支。
- [ ] **Step 2: 运行确认失败**。
- [ ] **Step 3: 实现**。
- [ ] **Step 4: 运行确认通过**。
- [ ] **Step 5: Commit** `feat(mcp): enforce feishu strong-confirm at call_api gate`

---

### Task 10: HTTP 装配接线

**Files:**
- Modify: `cmd/cmd_mcp.go`（`runMCPHTTP`、`newMCPToolDependencies` 或命令 `RunE` 处）
- Test: `cmd/mcp_strong_confirm_wiring_test.go`

**Interfaces:**
- Consumes: Task 1 校验/开关、Task 2 token 中间件、Task 4/5/6/7 构件、Task 8 回调、Task 9 `confirmer` 字段。
- Produces: 启用强确认时：构建 `redisPendingStore`、`feishuClient`、JSON auditor、`feishuConfirmer`，赋给 invoker 的 `confirmer`；在 `securedMux` 的 MCP 路由前挂 `mcpStaticTokenMiddleware`（替代 OAuth）；在 `mux` 注册 `/feishu/callback`（走 `basePath`，**不**套 token 中间件）；启动前调 `validateStrongConfirmOptions` 失败则 `return err`。

- [ ] **Step 1: 写失败测试** `TestStrongConfirmWiringRejectsBadConfig`（部分配置 → 启动函数返回错误）；`TestFeishuCallbackRouteRegisteredUnsecured`（启用后 `/feishu/callback` 存在且不要求 bearer token，而 MCP 路由要求）。可把 `runMCPHTTP` 的路由装配抽成可测函数返回 `http.Handler`。
- [ ] **Step 2: 运行确认失败**。
- [ ] **Step 3: 实现** 接线。
- [ ] **Step 4: 运行确认通过**；`go build ./...`；`go test ./cmd/... ./internal/... -v`。
- [ ] **Step 5: Commit** `feat(mcp): wire feishu strong-confirm into streamable-http server`

---

## 备注（实现者自由裁量）

- Redis 连接池参数、key 命名细节、飞书卡片视觉排版、参数摘要脱敏规则、审计落地目的地（默认 stderr JSON，可换 sink）、`replica` 标识取值（如 `HOSTNAME`/Pod IP）：按仓库习惯定。
- 若 `redis/go-redis/v9` 的最低 Go 版本高于 1.18，需先与维护者确认是否抬 `go.mod` 的 go directive，再选兼容版本。
