# ve mcp 飞书强确认(双重确认)设计

日期：2026-12-01
状态：待评审
面向读者：在 volcengine-cli 实现本特性的 Go 工程师

## 背景与动机（Why）

`ve mcp` 的安全策略对命中 `confirm` 规则的操作，现在是**荣誉制弱拦截**：

- 卡点在 [cmd/mcp_call.go:82](../../../cmd/mcp_call.go) 的 `enforceGivenSafetyPolicy(...)`，
  最终落到 [internal/safety/check.go:40-43](../../../internal/safety/check.go)：命中
  `ActionConfirm` 时，只要 `skipConfirm` 为真就直接 `return nil` 放行。
- `skipConfirm` 来自 MCP 工具 `call_api` / `run_script` 的 `yes` 布尔参数
  （[cmd/mcp_server.go:190](../../../cmd/mcp_server.go)、
  [cmd/mcp_script.go:66](../../../cmd/mcp_script.go)），**这个参数由模型自己填**。

因此提示词注入或推理异常只要在首次调用就把 `yes=true` 填上，即可绕过确认。`deny`
规则是硬拒绝、绕不过；但 `confirm` 规则等于没有真正的人工闸门。

本特性把 `confirm` 的闸门从「模型能填的参数」换成「带外的人工放行」：命中 confirm 时
**同步阻塞**该请求，向**发起人本人**推送飞书交互卡片，本人点确认后才放行。模型不参与
放行决策，也无法绕过。这是一个 **double confirm**：agent 发起，人确认。

## 目标（Goals）

- 命中 confirm 规则的 MCP 操作，必须经过发起人在飞书上的显式人工放行才执行。
- 启用强确认后，`yes` 参数对 confirm 规则**彻底失效**，不存在模型可控的放行路径。
- 支持 streamable-http **多副本**部署（放行信号经 Redis 发布订阅回到被阻塞的副本）。
- 每次审批留**持久化审计日志**，可回溯：谁发起、什么操作、谁的决策、何时、结果。
- 鉴权：MCP 端点用**静态 token** 保护，只对唯一可信上游开放。

## 非目标 / 反目标（Non-goals / Anti-goals）

- 不改 `ve` CLI 的交互式确认行为（[internal/safety/check.go:50-64](../../../internal/safety/check.go)
  的终端提示分支）。威胁模型只针对 MCP 的「模型绕过」。
- 不引入 OAuth / JWT。上游通过 header 传入发起人身份，**默认信任**（见"信任模型"）。
- **反目标：任何超时或异常默认放行**。一切不确定一律按拒绝处理（fail closed）。
- 不把 `deny` 规则改成走飞书——deny 仍是硬拒绝，不可被任何放行解锁。
- 不改 spill / 本地存储模型；不改凭证解析与 region 解析逻辑。
- 不做审批人之外的第三方代批、不做多级审批流（本期只有"发起人本人确认"一档）。
- 不纳入 `run_script`：它是 stdio-only（网络传输下禁止启用），不在 http 强确认的威胁面内。

## 信任模型（关键前提）

- MCP **只暴露给这一个可信上游 agent**。端点由**静态共享 token** 保护；无 token 或 token
  不符一律拒绝。
- 发起人身份由上游**经 HTTP header 传入**，MCP **默认信任**该 header（上游在可信边界内）。
  身份值用于：①路由飞书卡片给本人；②写入审计。
- 因为只有一个可信上游持有 token，header 身份不需要再经密码学验证；token 鉴权是这条信任链
  的根。**token 必须和强确认绑定**：强确认启用时若未配置 token，服务拒绝启动。

## 约束（Constraints）

- 飞书交互卡片的回调地址是**应用级单一固定 URL**，不能每张卡片指定不同地址。所以按钮回调
  会被负载均衡随机打到某个副本，未必是持有阻塞 goroutine 的副本 → 需要 Redis 跨副本协调
  （见"方案"）。
- 同步阻塞下，等待的 goroutine 被钉在处理该请求的副本上；放行信号必须回到那个副本。
- 强确认**只覆盖 `call_api`**，闸门在 [cmd/mcp_call.go:70](../../../cmd/mcp_call.go) 的
  `CallAPI`。`run_script` 走的是**另一条**卡点 `checkScriptSafetyPolicy`
  （[cmd/script_run.go:52](../../../cmd/script_run.go)），**不**经过 `CallAPI`；但它是
  **stdio-only**（[cmd/cmd_mcp.go:250](../../../cmd/cmd_mcp.go) 明确禁止网络传输启用
  `--enable-run-script`），而强确认是 http 多副本场景，二者天然不共存。故 `run_script`
  在强确认范围外，无需改其卡点（见非目标）。
- streamable-http 的 HTTP server 有共享 `*http.ServeMux`，OAuth 代理用
  [cmd/mcp_oauth_proxy.go:178](../../../cmd/mcp_oauth_proxy.go) `register(mux, basePath)`
  往上挂路由。飞书回调路由与 token 中间件照此接入。
- 现成的「受信 header → context」范式见 [cmd/mcp_config.go:56](../../../cmd/mcp_config.go)
  `parseMCPRequestMetadata`（读 `X-Volcengine-Credentials`，base64 JSON，有大小上限），
  注入 context 后由 [cmd/mcp_call.go:85](../../../cmd/mcp_call.go) `mcpRequestMetadataFromContext`
  读出。发起人身份 header 复用这套范式。

## 方案（Approaches）

### 多副本协调：已选 B1（Redis 发布订阅）

考虑过三种协调方式，已与用户确认选 B1：

- **B1 Redis 发布订阅（选定）**：命中 confirm → 在 Redis 建待批记录（key 带 TTL）→ 被阻塞
  的 goroutine 订阅 `confirm:<token>` 频道。回调落在任意副本都 `SET` 结果键并 `PUBLISH`
  到该频道。阻塞方收到即放行/拒绝。无需副本可直连、无需反向代理。代价：引入 Redis 依赖。
- B2 属主地址编进卡片 value + 跨副本反代：无 Redis，但需副本可直连地址（SelfAddr）+ peer
  发现（headless service + DNS），运维更重。否决（用户已有/倾向 Redis）。
- B3 不阻塞、返回"待批"让模型轮询：违背"同步阻塞"，且把一条路径交回模型、削弱"模型无法
  绕过"的保证。否决。

### 为何独立实现而非挂到 mcp-toolify

调研过把 MCP 挂到 `~/repos/tools` 底层的 mcp-toolify。结论：toolify 是**编译期 Go 框架**，
工具以 Go 包形式编进自身二进制，不是网络层 MCP 网关；"挂载"等于把 ve 全部 MCP 工具移植进
toolify，造出第二份真源。且 toolify 的多副本 owner 路由是为 spill 的 owned-id 工具调用设计
的，**不会自动覆盖飞书这个原始 inbound webhook**。而 B1 的 Redis 协调是一个小而清楚的增量，
卡点、SDK 调用、安全策略都留在同一代码库同一 goroutine。故**保持 ve mcp 独立**。

## 已决定的实现要点（How）

以下为设计决定，交给实现者按此落地。

### 1. 启用开关与配置（opt-in，不破坏现状）

强确认是 MCP server 的一个开关。**仅当飞书 app、Redis、静态 token 三者都配齐时启用**；
未配齐则保持现有行为，本机 stdio 用户完全不受影响。配置走 flag + 环境变量，风格对齐现有
`--oauth-*` / `VOLCENGINE_MCP_*`（见 [cmd/cmd_mcp.go:154+](../../../cmd/cmd_mcp.go)）。需要：

- 静态鉴权 token（共享密钥）。
- 飞书 app_id / app_secret、回调验签用的 Verification Token，以及（若卡片回调启用加密）
  Encrypt Key。
- 请求人身份 header 名（默认 `X-Volcengine-Requester`，值为飞书 open_id，见下）。
- Redis 连接串、key 前缀、超时时长（默认 300s）。

启用时的启动校验：缺 token、缺 Redis、缺飞书凭证之一即**拒绝启动**并报明原因，避免"以为开了
其实没拦"。

### 2. 静态 token 鉴权中间件

新增一个非 OAuth 的鉴权中间件，挂在 MCP 端点前（与现有 OAuth 中间件二选一，不并存）。
校验 `Authorization: Bearer <token>` 是否等于配置的共享密钥，**常量时间比较**。失败返回 401。
飞书回调路由**不走**这个中间件（飞书不持有该 token），它走自己的飞书验签。

### 3. 请求人身份 header

照 [cmd/mcp_config.go:56](../../../cmd/mcp_config.go) 的范式，新增解析 `X-Volcengine-Requester`：
默认信任，去空白、设长度上限，存入 `mcpRequestMetadata`（[cmd/mcp_config.go:31](../../../cmd/mcp_config.go)）
并随 context 下传。值默认即飞书 **open_id**（上游可信、已知其用户与 open_id 映射，直接传最简单）。
缺失该 header 时：强确认启用下命中 confirm 的操作**无法路由审批人 → 按拒绝处理**。

### 4. 强确认闸门（核心）

改 [internal/safety/check.go](../../../internal/safety/check.go) 的 `ActionConfirm` 分支 /
或在 [cmd/mcp_call.go:82](../../../cmd/mcp_call.go) 的 MCP 专用路径注入一个"确认器"接口，使
MCP 路径在 `ActionConfirm` 时不再看 `skipConfirm`，而是：

1. 生成唯一 `token`。
2. 组装操作摘要：product、action、region、关键参数（脱敏/截断）、发起人身份、副本标识、时间。
3. 在 Redis 建待批记录（key `…:pending:<token>`，**含发起人 open_id**，供回调校验点击人；
   TTL = 超时 + 余量），`SUBSCRIBE confirm:<token>`，**订阅建立后再查一次结果键**
   （防回调早于订阅的竞态）。
4. 经飞书 app（tenant access token）向发起人 open_id 发交互卡片，按钮 `同意` / `拒绝`，
   action `value` 内含 `token`。
5. `select`：收到频道结果 → 放行/拒绝；`ctx.Done()` 或超时 → **拒绝**。
6. 放行才继续原有 SDK 调用；参数一直在内存里，无需落盘重放（同步阻塞的天然好处）。

CLI 路径（非 MCP）维持原逻辑：注入的确认器只在 MCP server 装配，CLI 不装。

### 5. 飞书回调路由

按钮点击用飞书的**卡片回传交互（card callback）**模型，不是事件订阅模型。在共享 mux 挂
`/feishu/callback`（路径走 `--base-url` 对外），在飞书后台配为卡片回调地址。处理：

- **一次性 URL 配置校验**：首次配置回调地址时飞书发 `challenge` 握手，原样回 `challenge`。
- **强制验签**：卡片回调 POST 带 `X-Lark-Request-Timestamp`、`X-Lark-Request-Nonce`、
  `X-Lark-Signature`。按飞书算法重算签名
  `sha256(timestamp + nonce + Encrypt Key + rawBody)` 并常量时间比对；不符一律丢弃。
  （注意：这里用的是卡片回调的 Encrypt Key，签名覆盖 timestamp/nonce/body，与事件订阅的
  Verification Token 握手是两套东西，不要混用。）这是防止伪造"同意"的第一道关。
- **校验点击人 == 发起人**：回调 payload 带点击者 `open_id`（operator）。从待批记录取出该
  `token` 存的发起人 open_id，与点击者比对，**不一致按拒绝**并记审计。否则卡片一旦被转发、
  进群、或推错人，任何能发出合法回调的人都能放行——这条是"本人确认、无法绕过"的落点，
  不能只靠"卡片只推给了本人"来隐式保证。
- 解出 `token` 与按钮选择，`SET …:result:<token>`（`NX`，一次性，TTL）+ `PUBLISH confirm:<token>`。
  重复点击因 `NX` 幂等忽略。

### 6. 审计日志

每个确认生命周期事件输出一条**结构化 JSON** 到专用审计 logger（durable，交给线上日志管道
采集；Redis 只做瞬时协调，不作审计存储）。事件至少含：`token`、`requester`(open_id)、
`product`、`action`、`region`、参数摘要、`decision`(approved/rejected/timeout)、各阶段时间戳、
处理副本标识、放行后 API 调用的成败。字段名稳定，便于检索与回溯。

### 7. 并发与边界

- 每个 confirm 一个 token、一个阻塞 goroutine；跨副本靠 Redis，不用进程内全局 map。
- MCP 客户端可能对长连接有超时：强确认超时应 ≤ 客户端容忍；默认 300s，可配；超时一律拒绝。
- 进程重启：在途审批的内存 goroutine 消失 → 该请求以错误/拒绝收场；Redis 里的 pending 键
  随 TTL 自然过期。不做跨重启续批。

## 传输选型（已定）

强确认在 **streamable-http（`transport.Stateless`，[cmd/cmd_mcp.go:299](../../../cmd/cmd_mcp.go)）**
上实现，单请求同步阻塞至人工放行。用户已确认该传输足够，**不转 SSE、不做前置压测**。实现时仍需
确保服务端自身不对该请求设更短的读写超时（如涉及，放宽到 ≥ 确认超时 + 余量）。

## 留给实现者 / 待定（Builder's discretion / Open）

- Redis 客户端库、key 命名细节、连接池参数：实现者按仓库现有依赖与习惯定。
- 飞书卡片的具体视觉/字段排版：在"展示 product/action/region/参数摘要/发起人"的前提下自定。
- 参数摘要的脱敏与截断规则：避免把 AK/SK、完整敏感参数打进卡片或审计明文。
- 审计日志的落地目的地（文件/stdout/专用 sink）与保留策略：对齐线上日志管道。
- 单元/集成测试：覆盖 yes 对 confirm 失效、超时拒绝、验签失败拒绝、缺身份 header 拒绝、
  deny 不走飞书、多副本经 Redis 放行/拒绝。

## 影响面小结

- 改：MCP confirm 分支（注入确认器）、server 装配（token 中间件、飞书回调路由、确认器接线）。
- 增：飞书 app 客户端、Redis 协调模块、审计 logger、请求人 header 解析、静态 token 中间件、配置项。
- 不改：CLI 确认、deny 语义、凭证/region 解析、SDK 调用本身。
