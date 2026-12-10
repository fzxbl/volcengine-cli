# 飞书强确认回调 + 交互卡片参考实现（对齐 mcp-toolify confirm 插件）

> 面向读者：在**新会话**里修改本仓库（volcengine-cli）`ve mcp` 飞书强确认、使其回调与卡片逻辑
> 与 mcp-toolify 的 `confirm` 插件一致的工程师。本文自包含：含算法、卡片 JSON、流程与安全要点，
> 不依赖你能读到 mcp-toolify 的内部设计稿。
>
> 可参考的 mcp-toolify 规范实现（已推 github `main`，模块 `github.com/fzxbl/mcp-toolify`）：
> - `plugins/confirm/callback.go`（回调 handler + owner 提取器）
> - `plugins/confirm/feishu.go`（卡片构造 + AES 解密 + 验签 + 响应）
> - `plugins/confirm/decrypt_test.go` / `callback_test.go` / `result_card_test.go`（真实加解密/验签往返测试）

## 0. 为什么要改

本仓库原设计（`docs/superpowers/specs/2026-12-01-mcp-strong-confirm-feishu-design.md`、`cmd/mcp_feishu_callback.go`）
假设的是飞书「**卡片回传交互**（card callback）」投递：**明文 body + Encrypt Key 仅用于签名**。

真实联调（mcp-toolify 侧）发现：实际能配、飞书实际投递的是「**事件与回调 → 事件订阅**」的
`card.action.trigger` 事件（**schema 2.0**）。关键事实（抓包确认）：

- **关加密**：明文 schema 2.0 事件，**无 `X-Lark-Signature`**；URL 配置校验用明文 `url_verification`。
- **开加密**：整个 body 被 AES 加密成 `{"encrypt":"<base64>"}`，**带 `X-Lark-Signature`**；
  `url_verification` 的 challenge 也在密文里。
- 事件里**没有**原设计假设的 `action.value` 顶层结构；按钮数据在 `event.action.value` 下，schema 2.0。

因此「强制验签 + 明文解析」在真实配置下两头都失败：关加密无签名→401；开加密→按明文解析拿不到字段。
**正确做法 = 支持事件订阅 schema 2.0 + 加密信封解密 + 验签（有则校验）+ 防伪造闸。**

## 1. 真实回调请求（抓包样本）

### 1.1 URL 配置校验（明文）
```
POST <callback>
Content-Type: application/json
{"type":"url_verification","challenge":"<uuid>","token":"<Verification Token>"}
```
应答：`{"challenge":"<原样回显>"}`（HTTP 200）。开加密时该 body 为 `{"encrypt":...}`，解密后同形。

### 1.2 按钮点击事件（schema 2.0，关加密为明文、开加密为密文）
明文（解密后）结构：
```json
{"schema":"2.0",
 "header":{"event_id":"...","token":"<Verification Token>","create_time":"...",
           "event_type":"card.action.trigger","tenant_key":"...","app_id":"cli_..."},
 "event":{"operator":{"tenant_key":"...","open_id":"ou_...","union_id":"on_..."},
          "token":"c-...",                       // 卡片回调的内部 token，非我们的业务 token
          "action":{"tag":"button","value":{"action":"approve","token":"<我们发卡时写入的业务 token>"}},
          "host":"im_message",
          "context":{"open_message_id":"om_...","open_chat_id":"oc_..."}}}
```
开加密时 HTTP body 为 `{"encrypt":"<base64 密文>"}`，并带请求头：
`X-Lark-Signature`、`X-Lark-Request-Timestamp`、`X-Lark-Request-Nonce`。

要点：
- **业务 token** 在 `event.action.value.token`（发卡按钮里写的那个）。
- **动作** 在 `event.action.value.action`（`approve` / `reject`）。
- **点击人** 在 `event.operator.{open_id|user_id|union_id}`（按你用的 id 类型取；**由飞书填充、不可伪造**）。

## 2. 加解密与验签算法（已实测可用）

### 2.1 AES 解密 `{"encrypt":...}`
```
key   = sha256(EncryptKey)              // 32 字节，AES-256
buf   = base64_decode(encrypt)
iv    = buf[:16]                        // 前 16 字节为 IV
data  = buf[16:]                        // 其余为密文，必须是 16 的整数倍
plain = AES-256-CBC-decrypt(key, iv, data)
plain = PKCS7_unpad(plain)              // 去尾部填充
```
健壮性（务必做）：`len(buf) > 16 且 (len(buf)-16)%16==0`，否则报错；PKCS7 去填充校验 `n∈(0,16]`
**且逐字节校验末 n 字节都等于 n**（标准 PKCS7；mcp-toolify 当前只校验了末字节范围，建议你这边做完整校验）。
解密失败一律当作无效、拒绝，不继续处理。

### 2.2 验签（开加密时飞书才发）
```
expected = hex( sha256( timestamp + nonce + EncryptKey + rawBody ) )   // rawBody 是未解密的原始请求体
verify   = constant_time_equal(expected, X-Lark-Signature)
```
`timestamp`/`nonce` 用**收到的请求头原值**。不符 → 401，先于任何解析/决策返回。
（Go SDK/飞书 SDK 若有现成校验工具可用其一致实现。）

## 3. 回调 handler 流程（照此改 `cmd/mcp_feishu_callback.go`）

```
1. 只接受 POST。读 raw body（限长，如 1MiB）。
2. sig = header[X-Lark-Signature]
   if sig != "" 且 verifyCardSignature(timestamp, nonce, EncryptKey, rawBody, sig) 失败 → 401 返回。
3. 解包：
     若 body 顶层有 "encrypt" → encrypted=true, plain = AES解密(encrypt, EncryptKey)（失败→拒绝）
     否则 → encrypted=false, plain = rawBody
4. 解析 plain：
     若 type == "url_verification" → 回 {"challenge": <challenge>}，结束（URL 配置校验，无副作用）。
5. 防伪造闸（关键，fail-closed）：
     card action 必须「encrypted==true（能用我们的 Key 解出）」或「sig!=""（已验签）」其一；
     既非加密、又无签名 → 拒绝（400），不决策、不放行。
6. 取 token = event.action.value.token；action = event.action.value.action（非 approve/reject → 400）。
   取 operator = event.operator.<按 id 类型>（open_id/user_id/union_id）。
7. 从你的待批存储（本仓库是 Redis pending）按 token 取出发起人 requester（及操作详情）。取不到 → 当作超时/失效。
8. approved = (action=="approve") && operator!="" && operator==requester   // 点击人必须是发起人本人
9. 投递决策（本仓库经 Redis PUBLISH；mcp-toolify 是进程内 chan）。以"决策是否真正落地"为准：
     未命中/未落地 → 状态按"已超时/已失效"呈现，不放行。
10. 回**卡片原地更新响应**（见 §5），既作为 ack（避免飞书重投）又把卡片更新为状态卡。
```

安全不变量（务必保持）：
- **决策只认可信来源**：`operator` 取自 `event.operator`（飞书填充），`requester` 取自待批存储；
  **绝不**从 `action.value` 里取点击人身份（那是攻击面）。
- 验签/解密失败、取不到 token/operator、点击人≠发起人 → 一律不放行（fail-closed）。
- 持 EncryptKey 才能产出可解密的密文或合法签名——解密/验签本身即一道认证。
- 幂等：token 一次性（决策后从待批存储删除/置结果键）；重投同一事件 → 命中不到 → 不二次放行。

## 4. 交互卡片设计

标题统一用「操作确认」。本仓库卡片字段用 **产品 / 操作 / 地域 / 发起人 / 参数**（保留原有语义），
mcp-toolify 用的是 工具/命中规则/发起人/参数——**按本仓库语义保留你的字段即可**。

### 4.1 待确认卡（发卡时）
- `header`：标题「操作确认」，`template: "red"`。
- 正文 `div`（`lark_md`）：产品/操作/地域/发起人。
- 调用目的 `div`（可选）：tools/call 的 `_meta.purpose` 非空时，在参数前加一行 `plain_text`
  「调用目的（模型自述）: …」（≤ 300 字节）。同样由模型控制，**必须 `plain_text`**；它随 Redis 待批记录保存，
  结果卡原样保留，确认审计事件带 `purpose` 字段。只供审批人参考，不参与任何放行判断。
- 参数 `div`：**必须 `plain_text`**（参数由模型/调用方控制，用 lark_md 会让注入的 `@`、链接误导审批人）。
- `action`：两个 `button`——「同意」(`type: primary`)、「拒绝」(`type: danger`)，
  `value = {"token": <业务token>, "action": "approve"/"reject"}`。

### 4.2 已决策卡（点击后原地替换）
**保留待确认卡的全部正文内容**（产品/操作/地域/发起人/参数不变），**只把两个按钮换成一个
不可点的状态按钮**：
- `header.template` 随结果变：approve→`green`，reject→`red`，超时/失效→`grey`。
- 底部用一个 `action` + 单个 `button`：`disabled: true`、`width: "fill"`（占满整行）、**不带 value**，
  文案：`✅ 已同意` / `❌ 已拒绝` / `⏱ 已超时，未执行`（带对号/叉号图标）。
- 发卡与结果卡都带 `config.update_multi: true`（允许多端原地更新）。

> 重建"原卡内容"的数据来源：
> - **本仓库(volcengine-cli)有 Redis 待批记录**（含 product/action/region 等），**建议直接从 Redis 记录重建**
>   已决策卡——最干净，不必把展示字段塞进按钮 value。
> - mcp-toolify 因等待表只存了 requester，改用"把展示字段塞进按钮 value、飞书回调原样回传"来重建。
>   你有 Redis 记录，用记录即可；若记录里缺某字段，再考虑 value 回传。

### 4.3 待确认卡 JSON（样例，用你的字段替换）
```json
{"config":{"update_multi":true},
 "header":{"title":{"tag":"plain_text","content":"操作确认"},"template":"red"},
 "elements":[
   {"tag":"div","text":{"tag":"lark_md","content":"**产品**: ecs\n**操作**: DeleteInstance\n**地域**: cn-beijing\n**发起人**: <open_id>"}},
   {"tag":"div","text":{"tag":"plain_text","content":"参数: {...脱敏截断...}"}},
   {"tag":"action","actions":[
     {"tag":"button","text":{"tag":"plain_text","content":"同意"},"type":"primary","value":{"token":"<业务token>","action":"approve"}},
     {"tag":"button","text":{"tag":"plain_text","content":"拒绝"},"type":"danger","value":{"token":"<业务token>","action":"reject"}}
   ]}
 ]}
```
### 4.4 已决策卡 JSON（样例：已同意）
```json
{"config":{"update_multi":true},
 "header":{"title":{"tag":"plain_text","content":"操作确认"},"template":"green"},
 "elements":[
   {"tag":"div","text":{"tag":"lark_md","content":"**产品**: ecs\n**操作**: DeleteInstance\n**地域**: cn-beijing\n**发起人**: <open_id>"}},
   {"tag":"div","text":{"tag":"plain_text","content":"参数: {...}"}},
   {"tag":"action","actions":[
     {"tag":"button","text":{"tag":"plain_text","content":"✅ 已同意"},"type":"primary","disabled":true,"width":"fill"}
   ]}
 ]}
```

## 5. 回调响应（原地更新 + ack）

回调 HTTP 200 响应体用飞书「卡片回传交互」响应格式，既让飞书原地替换卡片、又作为 ack（**否则飞书会反复重投**）：
```json
{"toast":{"type":"info","content":"已同意"},
 "card":{"type":"raw","data": <§4.2 已决策卡 JSON> }}
```
- `toast.content` 随结果变（已同意/已拒绝/已超时，未执行），**不要恒为"已处理"**（超时却弹已处理会误导）。
- 该结构在 mcp-toolify 侧已**实测**（事件订阅+加密）：飞书接受、卡片原地翻转、不再重投。
  若你的飞书版本对 2.0 响应格式有差异，以飞书官方文档为准，并用隧道/测试环境实测微调。

## 6. 配置要点

- `EncryptKey`：**同时**用于解密与验签（配在飞书「事件与回调」的加密策略里）。建议走环境变量，不入库。
- 身份 id 类型（open_id / user_id / union_id）：发卡 `receive_id_type` 与回调「点击人==发起人」比较**用同一种**。
  用 user_id 需飞书应用有「获取用户 user_id」权限，否则回调 operator 里取不到 user_id。
- `Verification Token`（`header.token`）：**关加密、无签名**时，可用它校验来源（比对配置的 token）；
  开加密则靠"可解密 + 验签"认证，可不依赖它。本仓库若坚持关加密，务必加 `header.token` 比对，否则无认证。
- 回调地址要公网可达 HTTPS；飞书先发 `url_verification` 校验通过才能订阅 `card.action.trigger` 事件。

## 7. 在 volcengine-cli 具体改哪里

- `cmd/mcp_feishu_callback.go`：按 §3 重写——去掉"强制明文+必有签名"假设,改为"验签(有则校验)→解密信封→
  url_verification→防伪造闸→schema 2.0 解析(`event.action.value` / `event.operator`)"。
- 新增 AES 解密 helper（§2.1）与（若缺）验签 helper（§2.2）。
- `cmd/mcp_feishu.go` 的 `buildConfirmCard`：标题改「操作确认」；新增 `buildDecidedCard`（§4.2，从 Redis 待批记录重建原卡内容 + 禁用状态按钮）。
- 回调成功/拒绝/超时分支：响应体改为 §5 的 `{toast, card}`（当前返回 `{}` 会被飞书判失败重投）。
- 保持本仓库既有的 Redis 待批/发布订阅、同步阻塞、yes 参数对 confirm 失效、deny 不走飞书等语义不变——
  本次只改**回调解析/验签/卡片**这一层。
- 按 §2.1 做**完整 PKCS7 校验**（比 mcp-toolify 当前实现更严一点）。

## 8. 验证建议

- 单测：用测试常量 Key 做"真实 AES 加密→解密"往返；覆盖 approve/错签名401/加密内 url_verification/
  未签名未加密的 card action 被拒/点击人≠发起人被拒/token 失效→超时。
- 真实环境:飞书「事件与回调」配回调地址(先过 url_verification)、订阅 card.action.trigger、开加密;
  用隧道(如 cloudflared)或测试环境点一次"同意",确认:放行 + 卡片原地翻「已同意」+ 飞书不再重投。
