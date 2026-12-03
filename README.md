# 站间材料安全交换网关

用于两个协作站在同一受控主机上部署发送簿和接收网关。接收端监听回环地址，真实交换使用 TLS 1.3 双向认证。网关比对业务信任目录中的客户端证书指纹，并独立核对发送站的 Ed25519 报文签名、目标站、流水范围和正文摘要。发送端校验站点域名、CA 和接收端证书指纹。示例的站点身份和材料在临时目录生成，验收结束后销毁。

## 验证和运行

固定 Node.js 22.23.4，无第三方 npm 包。合成 X.509 证书由本地 OpenSSL 生成，报文与回执使用 Node 内置密码库。执行 `npm test`、`npm run build` 和 `npm run acceptance` 可验证受控的站间通信、隔离处置、按序放行与签收；`npm run acceptance` 还会运行 `samples/revocation-acceptance.js`，用本地合成站点走通凭证撤回登记、两种来件变序、隔离拒绝、交付去向核对与更正提示。

`npm start` 和 `node bin/gateway.js --help` 显示命令。接收端使用 `node bin/gateway.js serve` 后跟本地配置文件路径。配置包含 `trust`、`database`、`sealKey`、`tls`，可选 `port`，默认 7443。附件文件路径相对配置目录。服务端 TLS 的 `key`、`cert`、`ca` 分别指定服务私钥、服务证书和信任 CA 文件。授予能够读取本地配置与材料目录的服务账户所需的文件权限，并将私钥和数据库留在受控主机。

信任目录记录 `localStation`、`maxAgeSeconds`、`futureSeconds`、`stations`、`routes` 和 `receiptSeal`。每个远端站提供 `id`、`certificatePins`（叶证书 DER 的 SHA-256）及 `messageKeys`（每项填写 `id`、`publicKey`、`notBefore`、`notAfter`）。每条路由指定 `from`、`stream`、`mediaTypes` 和 `maxAhead`。回执印鉴填 `id` 和 `publicKey`。私钥由 `sealKey` 指向，且报文与回执使用不同密钥。接收库固定信任目录的首次绑定，变更语义配置后打开现有库会报冲突。单纯调整列表顺序不会改变绑定。

发送端使用 `node bin/sender.js` 下的 `stage`、`send` 和 `receipt`。三个命令均使用配置、传输流和材料编号，`stage` 再接媒体类型、处置标记和材料文件位置。发送配置使用 `identity`（`source`、`destination`、`keyId`、`streams`）、`database`、`signKey`、`receiverSeal`（回执印鉴 `id` 和公钥文件 `publicKey`）、`tls`、`port` 和 `serverPin`，可选 TLS `servername`，默认 localhost。发送簿固定站点身份，先持久签发再传输。同一传输流和材料编号可原样重试，换正文或声明需使用新编号。

## 接收规则

- `POST /v1/frames` 通过已登记的 TLS 端点提交 JSON。正文包含 `claims`、`signature`、`content`。签名和正文均为标准 Base64。签名对键名递增的 UTF-8 JSON 声明执行 Ed25519。
- 声明字段为 `version`、`from`、`to`、`stream`、`id`、`seq`、`prior`、`sentAt`、`keyId`、`mediaType`、`handling`、`payloadDigest`。版本为 1，序号从 1 开始，前一帧字段分别填写前一份规范声明的 SHA-256 或首帧的 64 个 0。时间为 UTC、含三位毫秒，正文最多 192 KiB。支持纯文本、PDF 和 PNG，`handling` 接受 routine 或 review-required。
- 接收顺序以每个来源站和传输流的持久水位为准。有缺口的合规来件在允许的距离内暂存，先验证材料及身份，随后等缺口补齐。校验要求包括签发时密钥已生效、到达时符合接收时窗、正文与签发摘要一致。
- 连续帧遇到复核标记或路由、媒体不匹配会进入隔离。被拦材料的正文不会通过通信接口返回。媒体识别核对协议声明与基本格式标记，材料内容供后续业务核对。只标记为人工复核的来件可以放行。不可放行的材料由本地经办人拒绝，拒绝也会留下正式处置和签收序号。
- 同一材料编号或序号出现互斥的有效签发时，网关保全该流和签发证据，停止进一步接收和导出。其他站点与流独立。在来源或正文验证失败之前不产生签收凭据。
- `GET /v1/receipts/{stream}/{id}` 只按通信证书对应站点查本方来件。响应区分暂存、隔离、放行、拒绝和保全。发送簿先验证印鉴和来件绑定再更新本地状态；较旧的暂存凭据不覆盖较新的正式处置。

## 凭证紧急撤回

固定信任目录只决定“启动时承认哪些站点与凭据”，运行期撤回以安全台账形式保存在接收库中，不修改配置、不改变信任绑定指纹，也不需要重启网关；每条来件在事务内按当前撤回记录重新判定，因此撤回登记后，尚未关闭的 TLS 连接复用旧资格提交也会立即受到新约束。撤回登记是受信任本地服务账户执行的 CLI 操作，不开放给对端站点。

撤回文件为 JSON：`id`（撤回编号，可省略则按内容派生）、`operator`、`reason`、`targets` 数组；每个目标写明 `station`（受影响站点）、`credential`（信任目录中登记的报文密钥编号）、`fromSequence`（应纳入复核的签发起点，按该站点该传输流的序号比较），可选 `stream` 限定单流，省略时覆盖该站点全部已登记流。也接受单目标简写与 `keyId`、`fromSeq` 等别名。`node bin/gateway.js revoke 配置文件 撤回文件` 登记；同一 `id` 同内容重复提交取回原登记，同 `id` 不同内容报 `revocation_conflict`；未知站点或凭据在登记时即拒绝。`node bin/gateway.js revocations 配置文件` 列出全部撤回。

撤回范围判定是精确的：只有 `claims.from`、`claims.keyId` 匹配目标且 `claims.seq >= fromSequence`（并满足可选流限定）的来件落入复核范围。序号在起点之前、或由同一流中其他有效凭据签发的来件只走正常序号与校验流程，不会被标记为安全拒绝。

登记与后续接收的处置：

- 撤回后新到的受影响来件仍完成签名、身份、时窗与正文校验并保全证据，但立即进入隔离（包状态 `held`，持有原因 `credential_revoked`，隔离回执的 `detail.revocation` 带撤回编号与目标），HTTP 返回 202；任何 `drain` 放行路径在放行前都会重算撤回范围，因此撤回前已暂存的后件在缺口补齐时不会按初收暂存决定被自动放行；同一流中合格凭据的补件可以正常放行，却不会连带放行撤回件。
- 撤回登记时，范围内已经 `released` 的材料是发现问题前的历史事实：原放行回执与哈希链原样保留并可独立验签；系统为每件追加一条印鉴签名、独立哈希链的 `correction` 更正提示，引用原放行回执号与撤回编号。`GET /v1/receipts/...` 的 `correction` 字段返回该提示；`node bin/sender.js receipt` 会验证并把更正提示存入发送簿（重复查询幂等），已取走副本的接收者由此获得与原回执对应的更正。
- 值班员用 `holdings` 查看隔离件（每条带当前 `revocation` 范围），用 `security-status 配置文件 [来源站]` 查看三类队列：`pendingReview`（保留待审）、`deliveredNeedingNotice`（已正式交付、带更正提示、需通知下游）、`denied` 与 `available`（已拒绝/仍按原流程可用）。
- 待处置材料经 `review` 提交 `deny` 后产生正式 `denied` 签收记录并推进水位，随后链上合格材料继续放行；重复同一处置取回原回执。对撤回范围内的材料执行 `release` 必须在处置文件中附加 `revocationId` 并对应一条命中的有效撤回记录，留痕 `revocationCleared`；否则按安全拦截处理。
- `audit-security 配置文件` 核验撤回/更正安全链的签名、链接与投影（撤回目标仍在信任目录、更正绑定原材料与原放行回执），发现问题退出码为 2；原有 `audit` 回执链不受撤回影响，旧正式回执继续通过 `audit` 与 `verifyReceipt` 独立核验。

## 交付去向与副本核对

`export` 在原有分页参数后可追加 `交付去向` 与 `经办人`（也支持 `--to=去向 --operator=经办人`）：每导出一件已放行材料，就在交付登记中追加一条去向记录，包含路由、材料编号、原放行回执号、报文/正文摘要、对应签发凭据编号与公钥指纹、提交连接的 TLS 指纹、经办人与时间。不带去向的导出不产生登记。

`node bin/gateway.js deliveries 配置文件 来源站 传输流 [材料编号]` 核对交付：指定材料时返回全部交付事件、登记的 `destination` 与对应凭据，并校验原放行回执；旧库或未通过带去向导出取走的副本没有登记行，`registered` 为 `false`、`destination` 固定呈现为 `unknown`，其凭据与回执事实仍可核对。导出结果中每件材料附带当前 `revocation` 与最新 `correction`，使现有导出反映当前安全处置：隔离/拒绝件不会出现在导出中，撤回前已放行的历史件仍可导出但带撤回与更正标注。

`npm run acceptance:revocation`（或随 `npm run acceptance` 一起）启动真实 HTTPS/mTLS 网关与本地合成站点，按“撤回登记 → 设计流起点边界变序 → 混凭据流变序 → 隔离拒绝与水位续办 → 新旧资格来件隔离 → 重新查询/导出 → 交付去向核对 → 旧回执独立核验与更正提示”完整走通并断言。

## 本地复核与交付

以受信任的本地服务账户运行 CLI。使用 `holdings` 查询隔离声明，`review` 读取包含 `id`、`digest`、`decision`、`operator`、`reason` 的处置记录，`decision` 可为 release 或 deny。复核需匹配当前隔离条目和原签发摘要。重复提交同一处置可以取回原回执。

`export` 输出已经放行、正文及印鉴都通过检查的材料。导出返回下一页所用的签收序号。材料正文以 Base64 输出，不接收对端提供的文件名或路径。需要登记交付去向时在页参数后追加去向与经办人，随后用 `deliveries` 核对；`revoke`、`revocations`、`security-status` 与 `audit-security` 见上文“凭证紧急撤回”。`audit` 核对回执链与原签发证据，`audit-stream` 核对每条传输流的连续处置和水位。输出包括已检查的范围和问题，发现完整性问题时退出码为 2。分页核验可在受信任的本地数据库内定位异常，另行保管真实的对外签收凭据才能比对数据库尾部是否被截断。
