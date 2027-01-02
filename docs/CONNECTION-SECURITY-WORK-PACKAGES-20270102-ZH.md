# 公共连接安全配置：同级工作包及验收合同（2027-01-02）

用户要求四个复选框公共化，绝不各驱动独自设计、持久化或隐式覆盖。此文拆分紧急长工作；不是产品完成声明。源码盘点依据 `7f34ece1bd4bbce0f447d35a4f0fbb5a06ec84e9`，连接公共规则已进入 AGENTS（`4c548093`），后续公共类型实际新提交以主线为准。认领者直接在 main 小步 `[skip ci]` 提交已编译片段，不能跨席覆盖其他改动、不能中断现行 CI；每一包独立移交已实际覆盖范围、失败证据、未完项及源码/PE SHA。预计每包 >20min，交同级开发；验收独立 low 席。

## 首要统一合同（所有包共同遵守）

| 字段（与 AGENTS 公共类型一致） | UI（两行两列） | 默认 |
|---|---|---|
| `ignore_tls_certificate_errors` | 忽略 TLS 证书错误 / Ignore TLS certificate errors | false |
| `follow_redirects` | 跟随重定向 / Follow redirects | true |
| `allow_cross_domain_redirects` | 允许重定向到外域 / Allow redirects to external domains | false |
| `allow_credential_forwarding` | 允许转发凭据 / Allow credential forwarding | false |

- 只采用 Ultra 已实现的公共类型及其规范序列化入口；以主线实际类型为准，不因一个驱动产生第二套字段。不要把四项当成密码或 provider 自己的配置。用户 16:01 最新决定：新建/缺项默认 `follow_redirects=true`，其余三项 false；无效/重复来源按规范拒绝，旧配置读取与写回必须核实，避免误启用危险选项。各域/会话/工作区的既有账号、目标和配置绑定不因策略变化重注册或迁移。
- 默认跟随符合普通策略的同域 HTTP 重定向，但目标 hop 匿名（不携带凭据），跨域默认拒绝；显式关闭跟随开关时不自动跟随 HTTP 重定向。允许外域是独立选项；不是凭据转发许可。凭据转发关时，无论同源还是跨域，后续重定向请求不得携带原请求的认证头、Cookie 或其他凭据，匿名跳转后不得重新附加原凭据。只有明确允许跟随、外域及凭据转发三项时，产品通用重定向策略才允许跨域转发；根据用户明确要求，不设额外目标域白名单。明确提示任意重定向目标可能收到凭据。
- 禁止 HTTPS→明文降级、URL userinfo，保持目标 URL、会话绑定、签名、对象身份、条件请求、未知提交及非幂等重放约束。普通重定向设置不能解除安全协议的独立限制；不能安全支持的特殊路由须明确 HOLD / 原因而非误称已支持。不能因为通用转发允许而把旧 token 附加到独立匿名 signed URL。认领者只在授权的隔离 loopback 测试中使用 dummy 标记；不访问真实账户、生产连接、不发送真实凭据。
- TLS 错误忽略只在用户显式开启、适用连接上生效。关闭时正常证书校验和已有 CA 信任绑定必须保留。用户 16:00 追加：**SFTP/SSH 使用同一个开关表达忽略远端主机密钥指纹变更，默认 false，严格校验；名称/说明在 SSH 语境明确显示主机密钥及风险**。HTTP 重定向三项在 SFTP/SSH、FTP/FTPS、Local 等非 HTTP 路径不适用，不虚假支持。不另建 SSH 专用复选框。已有 `tls_ca_file` 是验证信任来源，不等同忽略错误。
- 记录实际生效配置到连接构造/重连而不是只保存 UI；同一连接策略快照供普通客户端、向导探测与运行时共用，危险改变须明确确认并重建有关连接/缓存。`storage_config.rs:300 destination_fingerprint` 是目标身份而非可变传输参数，不粗暴改变已有身份；传输策略变化单独验证/重新连接。保留旧策略/指纹/所有权证据。

## A — 公共 HTTP 传输层（core/OpenDAL/Direct/WebDAV）

**主要 owner 边界**：公共 typed policy 已由 Ultra 打底，A 负责 core adapter 与传输单元/Direct/S3/WebDAV 实际接线，不修改 B 的 provider 专有代码、C 的 UI、D 的 native server/SFTP 连接。对 reqwest 0.12/0.13 使用同一 policy contract；OpenDAL 普通 transport 不可遗漏。源定位：

- `crates/base/src/storage_config.rs:21,35,171,300,325` Config/ConfigWire/read/fingerprint/WpsConfig bridge；原 options/credentials map、deny_unknown_fields，采用已落地公共字段，注入客户端前避免传入 vendor 无关字段。若需公共 helper 放依赖 DAG 可达中性位置，不能创造 base↔SDK 环。
- `crates/store/src/remote_store.rs:44–110` open_store：OD/GD 先分流、Local/SFTP/FTP 单独；普通 S3/OpenDAL `Operator::from_iter` 与 WebDAV attach 尚无完整公共策略。S3 direct special clients `:159,371,408,3343`、`crates/direct/src/direct_s3_active_grant.rs:136`、`direct_s3_namespace_cas.rs:700`、`direct_s3_pack_split.rs:162`、`s3_direct_read.rs:402`、`s3_preview_read_bridge.rs:190,484`、`remote_full_read.rs:240`。按普通读/特殊明确资格路由分类，不破坏签名/已知提交/owner 保护。
- `crates/store/src/webdav_transport.rs:58–68,95–97,114,140–149,174,236` ProtocolPlan、ordinary/isolated/no_retry/H3、staged write uncertainty；普通 builder 原先存在隐式底层 redirect 默认的可能，务必由同一策略显式决策。已有 WebDAV CA/TrustSnapshot、HTTP2/3 negotiation 不受不相关配置污染。Strict conditional 写、未知提交响应不能自动盲重放。RESTIC 上层使用 `crates/restic/src/restic.rs:182,272,301,373,387,615` 与 `restic_backup_profile.rs:48,69,100,105` 的同一个 Config.open，A 接通即可覆盖支持的底层，不为 Restic 再造策略独立配置；实际 owned repository 验证另列。

**验收**：先实际 base serde/缺项默认/异常值/往返/指纹不漂移，再隔离两个 HTTPS loopback origins 的跳转矩阵，覆盖 follow/cross/forward 八种组合、同源且 forwarding=false、匿名链、端口变化、非 HTTP/降级/userinfo 拒绝、证书验证默认拒绝与显式开关正向。reqwest 两版本、OpenDAL/S3/WebDAV ordinary 路径各有实际 witness，不将 helper unit 直接冒称 provider 接线已生效。严格写和未知提交 fixture 断言不重派；不得更改真实供应商数据。真实 Restic synthetic repo read/write/check 须透过相同底层连接，报告具体格式与 scope。

## B — WPS SDK、OneDrive、Google Drive provider 适配

**owner 边界**：B 只做 `sdk/rust`、`crates/drives` 和 host provider 构造传参边界；复用 A 合同，公共 helper 修改需先沟通避免覆盖。保持 SDK 公共 API 原有调用方式和安全默认，使用 additive seam（base 实现 `WpsConfig`）。

- `sdk/rust/src/config.rs:14,44` WpsConfig trait / standalone Config，`storage_config.rs:325` host bridge；`sdk/rust/src/client.rs:3910–3916` legacy normal constructor 普通模式可能默认 redirect，seed-only 禁止；`:499–515,3677` 独立 storage client 及受控地址，无 cookie/auth；`:4084–4110` strict control/media，另 `:858,3599,3749,3770,7917,7984,8035,8064,8169` scoped clients。`parallel_parts.rs:21`、`parallel_ranges.rs:46`、`strict_raw_range.rs:49–79,355` exact range/owner/host/deadline/不重派。`auth/nwafu.rs:291,307` 手工登录主机政策及 `:915–916` DNS 标签校验测试；不以通用 redirect 放宽身份验证和专用登录会话边界。
- `crates/drives/src/onedrive/http.rs:96,113,146–211` Graph origin / signed URL 规则；`auth.rs:566` OAuth、`download.rs:44–89` 显式 Graph302/307 handoff。实际 HTTP redirect 要遵循 public follow/cross，不可因服务默认行为隐式开启；服务下发独立 signed URL 不自动附 Graph Authorization；保持 exact account/session 与 scope。`google_drive/http.rs:75,257,364–388,729` 普通 client、upload Location 严格 binding、redirect negative；308 resumable progress 是协议消息，不是普通 redirect。JSON URL/session continuation 和实际 HTTP 重定向分别处理。供应商独立签名/回执/版本策略仍有效。
- TLS opt-in 不能只在普通 helper 生效却使实际 provider 连接继续使用无关默认设置。安全敏感专用路由如果不能安全支持该设置要显式 HOLD 并报告原因，不是宣称已支持。OpenList/rclone 此 tree 仅 crypt/chunk 格式（`src/main.rs:2777–2779`，`windows/main.cpp:9607,9621`），非独立网络驱动，不虚构一套网络配置。

**验收**：各 WPS、OD、GD 实际 owned loopback normal read 进行四项矩阵与凭据匿名链测定。仅 synthetic header/cookie 数据；默认允许普通同域匿名跳转、拒绝跨域跳转及无效证书；显式 follow=false 拒绝自动跳转；明确 opt-in 可验证行为；provider signed handoff 不携带旧 token，GD308 不被重定向 policy 误伤；严格 range/conditional write/unknown commit/admission negative 不重放。SDK standalone/host 同配置一致。区分 pure helper、真实 loopback、实际 live provider 未验，不发送真实账户。

## C — Windows 公共 2×2 UI、向导、设置及存储持久化

**owner 边界**：C 负责公共一次性复用控件、所有 UI draft/save/reload/cancel、wizard/profiles/config serialization、连接参数交 D；不另写 HTTP 客户端或 provider token 处理。四项固定顺序、统一语义与中英本地化，SFTP 显示主机密钥语境，非适用项有清楚原因。危险警示不隐蔽。

- Direct/Restic `windows/storage_settings.h:134,163–185,253,331,349–351,378,390–435,440–565,583`、`windows/main.cpp:11257`；已有 CA 支持按 capability 呈现，保持原 trust change guard。WPS `main.cpp:9089,9152,9489,9687,9880,9910` shared form/setup/save，以实际 wizard/config parser 路径写入公共字段；OD/GD `windows/cloud_drive_config_ui.h:111,124,947,1110,1575,1712,1720,2069,2076` draft/load/serializer。所有存储驱动共用同一控件，而不是复制每个页面。Native Server 共用 `setup_wizard.h:2112`、`main.cpp:12796,4737,10561,10583,10881,12048` profile 持久化/恢复/重连，绑定 D 提供的 typed settings bridge；不能只写 UI。
- 参考独立 prewarm QA 合同 `D:\Users\azusa\dot-cs-connection-security-qa-contract-4f4a20718e3c43aea970cb0f94603b91\CONNECTION-SECURITY-UI-QA-r3.md` SHA256 `A759532348D24EC1898B4FF80DB1D892553EFC5CB18896006293BA84D9A896A6`，及 `Inspect-ConnectionSecurityOwnedUI-r2.ps1` SHA256 `59B5283452ADF0566CE47B767E53140A2A25E158A5C9C83AEBFEF3D1D8C93C15`（实际 parser0，UI 尚未执行）。r3 已纳入 16:00 SSH 主机密钥语义及旧 WinHTTP 两端口 dummy witness，但 **r3 及其 UIA helper 的 all-off 默认断言已由用户16:01 follow_redirects=true 覆盖，必须先升级该谓词再运行**；其他 UI 规则仍有效。

**验收**：实际 product component（不要做仿制 Grid），640/940 DIP、zh-CN/en-US、175% DPI，两列两行且不重叠/截字，四个稳定 automation IDs `ConnectionSecurityIgnoreTls`、`ConnectionSecurityFollowRedirects`、`ConnectionSecurityAllowExternalRedirects`、`ConnectionSecurityForwardCredentials`，支持项默认仅 `follow_redirects` 勾选，其余三项未勾选；非适用 HTTP 控件 disabled 并明确说明实际不生效。真实 owned SmokeIsolation + exact PE + 当前交互 session unique HWND 的 UIA readback，draft/save/reopen/cancel 使用实际生产 parser/serializer，backend switch 不迁移无关安全例外，确认跨域凭据风险、TLS/SSH 风险以及 unsupported UI。只用 dummy 配置，不运行真实账户 probe；UI 通过不能冒称 runtime adapter 已接。D 完成后 probe/settings/reconnect 实际一致验证。

## D — Native CS Server（HTTP/WS/WinHTTP）及 SSH/SFTP/FTPS 传输

**owner 边界**：D 负责不经过普通 storage Config 的原生 server connection 以及非 HTTP 真实传输适配，C 负责 UI 控件/存储，A 负责公共 HTTP helper；共用合同而非复制策略，按实际可用的公共 client builder 接线。不得动本机用户 known_hosts 或生产 TLS 信任库。

- `src/main.rs:292 Command::Client` 的 `--server`/root/state 之前无 storage 策略输入；`crates/server/src/client.rs:654,696,702,715,754,779` 初次/registered/reconnect/transition runtime 构造、`:1802` `tokio_tungstenite::connect_async` 单独路径；`crates/engine/src/cloud_windows.rs:1140` hydration HTTP client；`windows/main.cpp:5579` launch args，`setup_wizard.h:592–631` WinHTTP bearer read-only `/v1/snapshot` probe（只设置 TLS protocols，没有显式 redirect setting）。现有 native Rust client 明确 no redirect 与 WinHTTP 旧默认可能不同；独立 prewarm synthetic 两个 origin/port 验证曾观测 dummy header 到另一端，仅旧行为证据，绝不是实际凭据泄露。统一 probe/HTTP sync/hydration/SSE/WS/重连安全策略；WebSocket 协议独立校验、不自动盲重放。`windows/cloud_media_http.h:27–28` local media 禁止 redirect 为独立 owner 边界。
- `crates/store/src/remote_store.rs:82,90,1502,1537–1548` SFTP/FTP/FTPS 路径、native TLS CA TrustSnapshot；`crates/base/src/storage_config.rs` `SftpHostIdentityError` 与 `crates/store/src/remote_store.rs` SFTP reconnect host guard 需要保留默认严格。SFTP/SSH explicit ignore TLS errors = 主机密钥指纹变更忽略，遵循用户最新语义；同一个开关、显示正确风险，不静默修改 known_hosts / 既有注册目标或扩大账号授权；HTTP 三项 N/A。FTPS/TLS 使用同一个 opt-in，不新增 driver checkbox，保留 CA 配置与默认验证；普通明文 FTP/Local 无 TLS 适用性。

**验收**：Native CS Server 正常 HTTP + SSE/WS + hydration + WinHTTP wizard probe 在独立本地两个端点/证书的策略行为一致，dummy auth 不随禁止转发的 hop，匿名链不重附，明确 opt-in 的普通跟随组合行为和 warning 可核；不把临时 port 的旧默认测试冒称产品修复。SFTP 测试使用独立 synthetic SSH server + 独立 known_hosts/config；默认未验证/改变主机密钥拒绝，显式开关在目标测试中根据新语义生效，关回严格并保留独立既有绑定，不改变机器级信任。FTPS synthetic trusted/untrusted/opt-in 场景；FTP/Local/SFTP redirect N/A；非幂等/未知提交 no replay。真实 provider/公网/真实秘密均不访问。

## 集成门槛及交付

A–D 各包必须按当前 main 实际 shared core 做 rebase/精确接线，不基于旧行号覆盖同行修改。四字段同一个语义、默认安全、每个实际入口连接/保存/重连可核、特殊协议独立约束、backend 能力说明准确；没有图示或编译通过即等于真实 endpoint 验收的说法。每个正/负场景以实际退出、真实 synthetic endpoint 收到的 request marker、source/PE SHA 证明；不真实账户；不取消正在运行的 CI。已有其他 OUT 长包不得被覆盖，模块跨边界需明确交接。最终独立 low 总验收记录实际 owner、test source、真实日志和失败项；缺失能力明确 HOLD，再向用户报告整体生效而非局部通过。
