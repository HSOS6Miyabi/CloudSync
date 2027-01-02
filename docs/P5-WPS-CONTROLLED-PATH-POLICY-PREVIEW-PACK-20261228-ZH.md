# CloudSync 工作包5（P5）：WPS 实际逐路径前处理、受控远端预览 Pack 与跨实例严格 HTTP 206 Range 验收记录（x64）

基线提交：`7dd4a8dbef4f123c8fe49588a64632bf75ec26ad`  
工作分支：`p5/wps-path-policy-preview-pack-20261228`  
验收环境：Windows 11 x64 实机 + 真实企业 WPS 云盘服务（`drive.wps.cn` / `ks3` 对象存储，空间 `group_id = 2522670793`）

本工作包在 100% 保留既有 Rust SDK（`wps365-sdk`）、Java SDK、普通无规则 `WpsSync` 默认协议路径及既有 native/GUI 产物接口不变的前提下，补齐受控 WPS 测试空间下的**实际逐路径前处理与溯源对账**（`crates/wps/src/wps/controlled_path_policy.rs`）以及**受控远端加密预览 Pack 发布与双实例 x64 严格 HTTP 206 Range 按需读取**（`crates/wps/src/wps/remote_preview_pack.rs`）。本轮不重复基线已通过的 24 项联合测试、历史 WPS 6 项实盘回归、P3 回收站/并发回归与 P0 `b1cb282` 本地替换验收；ARM64 与 FTP/FTPS 按交接约定不在本轮验收范围内。

---

## 一、实现范围与模块职责

1. **`sdk/rust/src/client.rs` 与 `sdk/rust/src/strict_raw_range.rs`（纯增量扩展，既有公共签名零破坏）**
   - 兼容线上真实 `drive.wps.cn` `GET /api/v5/files/{id}/metadata?include=group` 返回 `fileid`、`ftype = "sharefolder"` 且对活跃对象省略 `deleted` 字段的行为，通过完整终态父目录列表（`StrictDirectoryCollector`）执行双端身份与未删除状态交叉核验（`corroborate_live_fresh_codec_folder`、`observe_directory_children_v2`）。
   - `FreshCodecReadOnlyOwnerV2` 显式关闭传输层自动解压（`.no_gzip().no_brotli().no_deflate().no_zstd()` + `Accept-Encoding: identity`），消除线上 gzip 传输下 `Content-Length` 与解压后字节长度不一致导致的控制流拒绝。
   - 新增 DNS 固定与连接池复用的 `ApprovedRawStorageV2`、`StrictRawRangeReceiptV2`、`resolve_approved_storage_v2`、`read_strict_raw_range_observed_v2`、`read_strict_head_envelope_v2`，对签名 `ks3`/`kdocs` 下载地址强制发送 `Range: bytes=start-end` 并仅接受 `HTTP 206 Partial Content` + 精确 `Content-Range` + `Content-Length` + `BLAKE3`/`SHA-1` 校验；原有独立函数 `read_strict_raw_range_v2` 保持不变。

2. **`crates/wps/src/wps/path_policy_provenance.rs` 与 `crates/wps/src/wps/controlled_path_policy.rs`（受控逐路径前处理与跨策略移动/重开对账）**
   - 仅在显式开启 `wps_controlled_path_policy_v1 = "true"` 且配置非空 `transform_rules` 的新建空白受控目录中启用；无规则或未启用该开关的普通 `WpsSync` 路径零改动。
   - 按 `TransformPolicyV2` 逐路径计算有效策略：`Raw` 或 `Compress -> Encrypt`（`Gzip`/`Zstd` + `RcloneCrypt` `RCLONE\0\0` 64 KiB XSalsa20-Poly1305，与 `rclone` / `OpenList` 字节级兼容）。
   - SQLite 溯源库持久化绑定 `scope_digest`、`policy_fingerprint`、服务端精确 `RemoteStamp(group_id, parent_id, file_id, version, name)`、完整祖先目录链 `Vec<ParentStamp>`，以及逻辑流（`clear`）与远端存储流（`wire`）双套 `BLAKE3 + SHA-1 + size`（`PathPolicyReceipt`），每次提交后执行独立冷读回校验远端存储字节与解码明文双摘要。
   - 路径变更策略强制：同有效策略允许受控命名空间改名/移动并更新溯源收据；跨策略裸 `rename`/`move` 显式拒绝（`CrossPolicyNamespaceMoveRefused`）；显式 `reencode-across-policy` 按目标路径策略重编码上传、冷读回验证通过后再删除旧对象并核验父目录终态缺席。
   - 并发与崩溃恢复：上传前持久化 `pending_uploads` 预写意图（`upload_revision`）；若远端对象已被独立客户端并发改写（`fver`/`fsha`/`fsize` 漂移），读取与写入均返回 `HOLD`（`ConcurrentRemoteConflict`）；若在远端上传完成但本地未确认前断线退出，重开后上传显式 `HOLD`（`UnconfirmedUploadPending`），只读对账（`path-policy-reopen-reconcile`）核验远端对象字节与预期 `wire_blake3`/`wire_sha1` 一致后保持 `HOLD`，仅在显式 `--settle-verified` 下无重传落账。

3. **`crates/wps/src/wps/append_only_heads.rs` 与 `crates/wps/src/wps/remote_preview_pack.rs`（`Domain::Preview` 远端加密预览 Pack 与双实例严格 HTTP 206 Range）**
   - 严格隔离于 `immutable_pack::Domain::Preview`（条目键 `preview:<logical_id>`）与 `append_only_heads::Namespace::Preview`（远端专用目录 `<space>/cs-preview-pack-v1/{heads,objects}`）；`WpsPreviewPackCodec` 对 `Domain::Data`（由 P6 负责）无条件拒绝。
   - 通过 `preview_pack::TrustedRenderer` 生成 `<= 256px` 缩略图，构建加密 `immutable_pack` + 加密 `Manifest` + 带 keyed BLAKE3 MAC 的唯一命名 `head-<32hex>.json`。
   - 隔离第二实例（实例 B：仅持 `0 B` 离线占位文件与预览元数据目录，无原图文件、无 `CloudSyncResidentWorker.exe`）通过两轮一致头部普查 + 严格 `HTTP 206` 读取加密 `Manifest` 与目标缩略图对应的精确 `[offset, offset + stored_len)` 密文分片（`original_bytes_read = 0`，`stored_len < pack_stored_bytes`），经 `read_explicit_wps_managed_preview` 解密校验并输出缩略图。
   - 本地驻留文件直接走本地快速路径（`source = "local"`，0 次云端请求）；授权过期、`file_id`/`fver`/内容版本不匹配、多头并存冲突（`MultiHeadConflict`）或服务不可用时显式返回 `HOLD` / loopback `HTTP 503`（`CloudSyncThumbnail.dll` 返回 `E_FAIL`），绝不触发原文件下载，也不回退 WPS 供应商明文缩略图接口。

---

## 二、WPS 服务端原子 CAS 真实边界声明（诚实协议审计）

核对本地仓库 `wps-openapi-nav` 规格及线上 `drive.wps.cn` 实盘行为，所有回执均显式标记 `atomic_provider_cas = false`：

| 能力项 | 状态 | 依据与处理策略 |
| --- | --- | --- |
| `v5/files/{id}/metadata` + 终态父目录列表交叉核验 | **已实盘验证支持** | 兼容线上 `fileid`、`sharefolder` 与省略 `deleted`，由完整父目录分页列表确认活跃终态 |
| `ks3`/`kdocs` 签名下载地址严格 `HTTP 206` Range 读取 | **已实盘验证支持** | 强制 `Range: bytes=start-end`，实测返回 `206 Partial Content` 与精确 `Content-Range` |
| 客户端逐路径 `Raw` / `Gzip\|Zstd + RcloneCrypt` 前处理与双摘要溯源 | **已实盘验证支持** | `PathPolicyReceipt` 绑定完整 `ParentStamp` 链及 `clear`/`wire` 双套 `BLAKE3 + SHA-1` |
| 同策略改名、跨策略裸移动拒绝与跨策略显式重编码移动 | **已实盘验证支持** | 裸跨策略移动返回 `CrossPolicyNamespaceMoveRefused`；重编码经冷读回核验后清理旧对象 |
| 无服务端 CAS 下的 `append_only_heads` 两轮观测与多头 `HOLD` | **已实盘验证支持** | 唯一命名 `head-<32hex>.json` 追加写入，保留多头历史，检测到 `>=2` 个 tip 时诚实 `HOLD` |
| 服务端原子条件创建/覆盖（`If-Match` / `If-None-Match` / 服务端 `fver` CAS） | **服务端不支持** | `PUT /api/v5/files/upload/create_update`、`pre_check`、`POST /api/v5/files/file` 均无服务端版本前置条件；非服务端原子 CAS |
| 服务端原子条件 `rename` / `batch/move` / 空目录独占预留 | **服务端不支持** | `PUT /api/v3/groups/{gid}/files/{fid}` 与 `batch/move` 无版本条件锁；并发写窗口必须通过前后观测并在漂移时 `HOLD` |
| ARM64 构建/实机验收、FTP/FTPS 后端验收 | **本轮按约豁免未验** | 交接说明明确本轮仅以 x64 实机与真实 WPS 服务为准 |

---

## 三、x64 单元测试与真实 WPS 双实例实盘验收结果

编译与测试产物（临时构建目录 `C:\Temp\csp5-target-20261228` 已在验收后清理）：
- 新增并通过 5 项针对性单元测试：
  - `wps365-sdk`：`client::strict_raw_range::tests::live_v5_fileid_and_omitted_deleted_corroborate_via_parent_listing`（PASS）
  - `cloudsync`：`wps::controlled_path_policy::tests::{provider_capability_audit_honestly_declares_no_server_cas, legacy_rule_free_wps_options_unchanged_and_controlled_requires_rules, provenance_transitions_same_policy_rename_and_cross_policy_reencode_retire}`（3 项 PASS）
  - `cloudsync`：`wps::remote_preview_pack::tests::preview_codec_strictly_isolates_domain_preview_and_forbids_domain_data`（PASS）

脱敏实盘证据包目录：`D:\Users\azusa\CloudSync-resume-20261226\p5-evidence-20261228\`（远端临时测试子目录均已通过 `cleanup-test-subfolder` 删除并核验 `verified_absent_in_parent = true`，父容器 `2522670793:499070829641` 已复原）：

### 3.1 受控逐路径前处理、移动、并发冲突与断线重开对账（收据 `01`–`18`）

| 验收项 | 证据文件 | 实盘关键指标与结果 |
| --- | --- | --- |
| 新建空白受控空间初始化 | `02`, `03` | `group_id = 2522670793`, `folder_id = 605784962575`, `scope_digest = 835327e4...`, `policy_fingerprint = 5fa8b9aa...`, `atomic_provider_cas = false` |
| `Plain/raw-note.txt`（`Raw`）上传与独立冷读回 | `04`, `05` | `file_id = 605784963568`, `fver = 1`, `ParentStamp(Plain, 605788059367, v1)`, `wire_size = clear_size = 756`, `wire_blake3 = clear_blake3 = e94d5168...`, `wire_has_rclone_magic = false`，冷读回明文 SHA-256 100% 一致 |
| `Vault/secret-spec.txt`（`Gzip + RcloneCrypt`）上传与独立冷读回 | `06`, `07` | `file_id = 605785928967`, `fver = 1`, `ParentStamp(Vault, 605783466505, v1)`, `clear_size = 1536` (`clear_blake3 = 904b7ed0...`), `wire_size = 149` (`wire_blake3 = 805fd04a...`), `wire_has_rclone_magic = true`，冷读回解密明文 SHA-256 100% 一致 |
| 同策略改名 `Plain/raw-note.txt -> Plain/raw-renamed.txt` | `08` | `outcome = "committed"`，保持 `file_id = 605784963568` 与原存储摘要不变 |
| 跨策略裸移动 `Plain/raw-renamed.txt -> Vault/raw-illegal.txt` | `09` | `outcome = "refused"`, `reason = "cross_policy_namespace_move_refused"`，阻断明文裸移入加密目录 |
| 跨策略显式重编码移动 `Plain/raw-renamed.txt -> Vault/reencoded-note.txt` | `10`, `11` | `outcome = "committed"`，新加密对象 `file_id = 605788405866` (`wire_size = 143`, `wire_has_rclone_magic = true`, `clear_blake3 = e94d5168...`)，原对象 `605784963568` 删除并核验父目录缺席，冷读回明文 100% 一致 |
| 独立客户端并发改写远端对象后的读/写冲突 | `12`, `13`, `14` | 外部改写 `605785928967` (`fver: 1 -> 2`, `size = 55`) 后，受控读取与受控上传均返回 `outcome = "hold"`, `reason = "concurrent_remote_conflict"` |
| 远端已上传但本地确认前断线退出、重开 `HOLD` 与无重传对账 | `15`–`18` | `Vault/interrupted.txt` (`rev-f3c1711325254f5297b2f44b2d9591f7`, 远端 `605789574112`, `wire_size = 139`, `clear_size = 464`) 模拟确认前中断；重开上传返回 `hold (unconfirmed_upload_pending)`；只读审计核验远端密文一致并保持 `HOLD`；显式 `--settle-verified` 完成 `reconciled_and_settled_without_reupload` |

### 3.2 受控远端加密预览 Pack、双实例严格 HTTP 206 Range 与 Win11 Explorer 256px 实机验收（收据 `19`–`31` 与截图）

- **实例 A 远端加密预览 Pack 发布（`20-preview-pack-published.json`）**：
  - `domain = "Preview"`, `namespace = "preview"`, `generation = 1`, `atomic_provider_cas = false`
  - `pack_file_id = 605785936445`（`34,126` B，`BLAKE3 = d38c4c10...`）
  - `manifest_file_id = 605789580752`（`4,408` B，`BLAKE3 = 0c6bd2a6...`）
  - `head_file_id = 605789581084`（`head-78f56649515717dad336f9f58e93bf74.json`，`955` B，`BLAKE3 = 90785a49...`）
- **实例 B（零原图、`0 B` 离线占位符、`resident_worker_present = false`）CLI 严格 Range 与 `HOLD` 验证**：
  - 本地驻留优先（`21`）：`Gallery/local-first.png` -> `source = "local"`, `cloud_requests = 0`, `original_bytes_read = 0`。
  - 精确分片 HTTP 206 读取（`22`, `23`）：`Gallery/alpha-cloud.png` 仅读取 `Content-Range: bytes 0-8298/34126`（`8,299 / 34,126` B，`256x256` PNG，`original_bytes_read = 0`）；`Gallery/beta-cloud.png` 仅读取 `Content-Range: bytes 8299-16068/34126`（`7,770 / 34,126` B，`256x256` PNG，`original_bytes_read = 0`）。
  - 负向边界 `HOLD`（`24`, `25`, `25b`, `26`, `28`, `29`）：过期授权（`expired_grant`）、远端 `fver` 错配与旧内容版本错配（`identity_or_version_mismatch`）、会话不可用（`service_unavailable`），以及实盘注入第二并发 head（`head-40114b4f629937c443a4c98aa076b054.json`, `file_id = 605786889673`，保留双 tip `["90785a49...", "e2b5f7e9..."]`）后的 `multi_head_conflict`，全部返回 `outcome = "hold"`，`original_bytes_read = 0`，`fallback_to_original_or_vendor = false`。
- **实例 B 真实 Windows 11 `explorer.exe`（超大图标 `256px`）+ 原生 `CloudSyncThumbnail.dll` 验收（`27-explorer-instance-b-http206-audit.jsonl`）**：
  - `explorer.exe` 加载未改动的原生 `CloudSyncThumbnail.dll`（`95,744` B，SHA-256 `6F0062049D835F575C7A9220CCCAC926AF3565695B6F9D55D6A7F0FE2C20631F`），通过本地回环 `/v1/snapshot` -> `/v1/thumbnail` 触发真实 WPS `hwc-bj.ag.kdocs.cn` `HTTP 206` 分片拉取：
    - `Gallery/alpha-cloud.png`（磁盘 `0 B` 占位符）：`HTTP 206` `bytes 0-8298/34125`（`8,299` B，耗时 `611 ms`，渲染 `256x256` 蓝色缩略图，`original_bytes_read = 0`）。
    - `Gallery/beta-cloud.png`（磁盘 `0 B` 占位符）：`HTTP 206` `bytes 8299-16067/34125`（`7,769` B，耗时 `742 ms`，渲染 `256x256` 红色缩略图，`original_bytes_read = 0`）。
    - `Gallery/local-first.png`（本地驻留文件）：由 WIC 本地直接解码，0 次 `/v1/thumbnail` 云端请求。
    - Explorer 关闭后核验所有 `0 B` 离线占位符仍为 `0 B`（零原文件回填/零水合下载），临时 `HKCU` 注册项已完整复原。
  - 实机截图证据：
    - 窗口截图：`D:\Users\azusa\CloudSync-resume-20261226\p5-evidence-20261228\screenshots\instance-b-explorer-256px-window.png`（`102,139` B，SHA-256 `0EE29B02739337177948B6A17EF74C84F28572724C37375A2306C6BB76CB6F91`）
    - 桌面截图：`D:\Users\azusa\CloudSync-resume-20261226\p5-evidence-20261228\screenshots\instance-b-explorer-256px-desktop.png`（`302,093` B，SHA-256 `632B2094C992BC05293C05E4B9902F900C6903ECF381C4B80E1F0C3C20332021`）

---

## 四、统一合并冲突面说明与尚未解决的边界事项

1. **与其他工作包的合并冲突点（极小增量面）**：
   - 未修改 `Cargo.toml`、`Cargo.lock`、`native/`、`windows/`、`crates/wps/src/wps/sync.rs`、`crates/managed/src/local_managed_repository.rs`。
   - `crates/wps/src/wps/mod.rs` 仅新增 2 行模块导出（`pub mod controlled_path_policy;`、`pub mod remote_preview_pack;`）。
   - `src/main.rs` 仅在 `Command` 枚举与 `match` 分发处新增隐藏受控子命令 `WpsControlledP5`（共 12 行）；若其他工作包同样在 `src/main.rs` 增补子命令，合并时保留双方枚举分支即可。
   - 预览合包严格限定于 `Domain::Preview` / `Namespace::Preview` / `cs-preview-pack-v1`，与 P6 的 `Domain::Data` 完全正交无交叉。

2. **尚未解决的边界事项（保持诚实收口）**：
   - **WPS 无服务端原子 CAS**：WPS OpenAPI v5/v3 不具备服务端条件写或原子重命名锁；多客户端并发写同一受控路径或同一预览 `heads` 目录时无法由服务端原子互斥，当前按设计保留现场并进入 `HOLD`，需人工或显式受控对账介入。
   - **普通旧有 WPS 工作区默认不自动迁移/不自动开启**：受控逐路径前处理与远端加密预览 Pack 仅在显式受控新建空白空间启用，尚未接入普通桌面设置向导的自动后台周期合包调度（避免在无服务端 CAS 下对旧存量非空目录产生隐式混合迁移风险）。
   - **非提权桌面 Shell 注册约束**：标准安装脚本 `windows/installer/register-shell.ps1` 默认写 `HKLM\Software\Classes\CLSID` 并在失败时触发 UAC 提权等待；在无管理员提权且用户 `.png` 关联了 `UserChoice`（如 `PBrush`）的机器上，普通用户态验证需绑定 `HKCU\Software\Classes\CLSID`（含 `DisableProcessIsolation = 1`）与对应 ProgId `ShellEx` 扩展项。
   - **豁免范围**：ARM64 平台与 FTP/FTPS 协议按交接总说明未在本轮验收。

## 后续 P0 变更（已进入主树，待联合验收）：受控读取和重开对账不创建整文件副本（2027-01-02）

- `path-policy-read` 的旧实现已验证远端存储和逻辑流后调用 `File::create(output_file)`，因此可能覆盖现有目标；新实现安全默认不覆盖现有对象。现有普通文件、目录、链接或不可确认的目标一律保留，未增加隐式覆盖或 force 选项。
- 读取先独立核对服务端准确版本、祖先和完整存储摘要，再以共用的有界流解码写入输出目录同卷的唯一最终有效载荷 inode（受保护 ACL、持有独占句柄）。在逻辑长度、BLAKE3、SHA-1、远端再确认和本地收据一致后，以同父目录句柄无替换原子改名；不创建完整原始文件、明文副本、解码 spill 或额外最终复制。错误仅清理可确认为本次持有的未发布 stage，发布状态不确定则不删除目标。
- `path-policy-reopen-reconcile` 使用同一 verified reader/decoder 与无实体输出的摘要 sink，仍要求精确 wire / clear 两套摘要与当前策略/范围/版本，不把读回当作重新上传。仅显式 settle 同既有收据规则；跨策略裸 move HOLD 不改变。
- 这是提交 `415b44c9` 的验证范围说明，当前仅有隔离 SDK、provenance 四项和 Windows 原生原语证据；主机实际联编、loopback raw visitor、受控 final 入口仍需实盘联合验收，不可据此称完成产品全路。

- 如以后明确新增 orce/overwrite 语义，必须先取得既有目标身份及 ACL/版本确认，再复用已有共享短破坏 fence 与验证过的 replacement 原语。当前 CLI 无该旗标，不以旧覆盖行为作为无条件授权。
