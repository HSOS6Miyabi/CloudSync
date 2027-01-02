# P5 超 1 GiB 大文件流式透明切块、可恢复暂存与组合变换接口契约（2026-12-28）

> 当前摘要与兼容性以[哈希迁移说明](HASH-POLICY-ZH.md)为准。旧互操作回执只适用于当时格式。新 Compress 写明文 BLAKE3，Chunker 按现有清单或独立元数据复用整流 BLAKE3。

**v9 传输补充**　见[按物理成员调度与格式约束](TRANSFER-AND-EXPLORER-V9-ZH.md#分块打包与约束)。分块的每个独立对象按其大小配置分片并发，整包只占一个对象名额。有序压缩、解密和清单最终提交保留原次序。禁止依据传输并发自行改动已有格式。

## 1. 适用范围与明确非声明边界
- **显式独立模块**：`cloudsync::large_file_streaming_chunk`（`crates/formats/src/large_file_streaming_chunk.rs`，仅 Windows 编译导出）与 `wps365_sdk::transform` 流式扩展（`sdk/rust/src/transform_streaming_large.rs`）。
- **原 P5 版本的兼容范围**（后续摘要格式变更见页首迁移说明）
  - V1 `logical_object`（`RecordVersion = 1`、8 MiB 小对象内联契约）与 `processor_policy` 原封不动；
  - V2 `ManifestLimitsV2::current()`（`max_logical = 1 GiB`、`max_members = 128`）与 `LargeFileSplitPolicyV2` 原封不动；
  - V3 `managed_split_catalog_v3*` 内部目录上限与选定同步契约原封不动；
  - `LargeSplitMode` 默认值为 `LargeSplitMode::Off`，不改变任何既有未显式开启大文件流式切块的传输或仓库行为。
- **Cloud Filter / Explorer 非声明边界**：
  - `AUTO_SYNC_DIRECTORY_REGISTERED = false`；
  - `native/` 与 `windows/` 下 Cloud Filter / Explorer Shell 代码 **`0` 行修改**，未注册属性 ID 7（见 `docs/EXPLORER-LARGE-FILE-SPLIT-RESOURCE-ZH.md`），在透明目录级 Cloud Filter 接入与整机注册验收前，**不得声明自动同步或资源管理器 ID7 分片图标可见**。

## 2. 变换与切块管线顺序（`Compress -> Encrypt -> Split`）
1. **逻辑文件名保留**：仅支持普通逻辑文件名（`filename_encryption = off`、`directory_name_encryption = false`），拒绝任何含路径分隔符、控制字符、尾随空格/点或保留设备名的非法文件名。
2. **严格变换顺序**：
   - **Stage 1 (`Compress`)** 关闭时直接传递原始字节。启用 Gzip 或 Zstd 时写入数据对象和 `<name>.json` 元数据。数据对象使用 `<name>.<orig_len_b64>.gz` 或 `.zst`，压缩无收益时回退到 `<name>.bin`。Zstd 的 32 KiB 独立帧在 `BlockData` 中记录累积逻辑字节偏移。元数据复用明文 BLAKE3，旧版 rclone 互操作结果不能用于证明新格式兼容。
   - **Stage 2 (`Encrypt`)**：当开启 `RcloneCrypt` 内容加密时，对数据对象与 `.json` sidecar 分别以 64 KiB XSalsa20-Poly1305 块流式加密并追加 `.bin` 密文后缀（例如 `<name>.<len_b64>.gz.bin` 与 `<name>.json.bin`）。
   - **Stage 3 (`Split`)**：**严格基于变换后（Post-Compress、Post-Encrypt）的实际存储字节数**与 `threshold_bytes` 比较：
     - `wire_bytes <= threshold_bytes`：`WireSplitOutcome::PassThrough`（整文件原子落盘，不误切块高压缩比 `>1 GiB` 逻辑文件）；
     - `wire_bytes > threshold_bytes`：`WireSplitOutcome::Split { data_parts }`（按 `part_bytes` 流式切块，最后写入外部提交标记与可选 V4 认证清单）。
3. **逆向零中间落盘流式还原（`import_large_streaming_logical`）**：
   - 每次仅打开 **1 个**物理分片文件句柄（突破旧 `LEASED_MEMBERS_MAX = 128` 并发句柄上限，标准档支持 `LargeScaleLimits::standard_large()`：`64 GiB` 逻辑大小、`4,096` 数据分片、`8 MiB` sidecar、`512 KiB` V4 密封清单）；
   - 数据流经 `VerifiedWireGroupReader -> RcloneCryptStreamReader -> decode_rclone_pair_streaming` 单遍直写目标临时文件，**读路径额外暂存磁盘开销恒为 `0 B`**，完成后校验整组物理摘要、V4 清单绑定（若提供）、新版 sidecar BLAKE3 或历史 MD5 及逻辑 `BLAKE3` 后通过 `move_no_replace` 原子发布。

## 3. 历史外部物理格式与实机互操作记录

以下列出第三方标记的历史形态。新 CloudSync 默认不额外生成 MD5 或 SHA-1。单块复用整组摘要，多块在同一次读取中更新分块和整组摘要。受管对象由清单绑定 BLAKE3，独立分块可在元数据中声明 `blake3`。
- **官方 `rclone v1.76.1`（`[compressed] -> [crypted] -> [chunked] -> [base]`）**：
  - 数据分片命名：`<wire_name>.rclone_chunk.001_<token>` .. `<wire_name>.rclone_chunk.<NNN>_<token>`（当分片数 `>999` 时自然十进制扩展，与 `rclone chunker` `%03d` 一致）；
  - 提交标记：同名 `<wire_name>` JSON 元数据（`ver: 2`、`size`、`nchunks`、`md5` 或 `sha1`）；当 `transactions = norename`（无 `_<token>` 后缀）时自动匹配无后缀分片名。
- **官方 `OpenList 812488e2`（`drivers/crypt` -> `drivers/chunk` -> `drivers/local`）**：
  - 分片目录命名：`[openlist_chunk]<wire_name>`，内含 0 起始分片 `0<custom_ext>` .. `(N-1)<custom_ext>`（默认 `.jpg`）；
  - 哈希标记文件：`hash_md5_<hex><ext>`、`hash_sha1_<hex><ext>`、`hash_sha256_<hex><ext>`（各 1 字节 `0x00`）；
  - **实机验证发现的 OpenList 驱动行为差异**：
    - 直接经 OpenList `Chunk.Put` 写入明文大文件时，`FileStreamer` 携带完整哈希，`Chunk.Put` 产出 `N` 个数据片 + `3` 个 `hash_*` 标记（例如 `1 GiB + 17 B` / `16 MiB` 为 `65 + 3 = 68` 成员）；
    - 经 OpenList `Crypt.Put -> Chunk.Put`（即使 `store_hash = true`）流式写入加密大文件时，`Crypt.Put` 构造的加密流不预填密文 `HashInfo`，故 `Chunk.Put` 仅产出 `N` 个加密数据片、`0` 个 `hash_*` 标记（`65` 成员）。`import_large_streaming_logical` 同时支持含 `hash_*` 标记（逐项强制核对整流 MD5/SHA1/SHA256）与 `Crypt.Put` 无 `hash_*` 标记（因 `RcloneCrypt` 块级 Poly1305 认证无 EOF 哨兵，自动导入**必须提供独立可信的密文总长**，严禁从可见分片倒推总长；缺少尾片或可见分片总长与独立可信密文总长不符时 fail-closed 拒绝）的两种真实 OpenList 布局。

## 4. 可恢复暂存与并发冲突语义
- **提交前不可见**：所有未完成分片先写入私有 `journal_root/<session_id>/stage/` 并逐片刷盘记录 `intent.json` 回执；中断时目标目录 **`0` 个半成品成员**，外部 `rclone`/`OpenList` 在最终标记发布前完全不可见。
- **断点续传与残损修复**：`resume_large_streaming_recoverable` 先核对源文件大小与 `BLAKE3`（若源已漂移则返回 `ExportOutcome::SourceDriftedHold`，不污染目标），再逐片复核暂存区内已有分片的字节数、`BLAKE3`。完好分片直接零重传复用，残损/截断分片自动删除并从对应偏移重传。
- **目标占用与并发双写保护**：发布阶段使用会话级文件锁与 `move_no_replace` 不覆盖移动；若目标逻辑名或任一分片路径已存在（或双进程/双线程并发争抢同一逻辑目标），败方立即回滚已移动分片并返回 `ExportOutcome::TargetOccupiedCollisionHold`，绝不覆盖或混合两代分片。

## 5. 按目录单文件上限与强制分块契约（Mandatory Per-Directory Forced Chunking）

- **公共接口位置**：
  - `crates/base/src/storage_capability.rs`：`UNLIMITED_SINGLE_FILE_UPLOAD_BYTES`（`i64::MAX as u64` / `LONG_MAX`）、`FORCED_CHUNK_SAFETY_MARGIN_BYTES`（`4 KiB`）、`MIN_FORCED_CHUNK_PART_BYTES`（`1024 B`）、`parent_dir_of_rel_path`、`DirectoryUploadLimit`、`ForcedChunkPlan`、`ForcedSplitRouteUnqualified`、`resolve_forced_chunk_plan`。
  - `crates/formats/src/large_file_chunk_policy.rs`：`SplitSettingV2::resolve_with_directory_limit(file_bytes, driver_max_bytes)` 与 `LargeFileSplitPolicyV2::resolve_for_upload(binding, path, file_bytes, limit_provider)`。
- **按目录查询（禁止全局查询）**：上传前必须以 `parent_dir_of_rel_path(path)` 向驱动查询目标父目录的 `max_single_file_upload_bytes(rel_dir)`，因为虚拟目录/聚合挂载下的不同子目录可能对应不同底层限制。
- **精确触发边界与保守分块大小**：
  - `driver_max_bytes >= UNLIMITED_SINGLE_FILE_UPLOAD_BYTES`（`LONG_MAX`）：无限制，原样透传用户分块配置，`forced = false`。**当前所有生产存储驱动均返回 `LONG_MAX`**。
  - `driver_max_bytes < UNLIMITED_SINGLE_FILE_UPLOAD_BYTES` 且 `file_bytes >= driver_max_bytes`（含精确等于边界）：强制激活分块（`forced = true`），即使当前用户策略为 `SplitSettingV2::Off` 亦自动隐式启用 `SplitFormatV2::RcloneSimpleJson` 分块前处理器；若用户已开启分块，则保留用户格式。
  - 保守分块大小：`part_bytes = min(user_part_bytes, driver_max_bytes - 4 KiB)`，`threshold_bytes = min(user_threshold_bytes, driver_max_bytes - 1).max(part_bytes)`；从而保证每片 `<= driver_max_bytes - 4 KiB` 且 `file_bytes >= driver_max_bytes > threshold_bytes`。
  - `file_bytes < driver_max_bytes`：`forced = false`；若用户开启了分块且配置的分片大小超过 `driver_max_bytes - 4 KiB`，仍将其夹紧至保守上限。
- **极小上限与不合格路径 fail-closed**：
  - 若 `driver_max_bytes < 4 KiB + 1024 B`（即减去 `4 KiB` 安全余量后不足 `MIN_FORCED_CHUNK_PART_BYTES = 1024 B`），`resolve_forced_chunk_plan` 必须直接返回 `Err` 拒绝上传。
  - 在没有合格分块写入器的普通直传路由中遇到 `forced == true` 时，返回类型化错误 `ForcedSplitRouteUnqualified`，禁止静默以单对象上传或绕过限制。
  - 在已启用的 CloudSync 处理器路由中，当 `forced == true` 时，强制分块优先于 Pack，并允许 `driver_max_bytes - 4 KiB` 产生的非 `4 MiB` 对齐分片大小（不放宽未强制时的原有上下限）。
  - Restic 仓库家族原生分块，不接入本强制分块中间件。
