# Wave 29 · F0 Direct 通用矩阵三协议复用接口与预期结果契约

本契约由 **F0（`wave29/f0`）** 提供给 **S3（`wave29/s3`）**、**DAV（`wave29/dav`）**、**SSH（`wave29/ssh`）** 三组复用。Local NTFS 基准已在 `tests/w29_direct_matrix.rs` 全量通过。

## 1. 公共修复摘要（已纳入 `wave29/f0`）

1. **WebDAV `direct_webdav_move` 原子见证闭环（`crates/direct/src/direct_bidirectional.rs`）**：
   - `push_local_to_remote` 在调用 `direct_webdav_publish` 前从 `main.direct_files` 读取真实 `actual_old_entry` 并写入 `main.client_pending`，新建走 `Overwrite: F`（`expected_remote.is_none()`）、更新/冲突收敛走 `Overwrite: T`（`expected_remote.is_some()`）；
   - 在 `commit_file_baseline` 同一 `Immediate` SQLite 事务内依次执行 `attempt.verify_before_commit(&tx)` -> 更新 `direct_files` / `direct_bidirectional_baseline_v1` / `direct_dirty` -> 清理 `direct_delete_identity` / `client_pending` -> `attempt.retire(&tx)`；
   - `sync_bidirectional_pass` 入口强制执行 `direct_webdav_move::gate` 与 `direct_s3_publication::gate`。
2. **四协议（Local / S3 / WebDAV / SFTP）统一双端归档（`crates/direct/src/direct_bidirectional.rs`）**：
   - 本地更新/删除归档至 `<root>/.cloudsync-work/bidirectional-archive/{previous,deleted,retained}-<op_id>`；
   - 远端覆盖（`PUSH_UPDATE` 及 `--conflict-copy` 主路径收敛）与远端删除（`DELETE_REMOTE`）在 Local、S3、WebDAV、SFTP 四种后端统一写前归档至 `.cloudsync-direct/bidirectional-archive/{previous,deleted}-<op_id>`，并执行全量字节读回校验（SFTP 优先走 OpenSSH `copy-data` 服务端复制，不支持或 0B 文件自动回退安全暂存）。
3. **>300 目录中文搜索单页预算、读中并发换件保护与 `PULL_CREATE` 崩溃恢复闭环（`crates/direct/src/direct_remote_selection.rs`、`crates/direct/src/direct_bidirectional.rs`）**：
   - `SEARCH_DIR_BUDGET` 提升至 `512`，300–500 目录树的单页默认中文搜索可直接命中深层目录，同时保持有界扫描与单次消费 `continuation` 游标重放拒绝；
   - `pull_remote_to_local` 针对远端读取期间换件（`opendal::ErrorKind::ConditionNotMatch` HTTP 412 或长度/ETag/内容摘要漂移）立即清理临时暂存、记 `CONFLICT_HELD` 并输出 `SYNC CONFLICT {"kind": "concurrent_remote_drift", "resolution": "preserved_both"}`，双端原件零覆盖且不中断同轮其余文件；
   - `PULL_CREATE` / `RENAME_TO_LOCAL` 在已完成校验暂存文件（`bidir-stage-<op_id>`）后崩溃时重启直接 `SETTLED` 原子发布，暂存残缺/损坏时自动 `ROLLED_BACK` 隔离至 `retained-<op_id>` 并重拉收敛。

## 2. 三协议两种接入方式

### 方式 A：在各自 Rust 集成测试中直接调用（`tests/w29_s3*.rs`、`tests/direct_webdav.rs`、`tests/w29_sftp*.rs`）

```rust
#[path = "w29_direct_support/mod.rs"]
mod w29_direct_support;

use w29_direct_support::{run_universal_direct_matrix, DirectMatrixParams};
```

构造 `DirectMatrixParams`（指向全新空白的协议测试根/Bucket 前缀/WebDAV 子目录/SFTP 测试根）并调用 `run_universal_direct_matrix(&params)?`，返回结构化 `DirectMatrixReceipt`（断言 `receipt.passed_stages == 8`）。

### 方式 B：命令行 / 环境变量直接驱动（特别适合 DAV 分别传入默认 `H2_BIN` 与 `webdav-http3` `H3_BIN`，或 Python/PowerShell 服务脚手架调用）

```powershell
$env:W29_DIRECT_STORAGE_CONFIG = "path\to\isolated-storage.json"
$env:W29_DIRECT_BACKEND_LABEL  = "s3-wire" # 或 webdav-h2 / webdav-h3 / sftp-openssh / sftp-mapped
$env:W29_DIRECT_CLOUDSYNC_BIN  = "path\to\cloudsync.exe" # 可选，默认使用当前构建的 CARGO_BIN_EXE_cloudsync
$env:W29_DIRECT_RECEIPT_OUT    = "path\to\receipt.json"  # 可选，输出完整 8 阶段读回证据 JSON

cargo test --test w29_direct_matrix w29_direct_external_storage_universal_matrix -- --ignored --exact --nocapture
```

> **注意（DAV HTTP/3）** 若 `storage.json` 配置了 `protocol = "http3"`，请从仓库根目录运行 `cargo test --features webdav-http3`，保留[目标编译参数](../docs/CPU-ACCELERATION-ZH.md)（或通过 `W29_DIRECT_VERIFY_STORAGE_CONFIG` 指定同源 H2 只读校验配置，同时将 `W29_DIRECT_CLOUDSYNC_BIN` 指向 `H3_BIN`）。

## 3. 各协议传入参数要求（`storage.json`，`cloudsync::remote_store::Config` JSON 格式）

| 协议组 | `backend` | 必填 `options` / `credentials` | 注意事项 |
|---|---|---|---|
| **S3** | `"s3"` | `bucket`、`root`（建议独立随机前缀）、`endpoint`、`region`；凭据通过 `credentials` 映射环境变量传入 | 每次矩阵运行须使用空白 `root` 前缀，避免旧 `.cloudsync-direct/owner.json` 冲突 |
| **DAV (H2 / H3)** | `"webdav"` | `endpoint`（`https://...` 指向空白测试集合）、`tls_ca_file`、`protocol`（`"http2"` 或 `"http3"`） | H2 与 H3 各跑一轮独立目录并分别落盘 `DirectMatrixReceipt`，回退不得计入 H3 |
| **SSH (OpenSSH / 映射)** | `"sftp"` | `endpoint`、`user`、`root`、`host_key`（或 `known_hosts`）、认证密钥/密码环境变量；测双路径映射时加 `sftp_mapping_root` / `ssh_mapping_root` | OpenSSH 启用 `copy-data` 时，`receipt.total_sftp_server_copies_observed` 预期 `>= 1` |

## 4. 八阶段通用矩阵覆盖项与预期读回结果（不以退出码代替读回）

| 阶段标识 | 覆盖场景 | 强制读回校验项（双端内容 + 双端归档） |
|---|---|---|
| `1_two_way_additions` | 两端新增（含中文目录与中文文件名） | 本地与远端 `alpha/from_local.txt`、`beta/from_remote.txt`、`unicode_目录/本地新建.txt`、`unicode_目录/远端新建.txt` 共 4 份文件字节与 BLAKE3 完全一致 |
| `2_same_size_same_timestamp_updates_and_archives` | 双方向原地**同大小 + 同时间戳 + 异内容**更新 | 双端收敛至 V2 字节；本地 `.cloudsync-work/bidirectional-archive/previous-*` 读回远端 V1 原件；远端 `.cloudsync-direct/bidirectional-archive/previous-*` 读回本地 V1 原件 |
| `3_conflicts_preserved_and_conflict_copy` | 同名异内容（两端同时新增同大小同时间戳文件 + 基线并发修改） | 默认模式 `SYNC CONFLICT` 报告 `>= 2` 且双端原件零覆盖保留；开启 `--conflict-copy` 后双端主文件与 `.conflict-remote-<hash8>` 冲突副本全部读回匹配，远端 `previous-*` 归档读回被替换远端原件 |
| `4_two_way_renames_and_archives` | 本地与远端双向 1 对 1 内容校验重命名 | 旧路径双端确认不存在，新路径双端字节读回一致；本地与远端 `deleted-*` 归档分别读回原件（SFTP `copy-data` 可用时 `sftp_server_copies >= 1`） |
| `5_bidirectional_delete_switches_and_archives` | `--delete-local` / `--delete-remote` 开关门禁与归档 | 开关关闭时不传播删除亦不复活已删端；开关开启后双端删除并清理空目录 `del_gate`，本地与远端 `deleted-*` 归档分别读回被删文件原件 |
| `6_over_300_dirs_pagination_chinese_search_and_selection` | `> 300` 目录（324+ 合并目录）`256` 分页、`continuation` 单次消费、中文搜索与选择性同步执行 | 第 1 页 256 项 + 第 2 页剩余项（合计 `>= 320`）；重放已消费 `continuation` 必返回 `ok=false`；中文搜索 `"财务报表"` 与跨 285+ 目录的 `"研发归档"` 精准命中；提交策略后仅选中目录同步，排除目录双端零越界 |
| `7_pause_and_resume_watch` | `--interval 1` 持续监听下 `pause.request` 暂停与恢复 | `SYNC PAUSED` 期间双端新增文件跨越轮询周期零同步；移除 `pause.request` 输出 `SYNC RESUMED` 后双端立即补齐收敛并响应 `stop.request` 正常退出 |
| `8_crash_journal_recovery_settled_and_rolled_back` | `direct_bidirectional_journal_v1` 崩溃恢复（`SETTLED` 与 `ROLLED_BACK`） | 已就绪暂存崩溃重启输出 `SETTLED` 并保留 `previous-*`；损坏暂存崩溃重启输出 `ROLLED_BACK`、损坏暂存隔离至 `retained-*` 并自动重拉最新远端版本双端收敛 |
