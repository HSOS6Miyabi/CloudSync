# CloudSync 严重缺陷审计与修复说明（2026-12-30）

- 分支：`audit/critical-fixes-20261230`，基于 `8d7accf`（当时的 `main`）。
- 内容：41 个修复提交 + 本文档。43 个文件，+4722 / −501 行，其中约一半是新增回归测试（96 个新增测试用例：72 个 Rust、16 个 Go、8 个 Java）。
- 平台：全部构建与测试在 Linux x86_64 上完成。**Windows 专有代码没有被编译过**，见第 5 节。
- 本文读者：项目维护者。目的是让你不必重读全部 diff 就能判断每个提交是否该合并，以及合并后还剩什么。

## 1. 摘要

这次工作对仓库做了一轮按子系统划分的缺陷审计（15 份审计报告，约 114 条原始发现，含跨报告重复），然后只修复其中满足以下条件的问题：会丢用户数据、会让同步永久卡死、或让非 Windows 平台的测试套件无法运行，并且能在 Linux 上用测试复现和验证。

修复结果：

| 指标 | 基线 `8d7accf` | 本分支 `fc95ba0` |
|---|---|---|
| `cargo build --all-targets`（Linux） | 1 个测试目标编译失败（E0432） | 全部通过 |
| Rust 测试（CI 同款非 Windows skip 列表） | 979 通过 / **4 失败** / 27 忽略 | **1046 通过 / 0 失败** / 27 忽略 |
| `wps365-sdk` 库测试 | — | 142 通过 / 0 失败 / 3 忽略 |
| `mount-helper`（`go vet` + `go test ./...`） | 通过 | 通过（新增 16 个测试） |
| Java SDK（`bash ./build.sh test`） | 46 / 46 | 54 / 54 |

Rust 测试数从 979 到 1046 的增长里，除了新增用例，还包括基线上因编译失败而根本没有运行的那个测试目标。

需要你重点关注的三件事：

1. **Windows 未验证。** 有 4 组修复触及 `#[cfg(windows)]` 代码，其中 2 组改了 Windows 专有函数的签名和调用点（第 5 节列出了具体位置）。我只做了逐行走查和调用点 grep，没有编译。请以 CI 的 Windows job 结果为准。
2. **有行为变化。** 多数修复的方向是「原来静默删除/覆盖，现在拒绝并报冲突」。第 4 节是完整清单，其中 4.1、4.3、4.7 三项属于策略选择，需要你确认。
3. **还有未修的严重问题。** 第 6 节列出 70 余条只报告、未修复的发现，其中 Windows 专有模块的问题全部只做了静态分析。第 7 节是需要你做设计决定的事项。

## 2. 范围与方法

### 2.1 分工

- 审计负责人（Claude Fable 5.2）：划分子系统、编写审计与修复任务、对每条发现做二次核实和取舍、逐行审查每个修复的 diff、集成、跑全量回归、撰写本文。负责人不直接写产品代码。
- 执行代理：两个自动化编码代理在隔离的 git worktree 里工作。
  - `agy`（Gemini 4 Carbon，high）：审计 a01、a03、a06、a12，修复 f00。之后配额用尽。
  - `codex`（gpt-6.3-astra，xhigh）：其余全部审计与修复任务。
- 每个修复提交的正文末尾都有一行来源说明（哪个代理、哪个任务）和 `Co-Authored-By` 标记。

### 2.2 流程

1. **基线**：在 `8d7accf` 上跑全量构建与测试，记录既有失败（第 3.1 节）。
2. **审计**：按子系统规划了 16 个只读审计任务（a01–a16），完成 15 个；a04（客户端安全专项）因配额没有运行。每条发现要求给出位置、触发场景、现有防护为何失效、置信度。
3. **核实与取舍**：对每条 HIGH 以上的发现回到源码核对。能在 Linux 复现且修复面可控的进入修复队列；Windows 专有、需要格式或策略决定、或无法验证的只进报告。
4. **修复**：每个任务一个独立 worktree 和分支。要求先写出失败的回归测试，再改产品代码，不得修改或弱化既有测试的断言。
5. **审查**：逐行读 diff；对每个改了签名的函数 grep 全部调用点（包括 `cfg(windows)` 下的）；确认既有测试没有被改写。发现问题则追加后续任务（f02b、f12、f13b/c、f16 都是审查后追加的）。
6. **集成与回归**：cherry-pick 到集成分支，分四轮跑全量回归（第 3.2 节）。

### 2.3 局限

- 只有 Linux。没有 Windows Rust 工具链，没有 macOS。
- 所有云后端测试都用仓库自带的 loopback mock（WPS、S3、WebDAV、OneDrive、Google Drive），没有连接真实服务。
- 没有在大小写不敏感的卷上实际运行；相关修复按大小写折叠后的路径做判断，测试用大小写敏感卷上的重命名来模拟。
- `codex` 拒绝做安全漏洞与密码学审查，因此 C++ 桌面程序、IPC、加密实现的**安全性**没有被审查，只看了可靠性和数据完整性。

## 3. 验证证据

### 3.1 基线上的既有失败

`8d7accf` 在 Linux 上：

- `tests/audit_core_perf_defects.rs` 无条件 `use` 了一个 `#[cfg(windows)]` 模块，整个测试目标编译失败（E0432）。CI 的 `core` job 在 ubuntu / macos / windows 三个平台都跑 `cargo test --all-targets`，所以非 Windows 平台的这一步在基线上是坏的。
- 4 个测试失败：
  - `vfs_mount::status::tests::normalizes_drive_letters_and_rejects_unc`（Windows 盘符断言没有加平台条件）
  - `direct::direct_bidirectional::tests::bidirectional_delete_switches_archive_readback_and_pull_create_crash_recovery`
  - `w29_direct_crash_journal_all_boundaries_recovery`
  - `w29_direct_local_universal_matrix_full_readback_and_archives`

后三个不是测试写错，而是真实缺陷（第 4 节 f01）：非 Windows 上 Local 对端的删除没有归档。

### 3.2 四轮回归

| 轮次 | HEAD | 包含的任务 | 构建 | 测试 |
|---|---|---|---|---|
| 基线 | `8d7accf` | — | 1 目标失败 | 979 / 4 失败 / 27 忽略 |
| 第 1 轮 | `adf453a` | f00 f01 f03 f04 f09 | 通过 | 999 / 0 / 27 |
| 第 2 轮 | `dc6a7f4` | + f05 f11 f02 f10 f12 f06 | 通过 | 1032 / 0 / 27 |
| 第 3 轮 | `8bd389b` | + f15 f16 f14 | 通过 | 1046 / 0 / 27 |
| 最终 | `fc95ba0` | + f13 | 通过 | 1046 / 0 / 27；SDK 库 142 / 0 / 3 |

说明：

- 测试命令与 CI 的非 Windows 步骤一致，包括同一组 `--skip`。
- 最终轮另跑了 CI 中仅 Windows 才执行的 SDK 步骤 `cargo test --locked -p wps365-sdk --lib --features owned-wps-loopback-fixture sync:: -- --test-threads=1`：27 / 27 通过。
- 编译警告输出从 366 行降到 362 行；按消息文本对比，少了 2 条，没有新增。

### 3.3 仍然失败、但与本分支无关的测试

`cargo test --test wps_mock --features owned-wps-loopback-fixture`（不在默认 CI 的 Linux 步骤里）在 Linux 上有 3 个失败。我在基线 `8d7accf` 上用同一命令对照过，同样 3 个失败、同样的报错：

- `local_and_remote_deletes_are_propagated`
- `owned_loopback_leaf_delete_both_directions_preserves_other_fixture_objects`
- `wps_unavailable_receipt_readback_preserves_pending_and_requires_reconciliation_without_echo`

前两个的原因是非 Windows 上 `DeleteLocalFile` 需要 Windows 的 held-file disposition（「WPS local deletion requires supported held-file disposition; file retained」）。基线 71 通过 / 3 失败，本分支 77 通过 / 3 失败，多出的 6 个是 f15 新增的测试。

另外两件既有的小事：`gofmt -l` 在基线上就会列出 `mount-helper` 的 3 个文件；SDK 库测试里有一个验证码相关断言在一次运行中偶发失败，单独重跑通过，最终轮没有再出现。

## 4. 已修复的缺陷

按子系统排列。每项给出：问题与触发条件、修复方式、新增测试、行为变化、残余风险。提交号是本分支上的最终提交。

### 4.1 Direct 存储模式（双向同步）

**f01 — 非 Windows 上 Local 对端删除不归档**（`ad39b10`）

- 问题：双向同步开启 `--delete-remote` 时，本地删除会传播到对端。共享的「变更前归档」逻辑跳过 Local 和 SFTP，约定由后端自己把旧文件移走。Windows 的 Local 分支这么做了，非 Windows 的 Local 分支却直接 `fs::remove_file`，然后报告成功并注销基线。对端文件被永久删除，没有任何历史副本。本地重命名后清理对端旧名走的也是这条路。
- 修复：`Store::delete_direct_bidirectional_file` 的非 Windows Local 分支改为用 `rename_no_replace` 把文件移到 `<peer>/.cloudsync-direct/bidirectional-archive/deleted-<op_id>`，移动前后都校验类型、大小和内容；目标被占用或内容变了就拒绝，记为 `CONFLICT_HELD`，不删基线。崩溃恢复能识别已完成的归档。
- 测试：新增 `bidirectional_local_peer_delete_archives_only_verified_bytes_without_clobber`；基线上失败的 3 个 Direct 测试现在通过。
- 残余：代理在报告中指出但没有改的两处相邻问题——Local 的 `previous-*` 副本路径是「先检查再 `fs::copy`」，非 Windows 的 `DELETE_LOCAL` 用普通 `fs::rename`，都不是 no-clobber。

**f06 — 三个双向同步缺陷**（`3a73df8`、`cd359f7`、`dc6a7f4`）

- A，缺失目录被当成空目录（`3a73df8`）：`Store::list_typed` 把 NotFound 映射成空列表。扫描远端时，如果某个目录在爬取途中被改名，或者 `files/` 根本身不存在（未挂载、配置错误），结果等同于「远端全删了」，配合 `--delete-local` 会删除本地用户文件。修复后 Local（ENOENT）、SFTP（status 2）、WebDAV（真实 404）能区分「目录不存在」和「目录为空」：爬取途中子目录消失报 `remote directory changed during discovery: <path>; retry sync`；`files` 根缺失而基线非空报 `remote files directory is missing; nothing was deleted; restore it and retry sync`。
- B，过早写入 `PENDING`（`cd359f7`）：日志行在预检和暂存之前就提交为 `PENDING`。预检失败时目标端什么都没动，但这条记录留了下来，该路径之后每次同步都被 `HOLD_PENDING` 挡住，而本次同步仍然报告成功。修复：每次尝试带一个「是否已向目标端发出过变更」的标记，失败发生在首次变更之前就把记录改成 `ROLLED_BACK`，之后才保持 `PENDING`。
- C，冲突副本的基线被同一轮删掉（`dc6a7f4`）：`--conflict-copy` 生成副本后没有把副本路径标记为已处理，如果该路径以前存在过基线行，同一轮后面的逻辑会把刚写入的基线删掉。
- 测试：`bidirectional_missing_child_during_discovery_preserves_local_files`、`bidirectional_missing_files_root_requires_empty_baseline`、`direct_webdav_listing_distinguishes_missing_collection`、`bidirectional_rollback_failure_preserves_preflight_error`、`bidirectional_recreated_conflict_copy_keeps_baseline`，以及 `tests/w29_s3_conditional.rs` 里 7 个 `w29_s3_journal_*` 用例（一次性注入 503）。
- 残余：S3 没有目录存在性的概念，仍然是「前缀为空 = 没有对象」。一个被清空或配错的 S3 前缀依旧会被看成远端全部删除，这需要另外的保护手段（例如根标记对象）。
- **未编译**：B 改了 4 个 Windows 专有函数的签名，见第 5 节。

### 4.2 普通本地目录对（`ordinary-local`）

**f03 — 大小写别名保护只在 Windows 上编译**（`cd9403a`）

- 问题：`LocalPair::sync_tree` 里检测「两个名字只差大小写」的冲突保护被 `#[cfg(windows)]` 包住了。扫描和基线按精确字符串区分路径，但文件系统可能把两种拼写解析到同一个文件。在 macOS 默认卷，或 Linux 上挂载的 exFAT / NTFS / SMB 卷上，一次仅改大小写的重命名会在两轮同步后把两边的文件都归档删除。
- 修复：去掉平台条件，逻辑本身不变。
- 测试：`case_aliases_across_real_roots_are_conflicts_not_deletions`（去掉 Windows 限定）、新增 `case_only_rename_preserves_both_copies_and_baseline_across_passes`。
- **行为变化（需确认）**：即使两个根都区分大小写，仅大小写不同的两个名字现在也会报冲突而不是各自同步，与 Windows 上的既有行为一致。代码里没有按卷探测大小写敏感性的机制；如果你希望区分大小写的卷对能同步 `a.txt` 和 `A.txt`，需要加探测。

### 4.3 服务端（索引、移动、WebDAV）

**f02 — 命名空间保护**（`c02bf3f`、`6975c53`、`efdbd94`、`8e9980c`）

- A，移动到不存在的父目录（`c02bf3f`）：移动请求的目标父目录被并发删除，或者根本不是目录时，服务端仍然写下移动意图。之后的恢复流程每次都重试一个不可能成功的 rename，服务端重启也过不去。修复：`moves::verify_source` 在写意图之前要求目标父目录在磁盘上是目录、并且在索引里。
- B，接受仅大小写不同的名字（`6975c53`、`efdbd94`）：原生提交、移动、版本恢复和 WebDAV 的 MKCOL / PUT / COPY / MOVE 都能创建出只差大小写的两个路径。但服务端扫描器和客户端索引都对折叠后的路径有 UNIQUE 约束，于是所有客户端和服务端自己的全量扫描一起卡死。修复：新增 `Index::has_case_collision`，在 `validate_mutation`、移动、DAV 分发器和 DAV PUT 暂存各处，对「新建」操作检查冲突并返回 409。对已存在路径的更新和删除不受影响，所以已经带有冲突名字的旧部署仍然能修改和清理这些文件。
- 端到端（`8e9980c`）：新增两个客户端的大小写重命名测试 `case_only_rename::{file, directory}`，确认 Linux 客户端做仅大小写重命名后 3 轮内收敛。
- 测试：`move_destination_parent_required_before_prepare`、`move_destination_parent_missing_retires_prior_intent_once`、`move_destination_case_collision_refused_before_prepare`、`directory_race_preserves_reopen_and_client_snapshot`、`upload_checks_every_ancestor_before_reserving_space`、`upload_rechecks_at_commit_after_another_client_claims_the_name`、`restore_rejects_alias_but_exact_update_and_delete_work`、`dav_unicode_collision_precedes_quota_error`、`dav_rejects_aliases_before_staging_or_history_capture`。
- 行为变化：创建大小写冲突的名字现在返回 409。仅大小写重命名不是原子收敛的：发起方第一轮会收到一次该路径的 409，另一台客户端第一轮会遇到一次该路径的 `UNIQUE constraint failed: client_folded_path`，随后两边都稳定下来。
- 残余：**没有修复存量数据**。已经存在两种拼写的旧工作区，全量扫描仍然会失败；这需要迁移或修复工具（第 7 节）。

### 4.4 同步客户端

**f09 + f16 — 下载安全**（`a238082`、`adf453a`、`42e822a`）

- A，续传写穿硬链接（`a238082`）：下载完成后通过硬链接发布，再删除暂存文件。如果在这两步之间崩溃，暂存文件和已发布文件是同一个 inode。下次续传会对暂存文件截断重写，直接改坏已发布的文件——即使用户已经把它改了名或排除在同步之外。修复（非 Windows）：用 `O_NOFOLLOW` 打开暂存文件并检查链接数。链接数大于 1 时只删除暂存这个名字、重新创建，绝不截断那个 inode；暂存路径是符号链接时拒绝。分块写入改为在这个已检查过的句柄上按偏移写。
- B，下载期间文件被移走导致客户端无法启动（`adf453a`）：替换下载进行中，用户把目标文件改名或移走。下载完成后客户端仍然写下「待应用」日志。这条记录既无法完成也无法回滚，恢复逻辑每次启动都对它报错，客户端从此启动失败。修复：写日志之前重新检查目标文件。f16（`42e822a`）把这次复查改成走元数据快速路径，避免对未变化的大文件再做一次全量哈希。
- 测试：`download_stage_left_linked_after_publish_preserves_renamed_file`、`download_stage_rejects_symlink_and_resumes_regular_partial`、`rename_during_replacement_download_leaves_no_pending_apply`。
- 残余：复查与写日志之间不是原子的，窗口变小了但没有消失。`Index::recover` 对这类记录仍然永久报错，已经卡住的旧记录不会自动修复（第 7 节）。

### 4.5 Restic 兼容仓库

**f04 — `unlock` 无法清理中断的 reader 暂存文件**（`f2948d3`）

- 问题：reader 声明通过「先写 `.cloudsync-upload-<32 hex>` 再改名」发布（WebDAV、FTP、SFTP）。中断会在 `cloudsync/readers/` 留下暂存文件。独占获取看到任何非空 reader 列表都会拒绝，这是对的；但专门用来恢复的 `unlock` 也只认识 `<32 hex>.json`，遇到暂存文件就报错。更糟的是它在检查列表之前就已经释放了协调锁和写锁，并且边遍历边删，所以会留下「解了一半」的仓库。
- 修复：先完整校验列表（拒绝目录、只接受暂存文件名和合法的 reader 名），校验通过后才释放锁并删除。
- 测试：`unlock_recovers_staged_reader`、`unlock_rejects_unexpected_reader_before_removing_any_claims`（用内存 WebDAV 服务走真实的非本地路径）。

### 4.6 WinFsp 挂载（Go `mount-helper` 与 Rust 桥）

**f05 — 三个会丢数据的缺陷**（`2053c42`、`b93a216`、`4e71c66`）

- A，读失败变成正常 EOF（`2053c42`）：桥接层的流在中途断开时，helper 把它当作文件结束返回。应用读到的是静默截断的文件，从挂载点复制出来的副本是残缺的，而复制操作显示成功。修复：短读返回错误。
- B，删除和改名无视写会话（`b93a216`）：删除一个有待回写会话的文件，回写会把它重新创建出来；把文件改名覆盖到一个有保留会话的目标上，之后旧数据会盖掉新内容。修复：加命名空间锁，删除和改名时丢弃或重映射相关写会话；拒绝把目录改名到自身或其子目录下。
- C，上传失败后保留的会话不可见（`4e71c66`）：关闭时上传失败的数据只存在于本地暂存里。这些会话在目录列表和查找中消失，`O_CREATE|O_TRUNC` 会丢掉它们，重新挂载时 `recovery.json` 被删除——用户未同步数据的唯一副本就此无法找回。修复：保留会话在列表中可见、可以只读打开，恢复清单在重新挂载后保留。
- 测试：`TestVFSBridgeShortRead`、`TestVFSRemoveStagedFile`、`TestVFSRenameOverRetainedTarget`、`TestVFSRenameNewStagedFile`、`TestVFSRenameOverOpenTarget`、`TestVFSDiscardStagedDescendants`、`TestVFSRetainedVisibleAndTruncated`、`TestVFSRetainedReadOnlyOpen`、`TestVFSRecoveryAcrossRemounts`、`TestVFSRecoveryUnclaimed`、`TestVFSRecoveryMissingStaging`、`TestVFSRecoveryCorruptManifest`、`TestVFSRecoveryLocalRoot`。

**f12 — 审查后追加的四项**（`cca7c19`、`badeacf`、`3bd7390`、`f97c648`）

- 暂存文件已经不在时，释放保留会话并记日志，而不是让该路径在本次挂载期间一直不可用（`cca7c19`，这是 f05 引入的回归，审查时发现）。
- 以 `O_RDWR` 打开已有文件但没有写入，关闭时不再重新上传（`badeacf`）。原来这样的打开会被标记为脏，关闭时用旧内容覆盖远端在此期间的更新。
- `find_helper` 在 release 构建里不再探测编译期的 `CARGO_MANIFEST_DIR`（`3bd7390`）。原来它排在 `PATH` 之前，在多用户主机上，能写入那个路径的人可以放一个同名程序让别人执行。
- `wps_bridge::logical_size` 在转换（压缩/加密）生效时不再吞掉解码错误并退回到存储大小（`f97c648`）。错误的大小会让读取被截断，更严重的是 helper 会按这个大小物化文件，随后的「读—改—写」会把截断后的内容传回去。
- 测试：`TestVFSRetainedStagingOpenErrors`、`TestVFSUnmodifiedWriteSession`、`TestVFSWriteSessionMutations`、`helper_candidates_only_search_checkout_in_debug_builds`、`logical_size_failure_on_{stat,list,read}`、`logical_size_without_transforms_is_stored_size`。
- **行为变化（需确认）**：转换生效时，一个持续无法解码的对象会让它所在目录的 stat / 列表 / 读取都失败（fail-closed）。选择这个方向是因为列表里的错误大小会导致截断上传。如果你更希望列表仍然可用，可以改成只在列表里跳过该条目。

### 4.7 OneDrive 与 Google Drive

**f11**（`93b21f9`、`8574765`）

- Google Drive 下载泄漏（`93b21f9`）：目标路径检查出错时（例如叶子名过长），已经完整下载并校验过的文件留在磁盘上，没有日志记录，每一轮都再泄漏一份。修复：下载前先做一次目标检查；下载产物由一个 Drop 守卫持有，直到交接给日志才解除。
- OneDrive 被替换的目录（`8574765`）：一个被跟踪的目录被换成了另一个空目录（典型情况是嵌套挂载点卸载后露出空的挂载目录），同步会认为里面的文件都被本地删除，于是把云端未改动的文件送进回收站。修复：基线中的目录如果本地标识变了，整轮同步拒绝执行，报 `OneDrive tracked directory was replaced: <path>`。
- 测试：`download_rejects_overlong_leaf_before_transfer_on_every_pass`、`download_cleans_stage_when_destination_inspection_fails_after_transfer`、`download_cleans_stage_when_child_recheck_fails`、`replaced_tracked_directory_cannot_recycle_children`。
- **行为变化（需确认）**：用户主动删除一个目录再建一个同名目录，也会触发上面的拒绝。这与 Google Drive 后端既有的「synchronized folder was replaced」策略一致，但对 OneDrive 是新行为，恢复方式需要在文档里说明。

### 4.8 WPS 365：宿主 CLI

**f15 — 索引没有绑定本地根目录**（`94fc402`）

- 问题：WPS 同步的索引目录可以放在本地根目录之外。如果本地根被换成一个空目录（卷没挂上、目录被重建），下一轮会把所有文件判为本地已删除并把删除传播到云端。
- 修复：索引里记录本地根的标识和路径（`wps_meta.local_root_v1`），与绑定信息在同一个事务里写入；每次打开时校验，不匹配就拒绝并且不改动任何东西，提示「The local folder does not match this WPS index. Nothing was changed. Put the original folder back or use a new index directory.」根目录被改名（标识不变）会被接受并更新路径。
- 旧索引的处理：没有绑定记录的旧索引，只有当根目录下至少还存在一个被跟踪的同类型条目时才自动接纳，否则拒绝。
- 测试：6 个 `wps_host_root_*` 用例。

### 4.9 WPS 365：Rust SDK `Syncer`

**f13**（`99ffb71`、`3ead701`、`865e3d9`、`f03fe33`、`fc95ba0`）

- A，扫描之后的本地保存被覆盖或删除（`99ffb71`）：下载替换和本地删除都只凭路径和扫描时的状态执行。扫描之后用户保存的内容会被直接覆盖或删掉，没有冲突副本。修复：替换或删除之前重新核对本地文件；新文件用 no-clobber 方式发布。
- B，上传时记录了错误的基线（`3ead701`）：哈希在扫描时计算，上传时才重新打开源文件。两者之间的自动保存会让基线里的哈希与实际上传的字节对不上，之后的修改检测就不可靠了。修复：上传前把源文件复制到工作目录，对暂存副本计算哈希并上传这份副本。代价是每次上传多一次临时复制。
- C，过期基线删除恢复回来的文件（`865e3d9`）：文件在两边都被删除后，基线行一直留着。之后用户恢复了一个内容相同的文件，会被判为「未改动且远端已删」而再次删除。修复：确认两边都不存在后，在同一个事务里批量注销这些基线行。
- D，远端仅大小写重命名删除两边的文件（`f03fe33`、`fc95ba0`）：计划阶段按精确字符串配对，一次远端的仅大小写重命名会被看成「新文件 + 旧文件被删」，在大小写不敏感的本地卷上先下载再删除，删掉的是同一个文件。修复分两步：先把大小写冲突的整组路径挂起（`f03fe33`）；再处理解除条件（`fc95ba0`）——只有两种**当前存在**的拼写才挂起；只剩一种拼写时，如果是同一个文件、本地和远端相对旧基线都没变，就把基线行原子地改键，否则按无基线的新路径处理。过期的基线行在任何情况下都不会成为删除的依据。
- 审查过程：D 的第一版会在用户解决冲突之后永久挂起（过期基线行本身让冲突组一直成立）。f13b 因为任务描述与实际代码矛盾而没有做任何改动就停了；f13c 按明确的决策重做，并且只修改了 `f03fe33` 自己新增的那个测试。
- 测试：`sdk/rust/src/sync/safety_tests.rs`（新文件，16 个用例）和 `sync.rs` 里 4 个计划器测试，见附录 A。
- 残余：见证依据是同一轮的两次扫描快照，不是云端和磁盘的原子快照。SQLite 回滚和重新打开测过，进程被杀和掉电没有测。
- **未在 Windows 运行**：CI 的 Windows job 会跑 `sync::` 这组测试。新增用例用仅大小写重命名来触发场景，按设计可移植，但没有在 NTFS 上实际跑过；如果个别用例在 Windows 上失败，问题更可能在用例而不是逻辑。

### 4.10 WPS 365：Java SDK

**f10**（`53b70f7`、`08006a2`、`3ac63af`、`0a6c66a`、`5e2e644`、`86595e2`、`b1ce1df`）

| 提交 | 问题 | 修复后 |
|---|---|---|
| `53b70f7` | 状态文件保存了 `version` / `group_id` / `remote_root_folder_id`，加载时从不比较。把已同步的本地目录指向另一个远端，旧的删除基线会被直接套用 | 三项不匹配就抛 `Wps365Exception`；删除状态文件可重新建立基线 |
| `08006a2` | 两边都删除后基线不注销，之后恢复的文件被再次删除 | 观察到两边都不存在时注销基线 |
| `3ac63af` | 本地根目录不存在被当作空目录，`UPLOAD_MIRROR` 会清空远端 | `UPLOAD_MIRROR`、或带非空基线的双向同步，在本地根缺失时抛 `IOException`；根是符号链接时拒绝 |
| `0a6c66a` | 后来才排除的目录，其未改动的本地子文件被删除；远端以点开头的条目被下载，下一轮又因本地扫描跳过点文件而被从远端删除 | 排除规则对两边都生效（`SKIP_SUBTREE`），远端点开头条目跳过 |
| `5e2e644` | 列表里名字缺失的条目被静默跳过，看起来像被删除，甚至丢掉整棵子树 | 无法映射的远端名字让整次同步中止 |
| `86595e2` | 下载期间本地保存的内容在 `KEEP_BOTH` 下被静默覆盖（审计评级 CRITICAL） | 替换或删除前重新核对大小、mtime、SHA-1；不一致时产生 `CONFLICT`（「local path changed since scan; retry sync」）；新文件用硬链接 no-clobber 发布 |
| `b1ce1df` | NIO：`READ + TRUNCATE_EXISTING` 打开会在关闭时上传一个 0 字节版本；`ATOMIC_MOVE` 被接受，但实际是先删目标再移动 | `TRUNCATE_EXISTING` / `CREATE_NEW` 不再隐含写权限；`APPEND + TRUNCATE_EXISTING` 抛 `IllegalArgumentException`；`ATOMIC_MOVE` 一律抛 `AtomicMoveNotSupportedException` |

- 测试：`AllTests.java` 新增 8 组（`syncStateIdentity`、`syncDoubleDeletion`、`syncLocalRoot`、`syncExcludedTrees`、`syncInvalidNames`、`syncStaleLocal`、`nioReadOnlyOptions`、`nioAtomicMove`）。
- 行为变化：上表右列全部是对外可见的变化，SDK 使用者升级时需要知道，尤其是 `ATOMIC_MOVE` 和状态文件校验。
- 残余：本地根被换成一个**存在但为空**的目录、状态文件放在根目录之外、并且开启了 `propagateDeletes` 时，远端仍然会被删除（只处理了根目录缺失的情况；默认状态文件在根目录内，默认配置不受影响）。NIO 的非原子移动没有回滚。审计中「仅大小写不同的名字绕过冲突处理」一条没有专门修，但 no-clobber 发布挡住了其中覆盖本地数据的那条路径，未在大小写不敏感卷上验证。

### 4.11 Direct S3 Pack 路由

**f14**（`0dbb099`、`0512d84`、`0c346ac`、`35b6466`、`8bd389b`）

- A，head 指针超过读取上限（`0dbb099`）：head 和 `latest-baseline.json` 随 pack 代数增长，但读取端有 64 KiB 的硬上限。写入端不检查，会发布一个任何读取端都拒绝的 head，路由从此不可用。红测试里大约 100 多次替换之后出现 `journal file out of bounds: …/latest-baseline.json`。修复：写意图之前按最坏情况（256 字节 ETag）预估两个文件的大小，超限就返回带类型的 `PackCapacityHold`，该组文件记为 `Held / BatchLimit`，不发布任何东西。
- B，冷读中断毁掉目标文件（`0512d84`）：冷读输出是对目标文件原地截断再写。修复：写临时文件后原子替换。
- C，Unix 上提交了从未存在过的内容（`0c346ac`）：非 Windows 上源文件标识只有「路径 + 长度」。暂存期间的原地保存会让 pack 记录里出现新旧内容混合的字节。修复：`O_NOFOLLOW | O_NONBLOCK` 打开，从句柄取 dev / ino / 长度 / mtime / ctime 作为标识，复制结束后对句柄和路径各复查一次。
- D，目录超过自己的重开上限（`35b6466`）：每条记录都内嵌了整张 pack ETag 表，不到 1000 个文件就能让 JSON 目录超过 16 MiB 的读取上限。修复：每条记录只保存自己所在 pack 的 ETag；发布前预留目录增长量，从容量检查到提交全程持有目录锁；写入时拒绝超限。旧格式记录仍然可读。
- E 第一部分，提交后再读清单（`8bd389b`）：head 提交、日志清除之后，适配器还要 GET 一次清单才能写目录。这次 GET 失败，路由就永久落后一个版本。修复：把已经校验过的清单条目直接在内存中交给适配器。
- 测试：新文件 `crates/direct/src/direct_s3_route_tests.rs`（430 行，Axum loopback S3），8 个用例，见附录 A。
- **这里有一个设计上限需要你知道**：修复 A 把「写出不可读的 head」变成了「拒绝继续写」，但没有提高容量。按现有格式，一个 Pack 仓库大约只能容纳几百代 pack 发布，之后新的 pack 组全部被挂起。提高容量需要改格式（分片或压缩 head / baseline），这是你的决定。
- 未修：E 第二部分——「日志清除」与「目录写入」之间崩溃，路由仍会卡在 `Data pack logical_revision mismatch`。修它需要在 `PackBaselineRecord` 里加入写入者证明，否则 `settle_confirmed_baseline_readonly` 可能把别的写入者的 head 记成自己的。方案分析在第 7 节。
- **未编译**：A 和 D 各改了一处 Windows 专有调用，见第 5 节。

### 4.12 测试套件

**f00 — 非 Windows 平台跑不了测试**（`cc0b741`）：给 `tests/audit_core_perf_defects.rs` 的 Windows 专有 import 和 `vfs_mount/status.rs` 里两条 Windows 盘符断言加上 `#[cfg(windows)]`。只改测试，不改产品代码。

## 5. 未在 Windows 上编译的改动

下面这些改动落在 `#[cfg(windows)]` 代码里。我核对了每个被改签名的函数的全部调用点，但它们从未经过编译器。

| 任务 | 文件 | 改动 |
|---|---|---|
| f09 | `crates/server/src/client.rs` | 下载收尾处原来是 `#[cfg(windows)] {out.sync_all()?;drop(out);}`，现在两个平台共用同一条语句。Windows 上语义不变，打开暂存文件仍走原来的 `open_native_download_stage` |
| f01 | `crates/store/src/remote_store.rs` | `delete_direct_bidirectional_file` 返回类型从 `Result<()>` 改为 `Result<bool>`；Windows 分支本身没改，但要确认其返回值仍然类型正确 |
| f06 | `crates/store/src/remote_store.rs` | `direct_local_publish_new`、`direct_local_publish_replacement`、`direct_local_peer_delete`、原生 `sftp_owned_replace` 代码块：各多一个 `dispatch` 参数，并在首次变更前调用 `dispatch.begin()` |
| f06 | `crates/direct/src/direct_bidirectional.rs` | 上述函数的 4 个 Windows 调用点 |
| f14 | `crates/direct/src/direct_s3_pack_split.rs` | `publish_directory_batch_inner` 的 v2 调用点多传一个 `&mut BTreeMap::new()` |
| f14 | `crates/direct/src/direct_s3_route_runtime.rs` | `publish_split_file` 的 Windows 分支改用 `reserve_catalog_update` / `update.commit` |

f03 去掉了一个 `#[cfg(windows)]` 条件，Windows 上的代码路径不变。f14 把两处 `#[cfg(not(windows))]` 收窄成 `#[cfg(unix)]`，并为既非 Unix 也非 Windows 的平台加了显式报错。f12 的 `helper.rs` 和 f15 没有改 Windows 专有分支。依赖文件（`Cargo.toml`、`Cargo.lock`、`go.mod`）没有变化。

仓库里所有 Windows 专有模块（managed 模式、Explorer 集成、C++ 桌面程序、安装器）都**没有被这个分支修改**，对它们的发现只在第 6 节报告。

## 6. 只报告、未修复的发现

「状态」一列的含义：**已核对**＝我对照源码确认了缺陷形态，但没有复现；**协议层复现**＝在测试机上复现了底层行为；**仅静态**＝只有代理的静态分析，我没有独立核实（Windows 专有代码全部属于这一类）。级别是审计给出的，括号里是我调整后的看法。位置里的行号以基线 `8d7accf` 为准。

### 6.1 跨平台，建议优先处理

| 级别 | 问题 | 位置 | 状态与建议 |
|---|---|---|---|
| HIGH | **SFTP 无法覆盖已存在的文件。** `Store::publish` 的 SFTP 分支用带 OVERWRITE 标志的 `rename`，但 libssh2 只在 SFTP v5 以上才发送标志，OpenSSH 是 v3，标准 rename 遇到已存在的目标会失败。受影响的调用：`cloudsync/refs/<epoch>.json` 的第二次写入、VFS 桥保存已有文件 | `crates/store/src/remote_store.rs`（`Store::publish`、`put_bytes`）；`crates/restic/src/restic_workspace.rs:188,230`；`crates/serve/src/vfs_mount/bridge.rs:453,532` | 协议层复现：对本机 OpenSSH `sftp-server`，传统 rename 覆盖已有文件返回 Failure，`posix-rename` 成功。没有通过 CloudSync 端到端复现。失败是 fail-closed 的，不丢数据，但 Linux / macOS 上 SFTP 直连模式下「更新已有文件」可能永远不成功。`ssh2 0.9.7` 没有暴露 posix-rename，修复方式见 7.2 |
| HIGH | **交互式安装会清空整个 `%ProgramData%\CloudSync`。** 所有权探测失败时，`WriteCleanPriorInstallHelperScript` 删除整个目录，包括不属于本次安装的数据 | `windows/installer/CloudSyncMachine.iss`（提交 `7bf43f9` 引入） | 已核对。无法在这里运行 Inno Setup。建议探测失败时中止而不是清理，或只删除本安装登记过的文件 |
| HIGH | Restic 恢复流程在仓库回滚、树和数据包已经消失之后，仍然重新发布快照元数据 | `crates/restic/src/restic_publication.rs:11-75`；`crates/restic/src/restic.rs:766-824` | 仅静态 |
| HIGH | OneDrive：新文件可能被上传到一个已经移出所选子树的文件夹（竞态） | `crates/drives/src/onedrive/sync.rs:364-399`；`crates/drives/src/onedrive/upload.rs:62-133` | 仅静态 |
| HIGH | Google Drive：被限流（429）后重试替换请求时不再校验修订版本 | `crates/drives/src/google_drive/writes.rs:545-590`；`crates/drives/src/google_drive/http.rs:393-452` | 仅静态，代理自评置信度中等 |
| HIGH | Rust SDK：上传成功但响应里没有文件标识时，按「同名 + 同大小」在父目录里认领条目，可能认领到别人刚写入的另一个版本 | `sdk/rust/src/client.rs:361-387,5315-5319,5455-5472`；`sdk/rust/src/sync.rs` | 已核对。需要定义「结果未知」的待定状态，属于协议设计 |
| HIGH | S3 路由：正在运行的 Direct 代理不读取已保存的处理器策略变更 | `crates/direct/src/direct_s3_route_runtime.rs:1959-1987` | 仅静态 |
| HIGH | S3 路由：对已有数据的路由重新执行 enable，会替换路由标识并报告空目录 | `crates/direct/src/direct_s3_route_cli.rs:608-689` | 仅静态 |
| HIGH（MEDIUM） | 普通 WebDAV / S3 HTTP 客户端跟随重定向，且没有超时 | `crates/store/src/webdav_transport.rs`（`make_client`） | 已核对。reqwest 在主机或端口变化时会去掉 `Authorization`，利用需要端点本身恶意或被攻破，所以我降为加固项。建议只允许同源重定向并加上超时；注意 S3 的区域重定向兼容性 |
| HIGH（存疑） | Windows 目录联结绕过 `Workspace::checked_path` | `crates/base/src/model.rs:368-390`；`crates/engine/src/davfs.rs:33-51` | 我判断很可能是误报：Rust 标准库的 `is_symlink()` 对 name-surrogate 重解析点（包括联结）返回 true。需要在 Windows 上写一个测试确认 |
| HIGH | 挂载的 `localBackend` 跟随符号链接和联结，可以读写挂载根之外的文件 | `mount-helper/local_backend.go:57-316` | 已核对。`Store::Local` 拒绝符号链接，挂载的本地后端没有。加固项 |
| HIGH | 前台 `Ctrl+C` 卸载时，Rust 桥先于 Go helper 退出，脏的写回会话来不及刷出 | `crates/serve/src/vfs_mount/mod.rs`；`mount-helper/main.go:296-312` | 仅静态，需要在 Windows 上验证 |
| HIGH | 大小写不敏感的后端（`wps_bridge`、Windows `localBackend`）绕过 VFS 路径规范化，写会话被拆开，缓存块最长 24 小时不失效 | `mount-helper/vfs.go` | 仅静态 |
| HIGH | 有一行过期的历史记录时，WebDAV 删除之前的归档被跳过，删除后没有可用的历史副本 | `crates/server/src/server.rs:1762-1779`；`crates/engine/src/storage.rs:369-395,721-759` | 仅静态。需要引入回滚状态 |
| HIGH | WebDAV `Content-Range` PUT：稀疏文件放大、在异步线程里做阻塞哈希、暂存配额永久被占 | `crates/server/src/server_dav_put_stage.rs:277-403` | 仅静态。需要已认证的客户端，属于可用性问题 |

### 6.2 跨平台，中等

| 问题 | 位置 | 状态 |
|---|---|---|
| `Rules::intersects` 忽略通配符规则。远端删除目录时，如果本地有被排除的子文件（默认排除 `*.tmp`），每一轮都以 `DirectoryNotEmpty` 失败 | `crates/base/src/exclusions.rs:102-112` | 已核对 |
| 非 PUT 的 WebDAV 变更绕过待定日志的 HOLD 保护，并吞掉变更后的索引刷新错误 | `crates/server/src/server.rs:1666-1779` | 仅静态 |
| Web 门户的 `?path=` 检查会对整个文件做哈希，并强制水合 Cloud Filter 占位符 | `crates/server/src/web_portal.rs:64-70` | 仅静态 |
| 失败的 WebDAV PUT 暂存文件永不过期，一直占用共享配额 | `crates/server/src/server_dav_put_stage.rs` | 仅静态 |
| 成功替换后保留的 `retired-<id>` 旧文件没有上限（服务端和客户端各一处） | `crates/base/src/model.rs:849-1025`；`crates/engine/src/storage.rs` | 已核对，保留策略见 7.2 |
| 重复冲突时，报告里引用的冲突副本可能已经不存在 | `crates/server/src/client.rs:829-851,1121-1169` | 仅静态 |
| SFTP 列表用 `Path::file_name()` 取名字，含 `\`（Windows 上）或 `/` 的 POSIX 文件名被截断，不同对象被混为一个 | `crates/store/src/remote_store.rs`（`list`、`list_with_stat`、`list_typed`） | 已核对 |
| `direct-select` 在连接和发送凭据之前不检查工作区固定的 TLS CA（`direct_ca_trust`） | `crates/direct/src/direct_remote_selection.rs:149-195` | 已核对 |
| `Ftp::stat_native` 每次 stat 都重新解析父目录的整个 `LIST`：前导空格的文件名、无法解析的兄弟条目会让同步失败；超过 6 个月的 mtime 会误判 | `crates/store/src/remote_store.rs:3136-3157` | 仅静态 |
| 直连存储桥 `/vfs/rename` 没有检查「移入自身或子目录」，会造成 64 层递归复制（Go 侧已在 f05 拒绝，Rust 桥侧没改） | `crates/serve/src/vfs_mount/bridge.rs:560-665` | 已核对 |
| `wps_bridge` 把整个读取范围缓存在内存里，没有上限，并且在全部网络 I/O 期间持有全局锁 | `crates/serve/src/vfs_mount/wps_bridge.rs:781-900` | 仅静态 |
| Google Drive：不支持硬链接的卷上，原文件被移走后每一轮都失败 | `crates/drives/src/google_drive/sync.rs`；`crates/base/src/model.rs:972-1025` | 仅静态 |
| Google Drive：续传偏移倒退时，一次上传可以无限期进行 | `crates/drives/src/google_drive/writes.rs:162-506` | 仅静态 |
| OneDrive：成功发布的检查点可以超过自己的重开上限 | `crates/drives/src/onedrive/state.rs` | 仅静态 |
| OneDrive：部分合法的多字节文件名无法生成冲突副本名 | `crates/drives/src/onedrive/sync.rs:381-559`；`crates/drives/src/onedrive/local.rs` | 仅静态 |
| S3 路由：先暂存整棵待处理的树，之后才应用批量或 Pack 限制 | `crates/direct/src/direct_s3_route_runtime.rs` | 仅静态 |
| S3 路由：状态 JSON 内嵌记录，可能撞上自己的大小上限（f14 之后是报错，而不是写出不可读的文件） | `crates/direct/src/direct_s3_route_runtime.rs` | 已核对 |
| WPS 宿主：上传前的版本冲突让文件一直停留在待对账状态 | `crates/wps/src/wps/sync.rs:3880-3940,4708-4778` | 仅静态 |
| WPS 宿主：每个已确认的上传版本都保留一份完整副本，没有上限 | `crates/wps/src/wps/sync.rs:3864-3986` | 仅静态 |
| WPS 宿主：强制同步可能一直漏掉「大小相同且 mtime 被保留」的修改 | `crates/wps/src/wps/sync.rs` | 仅静态 |
| WPS SDK：被跟踪的云端文件被换成同名目录后，之后每一轮都失败 | `sdk/rust/src/sync.rs` | 仅静态 |
| WPS 回收站 CLI：正确的 gzip 恢复在恢复请求发出之后校验失败；校验时把整个文件读进内存 | `crates/wps/src/wps/recycle.rs` | 仅静态 |
| Java NIO：对 APPEND 通道 seek 之后，下一次写入会覆盖已有字节 | `sdk/java/.../nio/Wps365ByteChannel.java` | 仅静态 |
| 便携版 Windows ZIP 没有包含挂载所需的 WinFsp helper | `.github/workflows/ci.yml:978-1010,1242-1263`；`scripts/package_release.py` | 已核对。f12 之后 release 构建不再探测源码目录，这个打包缺口会更明显 |

### 6.3 Windows 专有（全部仅静态，未编译、未运行）

| 级别 | 问题 | 位置 |
|---|---|---|
| HIGH | Restic `--snapshot-path` 子目录挂载的提交会用子目录替换整个工作区快照 | `crates/restic/src/restic_workspace.rs:233-595`；`crates/restic/src/restic.rs:625-825` |
| HIGH | 恢复中断的流式导出会先销毁一个更新的已提交分片组，然后才报告冲突（目前没有生产调用方走 resume） | `crates/formats/src/large_file_streaming_chunk.rs` |
| HIGH | 失败的直通导出在最终文件名处留下截断文件，原始导入会接受它 | `crates/formats/src/large_file_streaming_chunk.rs` |
| HIGH | managed Desktop：批准跨目录移动可以为同一个目标路径提交两条有效记录 | `crates/managed/src/managed_packed_catalog_desktop.rs:3448-3629` |
| HIGH | managed Desktop：两个不同目录各自凑满一个新的 pack 组时，整轮失败 | `crates/managed/src/managed_packed_catalog_desktop.rs:1272-1314,2708-3067` |
| HIGH | WPS P5：跨策略移动在并发编辑之后按过期 ID 删除源文件 | `crates/wps/src/wps/remote_preview_pack.rs`；`crates/wps/src/wps/controlled_path_policy.rs` |
| HIGH | WPS P5：上传期间源文件变化，可能提交互不匹配的明文和压缩数据 | `crates/wps/src/wps/controlled_path_policy.rs:793-1054` |
| HIGH | 桌面程序：OneDrive 冲突的「保留本地副本」用截断到 90 个字符的前缀去匹配文件，可能替换一个不相关的文件 | `windows/conflict_pending_decision_route.h:1515-1555,1810-1834` |
| HIGH | 桌面程序：创建第二个云盘工作区会覆盖第一个工作区的默认 JSON（`configs/onedrive.json`、`google-drive.json`） | `windows/setup_wizard.h` |
| MEDIUM | 仅大小写的目录重命名让 Windows 上的 Restic 刷新在重启后仍然卡住 | `crates/restic/src/restic_changes.rs:11-45`；`crates/restic/src/restic_workspace.rs` |
| MEDIUM | 标准的 4096 分片 V4 清单装不进 512 KiB 的预算，但导出会先发布标记再检查 | `crates/formats/src/large_file_streaming_chunk.rs` |
| MEDIUM | Split 分片大小允许配置到 256 MiB，而 S3 发布端的上限是 64 MiB | `crates/direct/src/direct_s3_route_runtime.rs:245-303,1342-1377` |
| MEDIUM | managed：恢复时对合法的 packed 文件套用 4 MiB + 64 K 的元数据大小上限；V4 在第一次 runner 认领之前停止后没有可用的重启路径；V4 后台启动在 worker 已经失败后仍然报告 running；有手动同步在进行时就确认了暂停；每次成功的 Split V3 冷读都在持久状态里多留一份完整副本；并发的策略编辑会丢失其中一个 | `crates/managed/src/managed_packed_catalog_desktop.rs`；`src/managed_streaming_catalog_v4_*.rs`；`crates/managed/src/managed_split_catalog_v3_cold.rs`；`crates/managed/src/managed_processor_policy_control.rs` |
| MEDIUM | Explorer / IPC：每次转发「文件版本历史」都留下一个 IPC 服务进程；盘符被复用后，Explorer 可能断开另一个网络驱动器；机器级自动更新在持有安装程序所需的锁时启动安装程序；推迟的自动更新每次下载都留下一个安装包 | `windows/shell_command.cpp`；`windows/main.cpp`；`src/update.rs` |
| MEDIUM | 桌面程序：长时间的 WPS 保留本地下载让恢复窗口一直显示忙；停用提交之后被中断会隐藏工作区并阻止名字复用；WPS 移除成功后残留的注册字段让「清除设置」失效；首次运行的 WPS 设置在拒绝一个外部配置之前先改写了它；Marker2 在状态轮询仍是 pending 时报告暂停或停止已确认 | `windows/main.cpp`；`windows/setup_wizard.h`；`windows/managed_packed_desktop_app.h` |
| MEDIUM | Explorer joint：停用时忽略显式传入的 generation 和 epoch；成功 stop 之后可能留下一个既不能重新启用也不能停用的根；状态和预检看不到被中断的磁盘投影；合法的 Cloud Filter 根属性会破坏状态检查和 witness 接纳；V2 监视发布器的跟踪表无限增长；WPS 进度写入失败时可能在 Drop 里二次 panic，导致进程中止 | `src/explorer_joint_v3_cli.rs`；`src/explorer_joint_v3_publisher.rs`；`crates/engine/src/cloud_joint_publisher.rs`；`crates/wps/src/wps/explorer_progress.rs` |
| MEDIUM | 客户端：Windows Explorer 状态表随着每个见过的文件或重命名无限增长 | `crates/server/src/client.rs`；`crates/engine/src/cloud_joint_publisher.rs` |

## 7. 需要维护者处理的事项

### 7.1 合并前

1. **看 Windows CI。** 第 5 节的改动第一次编译会发生在 CI 上。如果编译失败，问题会集中在 f06 的 `dispatch` 参数传递和 f14 的两处调用。
2. **确认三项策略性的行为变化**：f03（区分大小写的卷上仅大小写不同也报冲突）、f11（OneDrive 拒绝被替换的目录，包括用户主动重建的）、f12（转换生效时大小查询失败则整个目录不可列）。任何一项不接受，对应提交可以单独回退，它们之间没有依赖。
3. **通知 Java SDK 使用者**：`ATOMIC_MOVE` 现在总是抛异常，状态文件与远端目标不匹配时会拒绝同步。

### 7.2 需要设计决定

- **SFTP 原子覆盖**。三个选项：把 Windows 上已有的 `sftp_native`（有 posix-rename）移植到其他平台；像 `Ftp::rename` 那样做「备份—替换」，接受一个非原子窗口；或者升级或替换 `ssh2` 依赖。不能用「先删再改名」，中断会丢文件。
- **S3 Pack 路由的容量与格式**。现有格式下 head / baseline 的 64 KiB 上限决定了几百代的容量。需要决定是否分片、压缩或做代际压实。
- **S3 Pack 路由 E 第二部分**。让崩溃后的路由能自愈，需要 baseline 记录里带写入者证明（例如提案 ID 加上条目摘要），这是格式变更。不加证明就去「认领」现有的 head 是不安全的。
- **存量大小写冲突**。f02 阻止了新的冲突产生，但已经有两种拼写共存的工作区需要迁移或修复命令，也可以考虑在服务端索引上加折叠路径的 UNIQUE 约束。
- **已经卡住的客户端日志**。`Index::recover` 对「当前文件不存在、旧文件存在、没有备份」永远报错。f09 阻止了新的这类记录，但旧记录需要一个明确的处置策略（丢弃意图，还是要求人工确认）。
- **`retired-*` 文件的保留策略**。服务端和客户端都无限保留。
- **S3 上「前缀为空」的语义**。f06 的缺失目录保护对 S3 无效，可以考虑在 `files/` 下放一个根标记对象。
- **Java SDK**：本地根被换成空目录而状态文件在根目录之外的情况，需要类似 f15 的根标识绑定。
- **按卷探测大小写敏感性**，如果你不接受 f03 的行为变化。

### 7.3 没有覆盖的范围

- 安全审查：C++ 桌面程序与 Shell 扩展、桌面 IPC、加密与密钥处理、客户端安全专项（a04）都没有做。这些需要有安全背景的人来审。
- 所有 Windows 专有模块只做了静态阅读，没有任何运行时验证。
- 没有针对真实的 OneDrive、Google Drive、WPS 365、S3 服务测试。
- 没有 macOS，没有大小写不敏感的卷，没有做崩溃注入（进程被杀、掉电）测试；崩溃边界靠单元测试里的故障注入点覆盖。
- 没有做性能回归测试。已知的额外开销：Rust SDK 每次上传多一次临时复制；Java SDK 替换或删除前多一次 SHA-1。

## 附录 A：提交与新增测试一览

按合入顺序。「测试」列是该提交新增的用例名。

| 任务 | 提交 | 标题 | 新增测试 |
|---|---|---|---|
| f00 | `cc0b741` | fix(tests): gate Windows-only imports and mountpoint assertions on non-Windows | — |
| f01 | `ad39b10` | fix(direct): archive non-Windows Local peer deletes without clobbering | `bidirectional_local_peer_delete_archives_only_verified_bytes_without_clobber` |
| f03 | `cd9403a` | fix(ordinary-local): guard case aliases on every platform | `case_only_rename_preserves_both_copies_and_baseline_across_passes` |
| f04 | `f2948d3` | fix(restic): recover staged reader uploads during repository unlock | `unlock_recovers_staged_reader`、`unlock_rejects_unexpected_reader_before_removing_any_claims` |
| f09 | `a238082` | fix(client): isolate resumed downloads from published hard links | `download_stage_left_linked_after_publish_preserves_renamed_file`、`download_stage_rejects_symlink_and_resumes_regular_partial` |
| f09 | `adf453a` | fix(client): recheck the pull destination before journaling | `rename_during_replacement_download_leaves_no_pending_apply` |
| f05 | `2053c42` | fix(mount): propagate interrupted range reads instead of EOF | `TestVFSBridgeShortRead` |
| f05 | `b93a216` | fix(mount): detach deleted and replaced write sessions | `TestVFSRemoveStagedFile` 等 5 个 |
| f05 | `4e71c66` | fix(mount): keep failed writes visible and preserve recovery on remount | `TestVFSRetainedVisibleAndTruncated` 等 7 个 |
| f11 | `93b21f9` | fix(google_drive): guard verified downloads until journal handoff | `download_rejects_overlong_leaf_before_transfer_on_every_pass` 等 3 个 |
| f11 | `8574765` | fix(onedrive): refuse replaced tracked directories before planning moves | `replaced_tracked_directory_cannot_recycle_children` |
| f02 | `c02bf3f` | fix(moves): refuse missing or non-directory destination parents | `move_destination_parent_required_before_prepare`、`move_destination_parent_missing_retires_prior_intent_once` |
| f02 | `6975c53` | fix(server): reject case-colliding namespace creates before publication | `move_destination_case_collision_refused_before_prepare` 等 7 个 |
| f02 | `efdbd94` | fix(server): check DAV case collisions only for new destinations | 扩充 `tests/storage.rs` 中的既有用例 |
| f02 | `8e9980c` | fix(sync): guard case-only rename convergence with two-client tests | `case_only_rename::file`、`case_only_rename::directory` |
| f10 | `53b70f7` | fix(java-sync): reject baselines from another remote target | `syncStateIdentity` |
| f10 | `08006a2` | fix(java-sync): retire observed two-sided deletions | `syncDoubleDeletion` |
| f10 | `3ac63af` | fix(java-sync): reject missing sources and symlink roots | `syncLocalRoot` |
| f10 | `0a6c66a` | fix(java-sync): skip excluded subtrees on both sides | `syncExcludedTrees` |
| f10 | `5e2e644` | fix(java-sync): abort on unmappable remote listing names | `syncInvalidNames` |
| f10 | `86595e2` | fix(java-sync): revalidate local files before destructive changes | `syncStaleLocal` |
| f10 | `b1ce1df` | fix(java-nio): honor read-only opens and refuse atomic path moves | `nioReadOnlyOptions`、`nioAtomicMove` |
| f12 | `cca7c19` | fix(mount): release retained sessions when staging is missing | `TestVFSRetainedStagingOpenErrors` |
| f12 | `badeacf` | fix(mount): keep unmodified write snapshots clean | `TestVFSUnmodifiedWriteSession`、`TestVFSWriteSessionMutations` |
| f12 | `3bd7390` | fix(mount): restrict checkout helper probes to debug builds | `helper_candidates_only_search_checkout_in_debug_builds` |
| f12 | `f97c648` | fix(mount): propagate WPS plaintext size lookup failures | `logical_size_failure_on_stat` 等 4 个 |
| f06 | `3a73df8` | fix(direct): refuse missing directories during bidirectional discovery | `bidirectional_missing_child_during_discovery_preserves_local_files` 等 3 个 |
| f06 | `cd359f7` | fix(direct): roll back failed bidirectional work before target dispatch | `bidirectional_rollback_failure_preserves_preflight_error`、7 个 `w29_s3_journal_*` |
| f06 | `dc6a7f4` | fix(direct): mark materialized conflict copies handled | `bidirectional_recreated_conflict_copy_keeps_baseline` |
| f15 | `94fc402` | fix(wps): bind the host sync index to the local root identity | 6 个 `wps_host_root_*` |
| f16 | `42e822a` | fix(client): avoid rehashing unchanged pull destinations before journaling | — |
| f14 | `0dbb099` | fix(direct-s3): bound pack heads and baselines before dispatch | `pack_head_size_boundary_before_intent`、`pack_replacements_stop_before_unreadable_baseline` |
| f14 | `0512d84` | fix(direct-s3): atomically replace verified pack cold-read output | `pack_output_failure_preserves_previous_destination` |
| f14 | `0c346ac` | fix(direct-s3): reject Unix source drift during staging | `pack_source_rewrite_is_held_then_retried`、`pack_source_path_replacement_is_held` |
| f14 | `35b6466` | fix(direct-s3): bound catalog growth before committing a group | `pack_catalog_reopens_with_single_and_legacy_validators`、`pack_catalog_capacity_holds_before_publish` |
| f14 | `8bd389b` | fix(direct-s3): hand verified pack entries directly to the catalog | `pack_commit_needs_no_manifest_get_after_range_verification` |
| f13 | `99ffb71` | fix(sdk-sync): recheck local files before replacement or deletion | `download_keeps_same_size_edit_during_transfer` 等 4 个 |
| f13 | `3ead701` | fix(sdk-sync): bind upload baselines to verified staged bytes | `upload_does_not_pair_scanned_hash_with_later_bytes` |
| f13 | `865e3d9` | fix(sdk-sync): retire baselines after observing both copies absent | `both_absent_then_restored_bytes_upload_after_restart` 等 3 个 |
| f13 | `f03fe33` | fix(sdk-sync): hold case aliases before applying sync actions | `case_alias_rename_holds_both_sides_across_passes` 等 4 个 |
| f13 | `fc95ba0` | fix(sdk-sync): release resolved case aliases without inferring deletions | `case_alias_stale_rows_never_authorize_deletion` 等 8 个 |

每个提交正文里有更详细的根因说明。完整的新增测试名可以用 `git show <提交> | grep -A1 '^+.*#\[test\]'` 查看。

## 附录 B：复现验证的命令

在 Linux 上，于分支头部执行：

```bash
# 1. 全量构建（基线上此步失败）
cargo build --all-targets

# 2. 核心测试。完整的 --skip 列表见 .github/workflows/ci.yml 的
#    "Core tests except separately gated owned fixtures" 步骤（非 Windows 共 5 项）
cargo test --all-targets -- \
  --skip history_restore_stage_quota_failure_preserves_live_history_and_retry_identity \
  --skip immutable_pack::full_preview_fallback::tests::explicit_full_pack_fallback_encrypted_record_bounds_and_cancel_no_protocol_claim \
  --skip immutable_pack::remote_preview_http::tests::authenticated_provider_preview_http_exact_range_no_redirect_or_fallback \
  --skip remote_store::s3_preview_read_bridge::tests::s3_preview_existing_operator_strict_head_and_pack_request_gate \
  --skip remote_store::webdav_empty::webdav_preview_read::tests::webdav_existing_session_strict_conditional_preview_read_no_fallback

# 3. Rust SDK 同步测试（CI 中仅 Windows 执行，Linux 上同样通过）
cargo test --locked -p wps365-sdk --lib --features owned-wps-loopback-fixture sync:: -- --test-threads=1

# 4. 挂载 helper
(cd mount-helper && go vet ./... && go test -count=1 ./...)

# 5. Java SDK
(cd sdk/java && bash ./build.sh test)
```

基线和本分支的数字都是用这同一条命令得到的（我按测试目标逐个运行并汇总，结果等价）。

要看某个修复对应的缺陷确实存在，可以只检出该提交新增的测试、保留基线的产品代码再运行；每个修复任务都是按「先红后绿」做的。
