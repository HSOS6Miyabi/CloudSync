# CloudSync CI 红灯补充分包（2027-01-02，20:40 UTC+08）

这是独立的验收/修复任务增量，不替换 [现有慢任务包 A–H](COLLABORATOR-SLOW-WORK-PACKAGES-20270102-1916-ZH.md) 或 [权威 25 项账本](COLLABORATOR-WORK-PACKAGES-20270102-ZH.md)。下文的 CI-A/B/C/D 是新增分包编号，**不是**原慢包 A/B/C/D。可由同级协作者直接完成主库并在账本/本文件留下完整回执；无需等待 Dot 验收许可。未完成/未实测必须注明，不能将此处静态诊断当实际通过。

## 证据与当前边界

- [Native build and tests #53297034727](https://github.com/HSOS6Miyabi/CloudSync/actions/runs/53297034727)，基线 `dc1c03583dfce81da7bfcd53ff11b069baf462dd`，2027-01-02 20:37:13 +08 终态 FAILURE、17 个失败 job。读取终态失败日志原件，长度 24,341,438，SHA256 `25F87A05C6A1410D568AE34192C54AE554A8B3F8B6149F3BFF5CA126CC43AED0`。
- [Measure #53296893470](https://github.com/HSOS6Miyabi/CloudSync/actions/runs/53296893470)，基线 `93b1c58332dae06661ac118bc8bd8bc88776484d`，20:39:36 +08 终态 FAILURE；Windows x64 与 ARM job 失败，client skipped。终态失败日志原件长度 3,092,748，SHA256 `4F458C09C9DA1BC21DD3BCBF7BB4703380CEE161946F297EAB9C9F655615C7F4`。两个架构报告同一真实 FOD 失败，不能因较短 selector 把旧失败记为通过。
- 当前核对主线 `0b0015b5`，账本 2 DONE / 22 PARTIAL / 1 OPEN；两个历史 run 的红灯不等价于当前源码仍存在相同问题。下列明确区分日志所见、已合入源码修复、实际复验和仍需定位的生产问题。不得取消/重跑已有 CI；遵循逐步本地真实验收、主线正常小提交原则。
- 已有有限通过勿重做：`4b293a40` 旧压缩 SDK 4/4、Direct 旧 checksum 3/3；`00ffea44` Seat H SDK 61/61（1 ignored）、Formats streaming 3/3（1 ignored）、P6 Local/WebDAV/FTP controlled triplet 1/1、实际 512 MiB census，SFTP 未资格；Seat M 四项独立 C++20 通过，不等价真桌面 E2E。同行修正 Formats dev-only blocking 后，当前独立 Formats 4/4 desktop fixture、5/5 marker/crypt 已实际通过，不抹掉初始 E0433 编译失败。Direct 42 shard synthetic 模型实测 1/1，48 rows/42 shards，semantic match、Failure dirty 保留与旧 published 全保留均 42，TEMP0；非生产吞吐或真实供应商资格。

## CI-A：所有旧 fixture 的 typed owner / enrollment 与 CLI 调用公共化（P0）

**映射**：原慢包 F（OUT-06/16 owner 路由）、G（OUT-09/11）；原 H（OUT-10 SFTP 未资格与 OUT-24）；原 A/B 的 Serve/远端验收仅依赖正确 fixture route，不重造其生产实现。

**失败 job 范围**：`core (windows-latest, integration)`、`core (ubuntu-latest, integration)`、`core (macos-latest, integration)`，`linux-interop`，全部五个 `storage-protocols (ftp/ftps/sftp/webdav/s3)`。三平台 integration 同类症状：
- `tests/direct_pause_status.rs:176` 明确报 `Direct fresh index requires explicit new workspace enrollment; existing index requires existing owner`；:50 等不到 SYNC OK（子程序提前退出）。`tests/google_drive_e2e_acceptance.rs:620/409/784` 的老断言看到 `registered profile required for Direct workspace`、`configured backend differs from cloud drive command` 等新前置拒绝。
- Linux interop README 启动步骤报 `registered Native workspace profile required`、`registered profile required for Direct workspace`、`explicit --processor-family restic required for repository initialization`。浏览器/WebDAV 子步骤另见旧 `src/serve/index.html` ENOENT，DAV PUT 返回 500；同一步另有 write EPIPE，不能从该日志认定都是同一根因。Linux/macOS 的 `tests/audit_core_perf_defects.rs:258` VFS 已得到实际 HTTP 503（overwrite=true），需区分预期 HOLD 的旧断言和产品回归。
- 五个协议 job 的 `tests/remote_protocols.py` 已运行并报上述 Direct registered profile / Restic family 前置拒绝；**不能据此断定 FTP/S3 等实际传输协议有缺陷，也不能算通过。** SFTP confinement 断言期待 SFTP_DIRECT_CONFINEMENT_UNAVAILABLE，但先遇到 registered profile 前置拒绝，未证明 confinement 行为。全平台共用 fixture writer，避免每个 driver 自建绕过门禁的路径。

**交付**：从当前 main 检查合法 typed registration、显式新 owner enrollment / 已有 owner continuation 入口，修 synthetic fixture、测试使用的 CLI/README 脚本、crate move 后静态资源路径。所有测试必须通过真实生产资格入口、临时隔离 root / state / registry，既有数据/foreign owner/未知 receipt 仍拒绝；不得恢复 fallback legacy registry、自动猜 owner、放宽 production gate 或把错误条件改成无条件跳过。正确登记后重跑原故障路径，真正仍失败的 HTTP 503/500 要区分产品 HOLD 与回归；必要时移交原 B/H，不冒充新生产 overwrite 资格。

**验收**：每类 typed fresh / reconnect / foreign rejection 至少一正一负；原三平台实际 integration selectors、Linux interop modes + WebDAV/S3/browser owned test、5 个协议真实隔离 loopback，都给实际运行数/退出及无远端生产用户数据。SFTP 在缺可靠 owned server 时明确 HOLD，不改系统 sshd；已通过的 Local/WebDAV/FTP P6 testcase 不重复造。静态修复可先交，真 Linux/macOS 各平台实际回执不能由 Windows check 代替。

预计 1.5–3 小时（Windows fixture 与 Linux CI shell/README 可并行；macOS/真实隔离平台不可用时 ETA 待主机）。

## CI-B：Unix native retirement 与 workspace-state 实际内核回归（P0）

**映射**：原慢包 C（OUT-01A/B、OUT-12、OUT-18、OUT-20 Unix），G（Windows owner retirement 测试迁移仅共享合同），不扩大原慢包 D 的 fanotify 原型范围。

**失败 job**：`core (ubuntu-latest, lib)`、`core (macos-latest, lib)`。两平台 `src/workspaces_retirement.rs:318` 的 `retired_cloud_pending_cannot_start_or_be_adopted` 直接报 legacy registry projection unavailable；Linux base `264 passed; 2 failed`，macOS base `265 passed; 1 failed`。
- `crates/base/src/model.rs:4621` Linux `unix_in_place_delete_with_history_and_without_history_preserves_or_disposes_exact_inode` 的 left != right 断言失败（job 165054264347，left/right 实际均为 inode 9031739）。原 fixture 在前一轮旧 quarantine 已处置、同名同内容新文件创建后，立即复用了 inode 号；该 assert_ne 在第二次 dispose_committed_quarantine 调用之前失败，故**未执行第二次 dispose，不能说已证误删**。当前 UnixInodeWitness 持久字段为 dev/inode/uid/gid/mode/size/B3，mtime/ctime 只在本次读前后校验，不能用相同内容/相同 inode 号直接证明历史对象身份。
- 同路径 :4648 `unix_in_place_refuses_symlink_hardlink_nonempty_dir_and_group_writable_parent` Linux/macOS 拒绝预期断言失败。
- `sdk/workspace-state/src/unix_ro_vfs.rs:1959` worker log 为 expected by this test，不能仅凭 panic 字样视为额外失败；应核实际最终 suite 统计与测试设计。

**交付与验收**：在明确隔离 root/state 真 Linux/macOS 分别复现，核同 inode 原对象、历史/删除目标、同卷移动、目录归属/权限、故障注入恢复后 fsync/双目录、旧未知状态 HOLD。专列两个独立验收：①保证不同 inode（可重复创建/保留的 fixture）仍须拒绝 foreign quarantine；②同 inode 号重新利用且同名同内容时也须明确证明新旧对象不混淆，未能可靠识别则保留 HOLD；不能删除原断言或放宽 guard。先判断 fixture 错误或实际资格缺口，不降 unsupported、symlink/hardlink、foreign、group-writable parent 防护；不能绕过 typed owner 来恢复旧 tests。已合入 `4a6042e7` 的 Unix fsync 与 nofollow/hardlink 相关源码及 Windows 39+5+4 基线保留，不重做无关已验路径。按原 C 要求至少一实际 512 MiB 冷文件 native 单阶段与 crash/retry，实测前后 inode、extent、B3、无额外完整副本；真实 Linux/macOS 未提供则 HOLD 并列缺主机/环境。

预计 2–4 小时（每平台 1 个独立执行席；不可用真实机器则未定）。

## CI-C：WPS 真实注册、repair 与 Cloud Files 生命周期 E2E（P0）

**映射**：原慢包 G（OUT-09、OUT-20 Windows pinned/CF），原 F（OUT-16 owner/repair），原 E（OUT-17 WPS资格）与原 H（OUT-07/24 无复制的独立 saved-seed HOLD 不得解除）。

**失败 job/实际范围**：`core (windows-latest, wps)`：loopback 实际 `161 passed; 11 failed; 2 ignored`；FOD 实际 `8 passed; 12 failed`。不是 Rust compile fail。
- `tests/wps_mock.rs` 子程序注册失败 `registered WPS workspace profile required`；`tests/support/wps_repair_pipe.rs:32/255` 有 repair pipe/child output 及后续 fixture assertion 失败（例如 one-click recovers folder + unconfirmed upload、changed bytes、without receipt）。不能只改 child 输出或吞掉测试失败。
- FOD 失败含 own upload newer-version arrival、batch keep-local/remote/both、directory retention、internal-index receipt recheck、stale queue restart、legacy receipts、unsynced directory chain、failure severity 和 scope shortcut。逐项保存原 failing assertions，不以最近 owned retained/version R3 9/9 或 saved-seed 6/6 替代真实 CF。
- Measure x64/ARM 均为 `native_program_turns_on_demand_on_again_after_a_detach`，`tests/wps_cloud_files.rs:2488` 报 `ordinary handle identity unavailable`（各 1 pass/1 fail；Explorer/Search 警告不可当唯一根因）。ARM Desktop：`desktop_connects_again_after_keeping_wps_files_locally`、`desktop_first_use_wps_loopback_uploads_real_bytes`，`tests/wps_mock.rs:2733` 报 WPS loopback first real sync did not complete（1 pass/2 fail）。

**交付**：从当前 main 按合法 typed WPS owner route 真实登记隔离 CF 根，避免全局环境或真实账号，使用 owned loopback / disposable profile。拆 repair fixture 生命周期和 product identity 问题，保原 pending/unconfirmed receipt、原有文件及 foreign objects，仍拒绝未知和无身份；跟踪 detach/re-enable 同一实际 root identity 与 callback。真实 Explorer 桌面交互另需授权，若 runner 不具备可证明资格明确 HOLD，而非利用普通账号或伪造注册/identity。

**验收**：按实际环境重跑上述 mock 11 及 FOD 12 failing selectors、两架构同一 detach/re-enable 和 ARM Desktop 2 例；有条件再全套 mock/FOD。在不重复已通过 narrow fixture 的前提下，给首次实际同步 wire 字节、retained original、no-clobber、错误恢复、native inode/B3及无第二整文件拷贝的回执。不得以跳过 CF 断言、自动生成成功状态或削弱启动资格提速。
预计 2–4 小时（mock/typed registration 与 CF detach 各独立一席；实际 ARM/WinUI/桌面缺环境时 ETA 待机）。

## CI-D：Windows Server/native replacement、回收站与 Managed 路径回归（P0）

**映射**：原慢包 G（OUT-02/09/20 pinned）、E（OUT-05/15 recycle/history）、F（OUT-16），原 C 的 OUT-12/18 事务共同合同，原 H（OUT-24）。不覆盖原 A/B 未资格的远端发布。

**失败 job**：`library (windows-latest, managed)`、`library (windows-latest, extra)`、`library (windows-latest, sync)`、`library (windows-latest, lib)`。
- managed `98 passed; 2 failed`，registered CloudSync family route required，ordinary-init 缺 `--root`。sync `37 passed; 1 failed`：`managed_sync_skips_reserved_work_components_without_losing_valid_paths`，`crates/managed/src/managed_local_sync_tests.rs:923` Os error 183 AlreadyExists；核保留工作目录/属性与普通有效路径，避免覆盖已有文件。
- extra owned 实际一组 8/1、Server 16/5：`ordinary_upload_recovery_preapply_failure_retains_unchanged_old_pending_and_expiry`、`ordinary_server_fresh_private_history_preserves_owned_old_and_collision`、`ordinary_pending_history_metadata_collision_prevents_acknowledgement`、`ordinary_upload_basis_read_race_classifies_only_confirmed_revision_change`（server.rs:3838 assertion）、`shared_full_refresh_preserves_owner_expired_uploads`（:897 NotFound）。recycle 16/1：`local_ordinary_common_delayed_recycle_and_restore_same_inode`，native move held physical content metadata changed。
- Windows lib 多组真实失败。legacy registry projection unavailable（`workspaces_retirement.rs:283/318` 等），native replacement paired owner unavailable，ACL fixture 未证实 AUTO_INHERITED DACL；server expired cleanup（:969）、independent publish fault windows retain original（:2511 NotFound，亦见 Seat C 已记录）。`unstarted_native_and_wps_pairs_retire_with_empty_or_marker_only_index` 独立再验 0/1 exit101。最先查实际生产行为/原件是否保留或 fixture 旧契约，不把所有失败归到同一原因。

**交付/验收**：拆 native replacement / pending transaction、ACL 资格、recycle move identity、managed reserved path 四组，先保精确旧证据和已有目录，不重建未知 index。已存在目标、foreign receipt、alias/硬链接、同长改写、阶段未确认、预先占用路径全部有实际负例；生产 no-copy、no-clobber、共享读不阻挡用户进程和失败后不可错误确认不变。真实 NTFS 隔离 fixture 的旧/新/历史 native id、ACL、B3/长度和 state 读回；至少对应一项实际 512 MiB 冷文件及崩溃恢复，不能用 64MiB smoke 代替。需要真正 pinned CF 或实际非管理员交互 UAC 时只在授权机器进行，其余保持 HOLD。
预计 2–4 小时，至少两个互不重编的独立验证范围。

## 独立短项：WPS selector + 已定位 source-policy（P0，不占 A–D 开发席）

- Ubuntu WPS job 实际 `scripts` 选择策略报 `all tests except wps-large: the suite wps-large lists no test`（1 of 1 required wps-loopback fixtures failed、exit1），未证实 Rust 编译失败。核当前真实 binary --list 与平台 cfg、测试组映射及实际 caught count；让 Linux 合法选择必测组，**不可把无测试、选错组、真实缺失的必须测试当通过**。Windows 大文件实际组不能简单删掉；短 CI selector 不应用来整体替代完整验收。估计 10–30 分钟。
- Source-policy 已定位两项：`windows/theme_brush_real_ui_fixture.h:77 HardcodedUnguardedColor`，`crates/serve/src/vfs_mount/bridge.rs:1281 needs #[cfg(debug_assertions)] on its test, or the nightly release tests do not compile`；`check_test_jobs.py` 报 100 scripts checked/40 manual/1 errors。同行 `636955de` 已修主题 fixture 与 debug-only fault 测试 cfg；精确源码主题 selftest 15/15 + 实际 Phase-1 scanner exit0。不是全 CI 复验/真实 GUI。另已核 Formats missing blocking 的 standalone E0433 由 `00ffea44` dev-only feature 修复，实际4+5测试；该独立编译失败不应误计为旧17个 job 的失败原因。
- 任选受控当前源码独立静态检查，实际 check_test_jobs.py 与主题扫描完成后记录自然退出；真实 release 编译与 debug fault fixture 分别验证。现有 Measure 短 selector 参数应采用环境变量传参、明确允许值、未知/重复拒绝及实际执行数验证；不试探输入、不改运行中的 workflow、不取消任何 run。估计 10–20 分钟。

## 同级交付规则

- 直接主线正常提交/推送，不开分支、不强推、不打断运行中的 CI；每个小进展只要编译通过便 `[skip ci]` 推送。不撤销别人的代码，不用全目录 stage 清理垃圾；各自独立 target / TEMP / 真实 owned fixture，-j128 以上按机器容量，复用已验证 exact PE，不抢占占用缓存/重复制冷依赖。
- 不要求通过身份或锁协调来阻止其他席位工作；重要的是 exact source hash、语义不覆盖、真实结果。安全门槛不是测试失败的 workaround。所有驱动共享行为应放公共层、驱动报告能力，Windows 热路径不增加无意义开销。上传、前处理禁止再次完整复制；若必须单一最终原生接收 inode 按实际资格证明，不增加完整中间副本。
- 接手本包不意味着前述旧任务重领或全部 DONE。每组独立完成后可自行标记本包对应资格 DONE；只闭合已真实通过的范围，并更新权威账本对应 OUT 项与详细证据。未完成独立环境/平台/供应商标 HOLD 或 PARTIAL。
- 回执：完成者、UTC、当前主线 SHA/生产源码 blob、平台、隔离身份/供应商资格；命令、selector exact、实际计数、自然退出、wall time、binary/日志 SHA、失败保留及解释、前后 native ID/hash/TEMP/census（相关时）、尚未验证的范围与预计剩余时间。使用真实独立结果，不用编译成功或源码存在冒充测试通过。
## 20:53 补充实际进度（只闭合已验子范围）

- **CI-B/CI-D 的旧退休投影测试前置已修并实际 Windows 复验**：`cc77db18` 将跨 crate test-fixtures 中旧 registry projection 改为仅显式 test thread 开启，feature 本身及普通 CLI 不开启。实际 `2bb326da` 精确源码，host lib -j128 build 6m13s natural0；PE SHA256 C8B10197A7CE72FC44C78D165E0A7714F0C3D63518EB567CB8A2080F2E985584 / 49,825,280 B，87 selectors。13 个独立 Windows owned process tests 全 natural0（retired pending、hardlink/marker/两锁/foreign/unstarted Native+WPS 保全），收据 SHA256 497F933AB240C9A89E4B43B46E80974C210960D2F7C0A0EE0A0F856BEA7DD3BB；另 1 个真正 CF special ignored 不计。仅 fixture 投影与实际既有临时本地路径，未证明 Unix retirement inode 复用/真实 CF/安装交互/其它生产 owner 路由。
- **CI-D Managed 旧图回归与新 production CLI 真失败，仍 HOLD**：`23ad33cf` 对 repository unreadable 命名、保留与错误退出的生产改动，在 916d03e0 + 后正式 c24ec525 同一 dev-only feature 旧依赖图中真实独立 4/4（新 unreadable/健康 sibling/恢复，two-device baseline/recovery、unknown/excluded outbox reopen、ACL reverse/update/restart/conflict）；原收据 SHA256 7398E4208793185FD943287D41F0075E91B4D0119EDF26A76D3AA312DA07DA1E，四个 natural0，27.81/28.37/30.47/40.06s。仅旧图，不替代最新 CLI。生产 CLI 精确 c24ec525 独立构建6m05s natural0，PE SHA256 2DF49426BB0858856E4DF53D1357753F8C4DE686EA7C79AAEC0FEFFADB727F7F / 137,507,328 B：首次坏文件自然1按名报错，健康 sibling 同步/repository 不变，修复后 retry0 字节一致；坏新版本自然1且旧文件 bytes/repository 保全。但紧接 `--publish-previews` 对同一仍损坏版本自然0，`unreadable={}`、`conflicts=[lost.txt]`、stderr 空，harness 真实 FAIL1，不能把错误归类为成功。9 步收据 SHA256 376D44050182F687ACB806AC1F99D52268328DF856909016F46410CE70791AC3；故障后只读 inventory SHA256 199B8B3DC3A11A16E888F00390327374AC56B286F174E4DE4E998693BDCC88C3：仅 Planned pending、65536 B 新明文前缀 partial stage，旧 262144 B / native ID 保全，无 archive/quarantine。待 Ultra 修正 write_next 失败后恢复与 unreadable/conflict 区分：不盲删未知 pending、不误确认、不用吞错误通过测试；重复坏版本及 previews 应持续命名且非零退出、健康 sibling 可推进，修复真实字节后可安全恢复，并验证 stage 生命周期。未修复/重跑，不标全 DONE、无真实供应商。
- **Ubuntu WPS selector 独立修复已合主线，真平台待验**：`e33c4c35` 全表精确 suite 名与有效测试名校验后才按 active platform 过滤 Except；Windows-only wps-large 在 Linux 为空不再报错，未知/空 suite 仍拒绝，确切 test listing 与计数检查保留。持久 synthetic mock 9 组 natural0，独立模拟12/12 natural0（覆盖平台差异和拒绝负例），官方 check_test_jobs 101 scripts / 40 manual / 0 errors，额外 unit 6/6、tracked 1227/0、core-count natural0；配套测试已纳入 source-policy。额外 check_workflow_calls 因隔离 Python 缺 PyYAML 自然1，保留为环境缺失、未算通过。真 Ubuntu runner 的 WPS suite 尚未实际复验；不替代真实 WPS loopback/CF 完整验收。
- 新 Measure [53298886804](https://github.com/HSOS6Miyabi/CloudSync/actions/runs/53298886804) 的 x64 job 实际完成 success（从 0b0015b5 老基线选择运行），ARM 尚运行；不能当当前全图通过。新广 CI [53298463446](https://github.com/HSOS6Miyabi/CloudSync/actions/runs/53298463446) 0b 老基线终态 cancelled，8 个已完成失败 job（Ubuntu lib/WPS、linux-interop、五个 storage protocols），未执行的部分非 PASS。仅观察既有 CI，不重新触发/中断任何工作。

- **CI-A Serve HTML 测试路径修复，离线资格已通过**：`3a6379f3` 仅修 `tests/serve_sync_drive.cjs` 的旧 `src/serve/index.html` 路径为所属 crate 下 `crates/serve/src/serve/index.html`，产品 HTML blob 8aafad429 未改。独立 Node v26.12.1 真运行前置旧路径 natural1 ENOENT（log SHA256 EBB00797147F5EC42EA9136CA68A1A99E2CB914148B13A12A706804BABC4D2CC）、修复后 9/9 natural0（log SHA256 63F28578E59E216525C5591DE9FF0D2C2DB187212185E161AFD3F4F1B19993C5）。真实 JS VM、mock DOM/fetch、离线静态检查，独立复验同一9项不与开发自检相加。真实 Linux interop/typed routes/DAV PUT500/EPIPE 仍 HOLD，不能据此关闭 CI-A。

- **CI-D 附件：Managed dev-only HTTP/viewport 旧依赖图实际 3/3**：正式 `c24ec525` dev-only blocking feature 同等旧916d03e0 graph，冻结PE D012AEC6AFC83C85F158536F21BC3BF8C87788D63280CEC11A9BB8FF2E93B0F9；owned localhost 两个 authenticated devices restart fence/history HTTP 1/1 natural0 1.28s，log SHA29D30A5053AA05F1B745D6BED1698DA7BACE9933B95F65EC2859EA4194D14E7F；encrypted first folder contiguous viewport 1/1 natural0 1.12s（log SHA B09E2D2FC073911B1AD71C0F7815E4C12872820DCB9EAB12FDDBBAFD6BD90F10），repeated/permuted/gapped viewport 1/1 natural0 1.30s（SHA178D2CC1801737EBB1190A2A493E44DA19E166ACB1D63EAB032A66AC1060FA3D）。真实 owned HTTP/ranges/revocation fixture，不是完整最新图、真实CF、真实供应商或GUI；初始 E0433独立编译失败保留，不计旧17 job根因。
- **CI-D Managed repeated failure recovery R2b 已修 narrow 范围，真实 CLI/R2c 仍 HOLD**：`6d7f07ca289f021059f9eb5b52815ded3fd07cab` 两个更改 blob 5dac9636/10e7cec3 与独立测试精确一致、R1另外两源文件也相同。Windows owned Managed build natural0 5m09s，PE SHA B6E4D0F9E965C18AAAEEAB055C102FF49A2C2B2A5E62F6433D4E52AA9770472A / 83,279,872 B；4/4 exact natural0，wall 20.82/12.93/33.84/82.70s（receipt SHA D67A092562474448182421D86CC30D8D3535F575A9148AB22ECE13EA4998E4BE）。仅同一 live transaction 的明确未发布失败，持有原对象/阶段身份与持久CAS资格才能安全abort；原对象被改或重启未知 stage 继续 HOLD、不replay。重复 ordinary、preview、修复后恢复与既有 unreadable 命名回归真实通过；五阶段 history move 回归实际 log SHA A8C45BFB9A57B4D4C756D40AD7C7FF9FB0DC6DE88B25CB4B0B7B26DBE2B8781F。原 R2b partial fixture 可能为0-byte，不能证明仍保留的 c24 真实65536B partial 跨pass已完整通过；R2c 非零专项与 production CLI 新高熵实际验收仍待，不替代R1 512首读或整个无复制资格、不关闭CI-D/OUT24。

- **CI-D R2b production CLI与R2c非零partial专项现已实际闭合限定子范围**：正式 `6d7f07ca` 语义精确4个生产文件blob（独立基线d7614db7+R1/R2b source pin SHA767880F010F1EB5D555AC9A366C5C752A5B20E7D392ACD828C722E2A147CCCCF），冻结CLI PE A37386DFEC1379E0C94943A9555E5080D5A8292F4E9173AFDA82854AFD20E53D / 137,713,152 B。两fresh隔离ordinary/preview场景实际2/2、20 subprocess各exit与expected一致（scenario SHA6383278EDA76A17934ED7DA39D8EC94BD1B660741FDF3D307E88E3565F60A33E，ordinary process SHA1EEFE3B338E928756954337E3BD90AB530204C7E63793C9CF958F97DF7537814、preview process SHAD4AF6EDE6C73027056EDE0A8938BAE94BC0D54D809497DC20EF383ACBED64405）：坏fresh及坏newer两次均自然1按名unreadable，无false conflict/defer；健康兄弟/旧文件nativeID/B3/ACL/字节保全、已知stage/pending清理、repository与preview delta维持正确，修复fresh/newer自然0 exact新bytes、old native history唯一同ID。旧c24真实失败保留；同一新版初轮测试脚本成员访问误判的两场景harness FAIL（SHA C5F9C195280AB172795266596294E695DBB75F960AB697B2C71CA872879C0334）也保留，不将失败改写为通过。修正成员读取后真实再次执行才通过。另 `7fdb1f00` test-only真实非空partial专项1/1自然0（build307.38s，stage观察与实际read log SHA5104B4EBB57C2584ACD0DFCFF47EA8A783177B1934D57827BCC3BC46A18B7089，21.57s）：ordinary/preview/ordinary三次均持有真实131072/262145B partial后安全清理，失败candidate attempts1/observation1，ordinary source attempts1；preview独立合法I/O不聚合成1。修复后旧native generation archive同一ID。仅明确live未发布失败/known owner清理和重复运行恢复闭合，重启未知/外部改写依旧HOLD，不代表全Managed/真实CF/vendor、全部512或整个CI-D已完成。
