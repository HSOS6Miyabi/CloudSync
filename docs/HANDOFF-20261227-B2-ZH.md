# CloudSync｜B2 完成交接（断开、移除工作区与 Restic）

**2026-12-27 · B2（P0）已完成并合入主线。** 代码提交为 [`135fa14`](https://github.com/HSOS6Miyabi/CloudSync/commit/135fa14bbb76cd7c8ac81e5df2321df45ee432c9) 与 [`e2add58`](https://github.com/HSOS6Miyabi/CloudSync/commit/e2add58cddaaf4e065ad36352585c2a1d7d01143)（原分发基线 `5880252`，已吸收并补强候选 `a8bb7c9`）。

## 根因与修复范围

- **生产语义保持不变**：`native/cloud.cpp`（`cs_sync_root_definitely_absent`）与 `crates/engine/src/cloud_windows.rs`（`retirement_cf_unavailable`）继续严格区分“明确未注册”与“Cloud Filter 查询不可用（`0x80070001`）”，绝不放宽生产 fail-closed 边界。
- **托管多卷 Cloud Filter 真实生命周期预检**：全新一次性托管 Windows VM 上，尚未发生过同步根注册的 NTFS 卷（如 `C:` `%USERPROFILE%`/`%LOCALAPPDATA%` 与 `D:` `%RUNNER_TEMP%`）尚未附着 `cldflt.sys` 微过滤实例，查询返回 `0x80070001`。`cloud::windows::hosted_retirement_cf_volume_lifecycle` 在 `desktop`、`core (windows-latest)` 与 `arm64-core` 的退役测试前对各独立卷执行真实 `Provider::start` 注册、归属校验、断开与严格反注册，并用生产谓词确认独立普通目录返回明确未注册（`RETIREMENT_CF_VOLUME_VERIFIED`）。
- **桌面断言标签与兄弟根隔离测试**：`windows/main.cpp` 补充 `!confirmed` 细分 smoke trace 与有序短路 `first_failure` 标签；`crates/engine/src/workspaces.rs` 新增 `retiring_one_workspace_preserves_sibling_roots_and_blocks_cross_adoption` 验证多同步根并存退役零误删及跨根防占用。
- **Restic 水合落盘等待**：`crates/restic/src/restic_workspace.rs` 与 `tests/restic_pause_reconnect.rs` 在缓冲读取触发水合后有界等待 `placeholder_on_disk_bytes >= bytes.len()`，消除 Windows 系统页缓存提前返回与 NTFS `OnDiskDataSize` 异步刷盘竞态（不改变文件 `PinState`）。

## 验收结果摘要

- **托管双架构（x64 + ARM64）**：
  - [运行 52093168191](https://github.com/HSOS6Miyabi/CloudSync/actions/runs/52093168191)（`capture_retirement_ui=true`）：x64（Job `161076480906`）与 ARM64（Job `161076480750`）双语 8 项桌面移除矩阵（`zh-CN`/`en-US` × `busy`/`idle`/`reuse`/`cleanup`）、重命名子孙目录拒绝及配对 CLI（`-VerifyUnstarted` + `idle`）全部通过；产出 16 张移除界面截图制品 `cloudsync-ui-screenshots-x64`（`sha256:d5879e37c2ea98ace90bd7a3dcf2085f3b8e8fc2ec8e417d86d38e8058e9cb30`）与 `cloudsync-ui-screenshots-arm64`（`sha256:65d4c415ea5761d7445fcc9699fc7e6f18d28b99edc1beba93a9bc947165ddfe`）。
  - [运行 52105082397](https://github.com/HSOS6Miyabi/CloudSync/actions/runs/52105082397)（`937cdb0` / `e2add58`）：`core (windows-latest)`（Job `161114867980`）与 `arm64-core`（Job `161114867535`）双卷预检与 `workspaces::*` 22/22 项全部通过（零 `0x80070001`）；`core (windows-latest)` 与 `restic-cloud`（Job `161114867736`，ARM64）的 Restic 水合备份与暂停重连均全部通过；`desktop` x64（Job `161114867856`）与 ARM64（Job `161114867996`）退役步骤再次全绿。
- **本机 Windows x64 完整矩阵**：C++ `CloudSyncWorkspaceNameReuseTest` `1/1`、Rust 精确单元与集成测试 `28/28`（含 `unstarted_retirement_tests` 全集）、桌面双语 UI `9/9`、配对 CLI `3/3`（另单列并发占用 `exit=77` 保护验证 1 次）、真实 Cloud Filter + Explorer Restic `2/2` 与 `wps_cloud_files` `7/7` 全部 `exit=0`。