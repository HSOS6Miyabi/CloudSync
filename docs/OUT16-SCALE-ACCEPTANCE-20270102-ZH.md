# OUT16 联合验收：6000 条本地历史记录性能实测（2027-01-02）

## 验收边界

组合源码基于 `d3cc732a`（E 已合入）叠加 C/D/F/G，正式主线提交 `aca81bffbb230088f6096940c6d21f970f63bb82`。Rust Windows x86_64 Debug/test profile，`cargo test -p cloudsync --lib --no-run --locked --offline -j128` 自然退出 0（8m20s）；WinUI MSVC `/Zs` 自然退出 0。34 个普通组合用例实际通过；另两项原标注 ignored 的 6000 条性能用例使用同一固定 PE 分别 `--ignored --exact --test-threads=1 --nocapture` 实跑，均自然退出 0。PE SHA256：`8C83EE5586EAC7A7E636A58348779CFA766F0D991A3292EB6A0EADAFAFFE5A24`。

两项性能测试均在独立临时目录使用真实 NTFS、真实 SQLite state.db、合成 scope/owner、12×500 个每个 2 字节的历史文件，合成收据来自真实本地文件观测。故意变更只发生在测试目录，无真实账号、注册工作区或外部网络；provider 请求为 0。运行环境有其他并发任务；测试进程可用逻辑 CPU 实测 46；**不是 Release、不是生产 GUI 或完整 detached owner 首屏延迟实测**。只测同步本地 census/页规划与缓存路径，不能据此认证其他驱动或回收站分组功能。测试没有通过速度阈值的断言，功能通过不代表性能目标已达标。

## 实测一：同秒历史版本分页

单项 PASS，测试耗时 293.34 秒；合成数据初始化 22,977 ms。各请求独立重新观测。

| 请求 | census ms | 总耗时 ms | 响应字节 |
|---|---:|---:|---:|
| 首屏 | 36,809 | 36,950 | 7,974 |
| 最后一页 | 42,023 | 42,162 | 4,069 |
| 单逻辑文件首页 | 44,036 | 44,176 | 7,974 |
| 单逻辑文件末页 | 40,862 | 41,000 | 5,029 |

每个请求恰好 2 次数据库 census、1 次 transport census、2 次真实原生遍历、12,000 次叶元数据观测；响应小于 1 MiB。全部 6,000 版本/188 页与逻辑过滤 500 版本/16 页无重复遗漏；末页无后续游标；实际合成文件变更使旧观测失败，同数量重新建立收据后旧游标仍被拒绝。四个不同操作不是同一测量的重复样本，不计算伪 p95。

进程 500 ms 采样 575 次：private 峰值 22,302,720 B（21.27 MiB），working set 峰值 34,234,368 B（32.65 MiB）。采样峰值不保证捕获全部瞬时峰值，不等于生产引擎内存。

## 实测二：有界 as-of snapshot 缓存

单项 PASS，测试耗时 607.06 秒；初始化 23,586 ms；5 次独立迭代。p95 取排序的近似最大观测值（5 样本），不是大样本延迟保证。

| 真实测量 | p50 ms | p95 ms |
|---|---:|---:|
| 冷首屏：同步完整 census 加缓存构建 | 35,919.775 | 36,879.039 |
| 后续 187 页缓存分页总耗时 | 343.759 | 347.321 |
| 显式刷新：同步完整 census | 35,792.258 | 39,697.975 |

后续单页 median 1,838.3 µs（约 1.84 ms，仅进程内分页）。缓存 6,000 行，估计保留 2,253,920 B（约 2.15 MiB）。首屏恰好 12,000 次真实原生叶观测；后续 187 页原生叶观测、DB census、transport census、原生遍历及再次调用 census 的次数 **全部为 0**。每次迭代完整枚举 6,000 条/188 页，且均无遗漏或重复。异工作区游标、刷新前旧游标、缓存失效后的旧游标、真实合成文件变更后旧观测/旧 purge 授权均正确拒绝；失效后缓存条数与字节均为 0。500 行限制与单快照 64 KiB/总计 128 KiB 内存限制均显式降级为 32 行、不缓存、无后续游标。

进程 500 ms 采样 1,191 次：private 峰值 25,206,784 B（24.04 MiB），working set 峰值 37,175,296 B（35.45 MiB），与缓存估计值分别报告。以上并不测量网络、IPC、渲染或 Release GUI。

## 生产首屏及取消调用链（以验收提交为准，非实测计时）

- `windows/processor_policy_ui.h:2116–2135` 设置 busy，`resume_background()` 后调用 `ordinary_history_page_ui::fetch`，回 UI 线程通过 scope/serial/epoch 核验后才 `finish`。UI 线程不阻塞，但冷首屏内容仍等待完整后台观测。
- `windows/ordinary_history_page_ui.h:104–124,214–225` 发出绑定 workspace generation/subject 的 typed `history-list-versions`（32 行），typed 外层超时 150 秒，旧路径为 60 秒；`src/desktop_ipc.rs:1083+` 验证 live owner 并发起异步 typed browse，无同步 fallback。
- `crates/engine/src/owner_control_ipc.rs:1786–1820` 缓存命中直接返回；miss 在 1843 等待完整 inventory，1873 才分页；owner typed browse 期限 120 秒（`BROWSE_CONTROL_TIMEOUT`）。完成时核验 generation、epoch、mutation sequence 与 cancel。
- `crates/engine/src/owner_browse_recycle_status.rs:73–91` 走 owner Capture→detached sweep→Finish；`crates/direct/src/direct.rs:2189–2204` 服务 mailbox；`crates/direct/src/direct_management_dispatch.rs:318–340` 在前后分别进行真实只读权威快照核验。`crates/engine/src/remote_history_transport/local_browse_read.rs` 执行两遍真实原生元数据扫描，每 32 操作或 5ms 协作 yield，不跨 await 持有 SQLite owner/connection 或排他 writer lock。上述异步路径不等于性能测试使用的同步 census。
- **UI 主动取消缺口**：该提交中 `ordinary_history_page_ui.h:214–225` 已支持三参数 `CancelToken`，但 `processor_policy_ui.h:2129` 实际调用二参数 overload，创建了未被页面生命周期持有的 token。切页后的旧结果被 fence 丢弃不代表主动取消了后台作业。已实测精确 named-pipe 断连取消对应 owner job、generation 不重置；不等于真实 GUI 切页/关闭主动取消已验收。

## 最小后续开发/验收建议

1. 将 typed browse 的取消 token 绑定至 UI 页面生命周期，切页、关闭、重新绑定及明确 supersession 时取消对应作业；验证不残留 owner job、不取消后续页或无关 mutation，保持 completion fence。
2. 不为优化延迟删掉真实双遍扫描、fresh readonly generation 核验或 scope/epoch/mutation fence。可选的未完全核验临时元数据只能显示明确 pending，绝不得直接升级为正式分页游标或 purge/变更操作授权。
3. 独立 Release 真 detached owner＋GUI 端到端测量首屏、取消延迟、后台 sweep、cache hit，缓存命中继续保证不重复全扫；与当前 Debug 同步 census 指标严格区分。

结论：普通组合 34 项通过，另 2 项明确性能用例通过；不宣称生产 GUI 验收、其他存储驱动或分组回收站能力完成。
