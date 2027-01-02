# OUT-10：P5 官方 rclone 本地互操作验收（2027-01-02）

状态：**PARTIAL**。本轮补验此前未执行的 `p5_02`、`p5_04`，共 2 项，实际均通过。`p5_06` 外部 OpenList Go 双向桥及 `p6_live_standard_s3_pack_split_faults_concurrency_and_backend_matrix` 不属于本轮通过证据，仍待各自独立实测；不替代正式工作包账本。

## 固定基准与范围

- Windows x64，实际 Git 主线归档 `844cccd8f3d872e093b73ccbd524463d741701a2`；未使用生产账号或真实远程。所有数据为独立临时目录内合成文件；rclone 配置仅使用本地目录。
- `cargo test --locked --offline -j128 -p cloudsync --test p5_large_file_streaming_acceptance --features webdav-http3 --no-run` 自然退出 0，用时 6m58s。冻结测试 PE SHA-256：`9869556e8dcf9bb394f62c8b4eb47ce6da91ed66407fd401c3ad13f5f6288a22`。
- 官方 rclone v1.76.1（Windows amd64，Go 1.27.5）SHA-256：`a85e45ea173c71fba29698c784a2af6173a3baafc522e67b409c3de6c4ad80c7`。逐一用 `--exact <selector> --nocapture --test-threads=1` 运行冻结 PE。没有重跑此前已通过的 `p5_01`、`p5_03`、`p5_05`；未修改生产代码、未启动或取消 CI。

## P5-02：阈值 ±1 与高分块数

`p5_02_beyond_1gib_threshold_pm1_and_257_parts_rclone_interop` 自然退出 0，1/1 通过，172.10 秒。

| 逻辑长度 | 结果 | 真实验证 |
|---|---|---|
| 1,073,741,823 B (1 GiB−1) | passthrough，1 个物理成员 | 官方 rclone lsjson 名称/长度，未做完整 cat |
| 1,073,741,824 B (1 GiB) | passthrough，1 个物理成员 | 官方 rclone lsjson 名称/长度，未做完整 cat |
| 1,073,741,825 B (1 GiB+1) | 65 个数据块 + 1 marker，尾块 1 B | 官方 rclone lsjson + 完整 cat BLAKE3、CS 导入一致 |
| 1,073,741,841 B (1 GiB+17) | 257 个 4 MiB 数据块 + 1 marker，尾块 17 B | 官方 rclone 完整 cat 与 CS BLAKE3 一致；CS 导入完成 |

257 块组逻辑 BLAKE3 `a70b3d22d9f12543070a03ce3e419dc7ca272b1b50429ffd0f9e9b7ef18cc804`，密封 manifest 67,986 B。该组导出和导入 telemetry 的 `peak_extra_stage_disk_bytes=0`，进程 peak working set 28,590,080 B；其他阈值组记录的该指标亦为零。以上为测试自身 telemetry，非全系统独立磁盘采样。

## P5-04：中断、恢复及负向/竞态

`p5_04_beyond_1gib_interruption_resume_missing_tail_wrong_key_and_race` 自然退出 0，1/1 通过，380.91 秒。

- 逻辑 1,073,741,841 B，共 65 数据块；写完 40 块中断，模拟第 20 块损坏。提交前官方 rclone 不可见；恢复复用 39 块（654,311,424 B），重传 26 块（419,692,609 B），恢复后官方 rclone 完整 cat 与 CS 导入均验证正确 BLAKE3（同上）。
- 缺中间块 033、缺尾块 065、错误 manifest key、错误密码/盐均拒绝；占用目标 collision、源变更均 HOLD；双写者并发为 1 commit + 1 HOLD。
- 中断、恢复、导入 telemetry 分别记录 `peak_extra_stage_disk_bytes=0`；peak working set 27,086,848 B。独立 scratch 数据目录终态为空。

## 证据索引（SHA-256）

- `p5-02-threshold-pm1-and-257parts.receipt.json`：`baf75c136e8a5413885a8896748fc22931a3a3b2c6074140c8c4c8a8a126a05e`（7,568 B）。
- `p5-04-resume-faults-wrongkey-and-race-beyond-1gib.receipt.json`：`debe7229b61667256d24bb84813d2be95b2004fbb0285984c7e3d3a9148bcd9c`（2,630 B）。
- `p5_02_beyond_1gib_threshold_pm1_and_257_parts_rclone_interop.log`：`7bb597be2297e4e9db6c66caa053691299ab8ce3c7a921ab50788b9df257599c`。
- `p5_04_beyond_1gib_interruption_resume_missing_tail_wrong_key_and_race.log`：`b3137532336920dc104654931c0deb9c6b34de289e969ed5540e3cba9a8bf889`。

## 仍未闭合的资格

P5-06 需保留实际独立 OpenList Go 生产与读回证据，按 Rust import 的真实 raw/crypt BLAKE3 收据要求提供 >1 GiB 双向样本，不能以 CS 自己导入后的 BLAKE3 或 Go 编译/缓存存在替代。P6 live Moto/官方 rclone serve S3 的协议故障/并发矩阵也应以实际指定 selector 的独立终态作为证据。本轮不据此宣称真实云供应商或全部 OUT-10 合格。
