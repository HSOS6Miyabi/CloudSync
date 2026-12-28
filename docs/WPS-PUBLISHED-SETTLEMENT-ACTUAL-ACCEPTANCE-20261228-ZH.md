# WPS 已发布本地替换结算：Windows x64 实际验收（2026-12-28）

## 实际范围与版本

- 原执行源码 `0fb47e92f4bde6bfcccceb941497251b6065cd08`（tree `f9a52e96a0c2e0a54934c89390e1cf27d7697a47`）基于 Inspector 已验收主线 `e3b5e5b`。
- 纠正源码 `71b842e881fcbf63be67b31bcea435bb57c4ec7f`（tree `6b021e353e66f7eb510de3c0d1fd4a6368d20212`）基于现主线 `0fcf1b57654ac4a9b7f9ce53c310ff99de615a7d`。结算生产源码相同；纠正仅改变 `local_replace.rs` 的 `cfg(test)` 冷态观察/测试夹具，不重跑原已通过两项。主线新纳入的标题测试不属于本轮 Rust 运行。
- 显式人工审核、已发布结算，审核来源、身份与数据库约束，事务边界回滚/结果未知语义；CLI 要求显式 execute 和完整审核字段。仅私有 NTFS 合成夹具，`CLOUDSYNC_USN_ACCESS=off`，没有真实用户文件、WPS 账号、凭据或在线传输。

## 原始构建与四项实际结果（保留失败）

一次 warm Windows x64 CloudSync lib/bin `--no-run`，`webdav-http3,resident-preview-worker`，Cargo PID 21908 自然退出 0，139.4536296 秒；终端 `F785B4B24504644B7BCD6EB32497CE2B8AE87AB065E64411265FAB7A3ADF9F59` /1147 B，冻结 `D3DCA736F56C337EEB9DD5418FAC4F0A8D346B4C1D676875C3D49213E4040E30` /9991 B。两枚 AMD64 构件：lib `75BEAF08F1FF417ACCAE08B77DAF387E3BA0407F316C5CB1029B9349FA2FD483` /119543296 B；bin `593799DB7149758359B552A1997A44E73C0EF001B9A0ABB70C7310F8AE36DFB3` /33070592 B。

原始汇总 `821A6255A55EB360B1D1222613F4F2723FC22A4EF7FA662C68441762239B16E9` /23588 B，2 PASS、2 semantic RED，全部自然终结，无重试或未运行项。

| 精确 selector | PID | 自然退出 / 秒 | 实际终端 SHA-256 / 字节 |
|---|---:|---|---|
| `wps::sync::local_replace::tests::wps_published_settlement_exact_provenance_and_stale_review_refusal` | 15776 | 0 / 2.2770914 | `6D7427F874C748306A6826CE240275B6241CF1139C214C2F409FA56E2CC74DB1` /932 |
| `wps::sync::local_replace::tests::wps_published_settlement_commit_boundary_rollback_and_unknown` | 21732 | 101 / 0.8856764 | `96C8CC26275CB862E91B9EFE2BFAD463EF0BE0DD1C8A436684904398F7DED740` /931 |
| `wps::sync::local_replace::tests::wps_published_settlement_reviewed_identity_and_sql_drift_hold` | 26440 | 101 / 1.6739327 | `8B47F3BBCF9B2D3FDF1AFDA0B4667258AC49F9F1BF31FFAB4A40E4ABB5AC5AC3` /931 |
| `wps_local_replace_settle_cli_requires_execute_and_all_review_fields` | 35148 | 0 / 0.1670078 | `3A95653C5875E4945EC6C820CB42B2EC037B7965B85D529E2A5CEC936CD4E492` /900 |

原第 2、3 项分别在断言期待 `fixture before commit`、`baseline/meta table schema not qualified` 时失败；原始 stderr 未列底层错误文本，不能据此宣称已确定根因。原始 RED 保留。

## 单库纠正实际通过（仅原第 2、3 项）

一次 warm lib-only `--no-run`，Cargo PID 2536 自然 0，142.6116019 秒，终端 `FBD613F5D4D08C6BF9B5102E29F9A642DE61E72ECCBB7DA0B91438C9F8E27471` /1113 B，冻结 `142992BF58C39C7B994F1104A4D3F851B7756559EBBF8F9D95CF96E9BC72D162` /9244 B；AMD64 lib `E6D7E7D74A62CDBB9FBF35BAD10DA15D9662741F0DC65F3536BE60E0ECA549FD` /119557120 B。

| 原 selector 序号 | PID | 自然退出 / 秒 | 终端 SHA-256 / 字节 |
|---|---:|---|---|
| 2 | 33888 | 0 / 4.7870233 | `8DBD98383AE5BE8EF805A7B674CE489CC89ECED01EA9D49C9150A2855537C388` /927 |
| 3 | 29112 | 0 / 6.9707158 | `1E59E8DAD386B310EE236F8AC9A36C72B158DBDBD64A4E77366EF91DFFF9E53B` /927 |

纠正汇总 `084205680FAA1CC03BD5376A5640D434D0B89786833DDDD459E7C11047E88BD0` /15961 B，2/2 PASS；两项均 stderr 为空，无重复已通过项目。独立复核原始 32 与纠正 16 条 list/test start、terminal、stdout、stderr 文件及各冻结和汇总的完整哈希/长度。累计四个独立 selector 有通过证据，来自两个实际构件版本；并非纠正后单一构件运行了四项。

## 边界

不宣称真实账号/在线提供商、实际用户资料、突发掉电一致性、普通同步自动结算、GUI/Explorer、安装器或已发布产品升级已验收。先前 Inspector 3 项及旧 80 项没有重复。现有交付安装器仍为 `7dd4a8d`，本轮没有重打包。
