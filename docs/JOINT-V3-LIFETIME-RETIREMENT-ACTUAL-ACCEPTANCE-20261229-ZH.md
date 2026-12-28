# Explorer Joint V3 回调生命周期与退休模型：Windows x64 实际验收（2026-12-29）

## 源码及范围

实际源码 `4e9d37c93bd80cd3487305e49f05ad7d012670ec`、tree `c97076ac17baa2b983280ade517fde869538f100`，基于实际主线 `fddbf599e8d7c33bce9696f07b919460b759231a`。五路径：V3 native/Rust 回调生命周期修复两文件、退休纯模型与 SQLite 模型两文件、私有测试模块注册。修复仅涉及 V3 的确认断开、未确认断开保留回调与原所有者锁及进程内物理根声明、禁止盲目重试；未声明跨进程恢复。退休三模型与两个私有 SQLite 测试不激活真实退休或卸载流程。

不重复 P1/P2/P4/P6 已有外部实际验收，也不重复本团队既有实际测试。没有真实 CF 注册/断开、实际用户目录、远端提供商、生产数据库、GUI 或安装器运行。本次为一次注入结果的生命周期合成测试及五项纯/私有 SQLite 退休模型测试；不是产品默认 V3 路由接线证明。

## 一次实际编译与 native 重编正证

Windows x64、CloudSync lib-only warm locked/offline `--no-run`，`webdav-http3,resident-preview-worker`。第一次预启动因 native 源码 Git 换行比较门禁 HOLD，在 Cargo claim 前停止，未启动 Cargo；资格修正后仅一次实际编译。Cargo PID 16676 自然 0，275.9644571 秒，无 controller issues。终端 SHA-256 `33DB8973F41597465AEE00B59D60FC131AA4B74636498BF2F590DFBEEFBA6096` /1108 B；冻结单一非 fresh AMD64 lib `B1E0D57B665555BE7EC90BCE06C5125F12773AEB9D1B1D6C18083779287DEA58` /128357888 B，冻结记录 `B00D09B4F1D9396ED20AAEDE87BEA621F39EFCF435333087B562129D012FD460` /11543 B。

native 重编实际观察记录 `B1E664BDE742B8195824C60740283B4E6079ED3D420B888796DABE0F4972A25F` /6826 B。`build.rs` 仍具有 `rerun-if-changed=native/cloud_joint_v3_production.inc`，实际 host build-script-executed 行包含 `static=cloudsync_cf`，run 文件与 native 构件时间均为本次新鲜生成；前后完整哈希确定改变（不是仅以时间推定）：

| 构件 | 前 SHA-256 / 字节 | 后 SHA-256 / 字节 |
|---|---|---|
| cloud.o | `CF5B24A953DCE41F637EC74CF19132544C6963713514CDF4BCCA1888F550BF76` /817493 | `F5C80B116831D212C3425B0C46CFF7F5EAAD4C07034174BA895393D5964C4753` /813690 |
| cloudsync_cf.lib | `28925494D32D36A5DA20DE8BFF67175D8DD84BD37E3398962570BF5759D70AB7` /14889586 | `7E780DDA399E75F30D1C0B6A53B91661C0170ADD9B77DE7B5FD8C4BFB7658E00` /14885782 |

## 六项实际验收（6/6）

各自精确 list 唯一命中后，对同一冻结库执行一次。全部自然退出 0、1 PASS、stderr 为空、无重试。下列均为实际测试终端：

| 精确 selector | PID | 秒 | 终端 SHA-256 / 字节 |
|---|---:|---:|---|
| `explorer_joint_v3_publisher::joint_v3_connection_lifetime_tests::joint_v3_disconnect_failure_retains_callback_and_denies_retry` | 36048 | 0.1213917 | `3D3FF17061238FD3681AFE0CA782EBC158CCB2ABE208783687897D46A22EA0EA` /950 |
| `explorer_joint_v3_retirement_model::tests::v3_retirement_arm_precedes_actions_and_exact_absence_settlement` | 33184 | 0.1146303 | `8CDC6138A65CF6B5BD681E4915E5CFF6600000DF4E665298C3E646EC401D9AA7` /930 |
| `explorer_joint_v3_retirement_model::tests::v3_retirement_reopen_interrupted_never_rearms_or_recovers_claim` | 29480 | 0.1232204 | `867C4FA09D70D86A39E2EAB19FB4B7C4B122C799D20B2478AF4A1DDC981F304B` /930 |
| `explorer_joint_v3_retirement_model::tests::v3_retirement_scope_and_inventory_drift_hold_without_row_change` | 22188 | 0.1252963 | `B06D12E79869693C7F4FFB094A122BF66BCA8C7F4614479F827B4DDD7FE6A02C` /930 |
| `explorer_joint_v3_retirement_model::sqlite::tests::v3_retirement_sqlite_atomic_plan_and_reopen_no_replay` | 34960 | 0.4706485 | `FBFDE104C31ED3E1650AA6F4D042683FBAC9B431D65FB22CB8A941F0EB45E862` /928 |
| `explorer_joint_v3_retirement_model::sqlite::tests::v3_retirement_sqlite_refuses_stale_scope_schema_and_unbounded_plan` | 29532 | 0.5170216 | `3A0A4798ACEB46D4A995A91582A62E9D870C532F19E642FB051BF8FA65DC490E` /941 |

汇总 `tests-result.json` SHA-256 `ED2533E027DDCF8CCC62E1C9339B72CD213286A3F5547F37A05F7A753F68B6F3` /36223 B；attempted=6、passed=6、semanticRed=0、unknown=null、unattempted=[]。独立复核48个 list/test start、terminal、stdout、stderr 实际记录及冻结/native 正证的完整哈希与长度。已有 S3 SQLite 三项等历史验收未重复。

## 边界

真实 V3 产品首次启动/重连、卸载/退休事务尚需单独实际接线和资格验收；本轮不宣称真实 CF 生命周期、跨进程恢复、用户文件保留或卸载已通过。当前所交付 x64 安装器仍为 `b05f26a`，本次未打包或执行安装器。
