# Direct S3 processor：物理 V2 首次提交实际验收（2026-12-29，x64）

## 实际范围

- 生产源：`f662cfa695fba47f7a42595631719fb9711687e6`，tree `7704324afc166eb6d8f3e981450c8670d54fec9a`，基线 `cdcd95e07a344272d150f769360d55035eca987b`。新验收脚本仅为测试源 `tests/direct_s3_processor_v2_fresh_moto_acceptance.py`，明确选择 `--processor-physical-state`；复用既有测试辅助函数而不执行 V1 主入口。
- Windows AMD64，普通（非 test profile）Cargo CLI 编译一次；PID 27040 自然退出 0，214.1116745 秒。冻结 JSON SHA-256 `1293C43EFB48E5DCB8E7A067887E7FC69EC9BB759664F56B12A60DEBB0AD9A71` / 18454 B；正常 CLI `B84A6B104C3CAF36D9DF1C091770F1CD39E3662527F8006F7620DEE8F7407299` / 96232960 B。
- 新私有目录、系统现有 Python 3.14.11、Moto 5.2.2、boto3/botocore 1.45.6、Werkzeug 3.1.9，标准独立本地 loopback S3。仅使用本次合成数据及测试账户；不访问外部实际提供商。旧 V1 实际验收三项回执物理哈希复核未变，无重复旧用例。
- 实际入口是新增物理状态目录的显式 `direct --once`，不是 GUI、自动同步、生产账户、加密/压缩、迁移或跨设备功能。

## 回执与实际结果

| 当前一轮 | 自然结果 | PID | 耗时 |
|---|---|---:|---:|
| 只为新物理 V2 提交准备的本地 draft enrollment | 0，stderr 0 B | 26060 | 约 0.383 s |
| 实际首次 raw-content Pack/Split | 0，stderr 0 B | 14920 | 77.2348966 s |
| 单一 Moto 驱动暨独立读取验证 | 0，stdout/stderr 0 B | 36984 | 82.5639967 s |

- 实际汇总 SHA-256 `8E8A0CD3A008778D1DD1AFA62C87C2C4F484B400E149C25B16A456FCAF1C1EBC` / 4839 B；驱动自然终态 `35286DDAA648561099A01E6A010C42E09CEBA608901BE8100682D786DC1868D9` / 687 B；子处理器终态 `B8F6EB6897D4682FE04E3173375E82C5EF9E97194CBBEFF5886F74763DD742BE` / 476 B。
- 结果 JSON `648114B5F2F46E8682F29974D684F63A96E95F9D78B6766CF588FE8F80647E50` / 14539 B；真实请求记录 `628814DE088E800953C13DA3F76EAE97ED1EBB560E2885739008A2FD152DE9B7` / 226584 B，共 761 条。记录作用域包括 setup、processor 和独立读取，不是性能基准。
- 选中同目录两个小文件为一个 Pack（2 members），一份 4194321 B 大文件为 Split（2 data parts）。单文件 Pack 及显式关闭 Pack 的文件仍留在 HOLD；未选中邻居保持不变。六个合成源文件独立 FID、SHA-256 前后相同；未发生 Raw fallback。
- 两个远端首代 head 的实际条件 PUT 均为 `If-None-Match: *` 成功，远端共 10 个限定对象。实际 Pack 读取两个条件范围，独立提取的两个 raw member 分别与原件完全一致；Split 冷读取产物及独立读取的远端分块拼接均为 SHA-256 `F546B801A63173E4C9447CC7CC067A5DDADC273B506AC9FBB8C0B658E122219D`。
- 新 SQLite catalog 为 CSP2 / user_version 2，generation 2 / ACK 3 / pending 0。只读 immutable SQL 检查未改变数据库身份/字节，其 SHA-256 `0C9562018B2664F2710EB73EB4845CD02EDEAB8A456A3C52218EE195208DBB1A` / 53248 B。物理日志 SHA-256 `7AA01AB74F79FA552B11E806185F0B76FF79DFBC67BA0EDDAA966908132A0A1E` / 13232 B；12 条实际记录（qualified、catalog_created，其后每个操作 session_planned、session_created、dispatch_armed、publication_verified、host_ack_committed），实际 CLI 返回 physical_journal_ack_verified=true。独立复核 17 项关联物理回执和 21 项 catalog/physical 物理目录/文件证据均无不符（FID、文件 SHA-256 和长度适用处）。BLAKE3 链认证由实际生产入口校验，不将 Python 的 SHA-256 核对混称 BLAKE3。
- 实际最终 JSON 报告 prepublication_reopen_verified=false、restart_supported=false、ordinary_automatic=false。未执行数据承载后的独立 cold reopen，未重启/恢复/接管任何旧 V1 或未知状态。Moto 驱动自然关闭，当前内存 S3 不再运行；保留本地物理日志、catalog、session 和实际证据，而非宣称旧远端状态可被后续复用。后续 cold 验收需独立获得新 V2 实际状态，再单独验证只读入口；无需重复本次已通过范围。
