# Direct S3 processor：V2 数据承载后独立只读检查实际验收（2026-12-29，x64）

## 实际范围

- 生产源 `cf952f5fc5b2287562e740e07e67da8e03b63c51`，tree `f6c398b912e7f404bc879d812a994258fea358f8`，基线 `ab5105292696f5843b2e69584d89a7c37dd3025a`。只读检查入口为 `direct-s3-processor-v2-inspect --inspect`，明确传入本次自有 root、draft state、storage、qualification journal、catalog、physical state 及 reviewed scope。
- 普通 Windows AMD64 CLI（非 test profile）编译一次，PID 23684 自然退出 0，199.3295785 秒。冻结 JSON SHA-256 `B98DF91BA19D7E8D66FA3A4CB3AAB69AA6B19D883BD719BF04C042EBF30DFC04` / 19779 B；正常 CLI `4F8BEEF426775E8A72E92734E84177585153DD5B004A57B564DDE18D8B330DDD` / 96774144 B。
- 既有 V2 首次验收的 Moto 服务已关闭，故本次使用新独立目录和一段新的本地标准 Moto 生命周期；首次提交仅为新只读场景的必要前置条件。从独立 CLI 进程检查已经落地的数据，不接管旧 V1、旧 V2 或未知中断状态。旧实际验收三项回执完整保留，不重跑旧用例。
- Python 3.14.11、Moto 5.2.2、boto3/botocore 1.45.6、Werkzeug 3.1.9；仅自有 loopback 合成文件及独立测试账户，不访问真实外部提供商。

## 自然终态

| 本次精确子进程 | PID | 结果 | 耗时 |
|---|---:|---|---:|
| 独立测试空间的本地 draft enrollment（前置） | 1008 | 0 / stderr 0 B | 0.3362276 s |
| 新 V2 raw-content Pack/Split 首次提交（前置） | 29092 | 0 / stderr 0 B | 86.497695 s |
| 数据承载后独立只读检查（本轮新范围） | 30512 | 0 / stderr 0 B | 17.1551414 s |
| 单一 Moto 驱动及全量独立核对 | 12668 | 0 / stdout、stderr 0 B | 109.6041189 s |

- 实际总回执 SHA-256 `48CD61786D555F41602647E692BFF20E500FF10D2B7158FCD59E17E67B7A4139` / 6336 B；独立只读子进程终态 `13FB0AE3D3BE518046A8A168EA3EB4ADA33887D7D8D97AACDABEDB7CFBB028CE` / 481 B；驱动终态 `D8F3553DE204FE12C51868F349624BB392F17AEC97D0DDC3EEB50039EA7D7F40` / 688 B。
- 实际结果 `BF7DDD181E8E98A35BE0CF441AE24921DE6E415BEF1489207487BA006FA54DB9` / 20673 B，实际 wire 记录 `77AF9BF8DF0DBF274EB45AD08C02C4909B8B187E92406CC560162D00C784E980` / 268872 B。独立复核 23 项证据关联及全部自然退出，无不符。

## 数据与只读边界

- 初次提交为 2 个选中小文件 Pack 和 1 个大文件 Split，两组、10 个限定远端对象、catalog generation 2 / ACK 3 / pending 0。冷检查的 typed receipt 确认 3 条文件摘要与既有 SQL ACK、源 FID/逻辑 ID、操作、repo、head ETag 和 receipt digest 一致；两个当前 head 的最终复查完成。同一个 catalog digest 贯穿前置与只读，两条 Pack member 与一条 Split 源都实际比较完整内容。生产入口验证 BLAKE3、SHA-256、MD5、SHA-1；独立逐源复核 SHA-256、MD5、SHA-1（不将其混称独立 BLAKE3 实现）。
- 独立只读阶段实际 46 条 wire 事件：39 条条件 GET、6 条 HEAD、1 条限定 LIST，10 个当前对象均有实际条件主体读取，0 远端变更。另行读取的完整远端对象集合、ETag 与内容前后一致；未触发原始文件回退或重放。
- 五个本地角色目录的前后观察清单均 SHA-256 `8342D0ED849583EA769A103FB9D4AE020CD5B603A981FD0AEDE619860B9BD934` / 10066 B。26 个文件、14 个目录，共 8489488 B 文件内容，路径、FID、mtime、长度/哈希（文件适用）前后一致，独立物理核对全部 40 项无不符。SQLite DB `F4314CDAB2520AA4BC130F93341D176706DFDBEB8D78098343FED70354CE900B` / 53248 B；保留物理日志 `1ACE6C02340AA40319FA94ED4C0A713AED478DD403BBAE1577606A3DB7086685` / 13225 B，未重写或清理。
- 实际 `read_only=true`、`no_replay=true`、`data_bearing_current_verified=true`；`current_observation_scope=bounded_sequential_conditional_observations`、`cross_object_atomic_snapshot=false`。这是有界顺序条件观察，不是跨对象原子快照、写入恢复/自动续传、未知中断恢复、任意移动或更高代际支持；未验证真实外部提供商、GUI、自动后台及安装包。实际 Moto 正常关闭，后续不会误称旧远端测试空间仍运行。
