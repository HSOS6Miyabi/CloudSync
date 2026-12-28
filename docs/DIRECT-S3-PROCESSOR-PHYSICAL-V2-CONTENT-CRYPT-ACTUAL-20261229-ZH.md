# Direct S3 processor：V2 仅内容加密后主要分块实际验收（2026-12-29，x64）

## 实际范围

- 生产及验收源 `73308ea5b3912b98434dc97ceb6a6f5dd4cb2d4c`，tree `ee055cc8865574e9cc808b6cb783b96a9a16ded8`，基线 `5cf66406476926280825798e08ace77f7b1bb5e5`。显式普通 CLI `direct --once --processor-content-crypt-split` 与物理 V2/scope 配合；内容加密采用 rclone crypt，文件名仍 Plain，不压缩、不 Pack、不多余 sidecar。
- Windows AMD64 普通 CLI（非 test profile）编译一次，PID 24432 自然退出 0，200.5806567 秒。冻结 JSON SHA-256 `21BC8AC28FEDC1BD0755737CC42C635E9627EA63C2F65A4B987ECA4BB7595D05` / 21089 B，正常 CLI `ADFF3D73355389A3701A5F90E60299E0252D0D8CC6AA5D4B2A48409C46CB2F70` / 96883200 B。
- 本次为新独立的标准本地 Moto loopback S3，分别创建独立负例及正例作用域，使用本轮合成内容和测试账户。Python 3.14.11、Moto 5.2.2、boto3/botocore 1.45.6、Werkzeug 3.1.9。未访问真实外部提供商；既有 raw-content 首次/只读验收回执保留，不重新执行旧用例。

## 实际终态

| 子进程（单次） | PID | 自然结果 | 耗时 |
|---|---:|---|---:|
| 负例本地 draft enrollment | 13388 | 0 | 0.4747715 s |
| 精确变换后阈值拒绝 | 23488 | 1（预期 HOLD） | 0.1594849 s |
| 正例本地 draft enrollment | 32612 | 0 | 0.4723708 s |
| 实际仅内容加密、主要分块提交 | 27348 | 0 | 65.8964384 s |
| 独立只读解密摘要检查 | 35704 | 0 | 12.8521986 s |
| 官方本地 rclone 转换合成口令（两个子进程） | 14132 / 37784 | 均 0 | 不作为性能指标 |
| 官方本地 rclone 独立明文 oracle | 35768 | 0 | 不作为性能指标 |
| 单一 Moto 证据驱动 | 26956 | 0 | 89.3394408 s |

- 负例是唯一预期非零子进程，准确拒绝诊断 `no eligible processor layout; HOLD without provider qualification`，其余所有 CLI、oracle、驱动正常退出且 stderr 0 B。实际总回执 SHA-256 `D2B20CBB1E3B4BA13BFBB3B851D90D405C5D1A980DAF516F3BA1C384716E14FE` / 10781 B；驱动终态 `2A806098FEE46A5B6EBE5D72913D6745CE6F8BC28486A1D9FAEB4FF903BFE0A1` / 689 B；独立实际核对全部 37 项关联物理证据，无不符。
- 结果 JSON `825D06BF51B4D36BD1CA62008D99FE1729ECB04BBE0B6183D458C5820EFAFCC1` / 5139 B；实际 wire JSON `6F3E9285CB56E0FD7FC2A6238BEB317491CB46D4E82933E039E6404C5E7B40B9` / 143039 B，共 430 条（包含准备及独立读回，不作性能基准）。

## 变换后阈值、真实密文和独立只读

- 阈值与 part 均 4194304 B。负例独立明文 4193248 B，预计密文恰等于 4194304 B，实际在资格核验前拒绝，0 提供商事件、0 新 processor state、远端前缀为空。负例本地前后观察收据 SHA-256 均 `6C7797B74E01EF90BDC94208F8BF032925B32C2EA4C6291DE1A2E9ED2184FFAD` / 2619 B。
- 正例独立明文 4193280 B（仍小于阈值），实际加密后 4194336 B，才形成两个主要数据分块（4194304 + 32 B）及一个独立提交 marker。真实密文 SHA-256 `0FA22816252AD34D431B02CAC77AEE299516F7FC01E697D9419B836CA71343F9`；初始远端 head 一代，host generation 1 / ACK 1 / pending 0；实际七个限定远端对象，不含 raw passthrough，不把 marker 当主要分块。源文件及未选中邻居物理身份与内容未变。
- 独立官方 rclone 1.76.1 x64 物理 SHA-256 `A85E45EA173C71FBA29698C784A2AF6173A3BAAFC522E67B409C3DE6C4AD80C7` / 84426752 B。只把本次限定远端主要密文分块完整取回并拼接在自有本地 scratch，以文件名不加密的 crypt 配置读取明文；无远端写入，无真实账户。合成口令通过标准输入及进程内环境使用，未记录口令、转换后的 secret 内容或明文日志，没有不安全的参数回退。两次 obscure 和 cat 实际自然成功；独立 cat 得到 4193280 B，SHA-256 `234709c0f948729f8ecc355be02c0e1695a50be12637b847a34b424510c4fd73`，与原件及本轮只读解密摘要完全一致。此为官方本地内容格式互操作 oracle，不是外部挂载或完整 OpenList 兼容验收。
- 实际 V2 独立只读进程返回一个精确 digest row（BLAKE3/SHA-256/MD5/SHA-1），匹配保留 SQL ACK、source FID、当前 head/receipt；一个最终 head 重核。独立复核原件 SHA-256、MD5、SHA-1。只读阶段实际 26 条 wire 事件：22 条条件 GET、3 条 HEAD、1 条限定 LIST，七个当前对象均实际条件主体读取，0 变更、前后远端内容及 ETag 完全一致。
- 正例只读前后本地观察收据 SHA-256 均 `CD7F52D8928C172CD60C91C71CCC1B6F31E34D68E82DD3C39BDC53D141A2D9D0` / 6262 B。负例 14、正例 26 项本地角色目录/文件物理身份、内容长度与哈希（适用处）共 40 项独立复核均一致，无新本地变更或旧状态重放。
- `read_only=true`、`no_replay=true`、`data_bearing_current_verified=true`；有界顺序条件观察，不是跨对象原子快照。没有验证压缩、文件名加密、Pack、写入恢复/自动续传或其他代际、自动后台、GUI、安装包、真实外部提供商及完整外部挂载。本次 Moto 自然关闭，保留物理日志、catalog、session 和证据，不宣称旧远端测试空间仍运行。
