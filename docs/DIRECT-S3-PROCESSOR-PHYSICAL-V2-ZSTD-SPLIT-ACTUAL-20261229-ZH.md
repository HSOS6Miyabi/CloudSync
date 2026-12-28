# Direct S3 processor：V2 仅 Zstd 压缩后主要分块与独立只读实际验收（2026-12-29，x64）

## 源与范围

- 生产源 `4375c4d5aa5e651214fba980aafbfcb7b3ceb0c5`，tree `9b0187a42615d240b9aa00a2ecdac755845c87ac`，基线 `a4ee7146a17f9454e3abfee98a4dad8284c466da`。最终验收脚本源 `d520434e2cbd6a100cad2ee139f7db240a181983`，tree `fd9b64c2969933bf200563f4afc3e045555b7f85`；与生产源仅相差两个测试脚本，不含生产、SDK 或产品压缩级别改动。
- Windows AMD64 普通 CLI（非 test profile）只编译一次，Cargo PID 18572，自然退出 0，181.0777139 秒。冻结 JSON SHA-256 `E0C942976E6F52B607F4F67595981B12398004FE0E763A5A107BA8BA0767A71E` / 22853 B；CLI SHA-256 `D2478DEAACDCB8EF763E6C1B323CEADAD9AB9555F42DB39631CD691081EA0A1F` / 97071616 B。以下全部实际 CLI 阶段复用该冻结产物，不重新编译。
- 显式普通 CLI `direct --once --processor-compression-split-zstd --processor-compression-stage` 与物理 V2/scope 配合；Zstd 实际模式 4、产品编码级别 6，Plain 名称、不加密、不 Pack、不 self-preview。标准本地 Moto loopback S3 合成数据和私有独立状态；Python 3.14.11、Moto 5.2.2、boto3/botocore 1.45.6、Werkzeug 3.1.9。既有 raw/crypt 验收不重跑。

## 前两轮实际局部通过与保留的失败

| 实际子进程 | PID | 自然终态 | 范围 |
|---|---:|---:|---|
| 压缩后小于分块阈值 | 11840 | 1（预期 HOLD） | 准确拒绝压缩后低于阈值 |
| 编码器实际选择不压缩 | 22848 | 1（预期 HOLD） | 准确拒绝 raw fallback |
| 首轮正例 processor | 28596 | 0 | 真实 Zstd Split、generation 1 / ACK 1 |
| 首轮驱动 | 34932 | 1（历史 RED） | Python 独立 oracle 的参数 API 错误；未到官方 reader / cold |
| 第二轮新正例 processor | 27520 | 0 | 独立 server 生命周期的正向前置；不重复负例 |
| 第二轮官方本地 reader | 26228 | 1（历史 RED） | 明文 0 B，stderr 145 B（计数收据） |
| 第二轮驱动 | 26004 | 1（历史 RED） | 官方 reader HOLD；未到 cold |

- 两个负例均在资格核验前拒绝：`v2 Zstd measured compressed primary below Split threshold; HOLD`、`v2 Zstd encoder selected uncompressed mode; HOLD no raw fallback`。独立源、前后观察一致，stage/catalog/journal/physical 为空，无负例 provider 事件；没有声称临时编码过程从未写过 scratch。阈值与 part 均为 4194304 B。首轮保留 36 个具名证据，驱动终态 SHA-256 `B4AEC0D6E460A077974802ADBC839CEEF39FC236AFE2B2AF064A5D0D03D7E807` / 690 B，实际 wire 412 条；两个实际负例终态分别 `E93CF545916AD46BBFD812585F7D049E2074A57E8969E7BB418288D9F3D7ADAC` / 475 B、`29238C7361F656FE63EB5E65900A296BB6539AC5805F69B954C651452F9E408A` / 475 B。
- 首轮独立 Python 解码器把当前标准库的参数名写错；改为 `options={zstd.DecompressionParameter.window_log_max: 23}`。第二轮按源码顺序通过独立有界 frame 解码后进入官方 reader（未单独生成 stdlib 完成回执，不另计为正式独立通过）。第二轮驱动终态 SHA-256 `017CFC19A4552B173385FBF0715C6D6A9FC7622D04790B8D4AF26F8656C865E6` / 711 B，官方 reader 失败终态 `293ED2EEF0EFF7449629E42532BA32897FBA62007871342084C6412CD014C061` / 540 B，实际 wire 410 条。两轮原始失败均保留，未修改历史结果或重跑旧负例。

## 官方本地内容格式 oracle：保留数据上单次实际通过

- 官方 rclone 1.76.1 x64 原件 SHA-256 `A85E45EA173C71FBA29698C784A2AF6173A3BAAFC522E67B409C3DE6C4AD80C7` / 84426752 B。其随附 README 的 Zstd reader 配置合法级别为 0–4、默认 -1；第二轮测试错误地把产品级别 6 放入 reader 配置，不是产品压缩级别需更改。仅修正 oracle 配置为 -1，不对历史 stderr 计数臆测具体报错。
- 对第二轮已实际取回的保留主文件与 sidecar 只读，不启动新 server、产品、负例或 cold。单次官方 reader PID 31072，自然退出 0，0.7985066 秒，stderr 0 B；明文 12582912 B、SHA-256 `3383EF4281072C01DB17CD1871A4111FFD49CCA110BFC978C88B920D547C3E33` 与原件完全一致。主文件、sidecar、原件、历史失败配置及终态、reader 和解释器共 7 个物理 pin，前后哈希、长度、FID 和 mtime 一致。实际终态 SHA-256 `5FAA9B90B05FA35C95C4B51CB8BEF37DE7494193F697FE99944E1CC9698F2E89` / 5980 B。本项为官方本地内容格式互操作，不是外部挂载验收。

## 此前未运行的独立冷读取：实际通过

- 新独立本地 server 仅为冷读取提供活的正向前置，因为上一轮服务器已关闭。提前绑定上述 36 个首轮证据、21 个第二轮证据及 5 个官方 post-only 证据，前后重新校验；不重跑旧负例、stdlib 独立 oracle 或官方 reader。
- 正例 12582912 B，实际 Zstd 主文件 6292733 B，两个主要数据分块（4194304 + 2098429 B）、一个独立 marker、一个未分块 315 B JSON sidecar。必须与已通过官方 reader 的保留成员一字节不差才允许 cold：主文件 SHA-256 `4D35F67A528B5E056D376413AE3DB548862C8485C5B8AC80658FBBCBDD393B5C`，sidecar `6A9AC23E4767E4090A9BA2033B0A4D03ECF505646B6C8A80EBAA39705B1C8453`，原件 SHA-256 同上。实际初始远端 head create-only 条件提交，一代 / ACK 1 / pending 0，八个限定远端对象。
- 单次 enrollment PID 11412 自然退出 0（0.337373 s）；正向前置 processor PID 35036 自然退出 0（72.6263226 s）；独立 `direct-s3-processor-v2-inspect --inspect` PID 12176 自然退出 0（20.9751547 s）；驱动 PID 5324 自然退出 0（102.1556225 s）；全部 stderr 0 B，无启动或控制问题。
- cold 返回 1 个真实解压 digest row（BLAKE3/SHA-256/MD5/SHA-1），与当前 head、源 FID、SQL ACK、实际物理日志匹配；generation 1 / ACK 1 / Split 1；一次最终 head 重核。只读阶段 29 条 wire 事件：25 条 If-Match GET、3 条 HEAD、1 条限定 LIST，覆盖八个当前对象的主体读；22 个 200、7 个 206，0 变更，前后远端 ETag 与实际对象内容一致。完整运行 wire 448 条，不作为性能基准。
- 本地 16 文件及 10 目录（25224840 B）观察前后收据完全一致，SHA-256 `D5CBE33699E013050C4BB7D068480F8770113D5EB2C25A0313F3594DE2924406` / 6265 B；另核 retained stage 的 FID、长度、SHA、mtime 及目录 FID/mtime，实际源和未选择邻居不变。
- 实际总回执 SHA-256 `5793F3FEF747510AAF004B7F1A3E783E8183E6646EB1187AA1F5D5C8F943A8A6` / 28742 B；结果 JSON `2CC6DD6CC5DDCF5E44A87EFD96E04A914F160288FC3C55F6E7A4245F67666D24` / 15903 B；驱动终态 `B3403E079D56DC75C34036A28B82ABCCA895C40BD868BC40BE60E33E83C1F54E` / 701 B；wire JSON `06EF5CF60DA72717AA547B0A46919419A5DCB8409458938C9862248D7F9D6E6B` / 151096 B。

- 独立验收复核 90 个关联物理 pin（包含历史 36 + 26），均无不符；26 个当前本地文件或目录的 FID、长度与哈希（适用处）实际独立核验一致。旧负例及当前 oracle 均未启动。

## 结论边界

- 本次证明仅 Zstd 压缩后主要分块的显式首次普通入口、压缩不足/raw fallback 拒绝、实际主要分块和独立 sidecar、官方本地内容读取，以及物理 V2 当前独立数据只读验证。没有证明独立 Python 重算 XXH64（产品校验不代表独立 oracle 重算）。
- `read_only=true`、`no_replay=true`、`data_bearing_current_verified=true`；有界顺序条件观察，不是跨对象原子快照。未验证其他压缩模式、组合加密/压缩、文件名加密、Pack 压缩、写入恢复/自动后续代、自动后台、GUI、安装包、真实外部提供商或完整 OpenList 挂载。所有 Moto server 已正常关闭，保留物理证据；不声称历史远端测试空间仍运行。
