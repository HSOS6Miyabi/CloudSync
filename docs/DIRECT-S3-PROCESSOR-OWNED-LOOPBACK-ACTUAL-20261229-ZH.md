# Direct S3 显式处理器首代路径：Windows x64 实际验收

- 产品及实际测试冻结在 `4f7e8317fb8cd92967048523d3140665d1adc0e4`（树 `8dea2ad55103b96e0cd7022a7cc6c98ff5ca3f26`），直接基线 `9262072fd8b5a5beecdd8b2459db3df1b0ab1f8a`。显式 `direct --once --processor-scope` 限定已审阅的独立本地草稿、选择/策略/源 FileID/内容、专用控制目录与 SQLite。旧普通 Direct 不迁移或隐式启用；未选路径、单个 Pack 候选及明确关闭 Pack 的文件不发布、不回退原始文件。
- 第一代 Pack/Split 内层严格检查不存在先前 head，首代条件提交限定 If-None-Match:*。新的 owner/probe 使用专用明确条件请求命名空间，旧 Pack/Split 请求规则不扩大。预发布资格实际验证、关闭、重新打开同一自有资格状态；没有数据提交后的重启能力。
- 标准 Moto 5.2.2、Python 3.14.11、boto3/botocore 1.45.6、Werkzeug 3.1.9，仅自有本地回环和合成数据，无真实服务/账号，未安装或验收应用 GUI。

## 原始尝试（保留，不重复）

原始 `0328d48b0b18969018675284aad16052e1d63f61` 正常 CLI 实际编译通过（PID 11108 自然 0，247.176986 秒；冻结 `440FE003AEDDF34597B572DFD5E13A47DCB7A2138D5C856D7CEEE5A7EDF878CD` / 15484 字节）。Moto 驱动 PID 34976 自然 1，5.466355 秒，终态 `E5C93AFB45673FC753C62A4387E965E4878581461317F5755CE94D1EDC8D9D49` / 693。
- 本地草稿建立 PID 31192 自然 0（终态 `83CF98E53799E0E26FCC7888056DD95BCE6BBD6A9A24A207202D209490864AEF` / 479）；非法分块阈值负例 PID 36700 自然 1，确切预期错误 `invalid split threshold/part size`（终态 `9C4BE05CE65C011B68E6358CD0E02AA9731B5D8865CE1A5C924988AD297DA7D3` / 476），未接触 S3 或改变草稿/资格状态。两项独立实际通过。
- 原正向 PID 12768 自然 1，`S3 conditional PUT dispatch count invalid`（终态 `0FC510A0082392EE4A9D68B3A620A821EF297731875F9C48DD0B4A1315764655` / 475）。实际线记录 `C59CA5B67632117CF46DCC1D5B9FF1E0AFF22E51D49B4F96876F926510E85718` / 460 仅搭建 bucket 的 PUT 和处理器前置 GET；未观察到处理器 PUT。新 owner/probe 未被旧条件请求路径门准入。旧准备/已武装状态及 19 项证据保留，不重放或清理。
- 修复后使用全新的测试目录、bucket、scope 和草稿作必要前置搭建；继承已通过的非法策略负例，不重复运行。原 19 项完整物理证据在新测试前后均经核对一致。

## 修复后独立实际通过（一次正向续验）

| 实际范围 | 结果及核心 SHA-256 / 字节 |
|---|---|
| 普通 cloudsync CLI 锁定离线 x64 编译一次 | PID 23124 自然 0，123.6213967 秒；冻结 `39A71A5672DAE73CDE5D898115520667D75C5FD7B026223B2D8D59005B07ACBE` / 17317；终态 `33A680FC8DCC9419988571D946262E4C5590A050B7B7437AE6D3FBF6EF156DBF` / 1110；唯一非 fresh 普通 AMD64 EXE `7710521452F8F8E39BB090A549993E3194787ED762ADAE32DBD15E8DF2D1E7B2` / 95401472。 |
| 单次标准 Moto 驱动 | PID 3212 自然 0，32.5358719 秒，stdout/stderr 0 字节；汇总 `E2D59434E302F9E49518A7F6238EF3B788E644F47E7EBE13CF4D300B31D6069E` / 10718；终态 `93AFBC2FFE4B481F28E2CCFB040A8D59D7B02A523DDC27FDF4AFAB61B299C752` / 710。 |
| 新草稿（必要搭建，不重复原验收） | PID 36984 自然 0，0.458747 秒；终态 `D816520018045EA120E95998568F5A8A5C68D40680B766DCF2EB5D5DD9614004` / 478。 |
| 实际正向单次处理 | PID 36868 自然 0，26.3187521 秒，stderr 0；终态 `D7586C7BC5AA4AA22DDC84BDA54476A0866139D2E28363FA38D9F0E8F8EEC581` / 478；确切 typed stdout `CF41408DE586BE546F220615CEA5E8275875ADA2AD8697A6BF8A46054DDD3B58` / 274。 |
| 已提交范围显式重开拒绝 | PID 11948 自然 1，0.3655907 秒，预期 `enrollment contains unknown/recovery files; retained`，无任何 S3 请求；终态 `E3785F9AA15191F2E3E799B8BECE2B7F1DDB8C2466FD50E8FFC0258894593980` / 475。 |
| 独立物理与线记录汇总 | `1E9E2815299500EB193AF04E5696AA30BB6991C55943DF5EE855EC2F008C7A75` / 8335；线记录 `B3944A6283D3A9813ADFCE53ABFCEB2B5CD5BE0E7242F7B18029A1BD4E73FA8A` / 66453。 |

- 两个同目录小文件进入一个不可变 Data Pack；实际产品发出两个确切 If-Match Range 206 请求，独立从同一实际远端对象按观测区间还原两条原始记录。一个 4 MiB+17 B 文件实际拆为两段主数据，产品冷读文件与独立远端块拼接 SHA-256 均为 `7FA1366968EDF9A8490FFFAC3EAB7E0B1619480A152D8E75C7471F753A8C1231`。六个合成源文件的物理 FileID 和内容前后一致（含未选邻居和两个保留路径）；无普通 Raw 原文件回退。
- 确切独立检查 10 个远端对象、196 条线事件（含搭建、处理器与独立读回）。Pack/Split 两个首代 head 均 If-None-Match:*，HTTP 200，远端各 generation 1；专用 SQLite host generation 2、ACK 3、pending 0，保留完整计划与回执及物理 FID。重开拒绝后远端对象与冷 SQLite 读回一致。原失败与前置负例证据保持不变，无自动重放。
- 以上仅显式新范围 raw-content Pack/Split 首次、单次真实 CLI。未证明普通工作区自动调度、数据世代后重启、其他压缩/加密组合、真实外部 S3 提供商或既有索引自动迁移。历史 W29/P6 矩阵未重复；没有新的安装包。
