# Explorer 默认包含状态投影：x64 定向实测记录

## 变更边界

基线为 `2f8c4ba467507e167da7917bdbda50189cb4cba4`。产品改动 `782201f5e08ddb3704be61d221be386489c6c877`；测试夹具修正 `b95d792888066ca4047b50f5cc54d6ddd1cbadbc`（tree `482dd7992b1b4b47441dff4c525a0f3ed8e7523b`）。

- 仅从 V2/V3 已资格确认的显示资源投影删去默认 Included `(1,202)`；语义向量、注册定义、ID1 与排除 `(1,231)` 均保留。ID2–7、既有 V1 契约、处理器配置与真实处理证明要求不变。
- 空显示向量须是当前注册/文件的真实属性读回：完整外层序列化 blob、内外 FQID 相符、三个内层向量均为 `VT_EMPTY`。缺失、未知、格式错误、旧代或未资格确认不能变成 ACK。
- V2 旧 Included ACK 保持原始 canonical 字节兼容；迁移前必须核实旧完整向量，当前资格确认及单次 CAS/读回仍必要；不把旧 ACK 缺失当作迁移证明，不追加自动全根重注册。V3 旧完整/新投影收据按严格存储 digest 和实际状态核对；未改变既有 P2 初始 policy-only 接口权限。
- Windows Desktop 应用、图标资源与原生正常同步状态不变。本次不改变其他已验收外部报告的历史截图、原始回执或范围。

## 真实 x64 编译与原生库证据

环境为隔离 Windows Server x64 开发机，无真实账号、用户根或外部服务。一次生产候选编译自然退出 101，唯一实际编译错误为测试夹具对 V2 Provider 调用不存在的 `policy` 方法；原始 RED 保留。修正仅测试调用项目现有真实 CF `cs_cache_policy` 排除接口，验证实际排除 pin 及同步标志，未改产品/原生代码。

第一次构建实际重编原生 shell object 和静态库，原始 RED 不等于二进制通过。修正后一次独立 warm lib-test 正常编译退出 0（297.699 s），同一原生静态库、archive、shell object、build-script output 和 invocation 的实际 SHA-256/长度/时间戳逐项完全复用；Cargo 实际静态链接行、无 disposable witness cfg、四个原生输入 rerun 标记及源文件一致性均确认。并非声称再次重编原生库。

| 证据 | SHA-256 / 字节 |
|---|---|
| 首次自然 RED terminal | `6181697CF8AB3DC32675DD6985E9B935B073030BCF274F3A96338426DCBF9709` / 1151 |
| 首次重编后的 shell object | `23EBE73D16CDA42F545D935045A28C9E9906E1F9D58DA4C17F4AE077EE5CF69E` / 7378137 |
| actual static lib / archive 同字节 | `05F1B39B0FC1FB7F389ABA787BC217101554DAD7D13A1F3BB4F909C2835729AA` / 14893108 |
| 首次 native producer 证明 | `39144C9D0C80A47F36C7B36BA4A7A07405594042E16C4F7EC7214A37E0556267` / 6496 |
| 修正编译 terminal | `57DCAF449C11DC3477A7B28C6ACD4ECB2B704F493FE392ECF293F680E39A4379` / 1143 |
| 修正 native reuse 证明 | `D68109BCF0E37753B2E61AF8B88277347CC7B4A27F37B70DF34BE5C54815EC67` / 6305 |
| 实际冻结 lib-test AMD64 PE | `1F95979C4AB242D518BD3976B1275AC67003EDA99540893AF9292EFCB6CAA1A2` / 129489408 |
| 冻结集合 | `48E616AEE585F54BE38BBCD10CAD911C28777A442CF308CF05CB53C04EE4B2DE` / 3990 |

## 仅新范围定向实际结果：7/7

纯测试各自独立进程，每个精确 selector 只执行一项，自然退出 0、stderr 空、实际 5/5 通过。纯测试集合 `56450EC29211DC680F5054DAC4751FD1A9EBB62758BA492D2DAA1A43123E0FB8` / 2191。

1. `strict_ack_readback_unavailable_is_error_and_malformed_is_not_a_recovery`
2. `strict_projected_empty_is_not_malformed_or_unknown`
3. `legacy_visible_ack_requires_actual_full_readback_before_any_revision_write`
4. `legacy_presentation_bytes_and_one_current_revision_cas`
5. `display_projection_removes_only_default_inclusion_and_accepts_exact_empty`

Windows 两个真实 CF/Explorer 测试用不同新保护目录和新注册根；真实产品发布路径及严格原生属性读回，注册定义仍为 V2 1–6、V3 1–7，当前文件物理身份/FQID/资源验证；每个精确 ignored selector 自然退出 0，均一项通过、1079 filtered、stderr 空。再次发布通过既有幂等资格检查，不另起无资格重写。

| selector / 真实显示资源 | 普通文件 | 处理器配置文件 | 排除文件 |
|---|---|---|---|
| `owned_v2_projected_display_actual` | `[]` | `[(4,242),(6,244)]` | `[(1,231)]` |
| `owned_v3_projected_display_actual` | `[]` | `[(3,241)]` | `[(1,231)]` |

V2 4.756 s，V3 5.239 s；两根均实际正常退役，四种注册缺席、原文件物理标识和内容保留，前后完整注册名称集合（仅名称哈希，不读既有值）一致，不操作已有根。

| 真实回执 | SHA-256 / 字节 |
|---|---|
| V2 result | `E970784EC0A6B95B6112019333FC79375BFA7AFF68B9E1A4333FAB16F1D96643` / 1407 |
| V2 terminal | `749309B79673C1E1681500D44CAA9B0D1C84993A65AD12D65693CCF3545AEC42` / 949 |
| V2 raw stdout | `3B2F6D9480FD975B931991BE5ED27D3E34E6BFE1C0918CFED42C6D4E8D407EDD` / 455 |
| V3 result | `9B3D7B54CE04B4BBF540D904A4ECE3EEE9DDDBE08EFA4748915F73D05FABD94B` / 1407 |
| V3 terminal | `3EF595C2BF49F1E8F8A9DDFD8AF13AE6B5E8BA32E14B9E31C5833E3A6C33B821` / 949 |
| V3 raw stdout | `556AB72E794F43D28EA3F48F5DBFD573870D7DA61607F841A439D38AADEBCD0C` / 458 |

独立复核确认实际冻结、每个终态以及结果关联的物理哈希和范围。此前一次 disposable V3 实际空属性结构观测（自然 0）仅提供真实 OS 格式证据，未将其当作产品 ACK 或本次发布：`0E379CEE31FC5A260F055BF4830065F38C00D7C4C72EB2420A91DF9FAC6FC259` / 1671。

**未验收范围：** 新版 Explorer 像素截图、真实旧持久 ACK 迁移、实际 Pack/Split 再发布、生产账号、ARM64、正常 Release 安装包均不在本次范围。处理器行是配置策略标识，不是处理完成证明。外部旧 P1/P2 已有实际截图继续作为历史验收；不使用上述 PKEY 结果替代新版真实截图。