# Direct Zstd Split 单阶段与远端重放验收（2027-01-02）

## 范围与结论

本记录仅适用于 Windows x64 上明确授权、独立合成的 Direct S3 Zstd Split V2 资格路径。新阶段保留唯一受控压缩主对象，允许有限 sidecar，并在远端成员重放时不再生成整套本地 part 文件。验证了严格拒绝和本地身份、内容、事务证据，也完成了实际自建回环 S3 与官方 rclone 内容回读。未验证普通 Direct 自动路由、真实供应商、任意预处理组合、断点重启资格或全对象原子快照；不得据此关闭整个 OUT-22。

## 第一阶段：单接收物与无重复输入暂存

主线提交 `0eb7b85099683aa85d8e659f18fe620a67cc7c97`。实测源码为 `6c681aaac678b00db2dbc4b97725ec576aa3d529` 加 R2 候选（SHA256 `7836366E6EBB8DA4006C50AA82690131B414C07D1A13264150AF309F4F0130D3`），Windows 使用锁定依赖、offline、`-j128` 构建，实际退出 0（8 分 12 秒）。每个精确测试单独执行，以下全部为 1 passed、自然退出 0。

| 测试 | 耗时 | 验收结果 |
|---|---:|---|
| SDK `large_qualified_writer_exact_receipt_and_strict_refusal` | 0.04s | 严格拒绝和写入回执 |
| SDK `large_legacy_fallback_sequential_owned_payload_census` | 0.42s | 8 MiB，4 次采样，最多 1 个数据暂存对象 |
| SDK `large_legacy_fallback_512_mib_sequential_owned_payload_census` | 23.35s | 显式 ignored 512 MiB，130 次采样，最多 1 个数据暂存对象，最终 BLAKE3 验证 |
| Direct `zstd_v2_refused_threshold_and_changed_shared_source_do_not_leave_payload` | 0.44s | 阈值不足和源内容变化拒绝，无残留 payload |
| Direct `zstd_v2_recipe_geometry_requires_actual_mode_primary_and_bounded_sidecar` | 0.00s | 实际模式与主对象、sidecar 边界 |
| Direct `zstd_v2_single_512_mib_owned_primary_identity_and_shared_source` | 23.51s | 显式 ignored 512 MiB，源 full ID 保持，接收与最终 full ID 相同 |

最后一项逻辑长度 536,870,912 B、存储长度 268,462,609 B，1,362 次采样期间最多 1 个阶段文件，峰值阶段逻辑长度 268,462,609 B，临时目录结束为空。长度为测试中观察到的逻辑文件大小，不是磁盘物理分配量或产品 RSS。

- 构建日志 SHA256：`857022330376A1C5BC73C8F80BAB0653DB397B8138AD0190AEC7E5EB8A478FE8`
- SDK 测试 PE（20,372,992 B）SHA256：`CB057A746C33612E186590B364B970A53B62F0A40CA80BAE2D093F31786EF3DD`
- Host 测试 PE（158,263,808 B）SHA256：`C2CC5DADCC7FF4E28659E2077D9F2497DC176095816D686F53E59F027E5680C9`

## 第二阶段：远端 Split 成员重放不生成本地 part 文件

主线提交 `482c4270dac6e61aa8f19ed72b4f919e9b0fbc0f`。实测源码为 `c068afdf91d852d271f70081650d40b6989d8678` 加 Direct crate 重基候选（SHA256 `7C2B52E362CACE6F8426A814D0231DBFC7DD253D9403357A3AB18D15E7F1455C`）。独立构建 `cloudsync-direct --lib`（4 分 31 秒）和产品 CLI（4 分 23 秒）均为真实自然退出 0。

实际 Direct 精确测试 3/3，每项 1 passed、自然退出 0：

- `zstd_v2_refused_threshold_and_changed_shared_source_do_not_leave_payload`：0.23s。
- `zstd_v2_recipe_geometry_requires_actual_mode_primary_and_bounded_sidecar`：0.00s。
- `zstd_v2_single_512_mib_owned_primary_identity_and_shared_source`：22.32s，显式 ignored 运行。逻辑 536,870,912 B、存储 268,462,609 B，1,283 次采样，最多 1 个阶段文件，峰值 268,462,609 B；源 full ID 保持、接收与最终 full ID 相同；实际重放 67 个成员，重放本地 part 文件数为 0。临时目录结束为空。

Direct 测试 PE（55,532,544 B）SHA256：`BAA961C1ADFD6C839A0DFC69942C64FEE8F331620BE96CFCC239CCC341137554`。CLI PE（138,898,432 B）SHA256：`97F06472B142FFD8685121A76D4915F7AA13689605EB5F5062D7EB2898199084`；构建日志 SHA256 分别为 `D8BFAFAC7515C1F775C63544CE4FFC5D9B96658E02B05E67BC5CACB380F41B34`、`E5D1F2B5CCB1FBBD1C96776670176E0A1906E1433B21F5CD85A1E5A67C3DC596`。

### 实际自建 Moto 回环及独立 rclone 内容读回

严格固定 helper 哈希、隔离依赖、固定上述 CLI 与官方 rclone 1.76.1，只使用自建临时目录、独立回环 S3 和合成数据；driver 实际自然退出 0。

- 两个负例（压缩主对象低于 Split 阈值、原始/不可表示模式）分别明确拒绝；服务端事件 0、新处理器状态 false、阶段目录为空。
- 正例为 12 MiB（12,582,912 B）；逻辑 BLAKE3 `6deb762bf47ab406898db97f9bd64ba2af40bfe1b5f4442c145a5603bb26e826`，主对象长度 6,292,733 B，主对象 2 个 part、12 个 seek frames，独立 wire BLAKE3 `4e9e5bc34644251ecbae6ed53fd54e1ad56f89fd7d4c1c58c2d2a63d19609353`。
- 11 次实际 PUT 请求时进行本地 part-spool census，forbidden/errors 均为空，不是只比较结束时目录。初始 HEAD 发布使用 If-None-Match，实际 8 个远端对象、1 个 ACK 行、目录代数 1，物理 journal ACK 已验证；保留阶段的 native ID/长度/摘要/时间未漂移。
- 官方 rclone 独立、仅物化内容 oracle（不是 Direct mount 证明）自然退出 0，实际明文长度 12,582,912 B、SHA256 `3383ef4281072c01db17cd1871a4111ffd49cca110bfc978c88b920d547c3e33`、stderr 空；rclone PE SHA256 `A85E45EA173C71FBA29698C784A2AF6173A3BAAFC522E67B409C3DE6C4AD80C7`。未声明 stdlib 独立重算所有 seek checksum。
- 冷态只读验收验证数据承载对象且最终 HEAD 复核 1 次，无远端 mutation、无重放；观测范围为 bounded sequential conditional observations，明确不是跨对象原子快照。

完整实际 receipt 长 6,389 B，SHA256 `FEC687DF0D9514283FED175299C2E8A3BFEC949762AE61039BEBAB6BAFD13F4B`；最终 driver SHA256 `9025D2180DDB8447C57C7F0854DE14320E1F8D43CBED943680D4534154428FCC`。提交前核实所有 9 个变更文件及 4 个不变的辅助文件字节与实际验证内容一致，正常推送，未改共享工作区或覆盖同级提交。

### 保留真实失败

本阶段不能把前两次实际 driver 失败替换成最终成功：

1. 原 driver 自然退出 1，嵌套 scope helper 的严格哈希校验拒绝；尚未启动服务、未创建 fixture。原 stderr 日志 SHA256 `B886BFD4F6069659DA7B33FD44D8CF9FD258DBD686532CDD4EACED1E8AC99A29`。
2. 完整 pin 闭包后再运行自然退出 1：第一个负例通过，第二个实际拒绝，但旧断言期望缺少 `/unrepresentable` 的旧诊断。旧负例范围和日志保留，未进入正例。stderr 日志 SHA256 `23C8694693300927DC2BC60AA677F86483E100B72A0C98BA6714DE6FD62F783C`。
3. 对照实际源与行为后仅更新 5 个严格 helper pin 及 fresh 负例精确诊断，保留历史诊断/哈希；完整闭包/诊断 R2 SHA256 `57A9E21AD21CC6DA671761CBC3B8288D61AB418941E5EDA95051A3A13ED0E680`。重新使用独立新 fixture、同一冻结 CLI，是真实新的完整验收，不复用中间 receipt、跳过负例或放宽门禁。

另有移动 engine crate 前旧源码 `27f916a0` 的构建自然退出 101（4 个 E0624 私有 scope/owner 方法），保留为历史迁移失败，不计新 Direct crate 的测试结果。以上各阶段实测为当时准确源码及冻结产物，不宣称最终最新合并树整体验收。
