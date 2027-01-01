# Data Pack 与 V4 流式分块：首轮独立能力验收（Windows x64）

> 当前产品决策更新（2027-01-02）：Data Packing 为 **Experimental（实验性特性）**。历史与回收站、压缩和加密的联动以[公共组合契约](REMOTE-RECYCLE-PROCESSOR-ZH.md)为准；选择供应商原生回收站时 Packed 文件禁用历史/回收站，逻辑引用移除后物理空间可能因有效/未知引用延迟 GC。此说明不改下方历史验收结果、不修改配置或迁移数据。

> **实际 19/19 PASS**：一轮构建、两个冻结测试二进制、19个全新精确选择器，无语义失败、无重试。

## 基线与范围

- 待验源码：`9095f17e5d99004fcd30eb94e483d15c1adf2c0d`，tree `7cb2277f409f29d04f5351560684aa21fad5cc7a`；上一实际发布基线 `966f702953c0d5800090f66374ec6a4690ab2654`。
- 独立 x64 warm Debug lib/bin 测试构建实际自然退出 0（Cargo PID 28984，226.08 s），共一轮编译；冻结二进制后按精确选择器逐项运行。未使用普通 Release 构建、安装、真实账户或实际 Explorer 发布来替代本轮证据。
- 前期已验收的 P1–P6、OpenList、WPS 及旧 V3 测试没有重跑。本轮 16 个 lib、3 个 bin 精确选择器，共19项；后续新增 Gen2 与图标证明源码另行验收。

## 实际验收结果

| 范围 | 实际状态 | 实际验收含义 |
|---|---|---|
| V4 明确选定的一文件流式分块与不分块 | PASS（已执行） | 实际联合压缩/加密/分块路径；实际低于变换后阈值路径，不以原始逻辑字节数判断分块。 |
| V4 初始附着、停止与丢失响应 | PASS（已执行） | 事务只提交一次，已持久化的不确定结果保留，不从准备状态推断已提交，也不自动重复写。 |
| V4 持有文件与成员真实性 | PASS（已执行） | 同物理 ID、同长度但不同全量摘要仍不合格；P5 实际成员保持当前；已选一文件的真实私有 owner 与冷读取，以及 resident/no-recall 属性门。 |
| Data Pack 当前记录精确读取 | PASS（实际 case11，12.880 s） | 当前选中记录仅通过指定的已认证 manifest 与单个 range 读取；篡改清单、描述符或撤销 owner 时拒绝。 |
| Data Pack 首代实际提交、未知回执 | PASS（实际 case12，49.028 s） | 实际本地 PackStore manifest→独立目录 CAS→读回→基线；pack 或 catalog 已提交但回执不完整时保留状态，不自动重放。 |
| Data Pack 手动两个全新文件 | PASS（实际 case13，68.659 s） | 两个选定文件实际合成一个 Data Pack，并以真实独立读取进行内容/清单/基线读回。 |
| Data Pack 同目录滚动分包 | PASS（实际 case14，104.661 s） | 四个3 MiB明确选定文件在8 MiB目标下形成两个实际包、每包2个；不同包的独立读取通过；第三个单例保留HOLD，没有新 pack/catalog 代际，也未触碰排除文件。 |
| V4 路径预算与 Explorer 形状 | PASS（实际 case15–16） | 真实转码边界与路径长度预算，纯已认证 primary Data 布局形状资格，不是实际 ID7 原生注册。 |
| CLI 明确执行与范围约束 | PASS（实际 case17–19） | 独立 V4、Data Pack 两文件和同目录滚动的全量解析器；缺少明确参数/执行被拒绝。使用32 MiB具名测试线程，未重复前期解析器。 |

本轮19项全部自然退出0，逐项各唯一测试通过，semanticRed=0，attempted=completed=passed=19，retry=false。

## 产品行为与边界

### Data Pack（独立 marker2）

新增明确执行的新私有本地配置：两个根级文件，或同一目录内2–32个明确选定文件。仅已选定、真实 resident 原文件进入新路径，原文件物理身份及完整摘要受约束。每条记录先按策略压缩（收益不足保留 Raw），再按策略加密，然后合包；加密 footer 和 manifest 独立。单文件由认证目录/清单定位精确 range、解密并解压，不读取整个包取得文件。Data target 8/16/32 MiB（默认16），单记录逻辑上限8 MiB，单批逻辑上限64 MiB，每个实际包至少两个同类记录，单例组保留待处理、不偷偷回退普通上传。缩略图 Preview Pack 是独立域、独立密钥与尺寸（768 KiB目标/1 MiB上限），不是本轮 Data Pack。

本轮明确的新 profile/仓库，不是普通现有 workspace 的自动打包，不迁移 V1，不自动发现或调度，不自动 GC。当前只验证本地 PackStore，不据此宣布 S3/WPS 等外部 provider 生产启用。

### V4 流式分块（独立 marker4）

明确选择同一真实普通 resident 文件的单独 profile。压缩→加密→按变换后 wire size 分块；读取按重组→解密→解压。固定4/8 MiB分块，只有真实已提交且 primary Data 分块不少于2才是分块布局；仅配置、sidecar、commit marker 或不分块路径不构成分块状态。原 V1 / V3、P5 独立流式功能、现有普通自动同步入口没有被重解释。
当前 callback 证明及注册形状测试并不是实际 Explorer ID7 注册、发布或像素验收；Data Pack ID5 也未实际发布。后续 Gen2、新 ID5/ID7 状态与 WPS provenance 只在另行源码候选 `7e5f67499d7a62489004c4617b28e8362b03b26a` 中，未计入本轮通过。

## 最终实际证据

- 已冻结构建终端 SHA256 `65E068EFDA4633AE2A5A5F2E48063D3ADF6ED5161F2252EC5AFAC35A2FB3428E` / 1140 B；冻结回执 `3D37F4077BB1F51BD50982B211D1F92C5D9CB4887E1019FD92D6428BA9CAC60C` / 6892 B；lib `6A3150FE8AA12E843F296EBAA3CBE8C0B78A5A4F7D45344BDDD85609F4A9095B` / 109645824 B；bin `AAA7554ECA7370F9A4C6B9EABD5358A1E9E32AA8760541B1164873A7F81B7EE0` / 32665088 B。
- 最终逐项 aggregate SHA256 `6A5401D0437DC596B07C6535D1D2AF2D7E36DCEE020D011B14A289836F71970F` / 88107 B（wrapper 自然退出0，19/19），原始 list/test 与终端独立保留。
- 普通 Release、当前源码安装包与真实 UI：本轮尚未执行。

### 19 个精确选择器的实际终端

| 序号 | 选择器 | 自然退出 / 秒 | test terminal SHA256 / B |
|---:|---|---:|---|
| 1 | `local_managed_repository::streaming_catalog_v4_attachment::tests::streaming_v4_actual_combined_split_catalog_first` | 0 / 32.666 | `5B2A25C9989A275B7D6C71F25BE926F4D6B9F041B4309DC11991AF7235217664` / 937 |
| 2 | `local_managed_repository::streaming_catalog_v4_attachment::tests::streaming_v4_actual_compressed_below_wire_threshold` | 0 / 16.361 | `29C1F028499BFAF2A6108357727FED2223229AB4F66AD74E3DC4B3D12F119FC3` / 941 |
| 3 | `local_managed_repository::streaming_catalog_v4_attachment::tests::streaming_v4_actual_interrupted_attach_no_replay` | 0 / 24.600 | `6D04078798828BAC7F47265CD69B8A0D2E83CC6D896B8766297CDE0757C54FF2` / 938 |
| 4 | `local_managed_repository::streaming_catalog_v4_attachment::tests::streaming_v4_first_metadata_cas_commits_once` | 0 / 3.059 | `AAF05796389EFF4180A990C3EF1B27C6D5716E803D19C6ED300F92E00B7F6364` / 933 |
| 5 | `local_managed_repository::streaming_catalog_v4_attachment::tests::streaming_v4_first_metadata_cas_stopped_is_sticky` | 0 / 2.950 | `2A103AB1547CA5C393367EFE83A97087DA7B5FE7A1143B8CF951CE4A9D43DC15` / 937 |
| 6 | `local_managed_repository::streaming_catalog_v4_attachment::tests::streaming_v4_first_metadata_cas_lost_response_readonly_reconcile` | 0 / 3.048 | `0D4F74024F7446C34A9A8EFDA32E1A48B4CE0A61D2B013DB14779219D767D6BF` / 953 |
| 7 | `managed_streaming_catalog_v4_model::held_members::tests::streaming_v4_same_id_size_output_requires_full_digest` | 0 / 0.217 | `BA1F30B11E5B9AA7402BDF4F77FBB656CC7639A629A34C5DF6B71143D1463852` / 933 |
| 8 | `managed_streaming_catalog_v4_model::held_members::tests::streaming_v4_held_p5_split_members_remain_current_during_import` | 0 / 10.977 | `143EAC65F70A9389457DABC1586003438800980CEC082B36E4E74A8E47CB55AE` / 944 |
| 9 | `local_managed_repository::streaming_catalog_v4_attachment::session::managed_streaming_v4_explicit_owner_first_put_cold_no_replay` | 0 / 52.850 | `8490C2F87984C54C136BB55859458761316D546EA2204C8E6BDB409A8F9E6871` / 952 |
| 10 | `large_file_streaming_chunk::streaming_v4_resident_source_flags_exclude_offline_and_recall` | 0 / 0.131 | `79EAA2FD83AC609D42036F9FDEB814001445A93FBFE9EDB80269D471248EA735` / 914 |
| 11 | `local_managed_repository::packed_catalog_successor::tests::successor_anchor_dispatch_reads_one_exact_record_and_rejects_stale_owner_or_manifest` | 0 / 12.880 | `DD8FFC4E8F99E8A661CC1F4E87C8B0514ADB40500AC75FE374DC13B8CF02DBFF` / 969 |
| 12 | `local_managed_repository::packed_catalog_successor::fresh::tests::first_packed_catalog_actual_local_commit_and_unknown_pack_ack_never_replays` | 0 / 49.028 | `EE96876C193FA7BB89C97E26B064ABA40188C26B4A9F2773240000D4A3B4CD33` / 967 |
| 13 | `local_managed_repository::packed_catalog_successor::fresh::cli::explicit_manual_packed_profile_two_fresh_files_and_independent_readback` | 0 / 68.659 | `1298D5402D56DC90A78654364EDE6D164132874D57BF2EE4AD661EBF3D8BD0FD` / 961 |
| 14 | `local_managed_repository::packed_catalog_successor::fresh::cli::batch::explicit_folder_batch_rollover_two_packs_and_singleton_stays_uncommitted` | 0 / 104.661 | `A810AB35EF838D7D083A5F988B0CC4729411A42465DF14750173A78F4D11EC63` / 969 |
| 15 | `local_managed_repository::streaming_catalog_v4_attachment::tests::streaming_v4_projected_path_budget_covers_transforms_and_stage_boundaries` | 0 / 0.094 | `A3CB697D3CDCD0A4B5F91185C85C3B381E87E53EAF33C2B1FE692EB7B5120B9D` / 964 |
| 16 | `managed_streaming_catalog_v4_explorer_bridge::tests::v4_explorer_primary_split_shape_is_not_registration_authority` | 0 / 0.099 | `5F86507BE5287F6F3696AEBF579769984E1E9DCD2C00F047BA2AAC5BC2D3F642` / 939 |
| 17 | `managed_streaming_v4_distinct_cli_requires_execute_and_explicit_profile` | 0 / 0.128 | `4FD416EFA5A4FD8B6E1A0B52DC9D4310F5AEA687FE806F2AB5F3ED34E77DECB0` / 896 |
| 18 | `managed_packed_data_cli_requires_explicit_two_input_manual_scope` | 0 / 0.115 | `9892C98CB6D69DBDC348AD8902948BFA24F19C22A84D3E04EF290B7426ECD3A7` / 888 |
| 19 | `managed_packed_folder_batch_cli_requires_explicit_folder_target_and_selected_leaves` | 0 / 0.106 | `70EF8AEB5C215D3CF883350430329D36F9F2DEC2208953373FFD440217F2F9B3` / 908 |
