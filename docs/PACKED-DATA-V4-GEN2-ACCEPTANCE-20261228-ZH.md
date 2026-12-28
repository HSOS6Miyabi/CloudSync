# Data Pack / Streaming V4 第二代及 WPS 路径来源：Windows x64 独立验收

> **实际18/18 PASS**，全部自然退出0，16个库测试、2个命令行解析测试，semanticRed=0，attempted=completed=passed=18，retry=false。未重复首轮19项。

## 精确源码与构建

- 验收源码 `a42bc77305196a1005eb4359bc85279e6e4b44a0`，tree `7b45f0d68ccdfe50e2f24cd1ad9d5655cf46224e`，此前基线 `7168ab63a63611dd992e0aacecde80095eaa8717` 已包含首轮19项实际验收。此次候选与先前已接受的外部 P1–P6、P5、Raw3 测试分离。
- 原始候选 `2b920306b4a826aae5dc1385f90555998cc992cf` 的真实编译自然101：仅 Gen2 合成测试调用 `attach_first` 的 test-only fixture_fault 参数误传 bool（E0308）。原终端 SHA256 `927DA4D077EF0A9EA9ABF69B3D0CA7F8419D07C3D224ED2B621FA9546047BD90` / 1143 B，未开始测试。纠正仅一行 `false`→`0`（u8），无生产源码行为修改。
- 纠正后一次 warm Debug lib/bin 实际编译 Cargo PID6108，自然退出0，298.825 s；构建终端 SHA256 `0ED0F9D985752C7F9E3652A3466A2E39A5140E941FC04600A88963A6499F63A9` / 1143 B。
- 冻结回执 `D4CB157B38B5DDD4A5938ABED41A4018A632EEF292D59FE0780C12B7ECA290AC` / 7322 B；lib `E5E0CC4D259FB5403489BE7D5CD2C5C6A610ED560F4C2134C9B40551EAEA2AAA` / 113416704 B；bin `762EBF1C0A08E5A6C24FC87AB917A5390FEBDD1E27CBCC1384C86B0893C04761` / 32723968 B。
- 最终逐项 aggregate SHA256 `A90B96FBAFD1455348F46E15828617B358636C6FBBDA98A157C307338A08F658` / 84968 B，自然退出0。独立复核全部36个 list/test 终端、唯一选择器及原始输出；所有 test stderr 0。首轮19项 aggregate `6A5401D0437DC596B07C6535D1D2AF2D7E36DCEE020D011B14A289836F71970F` / 88107 B 已接受，不重跑。

## 本轮实际通过的产品范围

| 范围 | 实际结果 | 边界 |
|---|---|---|
| Data Pack 当前原文件/实际合包证明（case1） | PASS 115.423 s | 已提交 marker2 目录、基线、同一 resident 原文件物理 ID/完整摘要、实际同类同目录数据包至少2条当前锚点；错误主密钥、未选择文件、同物理 ID 但已修改、源缺失均不能发出当前布局证明。历史冷读取仍可读。 |
| Data Pack Gen2 核心（case2） | PASS 47.869 s | 实际本地 Gen1→Gen2，保留旧锚点和精确历史 manifest seal；真实新增文件独立读回，pack CAS 未知结果不重放；当前 pack/catalog head 回滚、历史或新 manifest seal 篡改拒绝。 |
| Data Pack Gen2 明确同目录新增（case3） | PASS 364.210 s | 原私有 marker2 folder-batch 不改旧 profile，明确提供前代 catalog/baseline seals 及新选定文件；独立封存新 selection，实际 Gen2 提交，旧代/新代当前证明及不同代冷读确切通过。错误前代、旧名冲突、重复提交、未选项均拒绝。 |
| V4 Gen2 明确更新、冷读、停止/丢失响应（case4–7） | PASS | 独立 marker4 已选同一物理源，明确 expected generation，实际旧/新成员与完整元数据认证；实际 Gen2 只提交一次，停止/丢失回执保留；当前布局可由真实分块变为不分块，不能把上一代分块当当前事实。 |
| Explorer ID7 资格/新鲜根注册及既有根状态审查（case8–13） | PASS（纯源码模型合成） | 验证 fresh generation 限制、唯一 prepare、不同 root、一次 CAS、未知 arm 保留；既有根 Gen2 必须走独立审查，不冒充 fresh 注册，删除审核要求确切前代和同物理显示项。没有真实原生注册、SetAsync 属性发布、连接或 Win11 像素。 |
| WPS path-policy provenance（case14–16） | PASS（本地合成） | 本地 SQLite 首次 attach 的双记录原子回执/回滚不重放；准确 logical/wire 范围、版本与 codec 绑定；重命名需同配方与存储身份。没有实际 WPS 账户或远端 provider 提交，不是普通 WPS 自动规则启用。 |
| 明确 CLI 参数（case17–18） | PASS | V4 Gen2 及 packed Gen2 独立全量解析器，需 expected generation/前代 receipt 和明确 execute；32MiB具名测试线程。 |

## 未被本轮改变的使用入口

- Data Pack 是显式的新私有 marker2 本地 profile：首轮实际手动两个文件/同目录批量能力已验收，本轮新增明确 Gen2 选定追加；不是现有普通 V1 workspace 的自动小文件打包。原先两文件/目录批量不被重解释。Data Pack 先按单文件的变换策略压缩（收益不足可Raw）、加密，再合包；精确范围读回。单例不会回退普通原文件上传。
- V4 marker4 是独立明确选定流式分块路线。压缩→加密→按变换后 wire size 分块；不是原 V1/V3 普通同步的自动分块或现有注册迁移。只有真实 current primary Data split≥2才有布局证明。
- 本轮 callback/合成资格证明不等于 Explorer ID5/ID7 已发布，也不等于有真实原生 GUI 状态。独立 C++ 回执连接器本轮未编译或运行。
- 自动 Data Pack 调度、已有文件修改替换、普通后台服务、外部 S3/WPS Data Pack、后续自动 V4、KDF 优化仍是另行独立源码候选，未计本轮通过。原已交付的安装包仍对应此前 `966f702953c0d5800090f66374ec6a4690ab2654`；本轮没有重新构建/安装此新源码的普通 Release 包。
- case3 的364.210 s包括多次独立认证/负例/冷读和当前完整证明，不是单次普通后台同步用时。源码分析显示 marker2 eagerly 派生多个未用密钥，后续 Data-only 按需派生和保持完整校验的优化有独立候选，当前没有真实性能对比结果。

## 18个精确选择器终端

| 序号 | 选择器 | 自然退出 / 秒 | test terminal SHA256 / B |
|---:|---|---:|---|
| 1 | `local_managed_repository::packed_catalog_successor::fresh::cli::actual_manual_packed_layout_requires_current_resident_source_and_sibling_aggregate` | 0 / 115.423 | `0E7515D3D95F65B361A028BF93FD9DAF5A0DE6598EAEAAC2D9CD9A61D7DA58AC` / 977 |
| 2 | `local_managed_repository::packed_catalog_successor::fresh::next::tests::subsequent_packed_catalog_keeps_old_anchors_and_reads_new_or_holds_unknown` | 0 / 47.869 | `35CEFDAD12D3E6049B9EFC0FA15E53BBF4868A2DC4E216D0E53FE08E8CC5E37C` / 976 |
| 3 | `local_managed_repository::packed_catalog_successor::fresh::cli::batch::next_cli::explicit_folder_next_profile_appends_and_cold_reads_both_generations` | 0 / 364.210 | `63903A7593A3F5C7D5C0EB927B0E913BD27A04FBC2A5F32B12B125B4A3F6D0A0` / 979 |
| 4 | `local_managed_repository::streaming_catalog_v4_attachment::session::managed_streaming_v4_selected_second_generation_cold_exact` | 0 / 50.831 | `1324E06795207B059A69E92ADD1A1EB26ED1CA107CD1CD67FDCE1FB47A95D4A7` / 956 |
| 5 | `local_managed_repository::streaming_catalog_v4_attachment::session::managed_streaming_v4_selected_second_stopped_no_replay` | 0 / 39.836 | `22C98E472ECCC5127DC224EAF8BB8038DAF7A7B529B4601365FB0760302FDE71` / 952 |
| 6 | `local_managed_repository::streaming_catalog_v4_attachment::session::managed_streaming_v4_selected_second_lost_reply_no_replay` | 0 / 39.764 | `AD0128ACBEDAE9BCA8FB7133C9B929E0CF24ECE29DA08F9BD9348D166A9AE3B4` / 955 |
| 7 | `local_managed_repository::streaming_catalog_v4_attachment::session::managed_streaming_v4_second_split_to_nonsplit_current_proof` | 0 / 51.042 | `428ECD9F8BAC94A8495070CDBDDB35159CD28BF5E30B7D0D9BB97D0C23A33C3F` / 956 |
| 8 | `managed_streaming_catalog_v4_explorer_bridge::tests::v4_explorer_fresh_generation_rejects_successor_and_missing_history` | 0 / 0.083 | `0D50ABE37025FC876AB21E0E13512AD352E45B9BD8F916D47094A78C282B7A10` / 948 |
| 9 | `managed_streaming_catalog_v4_explorer_bridge::registration_intent::tests::v4_id7_intent_unique_preparation_is_not_registration` | 0 / 0.098 | `707373C799F93591D775B7B2D9F11A531F6FB9C1442817C9163349CA55BBC7E5` / 955 |
| 10 | `managed_streaming_catalog_v4_explorer_bridge::registration_intent::tests::v4_id7_intent_requires_distinct_root_and_one_shot_cas` | 0 / 0.095 | `9FD015EBB1298730115269D8FDF45392731A7BBC1B8EA4A0F07667DAE577EC9B` / 957 |
| 11 | `managed_streaming_catalog_v4_explorer_bridge::registration_intent::tests::v4_id7_unknown_cas_retains_arm_without_dispatch_or_replay` | 0 / 0.100 | `C57948E315751E017C1B7FE78D3E354B8EBCD24E4A6E0B03EC9949682716B26D` / 961 |
| 12 | `managed_streaming_catalog_v4_explorer_bridge::registration_intent::successor_intent::tests::v4_gen2_existing_root_review_never_authorizes_fresh_registration` | 0 / 0.089 | `3EB009E5EE7E384D2F8E5844503EC8C9A8C04A868E2CB24F527472951A5DD3AC` / 987 |
| 13 | `managed_streaming_catalog_v4_explorer_bridge::registration_intent::successor_intent::tests::v4_gen2_remove_review_requires_exact_predecessor_and_same_displayed_item` | 0 / 0.090 | `E67ED25EE1A5F089C58385223397509BEDE815696080EC46F6261FD809B3093B` / 995 |
| 14 | `wps::path_policy_provenance::tests::path_codec_receipt_atomic_first_attach_rollback_and_no_replay` | 0 / 2.181 | `00DB460F59D57DED3CCFCD745FAB2632D64C088AA0DDDF2348E0CCD7E76C3B47` / 928 |
| 15 | `wps::path_policy_provenance::tests::path_codec_provenance_checks_wire_logical_scope_and_exact_revision` | 0 / 2.172 | `7EA456EDFA5E7F4B23A1EBFA6209F5E4757EA51F2B23836B3B814B8BB314B479` / 933 |
| 16 | `wps::path_policy_provenance::tests::path_codec_namespace_rename_requires_same_recipe_and_stored_identity` | 0 / 2.149 | `11966CA53648E7617036B6326E01452C3EC5309E125FE8D3C4319F99A2ECEA72` / 935 |
| 17 | `managed_streaming_v4_second_cli_explicit_generation_and_execute` | 0 / 0.190 | `F8A6CE27CDF1EEE237F6EFA5E567EB0694E01A6A2AF741A1BF734F4CBB465B74` / 894 |
| 18 | `managed_packed_next_cli_requires_explicit_prior_receipt_and_selection` | 0 / 0.170 | `2EB14FF6D8EE78050E7DC673E0F17A0E246663CE7ECD8A2A571A25222211365F` / 900 |
