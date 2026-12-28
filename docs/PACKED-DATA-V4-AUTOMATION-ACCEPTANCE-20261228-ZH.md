# Pack / V4 明确授权自动处理第三批验收（x64，2026-12-28）

## 本次来源与验收边界

- 原联合源码：`8d2b94c6c8bf5e81a2e6e1251f07898eaf1b058e`，tree `12774833fa28f059803386d3d7fe225dcdd6b555`。原 16 个独立选择器全部自然终止，15 PASS、1 RED，无未知结论、未执行旧验收 37 项；聚合证据 SHA-256 `BCE17CEF54520B4D17D72F7025E914E8E72A878CF680297B318FCE211BA2587E`（76,871 B）。
- 原 x64 lib/bin 冻结收据 SHA-256 `6B9ADE6C8EC1865A4557B288FCEF1712AE7477BAC480C801EE42878F12105436`（7,559 B）。第 2 项原自然退出 101，stderr 为 `Error: packed metadata extent`；根因是合成 5 MiB 普通源文件误用有 4 MiB + 65,536 B 上限的元数据写入器，发生在实际调度之前。仅改变该测试的独立源文件创建函数，不改变元数据限制、5 MiB 测量条件、断言或生产路径；修正源码 `fe90f1e58fe05a2309918d6b8badb25776ccf61b`，tree `aba6a2afd0368bca07953f7c58c8e5b5cce8ef08`。
- 修正仅构建 CloudSync lib test：自然退出 0，136.0876s，终端 SHA-256 `30E20986BB41C24DA6BB2AC94DD1BC29C6AE4E193FB657E600E38A9053854463`（1,112 B）；冻结 SHA-256 `074D03EBC69E11A9E4074281A020D8F75CA045BB8D05CDDE40A25D9C1A46053C`（5,938 B）；lib test SHA-256 `D6A8A50A770ACCD3B303AECD8604BF215E0480E7EF2C29D63BBD7D996F4885A1`（116,019,712 B）。
- **修正第 2 项实际 PASS**：仅执行原失败选择器一次，控制器与测试自然退出 0，耗时 126.464s，stderr 0 B，1 passed / 1016 filtered，聚合 SHA-256 `59BCAF6C0B1CAC7125DB224F1AC4881D6BCF74155C5E7D2A100DF9539FE080A9`（8,402 B）；测试终端 SHA-256 `AA3FC5E5A9F5993D0186631BDE4DFB640D33E4C7AA233D7F7DD3FD93A074D27B`（1,003 B）；stdout SHA-256 `FED82473D5B0891397A57BEA9F87421D3481D3E0EAB4E4AE6E0390FEC8B4B724`（299 B）。原 15 个 PASS 不重复执行，最终本批 16/16 PASS，原 RED 记录保留。

## 原 16 项实际结果（全量聚合原样保留）

每项终端 SHA-256 对应自然退出的实际单项记录；原第 2 项 RED 不隐去。修正结果单列。

| # | 实际选择器末段 | 原结果 | 耗时秒 | 终端 SHA-256 / B |
|---:|---|---|---:|---|
| 1 | `explicit_marker2_scheduler_groups_only_approved_new_leaves_and_holds_modified_old` | PASS/0 | 132.505 | `98FA003FA29CD36EEF2A941C94F6BB272A0EFEA754486020C50ECA110A474972` / 993 |
| 2 | `explicit_scheduler_complete_pairs_commit_only_and_singletons_never_create_stage_or_badge` | RED/101 | 0.164 | `30CB440FA4810DDE6096646D622A671781133B3C990324541469013C43EC1D35` / 1001 |
| 3 | `replacement_pair_keeps_unchanged_sibling_revision_and_old_history_or_holds_unknown` | PASS/0 | 61.992 | `C4482C0372CE9CDF1EA42D1B0525619F0F3A7546F49267551D5CAE8EFC3B2772` / 991 |
| 4 | `explicit_replacement_profile_changes_one_record_and_relocates_exact_unchanged_sibling` | PASS/0 | 298.570 | `96A7356E1E31CEFED231588A35920DC22C45D9890BC9D159C09094A7DC9AC4C9` / 1014 |
| 5 | `replacement_scheduler_conflict_and_committed_receipt_loss_never_replay` | PASS/0 | 127.123 | `AA4F7CEA7E1316730284FF73AA3F7BCE1DD3C6F7F58BDFCF59BBF60C05D1CDCD` / 999 |
| 6 | `replacement_scheduler_dispatch_only_exact_approved_changed_and_unchanged_pair` | PASS/0 | 45.120 | `21B91E6051B06B524351CA24DA116AC0D663C62C6A1856532E1981608068F760` / 1011 |
| 7 | `data_pack_operation_keys_keep_legacy_wire_and_refuse_preview_domain` | PASS/0 | 22.529 | `54B45D5EB8C1B1340A2461F6D3ACB577F0FFCEEF6AFB9E8EA3F6C8274A55AF50` / 919 |
| 8 | `managed_streaming_v4_watch_automatically_commits_first_second_and_holds_next_change` | PASS/0 | 64.972 | `9E79FC99054D5AC911AA3B7E331BB7A66A692BEC4C861703B399C5DEB9709FEE` / 994 |
| 9 | `managed_streaming_v4_watch_missing_or_replaced_source_holds_without_mutation` | PASS/0 | 33.308 | `1A36BC539329EA291838DF6A5071F63E70FB9E7AA4DEDD3A00E7692F1BDC9C6C` / 987 |
| 10 | `managed_streaming_v4_watch_retained_next_attempt_holds_without_replay` | PASS/0 | 37.633 | `2AB3EF1332819FF9DA7E6D48CA4F421F8653EFB7DB8EE0C5975EB1E95B580507` / 982 |
| 11 | `streaming_v4_chain_rejects_gaps_stale_alias_and_retained_budget` | PASS/0 | 0.132 | `9D5E810A64AC36A2B8366E3DA7E64CE5FAE5767D5482869B972FB1250406F726` / 977 |
| 12 | `streaming_v4_chain_generation3_metadata_authenticates_durable_link` | PASS/0 | 3.009 | `DFF23B6D6388F496A637286F41C16294C0F30B70CD2B547F57B109FAA608A5CC` / 981 |
| 13 | `managed_streaming_v4_chain_seed_and_prepare_third_from_actual_history` | PASS/0 | 36.364 | `68E5C13DA97AD18D61D1E2FF6C97A834DD99C5A8E61AF9037B1BAA9823E2C63B` / 969 |
| 14 | `managed_packed_scheduler_cli_requires_explicit_grant_and_run` | PASS/0 | 0.127 | `99ACFE9541C615CADFF0D45F0EF25C0D3111B7C3AD7B0815565E57A1CDF9FAE1` / 891 |
| 15 | `managed_packed_replacement_cli_requires_explicit_pair_prior_seals_and_execute` | PASS/0 | 0.119 | `A9DC224D3F46F370A1C836568539472D7A1500D37F2F5EECCBFEF92B3FFFAB3B` / 908 |
| 16 | `managed_streaming_v4_watch_cli_requires_explicit_execute` | PASS/0 | 0.103 | `584A9A080A3DAD249677F78FA54234E30BCB45967248A637D02E1E82E982A566` / 887 |

## 已实际覆盖的功能

- Data Pack marker2：明确授权的同目录新增文件调度，旧选定文件必须匹配认证基线及实际物理身份、完整内容；旧文件修改时追加 HOLD。实际替换仅明确批准的一项同物理文件修改与一项未变同目录 sibling，未变 sibling 保留逻辑版本与原历史、仅搬移 Pack 记录；结果不明留原意图不重放。配置中的删除、冲突及远端覆盖并未在本轮当作自动删除或覆盖落地。
- 第 2 项（修正范围）检查 8 MiB 目标下 5 MiB + 5 MiB 各自单例时不创建新 stage、不提交、不出现 Pack 状态；改变为 3 MiB × 3 后，完整一对实际提交、第三项保持未提交，不 Raw 回退。在独立冷读中确认实际已提交记录，待提交项不得以当前 Pack 读取或显示。本项修正后实际 PASS（上文修正终端及聚合证据）。
- Data-only KDF：旧公开 KeySuite 的线格式兼容与 Preview 拒绝；同一 debug 合成测试的诊断数据 full6=12,229ms、encrypted3=6,108ms、clear2=4,088ms。仅说明本地这一测试中减少了域派生次数及时间，不是发布版、端到端同步、网络或 UI 性能基准；原加密参数/用途域/线格式未改。
- V4 marker4：明确授权的本地前台有界 Watch 真实第一、第二代，下一次变动 HOLD；源缺失/被物理替换、上次提交不明均不重放。第三代链的准备与历史连续性/有界范围认证已实际验证；没有声称第三代生产数据已提交。
- CLI：已有三项明确授权解析用例通过；不是后台服务或真实桌面注册验收。

## 仍未在此版本验收的范围

普通 V1 工作区没有被自动迁移或解释为 marker2/4。现有明确授权本地路径与普通后台同步、远端提供商、全量删除/重命名/冲突策略、Explorer 实际 ID5/ID7 状态发布及 Win11 实际像素证据不可混同。本批没有新安装包，已交付安装包保持原先版本。后续批次的普通唤醒、暂停/停止控制与 WPS 路径策略等独立候选不列为本批通过的功能。
