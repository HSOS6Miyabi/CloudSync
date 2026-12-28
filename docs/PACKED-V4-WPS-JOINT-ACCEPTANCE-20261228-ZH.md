# Marker2 / V4 / WPS 后续联合 24 项实际验收（x64，2026-12-28）

- 验收前实际主线：`c24494b61a02e521b610088a6e6aec48e57883e8`。
- 核心候选源码：`0e99d4b26ab5b1ded0e0f456da65cb68a9298243` / tree `89a94bf3f169f9296d01f94f9957bd817475d62c`，18 路径。
- 实际测试构建源码：`ed44be067a05741523858f0bc7641b7a722bdde7` / tree `a2169768b264f35b7c0929a573387f4e4de224c5`，额外两份纯测试源码，24 项核心与基础候选源码完全一致，视觉验收单独。
- 本次实际控制器自然退出0，24/24 PASS，attempted=24/completed=24/semanticRed=0/unattempted=0/retry=false。旧 37+16 已验收范围不重跑。实际聚合 SHA-256 `11689BB2A35BC12B51794F3634D187E5B49886C6DFD6767585802B8019DBD4C5`（112,233 B）。

| # | 角色 | 目标 | 精确 selector | 实际通过的选择器范围 | 实际结果/终端 |
|---:|---|---|---|---|---|
| 1 | D | cloudsync-lib | `local_managed_repository::packed_catalog_successor::fresh::cli::batch::next_cli::marker2_ordinary_wake_pause_stop_then_real_selected_append` | 明确选定追加、持久化 wake、暂停/停止、提交回执、防重放 | PASS / natural0 / 94.450s / terminal 0B045D148BACB396AB3D159B4B936188D762B30DC458FD6F859914B8643CC315 / 966 B |
| 2 | D | cloudsync-lib | `local_managed_repository::packed_catalog_successor::fresh::cli::batch::next_cli::marker2_ordinary_dispatch_moves_exact_held_owner_without_reopen` | 同一独占认证 owner 移交，不重开 | PASS / natural0 / 84.093s / terminal ABF2B7177E8ED5AC66A723FAAC0DFC4513C4AC833DB630D5ADFFB73D5F0083EF / 971 B |
| 3 | D | cloudsync-lib | `local_managed_repository::packed_catalog_successor::fresh::cli::batch::next_cli::replacement_cli::marker2_ordinary_replacement_wake_only_same_id_and_unchanged_sibling` | 同物理源与未变 sibling 的明确替换、冲突 HOLD | PASS / natural0 / 116.635s / terminal 4C7AF3E0D43509891F04E36F98BE203D5272E7156D1507CB214E0C47FC18D399 / 994 B |
| 4 | D | cloudsync-lib | `local_managed_repository::packed_catalog_successor::fresh::cli::batch::next_cli::replacement_cli::marker2_same_owner_batch_layout_and_cold_record_equivalence_and_rejection` | 同 owner 有界批量观察、单文件精确读回与否定路径 | PASS / natural0 / 355.393s / terminal 55750EB6DB00B3AAF634DEDAC6E1F5A54FE34C582185A2FE28C69701ECA836B3 / 999 B |
| 5 | F2 | cloudsync-lib | `local_managed_repository::streaming_catalog_v4_attachment::session::managed_streaming_v4_third_actual_commit_cold_and_no_fallback` | Gen3 实际提交、冷读、拒绝回退 | PASS / natural0 / 44.665s / terminal 83997DB22EED0D6375A59AA5ACE9BB3F322F08FE86ED0E955388D378468A9FCB / 955 B |
| 6 | F2 | cloudsync-lib | `local_managed_repository::streaming_catalog_v4_attachment::session::managed_streaming_v4_third_actual_interrupted_no_replay_or_fallback` | Gen3 中断保留、不重放 | PASS / natural0 / 40.083s / terminal 40BFF9B0167C55238DA0DAA2D1BECE6CE772DB7579C635EDA3F03657B903856F / 962 B |
| 7 | F2 | cloudsync-lib | `local_managed_repository::streaming_catalog_v4_attachment::session::managed_streaming_v4_third_actual_lost_result_no_replay_or_fallback` | Gen3 结果丢失、拒绝重放/回退 | PASS / natural0 / 34.732s / terminal B93F5ACA5C6BFA22F6104878186A03F871F5C689085A536E5152D14480214593 / 962 B |
| 8 | F2 | cloudsync-lib | `local_managed_repository::streaming_catalog_v4_attachment::session::watch::tests::managed_streaming_v4_watch_opt_in_third_automatic_noop_and_limit` | 明确 Gen3 前台 watch、no-op/有界 | PASS / natural0 / 93.026s / terminal 718AC6229443CFFB32CA5BB73FFD264E6F89368F0E5A087CC120853CEF447CC0 / 973 B |
| 9 | F2 | cloudsync-lib | `local_managed_repository::streaming_catalog_v4_attachment::session::watch::tests::managed_streaming_v4_watch_opt_in_retained_third_attempt_no_replay` | 前台 Gen3 留存尝试不重放 | PASS / natural0 / 51.222s / terminal 9C4C5ED0B9002F5A1955EC22AAA0BBA7401C56A4C86561F179A182356A858D8A / 975 B |
| 10 | F2 | cloudsync-lib | `local_managed_repository::streaming_catalog_v4_attachment::session::watch::control::tests::managed_streaming_v4_watch_control_durable_request_observation_no_restart` | 持久控制请求、原 owner 观察、不重启重放 | PASS / natural0 / 41.295s / terminal 58EA3BF762979D0003F51DFD5F230DDD62BA634B872A0D18C1FC04F4FC2F536B / 993 B |
| 11 | F2 | cloudsync-lib | `local_managed_repository::streaming_catalog_v4_attachment::session::watch::control::tests::managed_streaming_v4_watch_control_event_budget_and_no_terminal_resume` | 控制事件预算、终态不得恢复 | PASS / natural0 / 0.094s / terminal 2274E7BDE1F7682267B5BF94CAC1B1D847472412BD18C6B0022A25CFE63B99A9 / 989 B |
| 12 | F2 | cloudsync-lib | `local_managed_repository::streaming_catalog_v4_attachment::session::watch::control::tests::managed_streaming_v4_watch_controlled_real_poll_pause_wake_stop_no_restart` | 真实轮询暂停、唤醒、停止、无重启 | PASS / natural0 / 68.119s / terminal 10AA460D2763967F87530EF21194743EB1159DFF3ECC0C3DFDAF9AC5F294D9EA / 994 B |
| 13 | E | cloudsync-lib | `wps::sync::fresh_wps_codec_opt_in_is_distinct_and_old_route_holds` | WPS 新明确路径与旧路径兼容隔离 | PASS / natural0 / 0.167s / terminal F78360598CBBA971DD3A802A9B8813046B9ED1B5A395A2C1311DFEAF35825486 / 892 B |
| 14 | E | cloudsync-lib | `wps::append_only_heads::tests::wps_append_only_heads_detect_concurrency_drift_and_no_rollback` | 追加型 head 并发变化、不回滚 | PASS / natural0 / 0.109s / terminal F73BC759E4D64188E431822A0C4ED22F611C24B353524A02715084552C8EE9E4 / 921 B |
| 15 | E | cloudsync-lib | `immutable_pack::wps_preview_read_bridge::tests::wps_managed_preview_bridge_exact_encrypted_range_cache_and_unavailable` | 加密预览精确 range/缓存、不可用行为 | PASS / natural0 / 10.325s / terminal DD7939878A914A5EF9D3A9C488085AA5AB4FA2508009C799BCC944B038AEB428 / 947 B |
| 16 | E | cloudsync-lib | `immutable_pack::wps_preview_read_bridge::tests::wps_managed_preview_explicit_host_read_requires_current_item_and_real_image` | 显式预览 host、当前项真实图像 | PASS / natural0 / 8.292s / terminal 36999CAEBF7391CFCE4D5445A1295E694E0EFC5931EB40FA21E78D1B0D86589B / 951 B |
| 17 | F2 | cloudsync-bin | `managed_streaming_v4_third_cli_requires_explicit_generation_and_execute` | Gen3 CLI 明确代数/执行参数 | PASS / natural0 / 0.111s / terminal E54C8462B14C49292F556E1C10E6CBC802ECCC7498C27B2FEBC04719CEED03A2 / 899 B |
| 18 | F2 | cloudsync-bin | `managed_streaming_v4_watch_third_requires_explicit_generation_limit` | watch 明确代数限制 | PASS / natural0 / 0.118s / terminal 82BA92E239A49C11462322C9AE45798123A97E1FA95EB18857D7AA4E4D853594 / 895 B |
| 19 | F2 | cloudsync-bin | `managed_streaming_v4_watch_control_cli_explicit_request_and_start` | 控制请求与启动 CLI | PASS / natural0 / 0.130s / terminal 22364E44FD3377003E7B55E5E0E39DCAC094EB163A7C7B5D9FDE7547F2BC7D21 / 893 B |
| 20 | E | cloudsync-bin | `wps_path_policy_inspect_cli_requires_explicit_readonly_flag` | WPS 只读路径策略 CLI | PASS / natural0 / 0.108s / terminal 0833B09EB1C4EAD4475887FCCDEB76674CED2B5E29058BD8D6EEF9896EED49C9 / 887 B |
| 21 | E | wps-sdk-lib | `client::fresh_codec_readonly_owner_fixed_saved_session_and_read_sequence` | 只读新 codec owner / 已保存会话与读取顺序 | PASS / natural0 / 0.083s / terminal 464191F1E332C104FA0F99E3B80F3903898942146B155FA92A4E8950D078EA6A / 898 B |
| 22 | E | wps-sdk-lib | `client::fresh_codec_folder_issuer_rejects_missing_alias_or_partial_evidence` | 目录 issuer 拒绝缺失、别名、不完整证据 | PASS / natural0 / 0.076s / terminal 09E5C583C3894C6EF7A30EFD42C6C9477BF02151E17FC28A94EF91471EEC4079 / 900 B |
| 23 | E | wps-sdk-lib | `client::strict_raw_range::tests::strict_raw_range_verifies_identity_headers_digest_and_no_fallback` | raw range 身份/头/摘要精确，拒绝回退 | PASS / natural0 / 0.081s / terminal 641CE128A8F14C562B644472A5F103CB01FFD22FE27DDAF58ADB656A327266BC / 924 B |
| 24 | E | wps-sdk-lib | `client::tests::scheduled_refresh_failure_publishes_backoff_before_serial_and_skips_waiters` | 计划续期失败先发布 backoff，等待者不重复提交 | PASS / natural0 / 0.088s / terminal 2386A470636C22FE34A7C46D920579EEEAA04D912642CEF5BED86681AB8C81B6 / 918 B |

## 实际构建与冻结产物
同一实际 x64 warm build（PID 20728）自然退出0，309.342s，终端 SHA-256 `F623CB45B83A269FC90DB3C0F89ED486BB2171A6896E18DE9F028EF06DE43447`（1,228 B）。四个实际冻结 role：CloudSync lib test、CloudSync bin test、WPS SDK lib test、独立视觉集成 test；冻结聚合 SHA-256 `81B55FDA774D5228CC9AB16EE8D991F5E948E84AD18E66D97D32545F9B1B8EFD`（12,222 B）。实际核心执行仅前三 role 的24个选择器。

## 单独可选视觉验收（第25项，不计入24核心组）
`--test explorer_joint_wide_policy_visual registered_joint_same_file_wide_policy_visual`，ignored，仅明确授权隔离真实交互桌面、准确冻结本机产物、独立视觉控制器。已冻结视觉测试产物，不等于真实视觉通过。独立实际视觉尝试在同一合成项目真实观察到 native 队列确认与五项自定义属性 ID 1/3/4/5/6；stdout SHA-256 `A2E2C774E829BF6A7FC69BE6AC4CB4C1EB335734F6DEE9E4C6B3032F734C25CE`（2,959 B）。该尝试随后因重解析目录门槛 HOLD，终端自然退出 101，SHA-256 `A6ED8786247884BD7A451C8468E6ABB01C248E675B8C4CED43E46389AABF677D`（941 B），没有截图或像素通过判定；另行验收，不能替代实际 native 生命周期/ID7/变换或正式安装验收。

## 验收解释边界

- E 计划续期失败合成测试实际 stderr 为预期单行诊断（120 B），仍自然退出0且唯一测试PASS；其他23项 stderr 为0。本项无真实账户续期。
- 批量性能合成诊断实际输出 batch_ms=137610、independent_open_ms=92938；本次批量路径反而更慢（约 48%），未证明端到端加速。批量回调增加独立前/后验和重复读取；单次冷读另有文件输出 I/O，范围不完全相同。仅能说明同 owner 共享域派生，不可称为发布版绝对性能或原子批量交付承诺。
- marker2 明确目录有界前台唤醒/替换、本地 marker4 第三代实际提交与独立前台控制、WPS 只读/合成桥接属于本批已覆盖范围；不代表后台普通 V1 自动迁移、真实远端提供商原子写入、实际 Explorer 生产状态发布或新安装包。
