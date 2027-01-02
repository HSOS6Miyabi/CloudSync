# 普通同步 watch 暂停准入边界专项实际验收（2026-12-29，Windows x64）

- 源码 c173188e168467bd8a19a2eab60978808cbdd83c，tree 2c6e7b84bc8af41da27c2cf5b865a222418bd0bf；直接基于 E 已验收文档 998b3c5ae5826d948668505c598e07427505fb02，产品变动仅 crates/server/src/client.rs。
- 常规 watch 已有 WatchInterrupted 取消边界扩展至上传新 prepare/commit 前、下载 manifest 及本地复用每个 chunk 的准入和最终阶段边界，保留部分下载 stage 供正常摘要复验。已经进入的单次 hash/read/write/RPC 不强杀、不承诺即时停止；远端明确已提交的 prepare/commit 结果保持原成功回执，正常 reconcile 不因为之后观察到的暂停而改报失败。已准入的本地 Pending prepare/apply/finish 仍完成原事务。本次未改变 CF placeholder、冲突处理或 SDK/Provider 协议。
- 长 watch pass 中暂停标记读取错误不再当成“已恢复”，只有明确 Ok(false) 允许继续准入。外层现有 hydration controller 仍负责重新观察、错误处理和状态，不产生虚假的暂停/恢复 ACK，不删除标记。

实际一次 locked/offline MSVC x64 lib-only warm Cargo test --no-run，既有 webdav-http3、resident-preview-worker 功能。Cargo PID 26464，natural exit 0，156.8953964 秒，controller issue 0；严格 JSON 字典和类型、唯一末尾 bool true build-finished，零空行。五个 source physical pre/post SHA/extent 及 raw/filtered Git blob 一致。
- Cargo terminal SHA-256 1156F071BAFB1141AADF4808C8E8D0848FDCE036F6FC29390CF7EADBB78D8ACD / 1112 B。
- frozen.json SHA-256 AC8D295C03D2DE9D4D9853C2743AC5F3503174F9F920EDEA5D502194E01EA695 / 15563 B；唯一实际非 fresh AMD64 lib test image SHA-256 2A0858F462102AAA503DEA4A2AFF524CB83191C9094B19D621BEF4F52661E00D / 130225152 B。71 项 linked physical pin 独立复核一致。

| 新增唯一选择器 | 实际结果 | 自然终态 |
|---|---|---|
| client::native_download_reuse_observes_stop_before_next_chunk_and_phase | PASS | PID 32496，exit 0，0.119669 秒，terminal EDB7082C14EC3A3F2483C6B28F8FDFCE2693B8CB89565BFCCBBA2A26D7D85EF4 / 900 B |
| client::native_watch_pause_marker_error_interrupts_admitted_pass | PASS | PID 32348，exit 0，0.1352621 秒，terminal 249E388AF4F3BD258D084B8CC8D44A9961E984CC2E8954226C955DA94E1BBE8C / 894 B |

第一项合成测试验证停止后不访问下一复用 chunk、首次已停止不进入工作、最后 chunk 后停止不进入下一阶段、无暂停观察时原访问顺序保持。第二项合成独有标记验证缺失/到期/活动/读取失败，失败标记原字节保留并仅在明确的合成 Resume 中删除。每项恰好 1 passed / 1089 filtered，stderr 0，无重试或 RED/HOLD。测试汇总 SHA-256 A934BB51D44DBBFFD2C4C868FD6B5EE2A7BDB8BCFF30D71B33E2804B04BEC3A1 / 21875 B；既有测试未重跑。这是本地合成边界验收，不是真实 Provider/CF/全流程暂停、应用 UI 或用户工作区测试，无新安装包或生产发布。
