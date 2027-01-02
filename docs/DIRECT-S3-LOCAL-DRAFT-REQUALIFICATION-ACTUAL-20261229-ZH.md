# Direct S3 已存在本地 draft 的重新资格核验（2026-12-29）

- 本地合成验收源 7a1d6a5a99409f3f30dbba5194a5a82b514448d9，树 d64c0eb0e63dc63c50a32d4795f71ef3f1ffbab6。在 863deb08 已验收候选之上仅修改 crates/direct/src/direct_s3_catalog_enrollment.rs。
- x64 MSVC H3/驻留预览 worker，locked/offline，暖 target，单次 lib-only 编译 PID 19976，自然退出 0，201.864079 秒。cargo.terminal.json SHA-256 EA4F32BC39BF8CDE0200C3BFEB83F36CBC09A56B113BA01D16AF21F7777ABBE2（1093 B）；frozen.json 65368F40EF6FEC81BEF244E2CC2537DFCCF86A2ACA6335947FC7BC4A663EA127（13603 B）；lib 映像 AF693E1764384D154BEFCE42C07883B1E406A55FD83C722FEB218F169DB56887（130204160 B）。
- 唯一新增 selector direct_s3_catalog_enrollment::tests::direct_s3_existing_draft_requalification_holds_exact_local_scope，PID 36788，自然退出 0，0.7730254 秒，无 stderr/issue，1/1 通过。tests-result.json 043B86DDC560626CEF31A6CD2E566151C1E5FC7E8DEA91FE6B90F29AF62EDA44（15532 B）；test terminal 42EC2F20DFC7D38E0117E305E786948C14E0D11AE797A2A04F993B4DDE944EA8（904 B）。
- 测试控制器 R1 在子进程启动前因旧数量断言拒绝，未领取 test claim、未生成 case 输出。R2 审核后只修正精确单项数量、绑定既有冻结映像并禁止 Build；实际测试仅一次，无重编译或旧测试重跑。

内部本地观察 witness 不是可反序列化、可复制的授权；重新核验实际现有目录与两个共享 lock 名称/身份、持有 intent/DB 只读句柄、完整 DB digest/extent、已审核 scope 和当前目的地绑定。合成用例覆盖缺显式指令、过期 scope、活跃 owner、替换 lock、目的地变化、拒绝持有中写入/重命名，保留原始 DB/intent 字节与身份，无新 sidecar。允许其他只读观察者，不能据此授予排他的实际远端操作权限。现有普通 Direct/SDK/CLI 契约不变；未连接真实账号、未访问或改变远端、未开启 Store/Index 或启用同步。后续真实 issuer 须单独取得独占及持久 admission。
