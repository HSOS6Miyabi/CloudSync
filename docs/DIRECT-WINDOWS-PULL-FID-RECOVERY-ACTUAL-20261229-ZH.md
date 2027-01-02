# Windows 普通 Direct 双向下载重启恢复（2026-12-29）

- 实际验收源 845a291a2e6b2b440ad39d0eea6478e3ec946e9d，树 996ff3679ed274d6f9aeb84af6d83e3895a10cda，直接对应主线 2026feee 的一个生产路径 crates/direct/src/direct_bidirectional.rs；旧默认模式及非 Windows 路径保持原合同。
- x64 MSVC H3/驻留预览 worker，locked/offline，暖 target，单次 lib-only 编译 PID 15100，自然退出 0，268.1955833 秒。cargo.terminal.json SHA-256 ABE88839703E3809C3B77676E04B3FBC7B50B7402E87DD495C68AF4F8AFD8E84（1092 B）；frozen.json 856CAE015BF7298760BF627E261672E9821FF1C9774D8DC8E9E5C1668D667954（14404 B）；lib 映像 4B700124AB44075213EBE12F155431440690992A0E7C24DE4F5B6FF0B5BF8695（130750976 B）。
- 新增一个精确回归用例；另外两个确受本次变更影响的既有崩溃恢复用例改用实际物理 receipt 模拟崩溃，保留原正向结算、回滚和创建恢复断言。三项各执行一次，3/3 通过、自然退出 0、stderr/issue 0，不重试、不重复无关旧测试。tests-result.json 08889105C8A69242312634BA07D78E5E57C130302246A82031A8566D19B3C898（25102 B）。

| 受影响用例 | PID | 秒 |
| --- | ---: | ---: |
| bidirectional_windows_pull_recovery_requires_recorded_physical_generation | 3800 | 2.0471989 |
| bidirectional_journal_recovery_settles_and_rolls_back_interrupted_update | 20880 | 2.7360041 |
| bidirectional_delete_switches_archive_readback_and_pull_create_crash_recovery | 9116 | 3.0211779 |

实际 Windows Local synthetic 工作区：普通双向下载发布前持久记录 exact pending journal、原/新物理文件 FID、目录证据；正常及恢复结算检查同一 receipt 与 SQLite pending CAS，避免按内容相同误认后续物理文件。重启时原发布 FID 和保留的原文件都仍准确才结算；新的同字节 FID 替代或旧版无 receipt 的不明 pending 保留并 HOLD，不覆盖、不自动重放。精确已验证 stage/旧文件可恢复或回滚，未知对象保留。恢复持有 resident/no-recall 的普通文件句柄，身份和内容验证后执行 no-replace 迁移；未证明 OS 在所有环境下绝无 hydration。本轮未运行真实 S3/WebDAV/SFTP、WPS、账号或 UI，仅上述 Local 受影响范围；不等于所有网络后端已重新验收。
