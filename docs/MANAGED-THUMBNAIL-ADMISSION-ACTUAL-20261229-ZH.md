# Managed 缩略图准入专项实际验收（2026-12-29，Windows x64）

## 范围
源码：7de0d05434d385767a514619f45c2111b7719875（tree 1149ab5006dfb63fe131f4522bc2148886b45b33），直接基于 c892a7442b15332fecf5f926e8eb6212ab07b306（已实际验收的 Direct S3 本地草案及 WPS vendor 准入文档），仅改 crates/server/src/server.rs、crates/server/src/wps/media.rs。原有 WPS vendor、普通本地、未挂接服务入口不变。

- 已挂接 Managed Owner 原读/复核操作由内部互斥锁串行；每次挂接现有独立、由 Server 克隆共享的一个准入配额，无等待队列。
- 同一次请求持有配额，覆盖 read、当前索引观察、finish；阻塞子阶段额外持有共享配额，HTTP future 被取消后，已启动子阶段自然结束才释放。
- 被取消的 read 不进入 finish。已进入的阻塞操作不强制取消；这不是端到端延迟上限或远端请求取消证明。
- 满载仍走 Managed 分支原有不可用（404）；已观察到版本变化仍为 409。不存在 vendor、本地原文或其他回退，原有效图像响应和 no-store 不变。此处没有改变 Provider、SDK、数据或数据库契约。

## 实际构建和唯一新增测试
一轮 locked/offline Windows x64 lib-only warm Cargo test --no-run（webdav-http3、resident-preview-worker），PID 24304，自然退出 0，223.3391611 秒；严格 JSON 行类型、唯一末尾 true build-finished，零空行。
- Cargo terminal SHA-256 7A35DCB6A7659B827DFAC2DCA0A92A14E5F6B02E99A803D6AB183D62D0255424 / 1118 B。
- 独立冻结记录 SHA-256 40149BBED2B413ADADB5E6D7CDE4490BD37FD6DAA2602DDCA880F9C3FC86B932 / 13494 B；唯一新编译 AMD64 lib 测试映像 SHA-256 9B1C5FC50FD6B4B51F314BB7DED333E27FAFB2E82305AEB17F803EA69D46BCD5 / 129181184 B。
- pre/post 源物理记录经独立复核，六项物理 SHA/extent 一致；原始或 Git 规范化 blob 与预期匹配。无其他测试产物构建。

| 唯一选择器 | 结果 | 实际终态 |
|---|---|---|
| server::managed_thumbnail_admission_holds_cancelled_read_and_finish_until_natural_end | PASS | PID 35128，natural exit 0，0.1276414 秒，stderr 0，1 passed / 1076 filtered |

测试通过真实 tokio 阻塞屏障分别验证 read、finish 阶段取消：满载立即拒绝、正在执行的任务未提前释放配额、取消 read 后不启动 finish、自然结束后新任务可准入且配额恢复。此为本地合成检查，不是真实 Explorer 请求、远端 Provider、用户工作区或 UI 验收。

测试汇总 SHA-256 F17FFDD4CB4C782B4BDBEE543D0F0D662FF7B7C7721706B723083C3377E032CC / 15517 B；唯一 case terminal SHA-256 ACCB0B80D1AB7F56738F6CB4BC72CB013A091F02870A30CA5F84DA876EC63E33 / 924 B，8 个 list/test 原始及终态记录经独立复核，无重试、无 RED/HOLD。此前已验收的 Direct/WPS 三项和其他历史测试未重复。没有新安装包、安装、真实账户或生产发布。
