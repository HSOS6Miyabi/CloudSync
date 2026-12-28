# WPS Windows 本地已有文件替换与历史错误 URL：x64 实际验收（2026-12-28）

## 本轮范围与实际构建

- 精确测试源码 `b1cb28297f8d694611c0fd8b4c1b0a276e0e534d`，树 `31ddddb723bccb8aa6078076862c9c03058c4146`，父提交 `31aebc8e91c699bb7a17feccf56e848c05871790`。原设计候选的未实测说明保留为历史，不覆盖其内容。
- WVM Windows x64，单次 warm Cargo `test --locked --offline -j64 -p cloudsync -p wps365-sdk --features cloudsync/webdav-http3,cloudsync/resident-preview-worker --no-run --lib`；实际 PID 24228，自然退出 0，233.744 秒。Cargo terminal SHA-256 `3E575212525BE01D871949CFFD67CC98CA73263F6FD213903CA32215ADE60B28` / 1139 B。
- 冻结清单 SHA-256 `AF1FE2D3666C4D3553267E8F3259432F0D5CDFC36E167BCF5A76A659A17A16FF` / 8423 B；两个测试产物：CloudSync lib `64EA8286E2C735581768F3B8E20DDBA5B1B438D0FD4375E93FC8D300EB6542D6` / 118676480 B，WPS SDK lib `FA581A3A3E1696C581A5D002024C18EB63BA9E62845492B0494C1D9C2F6651C0` / 27420160 B。不是普通 Release 程序或安装包。
- 实际总验收 `tests-result.json` SHA-256 `1E9788EF2A2B0D2D61D45539D7D6D2F52380043DA549760BC07CF4E48DD1EBBF` / 17611 B。3 项已尝试、已结束、全部 PASS，RED 0、未完成 0、无未知结果、无重试。三个精确 list 与单测试自然退出 0，stderr 均为 0 B；独立回读验证全部 24 项 start/terminal/raw 证据引用。此前 19+18+16+24 项验收及原有其他验收没有重跑。

## 实际三项

| 序号 | 精确测试 | 实际 PID / 秒 | 测试 terminal SHA-256 / 字节 | 实际结果 |
|---|---|---|---|---|
| 1 | `wps::sync::local_replace::tests::wps_existing_download_replacement_normal_and_late_target_preserve_exact_bytes` | 28424 / 1.148485 | `1D6BEDDB4E530C09FC735C1835B7EE3F4FE839C3294CB29E5473CD1A8BC71C66` / 936 | PASS |
| 2 | `wps::sync::local_replace::tests::wps_existing_download_replacement_refuses_same_byte_identity_drift_and_retains_on_sql_change` | 33084 / 0.828268 | `88DE87FA360F2A74C73E7CFF20734E967D9DC194CE657A6F48412E9173FD3F5B` / 951 | PASS |
| 3 | `client::tests::history_signed_transport_error_redacts_query_and_fragment_only` | 32792 / 0.081826 | `99DE924172D786B9A6FBF2BFDFE4FCCA4D29563BDBF05E0CE2DD8EA319F63EF8` / 901 | PASS |

1. 新建本地 NTFS 合成文件与独立 SQLite。真实持有目录完整 FileID、ACL 回读，普通文件不能冒充目录；原文件与新阶段物理身份不同，正常替换后精确读回新 bytes 与隔离旧 bytes、对应 baseline 更新和 pending 清除。最后一次观察目标不存在之后真实创建同名文件，kernel no-replace 拒绝覆盖；晚到、旧件、新阶段三个对象均保留实际 bytes 与身份，raw baseline 不变，重开后 pending 阻断同步。
2. 等字节但不同 FileID 的本地替代对象拒绝，不修改原 baseline 或采用新对象；另一次实质发布后变更合成 SQLite 的 raw baseline，结算拒绝，旧件与新件仍保有精确 bytes，published pending 留存并阻断后续同步，不自动 replay、rollback 或清除。
3. 合成 HTTP URL 被真实 reqwest HTTPS-only 阻止在网络连接前。错误仍保留 scheme/host/path、原 builder 分类、状态、source；移除 query/fragment，不包含测试签名或片段，不改变 URL 之外的错误契约。未使用真实 WPS 登录、网络、签名或凭据。

## 边界与后续

- 本轮验收证明普通 Windows 已有文件的本地持有/no-replace 路径与具体冲突/未知状态处理；原路径、远端 SDK 公共接口和无目标的 no-clobber 流程不改。实际对象是独立合成文件，不是远端账号生产回归。
- 旧件隔离保留，不表示已完成旧件恢复 UI、保留历史清理、一般断电/任意复杂 ACL/ADS 的全域保证。
- 当前普通可交付安装包仍是先前验收的 966f 源码版本。本轮没有普通 Release 重编译、安装或卸载，没有新增安装包。可视图标单独验收仍未取得合格截图，不能据此宣称像素或 ID7 原生已发布。
- 下一阶段仅在本轮通过后的精确主线源码上生产正常 x64 Release 并严格对应原生产物闭包与安装清单；不重复既有 77 项验收。
