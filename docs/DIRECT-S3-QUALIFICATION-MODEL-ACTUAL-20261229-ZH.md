# Direct S3 资格模型：本地合成验收（2026-12-29）

- 验收源：7683e4971ccf9cb5868f2bf0403ae863258d35f3，树 29944bcbf7f310ee6b08d08a39c68416cb95affb；以 50c79f4d 为实际基线，仅三个源码路径，注册为 Windows test-only 模块。
- x64 MSVC，H3/驻留预览 worker 功能，locked/offline，既有暖 target，单次 lib-only 编译。Cargo PID 21416，自然退出 0，236.962136 秒，无 controller issue；terminal SHA-256 B6B1EC8D41FFBF046BCB3A55BDE747D322C36A47A6278B3A782694086AFEDBBC（1107 B）。
- 唯一冻结 lib 测试映像 SHA-256 D267894029C5B3AA422CF05EF7B81F41E80D9DA458A7F9FDB25F9C50C7010299（130102272 B）；frozen.json 35DF1D3871D5365DE95B0B8D62667541A711C747094DBD50EEFCAB4B4EA4D599（12570 B）。
- 三个精确 selector 各运行一次，3/3 通过，全部自然退出 0，无重试、无旧测例重跑。tests-result.json C64E17A64751888723500E55B8F644EF9E16BC89236ECDEC9F7E599881D34AE7（23540 B）。

| 新增合成范围 | 测试 PID | 耗时 (s) |
| --- | ---: | ---: |
| direct_s3_qualification_exact_wire_model_chain_no_authority | 37856 | 0.1183766 |
| direct_s3_qualification_stale_ambiguous_repeated_or_bad_wire_hold | 12568 | 0.1433800 |
| direct_s3_qualification_durable_arm_cold_reopen_no_ticket_replay | 9064 | 0.5816998 |

本次验收仅覆盖给定合成 scope、nonce、完整且无续页的 exact prefix census、条件操作/range 响应顺序模型、歧义及重复拒绝；独立 SQLite attempt journal 的 PREPARED→ARMED CAS、冷重开和失去一次性 ticket 后 HOLD。不执行任何真实网络请求、远端写入、删除或用户账号操作。合成 witness 并非真实提供商、owner 或本地/远端命名空间授权。现有未验证 draft 的数据库协议与普通 Direct 默认模式不变。后续真实 issuer 仍须重新验证当前物理 scope、完整分页、实际 wire 回执和持久化操作边界；此合成验收不等同于已接入产品同步。
