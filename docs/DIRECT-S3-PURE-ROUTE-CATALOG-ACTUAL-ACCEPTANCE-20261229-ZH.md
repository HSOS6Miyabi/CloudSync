# Direct S3 路由及宿主目录契约：纯模型 Windows x64 实际验收（2026-12-29）

## 源码及范围

实际源码 `2f3df7b76d7c2d3bb5bb7447214c577f05a13a40`、tree `646929b42039890ac8ea407a57b5d3394f3d6988`，基于实际主线 `fcf5c0708ffa8a4081027be0803124c1d3150d90`（P1/P6 外部已验收范围及交接文档）。新增纯模型 `crates/direct/src/direct_s3_processor_route.rs`、`crates/serve/src/direct_s3_host_catalog_contract.rs` 和 `src/lib.rs` 两条私有 `cfg(test)` 注册；无生产调用或导出。

- 路由模型：显式启用、S3 条件能力模型、逐文件/目录期望策略及选择、已有后变换长度与编码观察、Split 优先、同目录/编码/密钥组 Pack 候选、单件和未知值 HOLD；旧未启用模式保持原语义。包括策略漂移、目录/密钥/格式差异、Raw 长度异常、重复路径和上限、保守滚动、防止混淆 Rclone 小对象的一成员 wrapper。
- 宿主目录模型：独立逻辑 Split head、预期宿主/策略/源/head 约束与内存目录 CAS 决策。不证明真实 owner、存储端点、实际密钥或后端资格；模型值不授权实际读写。
- 纯模型不创建或写入真实 catalog/SQL、文件内容、远端对象或业务状态；不启用旧普通 Direct 同步、自动路由或 GUI。P6 外部 Pack/Split 会话实际验收不重复，本次不扩张该范围。

## 一次实际编译与冻结

Windows x64、CloudSync lib-only warm locked/offline `--no-run`，`webdav-http3,resident-preview-worker`；Cargo PID 28416 自然 0，278.7455853 秒，无 controller issues。终端 SHA-256 `96F53492B309743261A50A4E0602834F16C19CD0A3976190017271691B51946A` /1108 B。独立复核唯一非 fresh 测试 AMD64 lib（live 与冻结完全一致）：`70E13F1B639D5DB0194CDD028D234CFE33FC5C9FE096831F9805475CF2B6E99E` /119784448 B；冻结记录 `55D615B8E4288241839D377E1F0D7C575EC4E871BF7B6EA266323E6187E2ACF7` /10094 B。

## 四项实际纯模型测试（4/4）

逐项先独立精确 list（唯一命中），再单次执行相同冻结构件；每项自然退出 0、1 PASS/1044 filtered、stderr 为空。无错误、未知、未运行或重试。

| 精确 selector | PID | 秒 | 测试终端 SHA-256 / 字节 |
|---|---:|---:|---|
| `direct_s3_processor_route::tests::explicit_s3_pure_routes_inherited_wire_split_pack_and_hold` | 22208 | 0.0971712 | `DBC185E53BA292592BD1AAFD5E8E2F2FD1891E807BF190F7C5209969E98DF881` /916 |
| `direct_s3_processor_route::tests::pure_route_negative_matrix_preserves_no_authority_or_raw_fallback` | 25552 | 0.1086408 | `FFE30B6FE3AC3955D79081A3F8777DD4656474123BCFB694C09341C29E73083C` /923 |
| `direct_s3_host_catalog_contract::tests::direct_s3_fresh_split_two_logical_heads_and_catalog_cas` | 8336 | 0.1221326 | `9D9FD8166C08BFD806660C036C848B43C422E8FB8EE8F55454273690F355DBA1` /918 |
| `direct_s3_host_catalog_contract::tests::direct_s3_fresh_split_rejects_owner_policy_source_and_head_drift` | 33640 | 0.1111384 | `534A6A2BB1D4A61D6950137FC9809BEC9994CB609E566346B30F71E03F47C344` /928 |

实际汇总 `tests-result.json` SHA-256 `F52AD036358EF24AF68A7DA65679B00E9254AF83BD92689B1C78A0DFEDB77A38` /25641 B；attempted=4、passed=4、semanticRed=0、unknown=null、unattempted=[]。独立复核 32 条 list/test start、terminal、stdout、stderr 文件及编译冻结、汇总完整哈希与长度。

## 边界

只是纯模型命题的实际断言通过，未进行真实 S3/其他 provider 请求、owner/key 资格确认、SQLite durable catalog、远端事务或普通同步运行；无实际 Pack/Split 生产入口、GUI 注册、安装或升级证明。此前外部 P1/P6 和既有实际验收未重复。本次未重新打包，已交付的 x64 安装器仍对应 `b05f26a`。
