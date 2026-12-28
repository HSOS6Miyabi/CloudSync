# Direct S3 本地 Catalog 持久化合成验收

本批次仅补充 Windows 测试模块，不接入生产入口、工作区或远端存储，不改变已有 Direct/WPS/SDK 契约。

- 实际源码：f38a5e3abe256968d08abd699d459e5abb42e885（tree 1d74c4d53f53859ed167e0187b59e103dbdb469f）
- x64 暖目标仅一次锁定、离线 host lib test 编译，Cargo 自然退出 0，288.27 秒。冻结测试程序 SHA256 9AE9D69C28F0D25878CCB421A5065B99F9369D33820EE4F34FC1BCBC7BD832F3（128230400 字节）。
- 三项新测试独立实际通过，均自然退出 0、stderr 为空，无重跑：
  1. direct_s3_local_catalog_two_fresh_commits_and_readonly_reopen：两个新目录代际提交及只读重新打开。
  2. direct_s3_local_catalog_stale_owner_intent_and_head_hold：过期 owner/选择/目录代际、错误 intent/head 与异常 schema/字段体积拒绝。
  3. direct_s3_local_catalog_checked_rollback_and_lost_result_no_replay：原子更新 baseline、清除 pending、追加本地收据，显式回滚和提交响应丢失后不重复执行。
- 独立复核冻结收据及实际 case 启停、stdout/stderr 共 24 个原始记录，三项全部通过。聚合 SHA256 CD9E4BB4FDA29FC736BE4F77939B7F6C41C71FA27F681B80C96B1D577F0670AA（21164 字节）；冻结收据 SHA256 41E28B86E6B21AD2C0E0D59D4795C04600FDD0AEDEC701195AC66E0C82B391E1（10092 字节）。

范围：合成私有 SQLite 文件与纯模型 owner/selection/head 数据，不涉及真实账号、用户文件、远端 PUT/GET、生产索引迁移或接线。真实 host owner/文件保持证明、远端认证观察、独立 namespace 和调用入口仍需后续实现及实际验收；本次不声称获得真实远端权限、条件写入或自动恢复能力。
