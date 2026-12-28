# Direct S3 本地目录草稿与 WPS 缩略图工作预算：x64 定点验收

实际测试源码 c07b0ca5a52276be2e74e43fcaf5813473345715，tree 4d66c91ed688f2814c0aed2d839744b7cb04e13c。基线为已验收 2f8c4ba467507e167da7917bdbda50189cb4cba4。一次锁定、离线、暖目标 --lib --bin cloudsync --no-run，H3 与 resident preview worker features，Cargo 自然退出 0，245.18 秒。未重跑前六项、旧 SQLite 三项或其它验收。

新增三项定点合成测试均实际自然退出 0，stderr 为空，独立复核二十四条原始 case 记录、两个冻结程序和源码记录：

| 测试 | 结果 |
| --- | --- |
| direct_s3_catalog_enrollment_product_cli_local_draft_only | 通过：2.994 秒 |
| vendor_thumbnail_budget_cancellation_retains_permit_and_denies_next_step | 通过：0.131 秒 |
| direct_s3_catalog_enrollment_cli_requires_explicit_execute_or_inspect | 通过：0.161 秒 |

冻结与测试记录：lib SHA256 07B42A311DBC21BD3D938E696315A9C866CCE2E709230A5E5DD083B61843350D（128974336 字节），bin SHA256 59A08F22B35CDD7E1B9539A342BEBAC34A6452C5B3AAB9F4F18B046B4BADA088（33331712 字节）；冻结记录 SHA256 E6722EB32DDDAAB704C5C6E7DF75509F266177D29B441188BFA1F926D728368D（13172 字节），聚合 SHA256 12001861320C51B79EF9A6C048D3CED99F5F9C5ED03959AAE1035907336C2546（22227 字节）。

## 范围

- Windows 显式 direct-s3-catalog-enroll --root ... --state ... --storage ... --execute|--inspect：既有空私有外置 state，真实本地目录/锁/意图/数据库身份及 destination 配置摘要持久化。共享普通 Workspace 锁域，CREATE_NEW 持久意图先于数据库更新；只读检查 immutable、拒绝异常数据库头、恢复文件、旧库混用、旧预检绕过、错误身份和重复初始化。明确 provider_qualified=false、sync_active=false、exclusive_root_reserved=false。指定 state 的未验证草稿，不在锁释放后持久排他保留同一物理 root 的其它 state；后续真实资格激活须重新核实 root/远端 namespace/owner。不自动迁移，不自动远端重放，不连接 Store 或解析环境凭据。产品入口合成 fixture 与 CLI 参数解析实际通过，不是已部署真实同步验收。
- WPS vendor 缩略图：保留原有 SDK 调用签名，新增可选 admission callback。每 service 共享 2 个实际 worker permit，饱和不排队；取消后不开始后续逻辑 metadata/thumbnail URL/GET 步骤，已进入调用可自然结束，permit 直到 worker 真正退出才回收。3 秒仅是 vendor 分支等待预算，不是总响应必定小于 4 秒，不证明 provider cache 的版本绑定或中断已发出网络操作。
- 此次没有访问真实账号、远端资源或用户工作区，没有生成安装包，也没有声称其它 provider 的生产自动同步、迁移或发布已经验收。
