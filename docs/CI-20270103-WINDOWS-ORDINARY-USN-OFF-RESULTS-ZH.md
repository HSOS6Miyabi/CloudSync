# 2027-01-03：Windows 普通 USN-off 夹具新 CI 回执

## 已完成官方运行（只读回查，并非重新发起测试）

- [Native build and tests #53331204755](https://github.com/HSOS6Miyabi/CloudSync/actions/runs/53331204755)，官方 head `0cf4bad7ae6ba899064bd068328f379e2f8d6f72`，终态 **failure**，48 jobs：26 success、13 failure、9 skipped。
- x64 [library (windows-latest, extra)](https://github.com/HSOS6Miyabi/CloudSync/actions/runs/53331204755/job/165164644231)：job success，普通组实测 **21/21**；ARM [library-arm64 (windows-11-arm, extra)](https://github.com/HSOS6Miyabi/CloudSync/actions/runs/53331204755/job/165165035389)：job success，普通组实测 **9/9**。两 job 的 `Core tests except separately gated owned fixtures` 和 `Verify owned fixtures with explicit USN-off` 官方步骤均 success。数字来自独立验收席对现有终态日志的逐名核对；本次文档席独立核对官方 job/step/运行汇总，未再发起测试或重复计数。
- 过去记录中的 x64 Server 16 pass/5 fail、ARM owned 8 pass/1 fail 原结果保留：独立验收席只读核对旧 #53310379318（head a13421dfdab26423d168e9f594c36108b84974ff）[x64 job 165098473203](https://github.com/HSOS6Miyabi/CloudSync/actions/runs/53310379318/job/165098473203) 与 [ARM job 165098828585](https://github.com/HSOS6Miyabi/CloudSync/actions/runs/53310379318/job/165098828585) 的同名普通 selector 为旧失败，更旧 #53306683017 head 4d8e57fb 的 x64 job 165086812924 亦同三项 FAILED；未逐名核对其余旧失败，勿推广（见 [原 CI 补包](CI-RED-FOLLOWUP-WORK-PACKAGES-20270102-ZH.md)），不能用新结果覆盖历史。以下三项独立验收席已逐名核对至本次官方 x64/ARM 普通测试回执中的 ok；它们的旧 failure 记录仍是历史真实结果。新总数包括这三项，不能重复累计。

| 普通 selector | 旧记录 | 本次 x64/ARM |
| --- | --- | --- |
| `server::ordinary_pending_history_metadata_collision_prevents_acknowledgement` | FAILED | ok / ok |
| `server::ordinary_server_fresh_private_history_preserves_owned_old_and_collision` | FAILED | ok / ok |
| `server::ordinary_upload_recovery_preapply_failure_retains_unchanged_old_pending_and_expiry` | FAILED | ok / ok |

## 验收边界

上述仅为现有 owned、显式 USN-off 的普通 Windows 夹具真实回执，既有广 CI 红项仍保留；本次广 CI 仍 13 个失败 job，不是全量通过、不是新 HEAD 全图资格。实际 USN/journal、Cloud Files / Explorer Shell、真实供应商、远端账号/数据及其余 selector 不由这里获得通过资格；skip 不计通过。本条不增加25项账本分母，不改整项 DONE 状态、不臆测其他 OUT 的归属。后续分别以相关真实平台的原条件复验。

本文件独立保存以免覆盖正在并行编辑的原 CI 补包；有关旧失败和其余待验边界仍参见该文件。
