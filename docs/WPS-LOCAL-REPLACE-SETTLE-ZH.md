# 已发布的 WPS 普通文件替换：显式结算候选

只读检查仍是默认下一步。新单独命令 wps-local-replace-settle 要求原工作区、原索引、--execute 和事先人工检查同一记录得到的 --operation、--epoch、--pending-digest、--observation-digest、--proposed-baseline-digest；可以显式调整与检查相同的 --max-bytes。仅支持已经实际发布的新文件、完整保留的隔离原文件、暂存路径仍不存在、同一物理工作区和冷私有索引、完全相同的旧基线与上传历史证明。不能处理 planned、directory、prepared、quarantine_armed、publish_armed 或后来同名文件。

结算再次独立核验记录、文件持有身份/ACL/字节及当前上传历史。真正打开原数据库可写之前，保留工作区和文件锁，重新核验冷索引的同一物理身份；实际基线及元数据表必须匹配正式生产 DDL；事务采用 IMMEDIATE 和 FULL SQLite 同步，在事务内精确比对待处理记录、原基线、绑定和历史证明。只更新精确原基线或插入已证明不存在的基线，并在同一事务删除精确待处理记录。结算不创建、移动、删除或覆盖任何用户文件，不访问 WPS 服务商，不生成旧文件清理动作。

返回 settled_existing_publication 仅表示本次 SQLite 结算实际提交并完成当前回读。提交失败或提交后回读/响应不明确时不可自动重试，保持原文件、新文件和索引，不将后续无待处理记录当作该历史操作的成功回执。提交之前的错误须明确检查回滚，回滚结果不明确时同样停止；成功回执中的 files_mutated=false 专指工作区数据对象，SQLite 索引实际有写入。当前没有 durable settlement receipt 表或自动清理。此前只读检查输出是观察而非授权，所有不明确的状态继续停止同步、保留现场。