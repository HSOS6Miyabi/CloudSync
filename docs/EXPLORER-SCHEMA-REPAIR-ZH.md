# 既有同步根 Explorer 自定义状态检查与原位修复边界

## 现在可以执行的只读检查（新入口待正常构建验收）

在已有普通 Windows CloudSync CLI 中，显式执行：

    cloudsync explorer-schema-status --root "D:\ExistingSyncFolder"

此命令不启动同步、不创建根、不写注册表、不卸载、不改变文件或索引。需要真实、现存、绝对根路径。只有实际 CF 根身份、WinRT 按 ID 和按目录双视图、原物理根 FileID、两次相同观测均成立，才报告明确状态；未知绝不当作“未注册”。输出本身不是图标显示证明。

- legacy_no_definitions / legacy_scope_only：旧注册，不是新 V2。
- joint_v2_empty：已观察到 V2 根身份而两视图均无属性定义，原位升级待验证。
- joint_v2_complete：两视图精确 V2 定义和当前资源模块通过；不表示文件已发布标记。
- joint_v2_resource_unavailable：根和定义匹配，但当前资源模块未通过，先检查正常安装构件，不重建同步目录。
- unknown：证据缺失、不一致、其他版本或不受支持；保留根与文件，不自动调整。

## 为什么不直接修改既有根

Microsoft 的 WinRT Register 文档没有承诺可对已存在同一路径进行原子定义替换；CF_REGISTER_FLAG_UPDATE 只描述 CF 根身份与策略，不是 WinRT 自定义属性定义的事务。CfUnregisterSyncRoot 可能删除未水合的本地占位文件，并遍历及转换现存占位目录。直接调用任何一种都不能据此保证用户现有文件和根身份完全不变。

- https://learn.microsoft.com/en-us/uwp/api/windows.storage.provider.storageprovidersyncrootmanager.register
- https://learn.microsoft.com/en-us/windows/win32/api/cfapi/ne-cfapi-cf_register_flags
- https://learn.microsoft.com/en-us/windows/win32/api/cfapi/nf-cfapi-cfunregistersyncroot

未来明确用户同意的同路径修复应先验证正常安装资源、精确原根和当前状态、同步自然静止、完整本地水合及逐项身份/内容、无 pending/outbox 或未解决冲突，保留原文件和索引。只有独立验收证明系统支持安全的原位双视图更新，才可增加实际更新路线；否则另行设计同路径的完整安全卸载/重新接入事务，并保留旧队列/代际以备诊断、验证同一物理根和内容，不迁移旧授权。这不是让用户删除/重建目录。现阶段该写操作不提供，不需要用户重建目录。

本次同样将 V2 的生成代际读回和发布前后门收紧为两视图都具完整定义；生命周期读取、普通注册和注销门未因诊断而改变。
