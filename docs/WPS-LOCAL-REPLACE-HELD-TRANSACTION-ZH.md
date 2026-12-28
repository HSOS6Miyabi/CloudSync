# WPS Windows 普通已有文件下载替换：未来隔离候选（未实测）

该候选将普通 Windows 已有文件下载的路径覆盖替换为持有原件与新阶段的 no-replace 流程。不改变 SDK 公共契约、已不存在目标的 no-clobber 下载、seed-only 下载、原生 provider.update、旧非 Windows 路径或回收/删除规则。

- 通过扫描中的 FileID、大小、BLAKE3、修改时间和实际持有普通原件复核；持有父目录链及原件 no-delete/write/share 排他句柄。新阶段只在相同父目录创建，继承或复制已支持的现有 ACL；ACL/owner 不等价、忙、链接、重解析、非本地 NTFS 等情况不替换。
- 使用原 WPS 版本化 pending guard 两表，仅空表/无表可建立新操作。任何名字变动前 SQLite FULL 持久化 exact pending；各阶段 CAS，旧件按持有句柄无覆盖移至工作目录下独立私有隔离目录；新文件使用 kernel no-replace rename。晚到目标绝不覆盖。
- 两个文件继续持有。正常完成时同一 SQLite transaction 校验旧 leaf baseline 原始记录、更新该 leaf、清除此特定 pending，旧件隔离保留；不触及邻居。未知或未决记录继续阻断 sync/pin/detach/removal 既有守卫，不自动 replay、rollback、删除或清除陌生记录。
- 尚未实现独立完整旧文件备份/显式恢复 UI、保留历史清理或任意复杂 ACL/ADS/外部同用户进程攻击/电源故障的耐久性保证；正常分支当前会保留隔离旧文件，可能增加本地磁盘使用。该阶段不承诺磁盘级断电原子，也不直接启用旧状态迁移。
- 子模块两项未来测试使用新 owned NTFS 合成文件及 SQLite：正常无竞争成功、最后缺失观察后真实晚到新目标保留；相同字节不同 FileID 拒绝、发布后原 baseline raw 变化不得结算、重开 pending 拒绝。未运行，需独立真实 Win32 验证后才能计算通过。