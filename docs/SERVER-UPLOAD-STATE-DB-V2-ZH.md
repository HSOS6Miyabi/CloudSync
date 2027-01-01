# Server 上传事务数据库（2027-01-01，分阶段接入）

## 不复制数据与权威边界
每工作区仅一个可重建的 index.db 和共享持久 state.db。所有 driver / 内部功能共用 workspace-state opener 和 schema_versions；本 Server 模块名 server_upload，表前缀 server_upload_。Data stage 保持唯一普通文件（不是 SQLite BLOB），数据库只保存描述、精确身份、长度、阶段及最终收据等结构化信息。

当前 r3 源码已将普通 Server upload descriptor 从 upload-<id>.json 迁至 server_upload_intents 表。事务顺序 reserve（精确描述及 BLAKE3）→ CREATE_NEW 实际 stage → 绑定 native FileIdInfo 128-bit + volume 和 ACL 指纹 → 原位 set_len/prepare chunks → READY。预留前先检查配额，已存在 stage 若无 owner binding 不得采用；同 id 描述变化 HOLD；绑定后的同名其他 inode 即使字节完全相同也 HOLD。旧 JSON 仅为未验证历史证据，不再是正常读写来源，不因迁移删除任何旧 stage/JSON。

共享只读 companion 不打开状态写者；独占工作区所有者才可创建/访问 Server state schema。正常上传在实际读写中验证 owner；缓存不能绕过 durable metadata 缺失或 descriptor digest 变动。过期清理需要真实有效的旧描述、没有 Index pending/publish candidate，且 owner 物理身份和 ACL 精确匹配。Windows 由实际 DELETE handle 处置，最后确认 stage 名消失后才删除元数据；未知/外国同名或不合格系统维持 HOLD。已完成 native single-stage 原子 move 的收据不允许删除后来重新出现的 stage 路径。Linux 和 macOS 没有按句柄删除的系统调用，因此先打开并核对文件，再在持有的工作目录内以不替换方式把名称移到 `<原名>.removing`，确认移走的仍是同一设备、inode、所有者且只有一个链接的文件后才删除。移走的若是其他文件，则以不替换方式移回；原名已被占用时两份都保留，并维持 HOLD。移动后中断时，`.removing` 仍计入 staging 用量，下次清理核对后完成删除。工作目录必须属于当前用户且其他用户不可写，否则不删除。

## 尚未完成，不能将当前 r3 宣称为完整新权威发布协议
1. 现有 Index Pending 和 receipt（含已经验证的 Windows absent create）仍在 index.db；当前阶段不是全量迁移。下一阶段在唯一 state.db 中置 server_publication_intents、server_publication_receipts，并以状态库产生权威 mutation epoch/revision/sequence，Index 只做可重复投影。
2. 不使用跨 WAL 数据库 ATTACH 来假装原子性。需要 state transaction 先持久记录 intent，才允许同卷原子移动；发布后以同 inode/ACL/BLAKE3 证明写入唯一权威 receipt，然后 idempotent projection 到可重建 index。崩溃在 state receipt → projection 之间恢复时，重复投影同 revision/seq，绝不再移动文件或重发实际提交。
3. 旧的 Index pending 恢复行为保留，不能把缺失的 legacy 证据按相同名字或相同内容重建为新权威；新 state.db 缺损不可自动 clear/rebuild。后续正式 gate 应在任何未确认上传仍可能存在时要求 open_existing；首次初始化需要工作区全新/无事务证据的明确事实。
4. NTFS absent-create 的生产原位 stage→target 路径已由 r2 真测试覆盖；相对 verified parent rename 公共化 r3。普通已有目标的历史存档与替换未全面完成：旧 inode 只有正好满足私有 history ACL 时才可直接移入；父目录私有并不保证 Windows traverse privilege 下旧对象 ACL 安全。禁止为省一份副本削弱已有 ACL/最后好版本保护，不先写成发布成功。原有 fresh replacement copy 不是 P0 发行合格路线。
5. 迁移后的 metadata cache data_version 跨连接 invalidation、过期 scan 有界分页和 state corruption 先于索引修改的启动顺序，需要下一小步完善；数据移位 primitive/Synthetic fixture 不能替代当前同版全量产品测试。

## 真实验证
r2 统一 exe SHA256 18C8EB734A62BB119023216B0AC3432F6D48A9287F7A972ACC014328ABF10797：Server 6/6（含 512MiB same inode、exact quota、真实恢复路径、foreign occupied-name、兼容共享读句柄）；Direct3/3，Store parts3/3（含512MiB），Restic blocked-delta通过，仅 Rustic typed error wrap 1个失败，r3已改真实typed error boxed转换，待同版回归。日志 p0-direct-restic-server-r2-real.log SHA D3BD3597974B0C5372A439C39330A7180512019A327625C70FCAD3D3F386AF59。

SQLite descriptor-only 独立 synthetic prototype 7/7：无绑定 stage、CREATE_NEW→bind间崩溃、已绑定短文件恢复、相同内容不同inode HOLD、move→receipt前崩溃恢复、目标同字节占位保护、receipt后旧名重占保护。该原型不是生产 r3 真验收。r4 统一实际 exe SHA256 8F2522BFAE63FB2C20533C07B36A18FAC65491DBD224BA95872A964DB8F5D957，34/35 实测通过：新增实际 SQLite reservation/reopen/foreign same bytes stage HOLD，公共 native parent-relative rename，r2 Restic typed error 已转绿；真实 Server 512MiB 同 inode/精确配额及四故障分支通过；旧元数据 fixture 迁移后 8/9，唯一失败为旧 fixture 自己对受控双 hardlink 使用普通 inspect 而非共享受控 Apply helper。日志 r4-full-direct-restic-server-real.log SHA6FDCB1E4EC0C08FB29711A01F4BD093D5FA99169C927E116648C04AF8573E969；r4-new-native-ownership-and-typed.log SHAB2284C1856EDC1222EC24E8076A7ACEE2F970374D67068AB65E3CB15A3A1A9D0。明确剩余未闭合项，不将旧 fixture 失败隐藏或称全部通过。

## 维护要求
维护者修改这里时同步更新项目 AGENTS.md 的简要索引及 CS-SERVER-SINGLE-STAGE-UPLOAD-DESIGN-ZH.md。只记录实际已验证的 binary/source scope 与结果，不能把 proposal、prototype 或旧快照测试视作所有最新产品路径通过。