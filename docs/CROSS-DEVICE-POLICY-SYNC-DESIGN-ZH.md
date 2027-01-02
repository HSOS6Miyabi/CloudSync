# CloudSync 跨端策略同步与自动感知设计（三层混合极简方案）

状态：**已批准，Phase 1 核心协议、索引与向导配置实施中** · 更新日期：2027-01-03 · 适用范围：CloudSync 家族工作区（全部适用存储驱动共用公共层）

## 1. 总体架构：三层混合极简模型

```text
Layer 1 · 单文件自动感知（默认开启，云端 0 策略文件）
  内容加密 (RCLONE\0\0) / 透明压缩 (CSCOMP\0\x01) / 分块 / 默认 .clsy / _csdot_ / 已有 Packing
  → 目录列举或首次下载/水合顺带感知并写入本地索引；编辑重传自动沿用

Layer 2 · 逐目录极简策略文件（按需生成，文件名 _cloudsync-policy_.txt）
  <可写目录>/_cloudsync-policy_.txt
  → 使用 .txt 后缀且无前导点，广泛兼容所有存储后端（WPS / WebDAV / FTP / S3 / OD / GD 等）
  → 控制“该目录新建文件的递归默认规则”及“本目录直接子文件的特例覆盖”
  → 仅存云端，不在本地 Explorer 目录物化；随目录移动/重命名/选择性同步自动跟随

Layer 3 · 工作区级可选元文件（默认关闭；用户自行指定可写远端路径）
  例如 个人空间/_cloudsync-workspace_.txt（避开虚拟根或只读同步根）
  → 存放工作区全局默认规则、自定义扩展名、手动分块阈值/兼容格式、文件名加密标记、
    CS-own 历史/回收共享参数（密钥、凭据、本地路径、Pin、选择性同步、并发与连接安全绝不上云）
```

> [!NOTE]
> - 本方案**不**防“云端把加密文件偷偷替换成明文”：单文件以最新实际格式为准，另一端显式改为明文重传后，本端拉取即自然清除粘性加密标记。
> - **索引库可完整重现策略**：`state.db` 持久保存全部结构化策略与自动感知数据，随时可据此重现 `_cloudsync-policy_.txt` 与工作区元文件。
> - **零热路径开销**：上传规划、Explorer 角标与右键菜单全部 O(1) 读取本机 `state.db`，绝不每次访问云端或重复解析配置文件。
- **跨端路径规范**：所有涉及跨端共享的配置与策略文件一律使用**相对路径 + 正斜杠 `/` 分隔符**（禁止绝对路径、盘符和 `\`；写入远端策略文件、工作区元文件路径与 `storage.json` 选项前统一将 `\` 规范化为 `/`）。

---

## 2. 各个前处理器的感知与传播矩阵

| 前处理器 | 已有文件（下载/编辑重传） | 目录下「新建文件」 | 感知时机与额外 I/O | 是否需要云端策略文件 |
|---|---|---|---|---|
| **透明内容加密**（`RCLONE\0\0`） | **自动感知**：下载/水合前 8 字节识别 `RCLONE\0\0`，索引记 `crypt = true`；重传自动保持加密。若被显式改为明文，拉取后自动清除。无密钥则红锁报错并引导输密钥。 | 遵循目录策略或工作区默认。 | 零额外请求（未水合占位符不发额外 Range GET）。 | 单文件不需要；目录递归用 Layer 2，全局默认用 Layer 3。 |
| **透明压缩**（`CSCOMP\0\x01`） | **自动感知**：识别 `CSCOMP\0\x01` 及 codec（`1=gzip` / `2=zstd`），索引记 `compress`；重传自动续压（仍受低熵采样与高熵黑名单约束），压缩等级优先用本机设置。 | 遵循目录策略或工作区默认。 | 零额外请求（解密后前 12 字节顺带识别）。 | 单文件不需要；目录递归用 Layer 2，全局默认用 Layer 3。 |
| **压缩 + 加密组合** | **自动感知**：外层 `RCLONE\0\0` + 解密后内层 `CSCOMP\0\x01` 一次落索引。 | 同上。 | 零额外请求。 | 单文件不需要。 |
| **大文件分块（Chunk）** | **自动感知**：从 `*.rclone_chunk.###` / `[openlist_chunk]<name>/N.part` 识别格式与首块大小。重传分块大小：`min(DirectoryUploadLimit - 4 KiB, 工作区设置 ?? 感知块大小)`。 | 有手动阈值按阈值，否则仅当文件 `>= DirectoryUploadLimit` 时自动强制分块。 | 零内容读取（目录列举元数据即可识别）。 | 单文件不需要；手动阈值/兼容格式可选放 Layer 3。 |
| **默认 `.clsy` 与 `_csdot_`** | **自动感知**：无条件剥离 `.clsy` 并还原 `_csdot_`；索引可记 `clsy_suffix`。 | 默认规则生效。 | 零内容读取。 | 不需要。 |
| **自定义扩展名改写** | **无法自感知**（无法可靠区分原始 `.dat` 与改写 `.dat`）。 | 同左。 | 内存编译态 `SuffixRules`。 | 可选放 Layer 3。 |
| **文件名加密**（`Standard Base32/64`） | **仅对文件夹内所有文件/子目录递归生效**（同目录绝不混排加密名与明文名；**禁止单文件覆盖 `name` 模式**）；开启文件夹 `D` 的文件名加密后，**父文件夹 `D` 本身名称仍保持明文**，且**任意子级文件夹不可显式取消文件名加密或改成其他模式**（单调锁定）。父子文件夹同时配置时遵循 3 条规则：① 子文件夹不能单独设为 `Plain`；② 子文件夹可移除自身单独的 `name` 设置（改为 `None` 继承父设置，若空则自动删 `_cloudsync-policy_.txt`）；③ 父文件夹移除文件名加密时，**保留**子文件夹独立配置的文件名加密状态。 | 同左（写入 `D/_cloudsync-policy_.txt` 的 `directory_patch.name`；自顶向下遇首个 `name != Plain` 祖先即可短路）。 | 无密钥新设备列举 `D` 即可直接读到 `directory_patch.name` 并锁定整棵子树。 | 仅需 Layer 2（`D/_cloudsync-policy_.txt`）；若为全工作区默认则可选放 Layer 3。 |
| **小文件打包（Packing，实验性）** | 已有包对象由 catalog / manifest 自描述。 | 决定新小文件是否进包。 | 复用现有 catalog。 | 读取不需要；目录启用用 Layer 2。 |
| **加密缩略图自托管** | 已有受管缩略图可感知；新文件随加密状态联动。 | 随加密状态联动或放 Layer 3。 | 零额外探测。 | 无需单文件记录。 |
| **远端历史 / 回收站** | 原生能力由驱动上报；CS-own 目录结构可感知。 | 保留数量/时长/CS-own 开关。 | 零额外探测。 | 可选放 Layer 3，否则仅本机配置。 |

---

## 3. 四层生效优先级

对任意待上传文件 `P`：
1. **本机显式单文件操作**（如右键修改该文件前处理器并立即一致化，覆盖并更新粘性标记）
2. **单文件自动感知的粘性标记**（`detected_file_preprocessors`：`crypt`、`compress`、`chunk_kind`、`chunk_size`、`clsy_suffix`）
3. **最近祖先目录的极简策略文件**（Layer 2 `_cloudsync-policy_.txt`，`file_overrides` > `directory_patch` > 父目录）
4. **工作区全局默认设置**（Layer 3 可选元文件 / 本机配置）

---

### 3.1 文件名加密：先子后父配置与右键菜单 / 文字提示规范

父子文件夹同时配置了文件名加密**主要发生于“先给子文件夹开启、后又给父文件夹开启”**。为避免用户误以为“点一下关闭就能取消加密”，右键菜单与设置提示必须按 `FilenameEncryptionMenuState` 严格区分以下 4 种状态：

| 当前目录状态 | 右键菜单显示与交互 | 提示文案 |
|---|---|---|
| **A. 仅继承父文件夹加密**（本目录无独立配置） | **置灰禁用**：`文件名加密（已由父文件夹启用）` / `Filename encryption (inherited from parent)` | 不能在子文件夹单独取消；如需取消请前往开启该设置的父文件夹操作。 |
| **B. 父与子均配置了文件名加密**（典型：先配子再配父） | **不显示**“关闭文件名加密”，改为显示可点击项：`移除本文件夹独立文件名加密（改为继承父设置）` / `Remove folder override (inherit parent filename encryption)` | 明确提示：移除后本文件夹改为继承父设置（当前仍保持文件名加密；若以后父文件夹关闭，本文件夹将随之关闭）。若本目录无其他规则，同时清理空 `_cloudsync-policy_.txt`。 |
| **C. 父文件夹关闭文件名加密，且存在独立加密子文件夹** | 正常显示 `关闭文件名加密`（操作后仅移除父目录自身设置，**保留**独立子目录状态） | 执行后提示：`已关闭本文件夹的文件名加密；N 个已单独配置的子文件夹仍保留文件名加密`。 |
| **D. 仅本目录开启（无加密祖先，无独立加密子目录）** | 正常显示 `关闭文件名加密` | 移除本目录文件名加密设置（若空则清理 `_cloudsync-policy_.txt`）。 |

> [!IMPORTANT]
> **发生冲突时一律询问用户选择解决方案（严禁静默失败或静默覆盖）**：桌面端统一使用 WinUI 3 `ContentDialog`（无上下文时回退 `TaskDialog`）展示冲突详情与选项：
> - **先子后父文件名加密模式冲突**（`DescendantNameConflict`）：如子目录已用 `StandardBase32`、父目录选 `StandardBase64`，弹窗列出所有冲突子目录并供用户选择：
>   1. **统一改用父目录模式**（`AlignChildrenToParent`）：移除冲突子目录的独立 `name` 设置使其改为继承父目录（若空则删除其 `_cloudsync-policy_.txt`）；
>   2. **父目录改用子目录现有模式**（`AdoptChildMode`）：当冲突子目录模式一致时可用，无需变动子目录；
>   3. **取消本次修改**（`Cancel`）：保持原状零写入。

---

## 4. 索引库可重现性与移动 / 删除垃圾清理

在共享 `state.db` 中维护 `hybrid_policy_sync` 模块（`schema_versions` 版本 `1`）：
- `detected_file_preprocessors`：单文件自动感知粘性记录（按规范化相对路径索引）。
- `dir_policy_files`：逐目录 `_cloudsync-policy_.txt` 的完整结构化载荷、局部 `revision`、`updated_at_ms`、`writer_device_id`、`remote_etag/mtime_ms/size`、`pending_publish`。
- `workspace_meta_sync`：工作区级可选元文件开关、用户指定的远端相对路径、完整结构化载荷及同步元数据。

垃圾清理不变量：
- **文件删除**：移除 `detected_file_preprocessors` 对应行，并从父目录 `dir_policy_files.file_overrides` 删除该文件名；若该目录因此既无 `directory_patch` 也无 `file_overrides`，自动删除 `dir_policy_files` 行并发出删除云端 `_cloudsync-policy_.txt` 的动作。
- **文件移动 / 重命名**：迁移 `detected_file_preprocessors` 与父目录 `file_overrides` 中的条目（跨目录移动时同步从源目录清理并在目标目录写入）；源目录若变空同样自动清理其 `_cloudsync-policy_.txt`。
- **目录删除**：级联清理该目录子树下所有 `detected_file_preprocessors` 与 `dir_policy_files` 行。
- **目录移动 / 重命名**：整体重写该目录子树下 `detected_file_preprocessors.path` 与 `dir_policy_files.dir_path` 前缀。

---

## 5. 一致性、兼容性与不可写根处理

- **严格版本门禁**：`_cloudsync-policy_.txt` 与工作区元文件均要求显式 `policy_schema_version`（禁止 `#[serde(default)]`）、`min_reader_version` 与 `required_features`；老客户端遇高版本或未知必需特性时 fail-closed HOLD 并提示升级。
- **并发策略冲突一律询问用户（`RemotePolicyApplyOutcome::ConflictPending`）**：常规无本机待发布修改时，`revision` 大者直接采纳；若本机同时有未发布修改（`pending_publish = 1`）且云端存在同 `revision` 或更高 `revision` 的不同载荷，**绝不静默失败或静默覆盖**，弹出交互决策供用户选择：
  1. **保留本机配置**（`KeepLocal`）：将本机版本提升至 `max(local_rev, remote_rev) + 1` 并标记发布到云端；
  2. **采用云端配置**（`KeepRemote`）：应用远端载荷并清除 `pending_publish`；
  3. **暂不处理**（`Defer`）：保留双方待确认状态，不丢失数据。
- **只改未来写语义**：另一端同步到新策略后只更新本地 `state.db` 与增量角标，绝不自动重传目录内已有文件。
- **不可写根 / 只读目录**：工作区级配置同步默认关闭，开启时由用户在**设置向导**（或设置页）自行指定一个可写远端路径；子目录若无写权限（能力声明或 403），自动降级为仅本机生效，不报错、不重试、不中断同步。

### 5.1 未选同步根目录时的默认路径推荐机制（`WorkspaceMetaPathAdvisor`）

为简化工作区配置同步过程，在 `crates/base/src/storage_capability.rs` 提供薄驱动能力接口 `WorkspaceMetaPathAdvisor`（输入为 `WorkspaceSyncScope`，纯内存计算、零额外网络请求、严禁越权写入未勾选目录）：

1. **同步根本身可写**：直接推荐 `_cloudsync-workspace_.txt`。
2. **未选根目录，仅选中 1 个可写目录**：推荐 `<该目录>/_cloudsync-workspace_.txt`。
3. **未选根目录，选中多个可写目录且包含个人/私有空间**（如 WPS 同时勾选个人空间与团队目录）：优先推荐 `<个人空间>/_cloudsync-workspace_.txt`，避免污染多人共享团队目录。
4. **未选根目录，选中多个可写目录且无个人空间**：
   - 若存在**已授权且可写**的公共父目录（且确实覆盖全部已选可写目录），推荐 `<公共父目录>/_cloudsync-workspace_.txt`；
   - 否则按规范化相对路径（统一 `/`）字典序取首个可写选中目录，保证另一端勾选相同范围时收敛到同一默认路径。
5. **选中范围全部只读 / 无可写目录**：返回 `None`，留空交由用户指定。

设置向导开启“工作区配置同步”且输入框为空时，自动填入上述推荐路径（用户可随时修改）。

---

## 6. 实施阶段

| 阶段 | 状态 | 内容 |
|---|---|---|
| **Phase 1：核心协议、可重现索引、配置项与向导 UI** | 实施中 | `crates/base/src/hybrid_policy_sync.rs`、`crates/engine/src/hybrid_policy_index.rs`、`crates/store/src/remote_store.rs`（过滤与解析 `policy_sync_*`）、`windows/setup_wizard.h` 与 `windows/main.cpp`（向导工作区配置同步开关与远端元文件路径）。 |
| **Phase 2：运行时同步周期接线** | 待实施 | 上传/下载流前 12 字节自动回填、列举识别 `_cloudsync-policy_.txt`（本地不物化、ETag 未变零 GET）、真实文件/目录移动删除回调触发云端策略文件清理与发布。 |
| **Phase 3：双端跨驱动验收** | 待实施 | Local / S3 / WebDAV / WPS 隔离双端测试（含只读根自选元文件路径、移动/删除清理无残留、重传块大小回退、删除本地索引后重现策略）。 |
