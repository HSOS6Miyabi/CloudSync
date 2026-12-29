# Explorer Raw Direct V2 → 独立 V3 实机发布与 Details 视觉验收记录（2026-12-29）

## 1. 范围与父基线

- **父基线**：`0ed2bd95a3fb5e99c4b63828dbae5a9f8b40fa9d`（基于 `c92808dfd761717fe739d4f02973ec3f788872c4`，12 路径 `+1512/-13`）。
- **适配器范围**：仅覆盖 **raw Direct S3 V2 Pack / Split** 到独立 Fresh Joint V3 SyncRoot 的只读验证与原生投影；**Crypt、Zstd 不纳入该适配器**（`with_current_direct_v2_layout` 在读取远端前显式拒绝任何含 `crypt_split_recipe` 或 `zstd_split_recipe` 的组）。
- **构建修正**：此前 `0ed2bd95` 编译失败（exit 101）原因为缺少 `RUSTFLAGS="--cfg reqwest_unstable"`（`reqwest` HTTP/3 必需）。带齐该 `RUSTFLAGS` 后，Windows x64 正常 `cloudsync` CLI、`--lib` 测试二进制及 `explorer_joint_v3_actual_id5_id7` 集成测试均零错误通过编译。

## 2. 编译与测试验证汇总

环境：Windows Server 2025 Datacenter x64（Build 26100，ProductType=3，交互桌面 DPI 168 / 175%），隔离工作树与独立 `CARGO_TARGET_DIR`，未触碰既有用户目录或主工作区。

| 项目 | 结果 | 关键指标 |
|---|---|---|
| `cargo test --lib --no-run`（带 `RUSTFLAGS="--cfg reqwest_unstable"`） | **PASS**（exit 0） | 0 errors |
| `cargo build --bin cloudsync`（带 `RUSTFLAGS="--cfg reqwest_unstable"`） | **PASS**（exit 0） | 0 errors |
| 单测 `explorer_joint_v3_publisher` | **PASS**（exit 0） | 10 passed / 0 failed / 1 ignored |
| 单测 `direct_s3` | **PASS**（exit 0） | 15 passed / 0 failed / 4 ignored |
| 集成测试 `explorer_joint_v3_actual_id5_id7` | **PASS**（exit 0） | 2 passed / 0 failed / 0 ignored（含 V2 不自动升级、AppData/非空拒绝、ID5/ID7 实测、Gen1→Gen2 同 FileID 清除与 4 向清退） |
| 实机 Moto S3 Raw Direct V2 → 独立 V3 全链路（Run 1 无头 + Run 2 真实 Explorer 视觉截屏） | **PASS**（exit 0） | Pack `Docs/Small/a.txt`（`direct_s3_v2_raw_pack_v1`）、Split `Docs/Large.bin`（`direct_s3_v2_raw_primary_split_v1`）、同代幂等（`native_write: false`）、远端零修改、本地零修改、4 向清退零残余 |

## 3. 真实 Windows Explorer Details 视图视觉复核（新图，非旧图裁剪）

在实机 raw Direct V2 Moto S3 → 独立 Fresh Joint V3 发布完成且尚未注销前，通过受控自有 Explorer 窗口（Details 视图，Status 列宽 480 px，取消选中，`PrintWindow(PW_RENDERFULLCONTENT=2)`）逐帧捕获并人工目视复核：

- **Pack 帧（`Docs\Small\a.txt`）**：
  - 严格原生 PKEY 读回：`[{"id":5,"id_raw":"5","value":"Packing enabled / 已启用打包","icon_reference":"...CloudSyncDesktop.exe,-243"}]`（仅 `ID5` / resource `243`，无默认 `+`）。
  - 真实像素与目视复核：Status 格内清晰可见 Windows 原生蓝色同步箭头 + **棕色礼盒 Pack 图标（ID5 / 243）**，水平字形簇计数 = **2**（`x=10..28`, `x=34..54`），**不含冗余默认「+」**。
- **Split 帧（`Docs\Large.bin`）**：
  - 严格原生 PKEY 读回：`[{"id":7,"id_raw":"7","value":"Large-file splitting active / 已采用大文件分片","icon_reference":"...CloudSyncDesktop.exe,-245"}]`（仅 `ID7` / resource `245`，无默认 `+`）。
  - 真实像素与目视复核：Status 格内清晰可见 Windows 原生蓝色同步箭头 + **裁开文件 Split 图标（ID7 / 245）**，水平字形簇计数 = **2**（`x=10..28`, `x=34..54`），**不含冗余默认「+」**；同屏 `Small` 目录行仅显示原生蓝色同步箭头。
- **同代幂等与 4 向干净注销**：
  - 对 `Docs/Small/a.txt` 重复发布确认 `native_write: false`，`item_fid` / `ack_digest` / `provenance_digest` 完全一致。
  - 注销后确认 `registry_absent: true`、`winrt_by_id_absent: true`、`winrt_by_folder_absent: true`、`cf_definitely_absent: true`、`plain_tree_verified: true`，注册表 `SyncRootManager` 中 `CloudSync*` 键数量为 **0**。

## 4. 关键动态观测：同一 FileID Split 状态变化后「不按 F5」的 Explorer 刷新行为

通过新增受控测试 `joint_v3_same_fid_split_clear_no_f5_visual_actual` 在实时打开的 Explorer Details 窗口中对同一文件 `01-split-transition.bin` 执行 Gen1 Split（>4 MiB，`ID7 / 245`）→ Gen2 NonSplit（128 KiB，清空为 `[]`），全程保持同一 NTFS FileID（`same_fid: true`）且**不按 F5、不操作窗口**：

1. **底层 `SetAsync` 与严格 PKEY 读回（立即生效）**：
   - 变化前：`pkey_before = [{"id":7,"id_raw":"7",...,-245}]`，`ack_digest = 3326e22e...`
   - 变化后：`SetAsync(item, [])` 成功返回 `S_OK`，严格 PKEY 读回立即为 `[]`（内层 121/122/123 均为 `VT_EMPTY`，新 `ack_digest = d53d18c2...`），`item_fid_before == item_fid_after`。
2. **不按 F5 的真实 Explorer 视觉观测（明确结论：不会自动清除旧图标）**：
   - 在基线（`SHCNE_UPDATEITEM | SHCNF_IDLIST | SHCNF_FLUSHNOWAIT`）下，等待 2 s 与 6 s 后，Status 格与变化前逐像素差异为 **0 px**（字形簇仍为 **2**，旧 Split 245 图标残留）。
3. **10 项 Win32 Shell 通知与属性失效对照诊断（根因定位）**：
   - 依次实测 `SHCNE_UPDATEITEM | SHCNF_FLUSH`、`SHCNE_ATTRIBUTES | SHCNF_FLUSH`、`SHCNE_UPDATEDIR | SHCNF_IDLIST | SHCNF_FLUSH`（含直改 `native/shell.cpp` 实测）、`SHCNE_UPDATEDIR | SHCNF_PATHW | SHCNF_FLUSH`、`SHCNE_DELETE + SHCNE_CREATE`（item PIDL）、`SetFileAttributesW(path, existingAttrs)` 以及 `IPropertyStore(GPS_READWRITE|GPS_VOLATILEPROPERTIESONLY=0x1002)` 同值提交与 `STS_TRANSFERRING` 开关切换提交（`S_OK`，`WSearch` 运行中）：**以上全部保持 2 簇（旧 Split 图标未自动消失）**。
   - 仅当磁盘 **`LastWriteTimeUtc` 发生变化**（`06_TOUCH_LASTWRITETIME`）或执行 **`F5` / `$win.Refresh()`**（`08_WIN_REFRESH_F5`）时，Explorer 立即清除旧 Split 图标（`2 -> 1` 簇，仅余原生蓝色同步箭头）。
4. **工程决策与边界**：
   - 根因属于 Windows 11 / Server 2025 Explorer（`CDefView` / `CFSFolder`）对普通驻留文件 `PKEY_StorageProviderUIStatus` 的属性缓存机制：`StorageProviderItemProperties::SetAsync(item, [])` 仅更新 NTFS `$EA` 而不改变 `WIN32_FIND_DATA`（`ftLastWriteTime`），导致视图缓存未被 `SHChangeNotify` 驱逐。
   - 为避免破坏用户文件时间戳及 `StorageProviderInSyncPolicy::FileLastWriteTime` / USN 语义，**不在产品路径中伪造修改 `LastWriteTime`**；且因 `SHCNE_UPDATEDIR` 经实测不能穿透该 OS 缓存，已回退实验性 `native/shell.cpp` 改动，保持原生发布路径最小与洁净。
   - 该现象归类为 **OS Explorer 视图缓存已知边界（底层 `SetAsync` + PKEY 已即时清零，UI 需 F5 / 重新进入目录 / 后续写入时间变更刷新）**，如实交付，不掩盖。
