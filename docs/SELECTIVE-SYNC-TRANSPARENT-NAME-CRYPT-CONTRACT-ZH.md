# 部分同步文件夹透明加密名称可选密钥解密契约（2026-12-28）

## 1. 背景与交互契约

当远端或托管存储中的部分文件夹启用了透明目录名称加密（`rclone crypt` 或 `OpenList drivers/crypt`）时，用户在「设立同步」或「选择要同步的文件夹」界面看到的原始目录名为编码密文或轮转混淆文本。

本契约规定：

1. **可选密钥输入**：在所有部分同步文件夹选择界面提供默认折叠的「可选：解密透明加密的文件夹名称」面板，支持输入主解密密钥（`password`）、可选盐值（`password2` / `salt`，留空使用 `rclone` 默认 16 字节盐）及格式选择（默认 `Auto (rclone / OpenList)`，亦可显式指定 `Standard · Base32`、`Standard · Base64`、`Standard · Base32768`、`Obfuscate`）。
2. **仅未提供密钥时原样显示混乱名称**：
   - 未输入密钥（或点击「清除密钥」）时，不触发任何 `scrypt` 密钥派生，100% 原样显示远端原始混乱目录名。
   - 输入密钥后，对匹配当前密钥的加密目录显示解密后的可读 UTF-8 名称；同一目录树中未开启加密的明文目录及异密钥目录**无损原样保留**（通过规范重编码往返校验、PKCS#7 填充校验及 UTF-8 控制字符过滤防误判）。
3. **规范同步路径不变量（Canonical Identity Invariant）**：
   - 解密仅作用于 UI 显示投影与远端目录搜索匹配，绝不改写任何持久化同步配置路径或对象标识：
     - Direct 选择性同步（`selection_ui::Dialog` / `DirectRemoteSelectionSession`）：`Node.cursor`、`Node.relative` 与 `Selection::Only` / `Draft.overrides` 保持远端原始密文相对路径；
     - 设立同步向导 / WPS 365 部分同步（`wps_ui::WpsSetup`）：选中集合保持规范 `group_id:file_id`，空间前缀保持不变；
     - P6 托管工作区独立选择窗口（`CloudSyncSelectionSettings.exe`）：`RowView.path`、`Choice.key` 与 `Selection.roots` 保持托管规范逻辑路径，确认页另提供只读解密路径对照预览（`ManagedActiveDecryptedPreview`）。
4. **内存安全**：瞬态 UI 解密密钥不落盘、不写日志；清除密钥或关闭窗口时立即通过 `SecureZeroMemory`（C++）与 `Zeroize`（Rust）擦除密码与派生密钥缓冲区。

## 2. 密码学互操作规格（兼容 `rclone v1.76.1` 与 `OpenList drivers/crypt`）

- **密钥派生**：`scrypt(password_utf8, salt_utf8, N = 16384, r = 8, p = 1, dkLen = 80)`（盐为空时采用 `rclone` 默认盐 `[0xA8, 0x0D, 0xF4, 0x3A, 0x8F, 0xBD, 0x03, 0x08, 0xA7, 0xCA, 0xB8, 0x3E, 0x58, 0x1F, 0x86, 0xB1]`）；字节 `[32..64]` 为 AES-256 名称加密密钥，字节 `[64..80]` 为 16 字节 Halevi-Rogaway EME tweak。
- **Standard 模式**：UTF-8 目录名经 PKCS#7 填充（16 字节块，至多 128 块）后执行 EME-AES-256 宽块可调加密，支持三种无填充编码：
  - `Base32`（`rclone` 默认）：小写 RFC 4648 `base32hex`；
  - `Base64`（`OpenList` 默认）：URL-safe `base64url`；
  - `Base32768`：`Max-Sum/base32768` `SafeEncoding`。
- **Obfuscate 模式**：`<dir>.<rotated_runes>`（`!` 转义与 UTF-8 码点 + `nameKey` 累加轮转校验）。

## 3. SDK 与各端接口清单

- **Rust SDK（`sdk/rust`，`wps365-sdk`）**：
  - 模块 `wps365_sdk::transform::name_crypt`（顶层重导出 `RcloneNameCipher`、`NameEncryptionMode`、`NameEncoding`），`#![forbid(unsafe_code)]`，零新增第三方依赖；详见 `sdk/rust/README.md`。
- **Direct 远端选择性同步 IPC（`crates/direct/src/direct_remote_selection.rs`）**：
  - `DirectRemoteSelectionSession::set_name_decryption` 与管道操作 `{"op":"set_name_cipher","binding":...,"password":...,"salt":...,"mode":...}`。
- **Windows 原生实现与 UI（`windows/`）**：
  - `windows/transparent_name_crypt.h`（Win32 CNG `bcrypt.h` header-only 实现）；
  - `windows/selection_dialog.h`、`windows/direct_selection_ui.h`、`windows/wps_setup.h`、`windows/managed_workspace_picker_panel_model.h`、`panel_view.h`、`active_view.h`、`active_host.h`、`windows/ui_language.h`。
- **未变更边界**：`native/`（Cloud Filter 原生层）与 `sdk/java/` 差异均为 `0` 行。