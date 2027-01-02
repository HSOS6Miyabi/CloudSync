# Windows Fluent 主题画刷实际验收（2027-01-02）

## 结论

已合入主线：`f70bf694248e77a3919b8ad93e5210596d878a79`，仅三个文件：

- `windows/theme_brushes.h`：生产主题资源解析修复。
- `windows/main.cpp`、`windows/theme_brush_real_ui_fixture.h`：独立实际 WinUI 主题验收入口及断言。原失败用例的 oracle 和 78 项断言均未更改、删减或跳过。

Windows x64 / MSVC 19.52 / CMake Ninja Release，实际 Windows App Runtime 1.8。实际执行 `CloudSyncDesktop.exe --smoke-theme-brushes-only`，自然退出 0；Light → Dark → Light 三轮，每轮 26 个实际画刷/前景/边框/状态语义 ARGB 及 Opacity 检查，总计 **78/78 通过**。另两个相关 C++ 契约程序实际自然退出 0。

此次验收有意限定真实 WinUI 资源、受控控件和 synthetic 容量数据，不代表全产品页面、截图/像素、生产工作区、实际同步代理、实际供应商账户或所有系统主题组合均已验收。同级协作者可直接引用此准确提交的上述范围和实际证据，无需重复做相同验收；后续改变画刷解析或相关控件时应复验。

## 原始 RED 与修复证据

原候选定向运行，第一次 Light 通过；Dark 在 `main-card-stroke` 首次出现错误，只有 1 个完整转换、27 次画刷检查，程序自然退出 1：

| 路径 | 实际画刷 | 当时实际 WinUI oracle |
| --- | --- | --- |
| Dark / main-card-stroke | `#1DFFFFFF` | `#19000000` |

WinUI 1.8 原生 `generic.xaml` 已核对：Dark 原生主题字典键为 `Default`（CardStroke 为 `#19000000`），Light 为 `#0F000000`。原产品只按裸 Dark 查找，漏掉原生 Default 字典，使用了不正确的备用值。修复顺序为精确主题字典、原生 Default 字典，并保留系统 Accent 与资源确实缺失时的既有回退；不把错误产品值改成测试预期，不对测试单独指定替代颜色。

修复后原生 oracle 实际读取：

| 资源 | Light | Dark |
| --- | --- | --- |
| Card 背景 | `#B3FFFFFF` | `#0DFFFFFF` |
| CardStroke | `#0F000000` | `#19000000` |
| Primary 文本 | `#E4000000` | `#FFFFFFFF` |
| Critical | `#FFC42B1C` | `#FFFF99A4` |

真实新收据：`passed=true`、`transitions=3`、`brush_checks=78`、`phase=complete`、`check=complete`、`real_xaml_theme_resource_oracle=true`。无实际 agent、provider、全页面导航或像素测试。独立随机 smoke profile、volatile HKCU 和临时目录；不是用户真实工作区。

## 可复验命令

从准确提交的独立源码、已配置的具备 Windows App SDK 头文件及运行时的 Release 构建目录：

```powershell
cmake --build <owned-build> --parallel 128 --target CloudSyncDesktop CloudSyncDualCapacityViewTest CloudSyncR27WorkspaceOptionsTest
<owned-build>\CloudSyncDesktop.exe --smoke-theme-brushes-only
<owned-build>\CloudSyncDualCapacityViewTest.exe
<owned-build>\CloudSyncR27WorkspaceOptionsTest.exe
```

使用独立 TEMP/TMP、独占新 trace 文件（`CLOUDSYNC_UI_TEST_TRACE`），仅传一个 smoke 参数；不设置退休或真实 workspace 参数。入口自身创建随机隔离注册表/临时目录，结果 `theme-brushes-result.json` 保留在该次独有 smoke 目录。应校验自然退出及结果字段均符合预期；没有真窗口资源结果、跳过或启动失败不能计作 PASS。主动保存实际退出码、结果及构建日志；不使用测试替身推定产品运行成功。

## 实际制品与收据校验

以下 SHA-256 均来自实际执行时保留的制品或日志，不是预期值：

| 证据 | SHA-256 | 结果 |
| --- | --- | --- |
| 原 RED Desktop（11,769,344 bytes） | `C83CDC283BEF327F3C9DEEB19B56F2556199487F7D367AFDEDEADAAC79981402` | 退出 1；保留 |
| 原 RED JSON | `DC5103ACE9A4FDFC72F18DDE0CCBF0CAE973B0D96B10041C59B748E2DE776886` | 1 转换 / 27 检查 |
| 原 RED trace | `E601AFFF865F3DDF529F41DD523F71E7BEE9C1B65A9A69E343BDF5A78B5170EF` | 实际 WinUI 资源加载及 HOLD/RED |
| 修复后 Desktop（11,770,880 bytes） | `6ECC3B0AAD72E0B72FB2107BEEF9339AA76230FB42C7534696E3D97A902A1142` | 退出 0 |
| 修复后 JSON（549 bytes） | `CB2CC3E87AA0063097B6892F70D292F85FE4E3549D6ED408EC3C12ED3F54B997` | 3 转换 / 78 检查，PASS |
| 修复后 trace | `E5E7E53F3ED7E5996058AF15DBDF7BAD965C9D4BF53116033C0E7D4C27D6DAF4` | 实际 WinUI 资源加载及 PASS |
| 修复后 Release 构建日志 | `8897ADB0C935B49F9EA2D6322DE7702411DA2DCB1AE9281CB8D53967AB39CD47` | 编译与链接退出 0 |
| R2-7 Workspace Options 契约 PE（51,200 bytes） | `C52859EA72B70C137B0AE4E429E233FEB10447F717C56322A5798563F42BC987` | 实际退出 0，离线 route scope |
| R2-7 契约运行日志 | `471C1208AD1CAEDF9A943AE26EAE1C1FC8A2536C16470A896DE6CCEF41FC2D5C` | 实际 PASS |
| Dual Capacity View 契约 PE（182,272 bytes） | `7D01FA371CD09805FF84DAA4EFE5973FFC9634AB892202FE43985215ECABA03C` | 实际退出 0 |
| Dual Capacity View 契约运行日志 | `F7E4F1BE42F9B9DF5B71CA7A589D5D325AFE902567FCB35EE1850B20CBA7A67A` | 实际 PASS |

范围说明：旧真实 RED 不删除、不计作通过；修复后完整实际复验才计 78/78。两个契约程序不是 78 画刷断言的一部分。原始 fixture Git blob `31ef77c84d8beb0c443dd2cb9a954457d845d3d1` 与最终主线相同；修复后解析器 blob `b33942ea355430c1235c34c3431cf8d2315283e9`、入口 blob `ed0a9c07a01202c2d0d1f19a5ed4d18084e68417` 与实际编译源码相同。