# B1 P0 x64 可见安装升级：独立真实人工验收卡（仅测试源码）

本卡不触发 CI、安装、卸载、UAC、进程退出或任何权限修改。`tests/windows-b1-visible-manual-witness.ps1` 是只读证据伴随工具，不是自动执行或自动 PASS 的测试软件。需要一台获明确授权的、可丢弃、无真实用户数据并有人员现场操作的 Windows x64 Default 桌面。无人操作的 GitHub hosted 当前不合格；没有人员／安全桌面不能观察／身份不明均 HOLD。不创建测试管理员、不调整 UAC 策略、不使用 SAFER 假令牌、不强制停止 Explorer 或 DLLHost、不强制重启。正常用户实际需要管理员批准时必须由现场人员本人处理，不使用输入自动化或代签。

## 确切输入（仅现有产物，不重新构建）

| | 历史真实旧版本 | 修复后已交付新版本 |
|---|---|---|
| 来源 | 764304e97f65ed60e2390bfc3ee9c19542c2f9c7，历史测试压包版本0.0.99 | 263f4937949fbb1ddf9638ca7a29ddbf505b9f00，0.1.0 |
| GitHub run/artifact | 52110774520 / 17976834058（b1-baseline，x64） | 52134169879 / 17986610123（正常 corrected x64） |
| archive SHA/bytes | 2a261a6d7691a251ac75ef09c118ff5caf444b637a0b55a49d468feee2fcf3e4 / 249421111 | 1a7e65dad154666a9b5958bffd8c233b1fbdb1abbf8f1e398688676ec9a762fd / 250105582 |
| Installer EXE SHA/bytes | 05CE2BE6ADAFE125A18BF5BF372B7AEF0FA9FFCADC130ED9A2135EBEE03C5DD2 / 249914331 | F1309CBEA421DE9A97DE2808F3BABC17924FDD8D532098E3603BC20A35DC79DB / 250638787 |
| Agent SHA | B232FC8A64BB0BD6E9E2FD69C029334A107E828E78945AB5393A3F1BD3E628A4 | D50BE4CBFE5D041314EFE6F2D91DA825A61FA7606B6EF6C164D81AC2E9ED6218 |
| Desktop SHA | B6C877E57FB753B6B2E96FF1480AE4F1DE07031F0FA179A9007538900EC1E02F | 4A6ED9DCE926D20192E80E3D2324CC9D23E6496D19CEB492A0D6F8751C60C726 |
| Shell generation | 84870223e11651f4bf94ce9042fb6745d3eafab50d8907cdf6d7ca30cf0ec129 | 299777c113ae1a7a5d14821c06df4a45d774e57a328f3d50d093870aed272260 |

旧0.0.99 pin 来自已实际接受的静默 evidence17978060896 归档 SHA24E191DF2F264A0ABF00B0DDf3DF4DB576D8C8253BB837DB367C947C442BC2A4/85224；新0.1.0 来自52134169879实际安装/配套GUI/Native3/3/正常卸载通过证据。旧和新agent、版本和generation明确定义为不同；不能用a11同版本重装代替跨版本。当前不下载旧大归档，不运行脚本，不派发workflow。真正授权后需从精确已验证归档取唯一EXE、同名SHA文件及build/manifest记录，不混不同来源。

## 执行与判定（现场人员完全控制实际向导）

1. 在干净专用 VM 中由现场人员准备两个精确已校验EXE、一个新 `cs-b1-visible-<32位小写hex>` 证据目录和一个新 `cs-b1-visible-fixture-<32位小写hex>` 文件夹（非用户目录、非现有工作区）。仅合成文件，记录内容SHA。首次以当前真的非提升登录会话运行 witness `-Phase Preflight`，必须观察真实TokenElevation=0/effectiveAdmin=false、真实split Limited或普通Default、EnableLUA=1、PromptOnSecureDesktop=1、当前实际 consent 策略要求同意或凭据，且旧CloudSync安装/注册状态完全不存在。若不合格停止。不在无人运行环境通过修改策略或新建管理员来制造这个前提。
2. 现场人员从普通桌面双击旧0.0.99安装器（无 `/SILENT`、无 `/VERYSILENT`、无自动提升switch）。标准UAC由本人处理。确切普通launcher PID/birth、向导实际窗口PID/birth/HWND须由现场人员在授权专用VM实际识别。witness `-Phase Window -PackageRole baseline` 固定实际窗口class/title/elevation，验证确切launcher image SHA和同会话实际ancestry；如果AppInfo broker使关系无法确认，不从标题、时间或不同PID猜测，范围HOLD。现场人工记录正常UAC出现、同意/取消、实际中文/英文显示及操作；witness不进入或读secure desktop。另一独立干净快照测取消，前后State相同，不冒称已有静默拒绝是UAC取消。
3. 实际旧包安装选择机器级固定路径；普通界面语言中文/英文任选本轮一项，另一语言独立真实可见证据方可通过。允许正常操作完成前运行 `-Phase Terminal` 绑定同一已见窗口/launcher，等待自然终止两条确切handle的退出码；无强停、不重试未知。该receipt明确 `completeTreeProven=false`，仅证明绑定两进程自然退出。实际安装日志、完整正常进程树终端和前后State仍需独立现场核对，不能把外层exit0当整个安装成功。用 `-Phase State` 记录实际版本0.0.99、旧agent/desktop SHA、旧generation、8 COM实际指向旧generation、manifest SHA、正常机器级路径，合成文件SHA不变。
4. 现场人员正常打开专属合成文件夹的Explorer，正常触发产品实际Shell/Thumbnail功能（不能手动LoadLibrary或用注册表指向替代实际加载）。witness `-Phase ExplorerModules` 必须查到实际可见 `CabinetWClass` HWND归属、Shell COM `Document.Folder.Self.Path` 精确合成路径；仅读取现场指定同会话的Explorer/原生dllhost PID、birth和其实际模块表。记到旧代际DLL与 backing-file SHA；没有实际加载就是HOLD，不把文件存在当已加载。模块表中的路径+backing-file hash不是内存字节hash；如旧文件不可查询HOLD。记录实际窗口行为，保留旧 Explorer/DLLHost 不退出。`-Phase State` 保存升级前机器状态。
5. 现场人员普通启动新0.1.0真正可见升级、本人处理标准UAC、记录实际向导文本和正常完成／自然退出（Window/Terminal按上面的同一严格入口）。不得关闭旧进程来制造“可加载”。若产品合规阻止升级而不是允许，记录实际地面真值 HOLD/拒绝，不更改admission；不能宣称跨版本通过。真实成功后 `State` 必须见版本0.1.0、候选agent/desktop SHA、8 COM使用新generation、manifest相符；旧同PID/birth的真实加载仍在且旧DLL backing-file保持；新独立实际Explorer会话（现场正常开窗或正常退出并新开，不杀进程）确实加载新generation及实际功能。若Windows共享Explorer process导致无法获得独立新进程，HOLD，不更改系统Explorer选项。旧会话自然结束后记录真实代际清理，不强杀、不要求自动系统重启。
6. 实际普通可见卸载先取消（人工点No/否），同一确切uninstaller PID+window，终端与before/after完整State及合成文件SHA；只认真实实际取消，不从已有 silent admission denial推导。然后实际正常卸载，终端0、机器快照与初始一致、合成字节不变、无实际新增残留产品/CF registration；记录过程中实际辅助控制台/重启提示（只能依据可观察事实，无提示不得声称全时间绝无控制台）。任何未知状态保持现场证据，不手工清注册表、用户设置、目录或外部进程。

## 证据命令和限制

每次调用都加 `-RunDisposableMachine -OperatorPresent -ExpectedComputerName <实际专用VM名> -EvidenceDirectory <既有唯一根> -Label <唯一阶段名>`。`Preflight`/`State`/`ExplorerModules` 给 `-FixtureRoot/-FixtureFile/-FixtureSHA256`；`Preflight` 给两EXE路径。`Window`/`Terminal` 给 `-PackageRole baseline|candidate|uninstall -RootPid/-RootBirth/-WindowPid/-WindowBirth/-Hwnd` 及该EXE路径（卸载使用实际固定 installed unins）。`ExplorerModules` 给 `-WindowPid/-WindowBirth/-Hwnd/-ModulePid/-ModuleBirth`，模块所在进程可以等于Explorer或确切native dllhost；不能从另一个无关窗口推断属于合成工作区。Birth 使用 UTC FILETIME。Windows普通桌面可见窗口title不会证明secure desktop上的UAC；专属fixture Explorer window和实际模块位置也不证明缩略图内容正确，需现场功能观察。所有JSON CreateNew，无覆盖，`observationOnly=true`。如果实际现场不能逐项提供上述证明，按项 HOLD，不合并成假PASS。该脚本无需给真实用户权限、账户、profile或WVM做任何改动；当前仅源码/AST，未执行任何observer或安装。
