# Windows 不同代 Explorer 已加载时的机器级升级验收（尚未执行）

当前已取得真正不同 Shell generation 的两份普通 x64 Debug 无签名试用包，绝不是只有 CLI 改动的同代对照。**只在用户明确允许、可弃 Windows 11 x64 交互测试机、没有现有 CloudSync/真实同步根/真实账号时执行。当前 WVM 保留已有 CF 根，不是此目标。** 不自动提升、关闭 Explorer、终止用户进程、禁用 UAC 或重启。签名发布的真实不同代测试尚未取得证据，仍须保持 CI signed-release HOLD；旧 legacy per-user 测试原样保留。

| 对照 | 实际 Setup（WVM 独立目录） | SHA256 / Bytes | generation manifest SHA / Bytes |
|---|---|---|---|
| 原 1742f03 | `D:\Users\azusa\CloudSync-resume-20261226\package-normal-1742f03-debug-r1\installer\CloudSync-Setup-0.1.0-x64.exe` | `7A8393972FEFB32296F20CF28216C1477061C02DD86BBCEFA56EEFBB0D6BB7CA` /255194996 | `2184C6DA3AB233A5DE107E13E4064F9E2BCF14C09E7F37080573C6E345DA0AE5` /1500 |
| 新 e8a151a | `D:\Users\azusa\CloudSync-resume-20261226\package-normal-e8a151a-debug-r1\installer\CloudSync-Setup-0.1.0-x64.exe` | `BAA7889FE299B535A3764C9C0EE222A2171D980719048542767A51F7F4E8EA19` /255235319 | `4F47D4378705A787DB6FA93F3D37A2E1439F0DEA9DA1529B8CA7383F8B4FBF2C` /1500 |

原/新 Thumbnail DLL 确切不同（`BBB6AA6D5B009004763DE330699288784063880339F07B2EBE42E2FB1D8E2058` → `21DFC7C0BC8F63E3ACD67559855F7126684320E9711FBFDCF503EA1DF5D7E390`，均 572928 B）；Shell/Host 原件一致但注册路径不同。各自真实 compiler-membership.json、stage-membership.json、manifest 在 installer 输出同目录 `shell-generation-proof-<uuid>` 下保留。复制两组 Setup/sidecar/manifest 到测试机独立受保护输入目录，实际逐项确认 exact SHA 与大小，不使用未知下载或让不同路径替代。

## 有人参与的验收序列

1. **初始干净机器。** 独立同一交互用户，正常管理员提升由用户本人完成。核实机器 HKLM64 exact CloudSync marker/COM/verb、Program Files CloudSync、ProgramData witness 和两个公共链接均不存在，当前用户无旧 CloudSync profile/root/active process。若有任何现存真实数据或未知归属，停止。只创建独立人工合成数据于测试机的自有路径；记录所有人工文件的 SHA/bytes/完整物理 ID；正常机器安装器的 `/NORESTART` 明示，禁止静默自动重启。不要用普通测试机伪装 GH hosted 环境变量。
2. **安装旧包。** 由用户同意正常 UAC 并启动 exact 1742 Setup，记录真实退出及日志。确认固定 Program Files 全机路径、old marker、COM、verbs、13 generation member + manifest 字节逐项合法、普通程序文件和公共链接，安装过程实际辅助控制台窗口观察结果。未安装成功不继续。当前登录用户是实际 owning token，不查另一用户 HKCU。
3. **实际旧模块加载。** 使用真实 Explorer 打开专用人工 fixture 的文件夹，使受支持的人工 PDF/video placeholder/provider 走真实注册入口并生成缩略图。当前无真实账号；如果已有可独立受控的 CF fixture 尚未验证实际 thumbnail association/worker，保持 HOLD，不能用 LoadLibrary 测试进程冒充 Explorer。只接受同一 session 的真实 `explorer.exe` 或实际 COM `dllhost.exe` 载入原代的 `CloudSyncThumbnail.dll`；用只读模块路径/PID/birth 精确证明，不截图猜测。若程序自然卸载模块或读不到，重新取得新的合法测试机会后单次执行，不能强锁用户进程以制造已加载。
4. 用 `tests/windows-machine-distinct-generation-witness.ps1 -AttendedDisposableMachine -ExpectedComputerName <测试机名> -Phase OldLoaded -OldManifest <原清单绝对路径> -OldGeneration <原SHA> -NewManifest <新清单绝对路径> -NewGeneration <新SHA> -ActorPid <真实Explorer或COM surrogate PID> -ActorBirthFileTime <实际UTC FILETIME>` 只读生成 witness。PID/birth 以真实 `Get-Process` 所得开始 UTC `ToFileTimeUtc()` 为准；不得同名替代。此脚本只向 stdout 写特定 CloudSync marker、COM、verbs、已知 core SHA、单一匹配模块路径；不执行安装、无 UAC、无 registry 写、无系统修改。未经当场授权不要执行。
5. **保持 actor 不人为停止。** 活跃 `cloudsync.exe`、Desktop、ShellHost 或 Worker 必须正常退出并让 own fixture 达到可安全升级状态；若实际 Cloud Files 根需要持有活动进程，按独立生命周期验收规则处理，不能把拒绝升级做成成功。旧 actor 必须保持真实旧 Thumbnail 模块，随后用户手动启动新 exact Setup。记录 Setup log、退出码和实际辅助控制台。若自然卸载旧模块/替换 actor，在证据中记为较弱结果，不能声称「已加载贯穿跨代」。不为了通过而改变 guard。
6. **新包确认。** 同一 actor/PID/birth 运行 witness `-Phase NewWithOldActor`；它必须仍看到原代 `%ProgramFiles%\CloudSync\shell-generations\<old>\CloudSyncThumbnail.dll`，并核原/新代目录全部成员真实 hash、new marker、八 COM 路径和原 verbs 指向现行 CLSID、旧字节未被覆盖。然后由测试机实际 Explorer 正常操作新的独立文件触发新 COM，真实新代 module 路径和缩略图才可证明新代码已使用；COM 注册值不等于新模块已加载。若 Explorer 缓存旧代而未自然加载新，保留实际结果与待办，不强制结束。
7. **取消卸载。** 在没有更改应用/根/文件的条件下，以 `NewWithOldActor` witness 保存基线；用户启动最新 uninstaller，在正式 Yes/No 确认时选择 No。等待自然退出，`-Phase AfterCancel` 输出应与基线除 phase 外一致；独立比较公共链接、ProgramData owner witness、CF root/leaf、fixture 原内容和 ID。不同项即 HOLD，不能以脚本只读证明真正取消已测试。另用自己的活动 sync root 观察真正拒绝卸载 stage 和所有前后证据，正常断开并验证还原文件与反注册，不删真实根。
8. **确认卸载。** 只有已确认根、占位叶、owner witness、数据均安全结束时，用户再次明确批准，正常 uninstaller `/NORESTART`；`-Phase AfterUninstall` 只读核 marker / COM / verbs 均 absent，独立核应用核心、链接、ProgramData 清理及 synthetic fixture 原字节保留。加载旧代文件若需自然重启才能删除，报告 pending restart/仍存在；不能以旧目录残留作任意强制删除。不自动重启。仅在用户另行进行正常重启后复核 owned generation 残留；任何未知文件原样保留。

该 witness 仅源级 AST 合格，未在当前 WVM 或任何机器执行；它不覆盖真实 root/leaf、UAC、签名、真实新 thumbnail 输出、隐藏控制台完整观察或新账号。正式签名发行需使用两个同真实 publisher/带受信任签名和时间戳的不同代正常包，并完成同一实际序列，不能以 unsigned Debug 试用或同代重装替代。

## 跨版本与实际界面补充检查

- 分别使用 x64、ARM64 原生 PowerShell 7.4 和对应架构包。跨版本每阶段都给上述 witness 加上同一组 `-OldVersion <旧版> -NewVersion <新版>`，使用实际递增的数字 AppVersion，核对 HKLM64 卸载项 DisplayVersion。上表两份 0.1.0 只适用于不同代测试，省略版本参数时 versionChecked 为 false。卸载后还要求卸载项消失。
- 两种 DLL 分别以 `-Provider CloudSyncShell.dll` 和 `-Provider CloudSyncThumbnail.dll` 执行，所选 DLL 的两版 SHA 必须不同。通过实际右键菜单或缩略图触发加载。每种 DLL 分别保存 OldLoaded 与 NewWithOldActor 的 PID、birth 和 SHA，逐项比对。上述第 7 步取消后、确认卸载前，在单独获准的测试机正常重启后，记录系统启动时间，重新触发真实操作，传入新 actor 身份运行 `-Phase NewLoaded`。要求只加载新版同名模块，此阶段允许旧目录已清理。脚本自身不证明已重启、操作成功或前后采样之间一直驻留。
- 普通用户从交互桌面启动已核实的安装器，传入 `/LANG=chinesesimplified /NORESTART`，正常完成 UAC。分别在中文安装窗口、安装结束后从公共快捷方式正常启动的 Desktop、中文卸载窗口打开时执行以下只读采样。卸载沿用安装语言。每次替换为对应阶段 ChineseSetup、Desktop、ChineseUninstall。由测试人员核对进程树，使用实际窗口所属进程的独立可信映像 SHA，Inno 临时子进程不能用外层 Setup SHA 代替。缺少可信对照、窗口变化或无法读取时保留 HOLD。

```powershell
./tests/windows-machine-ui-witness.ps1 -AttendedDisposableMachine -ExpectedComputerName <测试机名> -Phase ChineseSetup -ActorPid <窗口进程PID> -ActorBirthFileTime <UTC文件时间> -ExpectedImageSha256 <窗口进程映像SHA256>
```

窗口采样仅确认主窗口响应、安装和卸载标题匹配语言文件。另存人工界面截图、清单与 UAC 记录、全程观察辅助控制台有无闪现的结果。手动启动 Desktop 不证明安装器自动启动。上述新增步骤均待实际验收。
