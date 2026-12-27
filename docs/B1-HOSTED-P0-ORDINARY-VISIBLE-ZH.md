# B1 P0 已提升专用 hosted 宿主的普通可见 UI（单次 exact artifact reuse）

与人工真实 UAC 验收独立：已验收的修正后 x64 0.1.0 artifact17986610123 和历史实际0.0.99 artifact17976834058。精确旧/新 SHA、版本和代际见 `B1-VISIBLE-P0-ARTIFACT-WITNESS-ZH.md`。不重建、没有运行时账号、没有网络同步或用户真实资料；Github Actions 分支测试限定一次一个真实语言，默认中文。只有 root 另行明确批准才 dispatch，本源码不发布或修改 main 产品。

- 第一步实际 host 资格门：windows-latest GitHub hosted x64，实际当前 session 非0、交互、已有有效 elevated administrator Default/Full token、实际 active input desktop 为 Default，UIA和自有Job编译载入成功。未满足即 HOLD，不下载大包。不会登录其他用户、不建管理员、不改变UAC/系统策略、不打开secure desktop或代点同意。不把已经提升的普通安装界面当真实UAC测试。
- 两个实际既有artifact固定run/id/name/archive SHA/size，下载后只取唯一预期EXE/build.json，精确 setup SHA/bytes、源/版本/代际与stage pins。仅取用旧已验收和新已交付的安装器，不重新 build；安装过程实际同一机器。
- 正常可见安装/卸载进程在新建自有Windows Job中从启动前即绑定（JOB_LIST；无kill-on-close、无breakaway允许、无token变化），仅自有Job实际PID及绑定的可见HWND发现普通向导；只在 Default input desktop 对唯一可见、启用、同进程、同根UIA语义 InvokePattern 操作已知页面按钮。未知模态、非本地化标题、未标识按钮、页面无变化或归属改变 HOLD，绝无 raw keyboard/mouse/BM_CLICK、强停或无声安装回退。实际窗口语言/文本、动作和PID/birth单独新JSON；真实 root+wizard exit 和 Job process list0 才自然终端，restart3010不冒称成功。
- 基线0.0.99→新0.1.0实际 install/upgrade，指定独立普通可见任务 desktopicon（不是默认选中测试），实际机器版号/agent/desktop/代际manifest/8 COM/快捷方式/同一合成文件SHA；候选真实普通卸载的No取消需机器快照逐字相同，然后真实Yes卸载自然0及初始状态相等，不重复旧静默验收。若不满足停止，保留现场。
- 实际 normal Explorer 打开新专属合成目录并用精确新HWND和Shell COM Folder path确认，读对应Explorer进程模块，不注册扩展、不改Explorer设置、不手动加载DLL。实际新/旧模块可见才记录（backing file hash不是内存hash）。正常关闭自己确切合成窗口使用WindowPattern.Close；不强停Explorer/dllhost，未确认的窗口不触碰。实际旧/新模块即便可见仍不足以证明完整Shell/Thumbnail功能、旧进程最终自然退出，故 loaded-generation 全矩阵始终独立HOLD。没有读取到实际模块同样明确HOLD而不是跳成通过。本次普通可见界面通过不改变真实UAC human-only HOLD、全时间控制台不可见或实际新ARM64 scope。

源码/AST检查不代表运行。当前未dispatch、未下载两个大归档，需独立peer和一次root明确批准。若真实 UIA不可操作Inno控件或Job约束不支持，保留实际HOLD，不绕开。
