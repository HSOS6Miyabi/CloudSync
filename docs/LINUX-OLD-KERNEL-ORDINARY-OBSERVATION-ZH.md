# Linux 老内核普通同步观察兼容策略（OUT-23 普通子范围）

主线基线 c9fcc31f6332068681651dccd597cc5fe8b9ed09。

## 已实现的普通同步路径

- 公共 Observer::start（crates/base/src/observer.rs:140–）使用 notify RecommendedWatcher，Linux 下普通已物化文件由 inotify 通知。
- Direct、Google Drive、OneDrive、WPS、LocalPair 启动普通 watcher 失败时已有 interval polling；Restic 普通与挂载工作区已有 metadata scan，并会定期重试 watcher。
- 因此无 fanotify 的普通同步无需另造扫描线程、锁或第二次文件遍历，仍沿用现有 worker。
- mini monitor 当前仅为纯状态机及 Linux OS adapter 原型，并非已接通生产的 mount 生命周期监视器。现有 /proc mount topology fallback 与普通观察机制独立。

## 本次候选

普通观察选择契约只依据已证明的 fanotify FID capability + 已启动组、已启动 inotify、已配置的周期扫描；按此顺序选择，否则 Unavailable。通过探测并不等于实际启动。

不具备真实 on-open hydration 能力时不能宣称支持按打开水合、不能以空占位符冒充已物化文件；此候选不改变任何已有 hydration、访问控制、目录身份或删除保护规则，也不创建或注册占位符，不涉及额外系统权限。

实际 Linux 老内核资格待合法隔离主机执行普通 worker 的已物化文件创建/修改同步，并核对工作区实际正常；不能以纯选择器单测冒充 OS 实际测试。

## 精确局部证据

- 源 base blob 8ccd6712dcf2566fa137266156f92cf2a17d7a63，post blob ffeb370816e64ef9d2ee37994b941b64c2b258c0。
- 仅一个模块 +85 行，无依赖/热路径调用变化。独立 rustc --edition=2021 --test 成功；筛选 ordinary_observation_ 实际 2 pass、0 fail、10 filtered、自然退出 0。
- rustfmt --edition 2021 --check --config skip_children=true 退出 0；git apply --check 退出 0；未修改 canonical worktree。
- patch SHA256 8929B3CE65C042EED546A1D5E71A033A0FF6B461579557072534737D1D6F0AB0；候选 SHA256 423FE2DB69BF13753FDC1EB55244BC7EC27D8B0B7387724FC581AB98584E1434。
- Windows 本地主机纯 Rust 试验 PE SHA256 B5386F51748D97184EDB3CBE22F23AF6DA35F744DE1503079CDBB14EAC5F325E，不代表实际 Linux syscall 或生产完整构建。