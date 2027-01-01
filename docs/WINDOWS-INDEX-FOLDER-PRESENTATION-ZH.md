# CloudSync 工作区索引内部目录的 Explorer 呈现（2027-01-01）

## 用户契约

工作区保留目录实际名称仍是 **.cloudsync-work**，不得改路径、数据库位置或用户数据。Windows 上已合格的真实内部目录在排他 Workspace owner/双根 owner 已取得并核验物理身份后，增加 HIDDEN | SYSTEM（保留其它独立属性）。desktop.ini 为 UTF-16LE BOM、HIDDEN | SYSTEM，准确指定：

    [.ShellClassInfo]
    LocalizedResourceName=CloudSync 索引目录 （请勿删除）
    IconResource=<共享已安装CloudSyncDesktop.exe绝对路径>,-247
    ; CloudSync-managed-index-folder-v1

已验证共享 PE 资源不可用时只能写独立名称（不写虚假 icon reference）；待正常安装资源出现再修复自有文件。图标嵌入一份 Desktop 资源247，无每个工作区整份 ICO 副本。紫色 Fluent 文件夹、白色无中央符号的现有品牌云（用户已否决此前蓝文件夹配紫云），保留固有文件夹比例，无外部白边/多余横向留白。生成脚本 windows/assets/make-index-folder-icon.ps1 共用 Index/SyncRoot 两个角色；正常 make-assets.ps1 生成，app.rc.in/CMake 自动嵌入。

同步根目录另外使用同一轮廓的蓝色 Fluent 文件夹、白色空云（独立共享PE资源248）。此图标只走所有普通/selection/joint新根与受控rejoin共用的 SyncRootManager IconResource 入口：安装相邻Desktop模块实际存在组248并可解码两个Shell HICON后引用 `,-248`，旧资源或不可解码时保留原引用fallback。普通同步根不写desktop.ini、不添加HIDDEN/SYSTEM、不强行重新注册既有根；既有根资源更新仍服从原有所有权/生命周期保护，不能仅因换图标触发schema升级。

## 所有权、局部错误、不变式

- 不增加 Workspace 重要业务依赖。只在取得现有 owner locks 且物理身份确认后的真实保留目录工作。read-only shared Workspace 不写，初始未持锁 preflight 仍保持原有无锁布局约束；不主动扫描或修饰真实用户现有工作区。
- 使用无召回/不跟随reparse的实际身份检查，既有普通单链接 desktop.ini 必须是本功能准确生成内容方可更新，不能宽泛认可任意旧 INI。当发现不明文件/硬链接/非canonical配置时保留其字节，不通过 SYSTEM 属性新激活未知 Shell 设置；可隐藏目录，美容失败非致命，不阻断同步。
- 只在本次生成元数据实际改变时通知 Shell 项属性，不重置 Explorer、不修改全局显示隐藏/系统文件设置、不注销真实同步根。定位资源只读映射 PE，绝不执行候选程序。
- strict Direct-S3 enrollment draft 的旧版可仅有 instance.lock；新增的 desktop.ini 必须逐字重建一致、H/S、普通单链接真身份、可选且只接受共享安装候选 CloudSyncDesktop.exe,-247；既有准确旧引用不因安装更新/暂时旧资源不可提取阻断strict layout，新建/更新引用仍必须现场有真实247；除此之外任何未知物品继续拒绝。state 限定文件名单、数据库及排他锁协议不改。

## 验收与版本

- 用户纠正后的V14真实PS5.1生成：紫白247 ICO SHA714336358AF3EBE9715681F4151955BB4E0551D38F262915491DB3F515C26353；蓝白248 SHA059AF7E3A52CAC9CD522CE650435669C5FE2C99228EB2FB103B14133983E3EE3；两组各10原生尺寸16/20/24/28/32/40/48/64/128/256，所有横向alpha边界精确、外部半透明白halo0。独立CMake x64 resource-only实际PE逐帧读回两组与ICO精确匹配，旧V12 77组完整保留；不是完整Desktop产品运行验收。真实资源248选择fixture返回 `,-248`、缺248的旧V13返回 `,0`。
- R6（合并上游前）实际产品测试6/6自然0：完整Workspace owner/只读不写、foreign保留、DirectS3严格两项、CFAPI真实注册排除后重开、EX实际239属性出现/解除/保留独立冲突0x281。CFAPI使用V13仅证明247资源有效与行为，不证明最终V14颜色的正式产品PE。

- 最终V14完整产品 x64 CMake Release 自然0：CloudSyncDesktop.exe 10718208B SHA63C0D20B4ED13ABF102987EA478104B800755546251BCCFDDDA2B4D72363189E；真实PE资源逐帧读回原V12全部77组无任何变化、247/248两组各10帧字节精确匹配已验ICO，验收报告 SHAAC253C7B989DD58426CD4628DCACCAB3D637CB68C503424C47F54C8C835E68B3/133186。旧V12/V13实物保留。
- 针对最终V14产品PE，真实独立Shell COM：新内部目录H/S attrs0x16、INI0x26，zh-CN/en-US线程均显示指定中文、IExtractIconW位置精确为 V14 Desktop,-247、两尺寸HICON成功。仅合成目录，无安装或真实用户路径变更。
- R7合并后实际产品native+shell_lifetime测试exe SHAD0133FB50037ADE3B5E91D2B814734563482F3762C5EB3E600E9A2BC868AAFA0：同一合成测试父进程+两子进程自然0，旧V13安装伴随资源的既有普通根 WinRT ById/ByFolder 实际保持旧模块,0；V14新注册根 WinRT ById/ByFolder 真实读取新模块,-248、两尺寸HICON解码成功；旧根重连不强迁，所有普通同步根H/S clear且无desktop.ini，两根真实注销且Registry/CFAPI/ById/ByFolder均确认absence。实际回执 SHA D9CC8CC70A5D8D4B3E4C8B20B735C6B6193F352703C60CB96514629BFE544BF5。R7独立EX239亦自然0：真实Busy、239出现、释放后239消失且独立冲突flags0x281保留。未运行真实用户workspace。
以下为被用户否决的V13蓝文件夹紫云历史验收，仅供工程变更追溯，不是最终设计。

- 真实 Windows PowerShell 5.1 构建资产：ICO SHA B41E1988A00FE5C6F2565F44AB6EB010003E3815811B96BB85174E58D4EB02FB，10帧16/20/24/28/32/40/48/64/128/256。全部alpha横向0..size-1、自然folder纵向比例、白半透明halo=0、角透明。生产生成器预览 SHA 2AF3556CD2E981A3DAF08917E5F5066FB27320015D424C6FA9F5C95102BAF910。
- V13 x64 CMake Release 自然0，CloudSyncDesktop.exe 10694656B，SHA6E44B4CB25110009B2A20E78C285496A7F3548F0831A450CF10CE22D7A1B4C10。实际PE资源247的10帧PNG bytes精确匹配实际ICO；旧v12全部77资源组每帧字节SHA比较差异0。旧v12真实EX资源239与旧exe未覆盖。
- 独立实际 synthetic Rust/Win32 helper（普通真实文件身份与锁前提的孤立小夹具，不是整个Workspace owner）通过保留额外属性、UTF16 exact、首次创建、模块升级、相同内容不重写、暂不可用仍保留既有合法引用、未知INI/多链接sentinel拒绝与保留。
- 针对实际新V13 Desktop PE 的真实 Windows Shell COM：folder attrs0x16 H/S，desktop.ini0x26 H/S；GetPrivateProfileStringW exact中文名和真实共享PE,-247；线程 zh-CN 0804 / en-US 0409 分别 GetDisplayName exact指定中文；IExtractIconW GetIconLocation 两次HR0且index=-247、module exact，实际16/48 HICON均成功。未修改机器语言/Explorer设置、未安装、未运行真实工作区。
- r5 已在统一integration解冻后落新 Workspace owner/RootClaims 入口、strict draft只认可owned INI、真实CFAPI excluded work/reopen/注销显式fixture；该轮新主crate验收后来由R6实测完成。上述独立helper与Shell/PE验收不可代替完整Workspace集成。更改本专题时同步更新 AGENTS.md 导航和实际回执，不用源码截图代替实机。

补充实际原生CF排除交互独立证据：使用合并build中真实新native archive，在新专用已真实注册CFAPI synthetic root 中构造本功能精确目录/INI并调用实际 cs_mark_work_item_excluded。前 work attrs0x16、INI0x26；native HRESULT0后 work attrs0x00180416、实际 cs_is_local_excluded_handle HRESULT0、INI0x26保留。真实排除反馈 id9001、transfer flags256；同一excluded work目录真实 Windows Shell正常显示名仍是指定中文且IExtractIconW精确引用实际V13 Desktop资源-247，HRESULT0、disconnect/unregister0。这证明两项呈现并存，完整产品入口后续已由R6真实验证。

另用独立真实CF root 验证已有目录升级：从 attrs0x10 的普通内部目录先通过既有排除接口标记真实excluded attrs0x00180410，再按装饰策略增加 HIDDEN 后0x00180412、新建INI并增加SYSTEM后work=0x00180416、INI=0x00180026，保留原CF标志，localExcluded HR0；原排除反馈flags256、实际中文显示名与V13资源-247完全正确，清理0。该 native 产品API对照支持既有合格目录升级，且后续R6已实际验证owner入口。
