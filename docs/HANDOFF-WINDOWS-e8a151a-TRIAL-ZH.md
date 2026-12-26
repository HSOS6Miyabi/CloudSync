# 最新 Windows 中文 Debug 试用安装器（e8a151a）

实际产品源码 `e8a151a1bb47c961afb41783661ae77212efa17a`，主控正常同步已核远端 main 同一源码。标准 Rust/H3 普通构建和 MSVC Desktop/Thumbnail 实际自然退出 0；主控汇报最新标准 54 次 CLI 实际验收（47 自然0 + 7 预期自然1），六组自有 harness 涵盖普通/Direct Local、FTP/FTPS/SFTP/S3/WebDAV H1/H2/H3；H1/H2/H3 各 8 MiB+77 字节完整与重连，独立总收据 `D:\Users\azusa\CloudSync-resume-20261226\protocol-standard-e8a151a-aggregate-r1.json` SHA `27B54616F5398C7BB88BDD70B209562B0947A8A10EC034A724FB9FE2CD29B41E`/13166。另 MSVC 纯本地优先缩略图策略 8+9 项实际自然0；仅合成/标准范围，不代表真实 WPS、Explorer 安装或 S3 条件写证据；另一次自有视觉测试 RED 仍保持独立记录。此前 1742、e32、8c 的已验证安装包与证据保持历史原状。本页不把后继源码/测试提交冒充此包。

## 本次实际产物及复核

- `D:\Users\azusa\CloudSync-resume-20261226\package-normal-e8a151a-debug-r1\installer\CloudSync-Setup-0.1.0-x64.exe`
- SHA256 `BAA7889FE299B535A3764C9C0EE222A2171D980719048542767A51F7F4E8EA19`；255,235,319 B；同名 `.sha256` 已核；普通 x64 Debug，GUI `/MD`，unsigned developer trial，无可选 Worker/MSIX，未运行安装器、未签名、未实际 UAC。
- 同目录上一级 `package-normal-e8a151a-debug-r1`：`build.terminal.json` SHA `FBD4068FFD8A383D666E86D62E5528B7C9013ACB821A617667FAE8B903D42566`/1123，PID24772 自然0、退出 UTC 2026-12-26T16:53:52.0545108Z；实际 ISCC 56.219s，stdout SHA `2E682B7FFE30E29C5793416710CD58037AEAA155CA39A77D06341C6458A0D459`/138078，stderr 0。
- 暂存 `stage-membership.json` SHA `C32D0488350C2BBBE9E18E16EE4DAB9A7E8373A989E75233A67A10786ED6B0F4`/543948：758 文件、448,966,545 B、缺失/额外/字节差异均 0，10/10 x64 PE；`compiler-membership.json` SHA `63FAF181AD8413F751B7BDD7A86A6922354B023DF3C46FFAAAC0EC612455C876`/229200：721/721 确切压缩输入。此证据不是安装、提取或 COM 生效证明。
- 依赖 `dependency-postrestore.json` SHA `AF8C1AC326989D18ED8AD62EA337282A441ED8CFF5B334B63B8CB054CCDD23E5`/505333：696/696 重新实际核对一致、CRT10 和 GUI5 原件一致，另两 GUI 是实际新构建；新 stage/output，不复用旧产品 PE，无 fallback Cargo。前置 `gui7-preflight.json` 保留全部 GUI pins。正常构建路径仍用 `integration` exact e8a + `root-build-17153f9/h3-artifacts-e8a151a` CLI/captcha + `root-build-17153f9/gui/Debug` GUI，原核 Microsoft runtime 与 ISCC 6.7.4；再次构建须新建独立 stage/output，参照旧文档正常命令，更新上述路径和实际 pin。
- CLI `cloudsync.exe` SHA `914721415309422B2AE2FE17BB65787FCF6B70380D5040068B2FAC5C22629F69`/64908288，captcha `33C2BD46D57AFCC7F43B4F410363EA399EC528A0FC0A2E10497BBDE2F17B8AE8`/8041984；新 Desktop `7AD7F559A97B900D1801EB8C96A42A6312E766A8365CD86F7CF4F270554F2224`/11247616，新 Thumbnail `21DFC7C0BC8F63E3ACD67559855F7126684320E9711FBFDCF503EA1DF5D7E390`/572928。
- `actual-inner-PE-proof-r2/actual-embedded-setup-resource-proof.json` SHA `257AA5B2DD1167A796BFEDBC27A51255CFA1A6B5F513F0F87A7C67C419DD416C`/1185，实际外/内 manifest 均官方 Inno `asInvoker`、`uiAccess=false`；`actual-language-data-proof-r1/actual-language-data-proof.json` SHA `C39A89CB9FA4F2617A46E7CA743272D7A7EC5F587684B9530529A9EB6D5C01E0`/1247，实际 metadata 内英语、简体中文、中文管理员令牌诊断、中文快捷方式文案均存在，未观察向导实际显示。

## 已具备真实不同代对照，仍未验收

新 generation manifest SHA `4F47D4378705A787DB6FA93F3D37A2E1439F0DEA9DA1529B8CA7383F8B4FBF2C`/1500 与前一 1742 generation `2184C6DA3AB233A5DE107E13E4064F9E2BCF14C09E7F37080573C6E345DA0AE5`/1500 **真正不同**，新 Thumbnail PE 字节不同；两包均为各自正常 unsigned trial 并保留。因此可在有用户同意的独立可弃 Windows 测试机上实际开展旧版 Thumbnail 仍加载于真 Explorer/COM surrogate 的不同代升级，不能将同代重装或仅 COM 注册值视为通过。参照独立 `WINDOWS-MACHINE-DISTINCT-GENERATION-UAT-ZH.md` 与只读 witness（源候选，未执行）；正式签名发布仍须真不同代签名包验收，当前 signed-release HOLD。不要结束用户 Explorer 或强制重启、不要手工删未知旧代、不要绕过 UAC。

仍需用户机器正常 UAC 与实际管理员令牌、全机安装升级卸载、交互取消不改变状态、活动根保护和安全反注册、辅助控制台无闪窗、真实 WPS 账户/上传下载、Explorer 新代真实图标/缩略图与跨机预览。当前真实标准/纯测试不能替代这些实际验收；管理员问题仅有官方 Inno 原生 check 来源和只读无安装诊断，用户右键仍失败的原因尚未现场证实。禁止因合成测试通过而宣称完成真实发布。
