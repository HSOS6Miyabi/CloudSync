# Windows 安装程序外层清单验收建议（只读源码审计）

范围：当前真实维护树 D:\Users\azusa\Documents\CloudSync，HEAD 4ef0e353157ada594cb429f08486a269d9dcee60。仅审查，未修改安装器、执行 ISCC、改 PE、运行安装、触发 UAC 或签名。主安装仍需正式交互式验收，不能将包生成等同机器安装成功。

## 已确认的源码边界
- windows/installer/build.ps1:510–546 在普通非 IsolatedPackageStage 分支编译后，按字节寻找前 2MiB 内首个 ASCII level="asInvoker" 填充槽，原地替换，并在条件允许时刷新 PE 校验和。选择首个子串并非证明该字节位于唯一正确的外层 RT_MANIFEST 资源；若 MapFileAndCheckSumW 返回失败，目前无明确拒绝分支。没有后续提取实际清单核对 requestedExecutionLevel，也没有显式验证唯一清单。重新签名及签名检查独立存在，不能替代资源验证。
- windows/installer/CloudSyncMachine.iss 使用 PrivilegesRequired=admin，拒绝普通权限覆盖；外壳清单修改与 Inno 的普通 UAC 机制并非同一证据，源码注释中“always requests UAC”不能证明实际账户令牌、同意/取消或用户曾报告的提升后仍报错。Inno 官方正常支持入口见 https://jrsoftware.org/inno-setup/documentation/topic_setup_privilegesrequired.htm ，安全说明见 https://jrsoftware.org/inno-setup/documentation/topic_securitymeasures.htm。
- 旧版 CloudSync.iss 的 [Languages] 在精确树中仅 English，三处 TaskDialogMsgBox 为原有英文文本（294/309/316）；主机级 CloudSyncMachine.iss 有英文与简中资源、使用 CustomMessage。旧版不启用中文，仅把三句重构为双语键并不会产生真实中文验证，增加语言又超出本轮仅三条文案范围，故不修改。

## 建议的窄验收（不改变现有权限或二进制）
1. 优先使用官方支持普通提升路径；维护者若仍选择现有外层清单构建策略，应把产物验收与该策略分开。只读取确切最终普通机器安装器的 RT_MANIFEST 资源，使用已固定 SDK 清单读取工具或受控 PE 资源读取器；要求唯一、合法 XML、预期 requestedExecutionLevel 与明确 uiAccess，错误、资源重复、歧义或缺失一律不发布。不要把任意搜索到的字符串认成清单，不修补未知 PE。
2. 核对实际架构、原始大小、完整 SHA、生成及最终签名状态；签名版本验证最终签名证书与时间戳，验证失败不生成发布摘要；无签名测试单独标示。资源验证在预计安装器产物确定后、最终 SHA sidecar/发布前进行。不改已签名文件、不清理证书。
3. 独立纯测试只用新生成无执行能力的 XML/PE 元数据夹具：合法清单、缺失、重复、畸形、截断、类型/资源标识不匹配、不相关字符串命中、读取工具失败、签名状态不合格。测试不能启动安装或访问真实注册表/用户目录。后续在明确隔离、经授权、干净普通 Windows 环境实际验收 Explorer 启动/UAC 同意及取消、已提升令牌、中文交互、机器安装/升级/卸载；已有正常静态或 silent 已管理员测试均不足以替代。

本轮无实际产品修改、测试执行或发布承诺。
Source pins (read-only): build.ps1 SHA256 AA84FB45A647E5520FBBA4CA805E2D81C94F8842CDB6115AA2447DE2CDA714A9; CloudSyncMachine.iss SHA256 C01DC07BB0B4685EB37767276CFA3849472E7B3D5E60BDAE4C436CB1929B3075.
