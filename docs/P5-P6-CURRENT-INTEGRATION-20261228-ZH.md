# CloudSync P5 路径处理器 / P6 选择性同步补充集成验收（x64）

本轮集成源 `c37dcbd313467ff4c66bb51fa04d3649bf62983d` / tree `647b97f83fd2c8d6dcc778ad155ba28ba830632c`。以下实际自然终止回执按其真实源码和范围记录；新普通 x64 package、Win11 实际像素和完整安装另验。

## 本轮实际 Rust 回归

### 初轮 25e705f73d8f887f3d833718d299c161c9fd33b0

六项实际独立自然退出0（其余三个旧 RED 原样保留；非完整全量通过）。

| 实际范围 | 终止回执 SHA-256 / bytes |
|---|---|
| SDK 显式 path rules 禁止无路径调用、旧默认保持 | `941D6D2D746F0A3C6FED27540CAEC5293C67E670350E68C2CDE8B26ADFB94D8A` / 886 |
| 旧 Direct 本地 bound 名称解密搜索、原始 canonical ID 和策略不变 | `ABDB8F0808C53AF3C269BE0AB64F253D68CAA972736EBBE3764F3E82934581F8` / 912 |
| 普通 workspace 处理器只读 preview、未绑定 transport 拒绝写入 | `2926A2EF549007B0B01FFCEF704FF17634F21DB881A35D01D60289DE9151FDFF` / 931 |
| 旧版 partial policy pair 拒绝索引或 catalog 写入 | `E34BDBE1E11F761A4766A887C551DA4A195CB6CA195FD65C14A86B90DE4B04F8` / 939 |
| WPS 显式 path rules 不使用无路径的旧 Raw shortcut | `A29E8ADF5A7FE1BA793A4DA9C9005F8DEDD468924625F926516CA5542C043B67` / 888 |
| Explorer idle readback 仅 volatile witness，stale key 不发布（控制器纠正后真实自然退出） | `244949D798F6ECD5362EF8DF17FFA0B43488E399B0CF4B5CA67FF598CFC80568` / 964 |

原三项 RED：floor/current-owner 自然101 `4933503BB65CA3B3737B39ECDC0DD8D566F9167B07491C3236571BEEB141AB7D` / 926；mixed 自然101 `AE1DD2CE78C8DF2C1BC82FA783BC561F6A83A3FCCD2E6092A6F43EA716975B70` / 949；CLI parser stack overflow `8F1927BEFC91168BED46E835A494DED0CCB53C035CC33A1D3965EFE89F17C1F7` / 880。保留这些历史状态，不以后续结果改写；旧六项未无故重跑，partial pair 在新源扩展后另验。

### 纠正轮 84427c5141f8cead4cdbe1626ff20e8fc567c68c / tree c5dd910a03ae669005cae7d14521ae7f52b521f7

实际 aggregate `3FB53BCFB2DF46AAB2C3037573FA85A309B25A0EB89B6A68C31C4D561200AF8A` / 18918，7项中6项自然退出0；mixed 一项自然101，具体状态如下。

| 实际范围 | 结果 / 终止回执 SHA-256 / bytes |
|---|---|
| Managed active processor floor / 当前精确 owner 保留 | PASS `7C52C397444B3C985593985D7D239E9E1BD5367B88602C1314F8F95B4BA8B90F` / 926 |
| Managed per-subfolder/file mixed sync + manual put | RED `523B3793E890A8CD17CCE48EAC51C77840DB0BE05E5C0F38D3154B4D6065AF54` / 952；新源 `c37dcbd313467ff4c66bb51fa04d3649bf62983d` 仅纠正已存在 peer 更新的计数期待（downloaded0/local_updates1），保留原字节、邻居及策略断言，随后 c37 仅该 selector 独立实际重验 PASS（如下），旧 RED 保留。 |
| 新 CLI additive explicit CAS parser | PASS `4763EAC8C13C86A395D0EBC5E7EF04E3DA32AA0E1D4842F7B019D373A761FAFA` / 872 |
| 扩展 partial policy pair 拒绝索引/catalog 写入 | PASS `1BD45387096E840FE8F4F7D4D0B91BBE8F32EE670690BD759BB35960BC78C5B0` / 942 |
| 活跃处理器 + 旧 selected fresh 路由在索引/Raw 上传前 HOLD | PASS `E8712336D911141E434C687728426E7453395E657BEAFA7E674A1A7E7D660854` / 932 |
| WPS 显式规则不适用的 workspace/account 在首次操作前 HOLD；旧行为不变 | PASS `B803BEEA96683BC5762A849D00A81749E3FFF6F1E3A4FF7722C8AC5D84BF3A49` / 902 |
| SDK 自动 Syncer 活跃规则在状态/请求前 HOLD | PASS `72B53986EB5D7D792DB4E5DA57A5941EFA4E5D12E0C424366175B70B90676ECB` / 888 |

### 最终单项 mixed 纠正实际验收

`c37dcbd313467ff4c66bb51fa04d3649bf62983d` 只纠正 mixed fixture 计数断言：既有 peer 内容更新计 `downloaded=0, local_updates=1`，不是新增下载。原 mixed 实际数据内容、目录/文件规则继承覆盖、邻居和 readback 断言未移除。独立 x64 单 selector `managed_session_per_subfolder_and_file_processor_rules_execute_mixed_sync_and_put` 实际 PASS，wrapper 自然0、test PID22052 自然0、71.570s、stderr0、issues0。Aggregate `9BA1870A2279A9B836CAFAFB7967B15E6E13CE65FC2954BB8E4E262711F48D47` / 5610，终止回执 `2F779C7DB171D00CF4682ADC45593A2816A0E6E14BA1D24C5ADED34C145F420F` / 946。未重跑纠正轮前六项或初轮已通过项；七项纠正范围经 84427 六个和 c37 一个实际自然0 完成，保留两轮历史 RED。

### 当前 x64 native 实际回归

- 84427 / tree c5dd… 当前普通 native actual freeze `73C6EC2D13F67A56FA6E6D7D8EC4DD1CD7705A8622CD798C438A9027DDBB96EC` / 8534；Desktop 和 ShellTest 新实际编译，Shell 复用 exact25e 已验证源闭包等价产物。后续 c37 仅 Rust 测试 fixture counter，不影响该 native 闭包。
- 实际 PE 资源 304项（38×8）检查 PASS，回执 `F91391352D61210428106659FD7373B05DB6354B71D9328B7159C1C83B71CBB6` / 68815；资源/图标实际存在、既有资源保留。它不是实际 Explorer 状态发布。
- WVM Server x64 新 focused ShellTest 实际自然退出0，PID24412，终止回执 `5237C4880C532DCAE7636657660FEF1E9567A4925E5C29E84D3A4614579EE780` / 877。仅新增 processor policy leaf、Managed cached root/cascade placement/icon 合成自有范围；两个自有 GUID 键及 fixture 已通过独立补充 readback 验证清除，不重复原 P1/P6。未执行 Win11 真机像素、完整安装或 Desktop app/UI 验收。
- 最终 c37 mixed 数据读回已实际通过（上述精确回执）。本节不声称当前新 x64 package 或真实 Managed UI 已通过。

## 实际功能边界 / 用户可见行为

- **Managed Local per-path 处理器**：继承、目录/文件独立规则、压缩/内容加密，当前 owner 及绑定的策略 revision/CAS；最终 c37 mixed 数据读回已实际通过，适用该本地模拟 profile 的实际混合写入及手动 Put/独立内容读回。配置/规则预览不等于写入。普通 workspace 的已接受行为是只读配置/Preview，未绑定写入 transport 不保存/不发 sync.request，不自动开启普通后端处理器。
- **WPS 新规则**：独立显式 storage Config `transform_rules`，严格路径绑定与不适用组合拒绝；旧无规则 SDK 协议默认行为保留。WPS 新规则不是当前普通 UI 自动激活。真实 WPS 远端预览 pack 发布仍未实现：本地 OpenAPI `commitUploadCorrected` POST `/api/v5/files/file` 未恢复服务端 fver CAS；`pre_check` 不是 reservation/atomic，已有 SDK ticket alias 或预先读取版本不构成服务端条件提交。当前不声明 WPS 加密 pack 远端不可变发布能力。
- **P6 选择性同步**：既有真实 selected21 及外部 D1–D8b 与透明名称显示/搜索通过按原提交作用域保留。新活跃/不完整 processor pair 和旧 selected-fresh 组合明确 HOLD，未配置规则时旧已验选择性行为不改变。
- **Data Pack**：每文件独立压缩→按策略加密→合包，单记录精确 range 解密/解压，默认 Data 16MiB（可选8/32MiB），不是缩略图768KiB目标/1MiB硬限。现有本地 PackStore 有 immutable/CAS/range；新的独立源码后继/手动入口与 GUI 连接器尚待单独实际运行，不计本轮通过，不启用普通自动合包。
- **大文件 split**：旧实际 P5 流式 压缩→加密→分块，阈值基于 post-transform wire bytes，读取合并→解密→解压；原 rclone/OpenList 十项大文件互操作已接受。独立 V3 Raw manual已通过所记录的范围，普通 Managed 的 split 设置仅配置，未自动执行或迁移旧 catalog。V4 独立首次 owner 仍待新验收。
- **Explorer ID7**：资源存在；只有真实当前已验证 primary Data 至少两个分片、当前 catalog/baseline及 registration/native property ACK 后才发布；当前旧六资源发布不包含 ID7。既有实际 P2 x64 PNG/PDF/预览通过、MP4系统默认 handler 与 WPS 加密 pack HOLD，原范围不变。

本补充不重复 P1、P2 x64 Step1–8、P3 外部 WPS、P5 十项流式互操作、P6 原验收。ARM64 不作为此次 x64 验收门槛。