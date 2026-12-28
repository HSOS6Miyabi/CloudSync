# Explorer 命令标题定向实际验收（2026-12-28，x64）

## 范围与结论

- 已实际验收候选 `001af99f036f4d925e5c9ac5e52777f0f7291316`（tree `0393e7b405c546696b54f198746087f98df6ce3a`），当次远端主线为 `e3b5e5b7a5a0918a9d3d009074ce41a723d16c12`。两个测试文件与此前审查的 `4bd5ecd` 完全相同；仅为 ShellTest 增加 MSVC `/utf-8`、保留原八项命令标题严格相等断言、增加固定 UTF-16 诊断以及 `--titles-only` 定向入口。
- 早期托管 x64 工作流 job `161746812546` 在 ShellTest 报 `incorrect command title` 而自然退出 1。源代码 UTF-8 无 BOM、测试目标此前缺少 `/utf-8`，产品 Shell DLL 已具备该选项。这是已定位的编码设置差异，不等于证实早期失败的唯一根因。本次只证明下面的具体定向测试通过，不改写历史 RED，也不宣称完整托管工作流通过。
- 2026-12-28 22:27（UTC+08），一次 WVM x64、Release 测试使用既有同源 Shell DLL，直接通过 COM 工厂构造八个命令并调用 `GetTitle(nullptr)`，依实际用户默认 UI 语言选择原定义的中/英标题数组并严格匹配。八项均通过（本次仅实际运行系统选择的语言分支，不声称两个语言环境都已实际运行）。无选择项、配置文件夹、注册表测试夹具或 `Invoke`，无产品 DLL 再构建，无全量 ShellTest、原 processor-only、ARM64、安装器或已有外部 P1/P2 的重复验收。

## 实际证据（SHA-256／bytes）

| 证据 | 实际 SHA-256 | bytes |
| --- | --- | ---: |
| configure terminal，PID 976，natural 0 | `0F17DE14742269EFFA5BD500F1A13176B3BE0BB501610A4445A0921693555794` | 1161 |
| generated Release x64 project，实际 `%(AdditionalOptions) /utf-8` | `F68F8B074844AEC444BA97FA431CD7D2A170F18BA6F0E3109AF2B7E39EB6FB58` | 1148 |
| sole CloudSyncShellTest build terminal，PID 32448，natural 0，14.3347792 s | `477602B202BDFD0146A04594212F2430F467E6552377A2BC4C79C2DF19C9A12A` | 1022 |
| build stdout | `E2AF34EAA5E34D08D002BA634101277FA68F84769B001B5F6E939F1B7C673A4B` | 1070 |
| freeze aggregate | `CB95DFDA15EB82F27E11F669CC5F90045C26D713F3F0AAF2D2BFEAA59FDE6082` | 4698 |
| frozen x64 CloudSyncShellTest.exe | `66F471E46443F4B63E56EC5BC518F119637C5BB1936972BC6627BBA8AC757F52` | 118784 |
| held frozen x64 paired CloudSyncShell.dll（既有生产二进制，同源闭包） | `B7BD731CFE08AA7E5E04A34471709B3C4E44E00457CCD5159E0437714CBEC531` | 131584 |
| prior native closure proof | `F9F3ED48717AA489AA2E7304412BE632A714F5DEC28EAA6DD2BC3C4BA3DC4528` | 6671 |
| actual run start receipt | `9FCC659FAC8E392180F501E90561CDFE05AA2574436741799016E1FC0F0A41F5` | 408 |
| actual run terminal，PID 23448，natural 0，0.1911979 s | `B552547C14E4FBE52350A403B86A392B8D0858CE5EB34D59FFE238B14314864D` | 1008 |
| actual run stdout | `83F9BC386D6FDF63AE3DC5CCB395F7AF4ABBE6497BFA1F18D1EC5DA5CFDA9E06` | 73 |
| actual run stderr（空） | `E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855` | 0 |

定向测试 stdout 的唯一结果：

```text
PASS: exact Explorer command titles (8), no profile or registry fixture
```

实际运行持有并在结束后复核冻结文件，控制器问题 0、无其他测试执行，独立复核确认起始/自然退出、原始输出和二进制 SHA/extent 一致。源级更改未改变产品命令标题或其它生产行为；这是测试目标及定向入口的实际验收，不是实际 Explorer 状态列像素/同一文件全状态截图、注册、真实预处理完成状态、ID5/ID7 发布或新安装器验收。已交付包不因本记录而变更。
