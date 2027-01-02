# 指令集、对齐与性能验收

适用于主程序、共享库、Serve、原生扩展与打包链。默认覆盖所有存储驱动。仅协议指定的哈希、分隔符等由具体适配器选择。以下记录来自 0.1.4 开发工作树（基于 `7e0635c`），不代表已发版。

## 强制约束

1. x64 产品以 AVX2 为下限。安装器两个入口在启动产品、卸旧版、改动注册或文件之前调用 [CpuPreflight.iss.inc](../windows/installer/CpuPreflight.iss.inc)。静默安装失败也要有日志。Explorer 不重复检测。独立解压、Linux 和开发构建由运行方保证硬件下限。ARM64 不得继承 x64 编译开关。
2. 按热点审查下表的指令集并实际启用适用的加速。AVX-512 等额外能力由核心或依赖按可用性分派，禁止把开发机特性全局写死。数据格式、字节顺序、候选位置、校验多项式、认证或加密算法不得为提速而改变。JNI、Java 和 Go 工具优先用平台批量复制、校验和与摘要库，另查各自运行时，不能沿用 Rust 回执。
3. **向量热循环必须对齐**。自有存储保证分配与释放的布局相同，AVX2 主体 32 B，AVX-512 主体 64 B。检查子切片、行距、分块起点、循环步长和所有输出地址。不能从基址对齐推断裁剪后仍对齐。首选切出头尾或寄存器重排，禁止越界读、借用下一行、填零改变逻辑长度、仅靠类型转换或调试断言承诺对齐。
4. **无法对齐或未启用某条加速路径必须给依据**。在代码和验收记录中写清缓冲区由谁提供、起始地址余数、步长、为何不能调整、使用什么路径。提供偏移和边界对照、汇编或同机基准。代码评审不得接受仅写“外部数据”“编译器会处理”“性能没影响”。新增路径必须比较常规、错位、短尾及不利输入，记录回退并修复或限定使用范围。
5. 不为 CPU 优化增加阻塞 I/O 线程。保留共享异步并发上限、完成回执、持久化和取消语义。不要用无条件复制至对齐区来掩盖地址问题。

## 构建与检测边界

- [Cargo 配置](../.cargo/config.toml) 对 x86_64 Rust 同时设置 `--cfg reqwest_unstable` 与 `-C target-feature=+avx2`。根目录构建。外部 `RUSTFLAGS` 或 `CARGO_ENCODED_RUSTFLAGS` 会覆盖目标配置。优化版主程序有编译期检查。单独使用 SDK 的其他项目需自行选择目标。
- “C 编译选项限制”指 Rust 的目标特性不会自动为所有 MSVC C 编译单元打开 `__AVX2__`。此前 Zstd 的部分序列处理在预处理阶段就被裁掉。用 `CFLAGS_x86_64_pc_windows_msvc=/arch:AVX2` 覆盖 C 依赖，[build.rs](../build.rs) 和 [CMake](../windows/CMakeLists.txt) 分别负责原生桥和 Windows C++ 目标。独立重编对照中 Zstd 的 YMM 引用由 0 增至 128。保留 `/O2`、架构、源文件和反汇编证据。不能据此推断所有压缩级别和每个输入都执行同一路径。
- [Windows 的 AVX2 查询](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-isprocessorfeaturepresent)支持 Windows 10 2004（19041）及以后。当前 x64 安装器在旧系统无法确认时拒装，ARM64 和卸载不走此检查。[MSVC /arch 文档](https://learn.microsoft.com/en-us/cpp/build/reference/arch-x64?view=msvc-170)说明编译器还可能生成 BMI 指令。虚拟机需核对实际暴露的指令集，单个 AVX2 标志不能证明独立特性全部存在。

## 必要的 SHA 与 MD

所有仍需计算的 SHA 和 MD 都要核查能力检测、分派与性能，包括第三方协议、历史读取、签名和引导校验。遵守[摘要复用规则](HASH-POLICY-ZH.md)，不为分派重新读取文件。升级依赖后重查构建特性、产物和运行结果。

- 核心和 Rust SDK 统一使用 [protocol-digest](../sdk/protocol-digest/src/lib.rs)。按 `aws-lc-sys 0.47.0` 的 `crypto/fipsmodule/sha/internal.h` 及调用处核对，启用汇编的 x64 构建支持 SHA-NI。缺少 SHA-NI 时 SHA-1 可在同时支持 AVX2、BMI1、BMI2、SSSE3 时使用 AVX2，SHA-256 可在适用的 Intel CPU 上使用 AVX。ARM64 单独核查系统能力与构建目标。
- [Intel SHA 扩展](https://www.intel.com/content/www/us/en/developer/articles/technical/intel-sha-extensions.html)覆盖 SHA-1 和 SHA-256。MD5 采用 [RustCrypto 的同一套轮函数](../sdk/vendor/md-5/src/compress.rs)，x64 通过 `cpufeatures` 缓存 BMI1 支持，分派至包含 `ANDN` 的实现。字节片段可从任意偏移开始，没有要求对齐的向量加载。单消息依赖上一块的状态，不把文件分段后拼摘要。独立批次需在不额外缓存大文件、不延迟协议请求的前提下实测。
- Java 使用 JCA。用 `java -XX:+UnlockDiagnosticVMOptions -XX:+PrintFlagsFinal -version` 核查实际环境。本机 HotSpot 25.0.1 的 `UseAVX=2`，MD5、SHA-256、SHA-512 intrinsic 开关开启，SHA-1 关闭。开关只表示运行时许可，不能证明每个请求都执行了指定指令。Inno 引导校验、Authenticode、系统提供程序及第三方协议库由所属实现分派，无法观测内部指令时标注未验证。
- 运行 `cargo test --locked -p wps365-sdk --test protocol_digests`。向量包括空输入、`abc`、偏移 1 字节的百万个 `a`，按 63、64、65、65536 字节更新。用独立目标目录加 `--cfg md5_backend="soft"` 对照默认版本。禁止将测试强制选项写入产品配置。
- Windows x64 上的 MD5 产品库与强制通用版都通过向量。默认库的 BMI1 函数有 32 条 `ANDN`，通用版为 0。9 次中位数，32 MiB 的两版吞吐分别为 0.444 与 0.418 GB/s，64 KiB 为 0.459 与 0.404 GB/s。独立交错测试中加入 BMI2 后 64 KiB 吞吐从 0.461 变为 0.460 GB/s，故未增加单独的 BMI2 分派。回执位于 `target/avx-audit/md5-isa/product-check/report-product-check.txt`。

同机连续对照用 32 MiB 内存输入，64 KiB 更新，9 次取中位数。参考组为 RustCrypto sha1 0.11.0、sha2 0.11.3 和原版 md-5 0.11.0。产品组直接依赖工作树的 `protocol-digest`，AWS-LC 的汇编由库按平台选择。此机未暴露 SHA-NI。结果只适用于这次 CPU 基准，不能外推到网络吞吐或其他 CPU。

| 算法 | 参考组 | 产品组 |
|---|---:|---:|
| SHA-1 | 80.776 ms | 44.947 ms |
| SHA-256 | 208.302 ms | 109.370 ms |
| MD5 | 79.869 ms | 73.247 ms |

回执保存在 `target/avx-audit/crypto-bench-v11-contiguous.log` 和 `crypto-bench-final-contiguous.log`。此处与早期 0.10 版的合成测量分开记录。

## 热点与指令证据

| 位置 | 加速路径与限制 |
|---|---|
| [QuickXorHash](../crates/drives/src/onedrive/hashes/periodic.rs) | 每 160 字节回到同一相位。AVX2 折叠 5 × 32 B，AVX-512F 可用时在 64 KiB 至 1 MiB 读块上按 5 × 64 B 折叠双周期。先按所选宽度剥离前缀，单周期尾部仍为 32 B 对齐。保留原始长度和跨调用相位。原型中大到 128 MiB 时加宽收益不足 2%，直接跨缓存行加载还会变慢。 |
| [分块候选](../crates/base/src/model.rs)、[熵计数](../sdk/rust/src/transform/histogram.rs) | 64 B 对齐的整行比较可生成 AVX2 广播、异或、测试。Gear 必须保留 64 字节过渡和固定点命中的所有候选。直方图仅在整行相同时批量计数。一般输入重复索引不能用简单 scatter 覆盖，四表方案在随机数据上实测慢约 6%。 |
| [预览像素](../crates/formats/src/preview_pack/pixels.rs) | L、LA、RGB、RGBA 按 32 B 对齐读取，RGB 每组 96 B，错位 LA/RGBA 在寄存器里重排。首尾按完整像素计算，保持透明判断、整数亮度和平方和。短于 64 像素时用标量，避免重排需要的前瞻跨界。 |
| [Explorer 缩略图](../native/thumbnail_bgra.h) | 自有 BGRA 缓冲区对齐分配。外部 GDI DIB 与网格子区步长为 4 B，只有地址 p 满足 p mod 4 = 0 时，p + 4k 才可能被 32 整除。偏 4 B 先算 7 个像素，偏 1 B 无整像素解，此时或余下不足 8 像素时按标量处理。可见性掩码用 POPCNT、TZCNT、LZCNT。BMI1/BMI2 还可由编译器选择，不能手工假设每次都生成。 |
| [ZIP](../crates/serve/src/serve/zip_stream.rs)、PNG 测试数据 | 使用 crc32fast 的 IEEE CRC32。库可按能力选择 PCLMULQDQ、VPCLMULQDQ 等。SSE4.2 CRC32 指令计算 CRC32C，不能替换 ZIP/PNG 校验。S3 的 CRC32C 单独由依赖处理。 |
| [multipart 边界](../crates/drives/src/google_drive/writes.rs)、[修复标记](../crates/base/src/sync_autorepair.rs) | 自有搜索窗口起始地址按 64 B 对齐。堆上多留 63 B 再切片，栈上用 align(64)。memchr 的 memmem 查找器复用预处理结果。读取位置取决于变长重叠，匹配可能从任意字节开始，交给支持任意切片的库，禁止向上取整跳过匹配。 |
| 哈希、TLS 与密钥备份 | BLAKE3 有 AVX2/AVX-512 路径。必要 SHA 与 MD 的分派见上节。ring 的 AES-GCM 按条件分派 AES-NI、PCLMULQDQ 或 VAES、VPCLMULQDQ。rclone 兼容内容加密使用 XSalsa20/Poly1305，不能换成 AES。第三方库内部自行处理对齐与尾部，外部传入切片不保证地址，禁止为凑齐地址改动消息。 |
| 压缩与模型推理 | Zstd 核查 C 构建和 BMI2 条件。flate2/miniz_oxide 的校验加速不代表整个 Deflate 已向量化。AMX、VNNI、Arm SME 适用于相应矩阵或点积任务。现有同步、分块和校验没有可直接替换的矩阵内核。预览亮度含 587 系数与逐像素截断，不能直接套用 8 位点积。推理需按实际 WinML/ONNX 执行提供程序、模型类型、精度及 OS 状态另验，未证明启用。 |
| [传输缓冲区](../sdk/transfer-io/src/file.rs) | 一次读满 ≤128 KiB 时直接移交完成缓冲区，短读续读。内核完成缓冲区返回 Vec<u8>，其分配契约仅要求 1 B 对齐，不能把更高对齐分配伪造成 Vec 再按不同布局释放。直接移交无需向量复制，后续消费者在自己的切片上处理对齐。只有大块写后不立即读的候选才评估 `_mm256_stream_si256`（`vmovntdq`），需对齐、正确的 fence 与可见性验证。 |

## 复测与回执

**保留紧凑布局的依据**　[恢复草图](../crates/engine/src/sketch.rs)每条记录含 32 B 符号、8 B 校验和 8 B 计数，序列步长 48 B。即使第一条地址对齐，第二条也偏 16 B，整条跳过会漏项。对 Token 使用 `repr(align(32))` 不改变 32 B 本体，但本机 Cell 与堆队列项从 48 B 增至 64 B。上限 200 万项的队列多占 30.5 MiB。提取相同 XOR 在 `rustc -O -C target-feature=+avx2` 下生成 256 位异或，加载分别为 vmovups 和 vmovaps。16 组配对顺序遍历测得强制对齐版加速比中位数 0.987×。保留紧凑记录，不能在此地址上调用要求对齐的加载指令。此结论不适用于能独立分配的长向量缓冲区。

在仓库根目录运行。原生目标需先配置 VS x64。检查工作树和产物路径，避免使用另一构建目录中的旧 DLL。

```powershell
cargo test --locked -p cloudsync --lib -- quick_xor aligned_and_split_lines model::chunk_tests preview_pack::pixels:: serve::zip_stream google_drive::writes:: sync_autorepair:: rclone_crypt_content_and_filename_roundtrip
cargo test --locked -p wps365-sdk --lib -- histogram:: transform_entropy_tests::
cargo test --locked -p cloudsync-transfer-io --lib
pwsh -NoProfile -File tests/transfer-io-policy.ps1
pwsh -NoProfile -File tests/windows-installer-launch.ps1
cmake --build windows/build --config Release --target CloudSyncThumbnailSimdTest
& windows/build/Release/CloudSyncThumbnailSimdTest.exe
node scripts/audit-x64-isa.mjs target/release-fast/cloudsync.exe windows/build/Release/CloudSyncThumbnail.dll windows/build/Release/CloudSyncShell.dll windows/build/Release/CloudSyncDesktop.exe
```

- [静态清点](../scripts/audit-x64-isa.mjs) 需要 Node 和 GNU objdump。使用[共享摘要策略](HASH-POLICY-ZH.md)中的发布校验工具记录 BLAKE3、解析条数、未知指令与助记符分组。YMM 计数不能证明特定 AVX2 算法，VAES 助记符也不能证明向量宽度。静态链接、处理器支持、实机执行和端到端收益分别验收。不要用该脚本验收 Arm SME。
- [安装器测试桩](../windows/installer/tests/CpuPreflight-test.iss) 用 ISCC 分别指定 `/DAppArch=x64` 与 `/DAppArch=arm64`。执行生成的桩时传 `/VERYSILENT /LOG=绝对日志路径`，必须找到对应 `CS_CPU_TEST passed`，预期退出码 1。该桩始终主动终止，不安装产品。覆盖旧系统、缺能力、支持和 ARM64 跳过分支。
- 本机 Windows Server 2025 x64，Xeon Platinum 8160T。具备 AVX2、AVX-512F、BMI1/2、POPCNT、LZCNT、AES、PCLMULQDQ 和 SSE4.2。未暴露 VAES、VPCLMULQDQ、SHA-NI 或 VNNI。Windows Release 原生扩展与桌面编译通过。缩略图逐一对照 0–31 字节偏移、0–1025 像素。QuickXorHash 核对 0–63 字节偏移及 160 种流相位。未在旧硬件、ARM64 真机、真实云端或正式签名安装环境验证。

最终定向回归通过 45 项（核心 25、传输库 14、SDK 6）。核心测试用例中的像素吞吐基准默认忽略，另以优化版独立执行通过。IOCP 覆盖正常完成、零长度、短读和越界 EOF。安装器接线、两种架构预检测试桩和共享传输 I/O 策略检查通过。未运行完整测试集。

本机 `release-fast` 核心启用 `cloudsync/webdav-http3`，独立构建产物 SHA-256 为 `51e6cdcff751340d29a49423711f40152e20059bf00d3345f15526133e039338`。静态清点解析 15,869,894 条，另有 1,176 条无法解码。下表为本次扫描计数，包含依赖和未执行的分派目标，不能作为执行次数或以后版本的固定阈值。

| 产物 | YMM / ZMM | BMI1 / BMI2 | POPCNT / LZCNT / TZCNT | AES-NI / VAES | PCLMULQDQ / VPCLMULQDQ | CRC32 / SHA-NI |
|---|---:|---:|---:|---:|---:|---:|
| cloudsync.exe | 531946 / 1699 | 309 / 3791 | 0 / 252 / 2122 | 889 / 614 | 99 / 2312 | 201 / 384 |
| CloudSyncThumbnail.dll | 318 / 0 | 0 / 0 | 1 / 8 / 6 | 0 / 0 | 0 / 0 | 0 / 0 |
| CloudSyncShell.dll | 396 / 0 | 1 / 3 | 0 / 9 / 12 | 0 / 0 | 0 / 0 | 0 / 0 |
| CloudSyncDesktop.exe | 5743 / 0 | 5 / 19 | 0 / 20 / 22 | 0 / 0 | 0 / 0 | 0 / 0 |

四份产物均未识别到 AMX、VNNI 或整数非临时存储指令。POPCNT 位于原生缩略图的可见像素掩码处理处。Arm SME 不适用于这组 x64 产物。

以下为本机内存微基准，数据来自 `target/avx-audit/` 的局部测试，不能换算为同步网络吞吐量。

| 场景 | 旧路径 | 新路径或对照 |
|---|---:|---:|
| QuickXorHash，32 MiB，偏移 0 / 1 | 123.28 / 110.88 ms | 3.41 / 3.23 ms |
| IEEE CRC32，64 MiB | 203.14 ms | 7.67 ms |
| 16 MiB 搜索未命中 / 跨块命中 | 279.43 / 147.58 ms | 2.04 / 1.06 ms |
| 64 KiB 熵计数，随机 / 全零 | 42.01 / 130.18 µs | 41.92 / 1.57 µs |
| Gear 候选，8 MiB，随机 / 混合 / 全零 | 8.21 / 8.15 / 8.01 ms | 8.04 / 5.84 / 0.47 ms，偏移 1 B 时对应 1.02× / 1.45× / 7.92× |
| 1024² 混合透明 BGRA，偏移 0 / 4 / 1 | 标量 1× | 13.09× / 5.22× / 0.90×，最后一项含标量分派开销 |
| 128 KiB 对齐后复制并立即读回 | 普通复制 15.67 µs | 非临时写加 sfence 31.14 µs，直接移交 12.44 µs |

