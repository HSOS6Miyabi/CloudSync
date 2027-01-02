# OUT-10：P5-06 独立 OpenList 双向大文件互操作验收（2027-01-02）

状态：**P5-06 独立本地互操作通过**（3 个实际 Go selector + 2 个实际 Rust bridge phase）。使用合成数据及隔离本地 Local/Chunk/Crypt 驱动和内存数据库，并非真实 OpenList 实例、真实云账号或所有供应商资格；不替代 OUT-10 总账本或 P6 协议矩阵。

## 固定基准、失败与修正

- Windows x64；Rust 测试 PE 由 CS `844cccd8f3d872e093b73ccbd524463d741701a2` 归档编译，SHA-256 `9869556e8dcf9bb394f62c8b4eb47ce6da91ed66407fd401c3ad13f5f6288a22`，该 PE 的 import 已强制外部独立生产者 BLAKE3 与 SHA256。
- OpenList 固定归档 `812488e2b1ed4da28d1affdbb68ffd1754c59167`，Go 1.27.4；315 项离线模块的本地缓存元数据及存储 ziphash 与固定 go.sum 一致。实际 `go test -c -mod=readonly -p 128` 离线编译通过，R1 47.64 秒，修正 R2 5.84 秒。冻结 R1 Go PE SHA-256 `1a016223062f6054659c703c9d2c0e4366c4c472c25d28dc07d555ce71d134c0`；R2 PE `6eed9bed5c585b4afc1737b8f6878bdb1a33f7b60a1bba6db2b35a6db93000ca`。
- 原 R1 CS→Go read 实际失败，退出 1，5.20 秒：`raw physical members=66`，旧断言错误要求 68。原日志 SHA-256 `6a49c1bb1422b984a6bcdd6cf929b965fae5051abc899cc2c49e658420acf92c` 保留。R2 在独立 Go reader 中精确检查实际当前 CS 单 SHA256 marker、65 块名称/长度、1 B 零 marker 内容，独立读取 Crypt 的实际底层 ciphertext SHA256 并验证与 marker 匹配而非采用 plaintext SHA。R2 没有改变两个 Go producer 或共享 helper；receipt 仅添加未赋值且省略序列化的 stored 字段，因此 R1 两个 producer 实测证据保持同等。
- R2 exact 两路径已提交主线 `de9da497708bb87a4474432044db4a9c2b50ce91`，Go blob `6d3d5f68bbd516a029d0799322607b7cc248701e` 与实际编译源相同。各 Go selector 独立进程，`-test.run '^<exact selector>$' -test.count=1 -test.parallel=1 -test.timeout=30m -test.v`，自然退出 0 并实际输出唯一 PASS marker；Rust 分 export/import 对同一桥接 selector 分别执行 `--ignored --exact p5_06_openlist_live_driver_bidirectional_bridge --nocapture --test-threads=1`。无真实凭据/外部请求。

## 双向证据

| 阶段 | 自然退出 / 时间 | 真实结果 |
|---|---|---|
| Rust export_for_go | 0 / 172.09 s | raw 1,073,741,841 B，crypt 1,073,790,999 B；各65块+1 marker，原始独立 SHA256/BLAKE3 收据 |
| R2 Go read CS-produced | 0 / 16.53 s | actual Local/Chunk/Crypt 完整 readback 和跨块 range；raw/crypt 的逻辑双摘要匹配 Rust export，实测两组65+1；crypt 错密码拒绝 |
| Go raw producer | 0 / 17.71 s | `foreign-large.bin` 1,073,741,841 B，65块+3 native markers；实际 Put 输入消费与独立 Link 全读回严格匹配 SHA256/BLAKE3，跨块 range 通过 |
| Go crypt producer | 0 / 16.90 s | `openlist-crypt-to-cs.dat` 1,073,750,029 B，65块+0 native markers；实际 Put 输入消费/独立 Link 全读回双摘要、跨块 range 与错误密码拒绝通过 |
| Rust import_from_go | 0 / 101.55 s | 消费两份独立 Go producer receipt 的 SHA256/BLAKE3 与真实物理组，raw/crypt 全读回一致、错密钥拒绝；133个源文件前后 identity/size/mtime_ns/全文件 SHA256 清单完全相同 |

- CS→Go raw BLAKE3 `a70b3d22d9f12543070a03ce3e419dc7ca272b1b50429ffd0f9e9b7ef18cc804`；crypt BLAKE3 `3e4248eb1a2c41df94895ca5c8f241934e1168707fd67872035c92fa6d49b6c2`，独立 Go 底层密文 wire 1,074,053,191 B，stored SHA256 `d9b68a17756ca65009141d5d8f2a571f1f17ec8161ff088966916e28527ede45`，与逻辑 SHA256 `a03d89aae0be5303bf3dfe0252b3a22b722fb3faa12406171f6cb620de7b64fb` 不同。
- Go→CS raw BLAKE3 同上 raw；crypt BLAKE3 `3a49a13e6955ab1e09a25a3ad9881bcc79a64238a553a8a9603711bd9dc73262`，SHA256 `149dfd9ce0b7fc1a75c49ff4f809ac44bc4937a89b3ca74a84480fde666c1bec`，Rust import actual wire 1,074,012,221 B。
- Rust 导出与导入 telemetry 对两组均 `peak_extra_stage_disk_bytes=0`，进口 peak working set 26,435,584 B；另有独立133文件的原生身份/长度/mtime/全 SHA256 前后比对。这里只报告实际测试自身的暂存指标和实测源文件不变，不推广成全系统或真实供应商吞吐保证。

## SHA-256 证据索引

- CS export receipt `723cd16cf4a76b451329a1431e164ebE1067d1c760a7b8acd82d1db245087c32`。
- R2 Go read receipt `4cc061db6f012c27330c16b216f2310c1fe81da2f11424f93598667f4921849f`；原 R1 physical count FAIL 保留（见上）。
- Go raw producer receipt `946aa8234499de89ac9ea2e479ae632479959240307a09a63bba93b09c6b0ddc`；Go crypt producer receipt `a6a51c8805e51abae544cc98f220efdf0f43ab7f340e1752627bfcac1507bff0`。
- Rust import receipt `60cfc5f613d7c18d0dfe360cafc0a5fccc7e3c6d6be095304c7466bbe2cc1bfc`；自然日志 `6950f2510f43afc3d96f9fa0cfd31dd425b6b4c441836690bfaca155fc53ba51`。
- 133 physical files before/after 清单 SHA-256 均为 `6f43b9e1bd8b84be905f50f07c11f04a4bdcd7f20213acd08b94aa3c97f00ef7`（完全相同）。
- R2 Go read 日志 `b50e49a592db0fe7f0a0f47d1885cb88ecff05660d242219ecbb697cf083a7d5`；Go raw/crypt producer 日志 `05fca13e7ae77ca3170f46b6c748a901cbac7400d0453eaf3116587be3f51191` / `9c98b1dad9899d2b80cee9c7b34cc87efb5abc4eca2f339b827d354a11d7aaa2`。
