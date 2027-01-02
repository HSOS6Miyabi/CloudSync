# WPS vendor 缩略图像素解码专项实际验收（2026-12-29，Windows x64）

- 验收源码 cda82d615e855b069406822db14c10cc377fa6af，tree c1a36a94763e70f0fba44b772dd672e00301db3a；直接基于已验收的 Direct S3 资格模型文档 da13c1dbb9bbca5ef48c87d54db91735db5654dd，新增变动仅 crates/server/src/wps/media.rs、crates/server/src/wps/media_revision.rs。
- SDK 公共接口和现有尺寸头部验证不变。Host 在原有受限 vendor blocking fetch 内、请求取消观察后，使用已存在的 PNG/JPEG decoder 进行有界实际像素解码。先检查编码输入非空且不超过 16 MiB、请求边长和 SDK 的 2 倍边长许可、像素数量及格式，decoder 设置宽高与 64 MiB allocation limit，decoder 识别宽高及解码宽高必须与 SDK 观察一致；保留原始编码 bytes，不重编码。
- 解码拒绝走现有 vendor 错误和允许的本地回退/不可用路径，成功还需既有远端 revision 和本地身份复核。没有额外 provider 请求、新依赖或 SDK 公开协议变化。不扩大 GIF/WebP 的既有行为；不作完整 encoded-file CRC/EOI/尾随数据完整性或其它格式实际解码保证，也不宣称 decoder limit 是整个进程内存的硬上限。

实际一次 locked/offline MSVC x64 lib-only warm Cargo test --no-run，同既有 webdav-http3、resident-preview-worker 功能。Cargo PID 20732，自然退出 0，172.7654005 秒，controller issue 0；严格 JSON 行类型，唯一末尾 bool true build-finished，零空行。构建前后六个 source physical SHA/extent 和 raw/filtered Git blob 一致。

- Cargo terminal SHA-256 84108EBC825BB6C22D2C848688C3C67AB242CFE3022E48EB3D1B18FAB7194D58 / 1118 B。
- frozen.json SHA-256 5043002545170C9E2563E36A0CE4191A1E6218868280882BF746AFBC77C6AF6A / 14552 B；唯一实际非 fresh AMD64 lib test image SHA-256 762A79EBF53EAD9D4275F7E698B6D18E54B1262B29515CAC714DD70470AAF7BF / 130162688 B。67 项 linked physical pin 独立复核一致。

| 唯一新增选择器 | 实际结果 | 终态 |
|---|---|---|
| wps::media::media_revision::tests::vendor_png_jpeg_requires_complete_bounded_pixel_decode | PASS | PID 22524，natural exit 0，0.1049862 秒，stderr 0，1 passed / 1086 filtered |

合成测试生成有效 PNG/JPEG 并比较原始 bytes 未变，拒绝尺寸不符/超界，以及 SDK 仅凭头部尺寸已经接受的截断前缀。测试汇总 SHA-256 2889D10AA71F486E86E0840FF219EF24A0890DEF756A4329079B164526EB698F / 16587 B；case terminal SHA-256 EFC5C8046B694B03E45C428552D771426B944E440B75B5F5B6E90BEE71CF233D / 928 B，8 项 list/test 原始和终态记录独立复核一致，无重试、无 RED/HOLD。未重跑既有 WPS、Direct 或 Managed 准入测试，没有真实账户、网络、Explorer 像素、应用 UI、生产发布或新安装包验收。
