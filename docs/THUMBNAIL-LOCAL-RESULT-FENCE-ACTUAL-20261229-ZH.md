# CloudSync 本地缩略图结果身份竞态：x64 定向验收（2026-12-29）

本次合入源 `60b2dab7bd878c5779fc3e3fb2d057ea20706533` / tree `10ee14c6fff3b395fdf6cc07591cc887c11ff2be`，三条文件变更精确投影到已验证主线 `72ff331bfbb640fab48b97bd1e3381ddde5083af`；这三条路径从原基线 `20f8a0704640890e0653c5f81769c7dd86a45039` 到当前基线无变更。

## 修复范围

- 注册的 CloudSync 根内，已本地 resident 文件的 WIC、已保存 COM handler 或 IExtractImage 成功后，再使用无数据访问的元数据句柄核验同一物理 FileID、卷、extent、last-write 与 resident 观察。观察漂移时释放已返回 bitmap，锁定本次尝试，不转向上一项的旧云预览。已有非 CloudSync provider 的 delegation 和未启用行为不变。
- 只证明采样 identity/extent/mtime/residency fence；不是内容哈希，不能推断任意第三方 decoder 在采样间绝无水合，或已取得真实 Explorer 图片。未改变已有远端授权、媒体 renderer、用户文件关联与同步策略。

## 实际 x64 验收

1. 新 standalone C++20 精确 fixture `tests/thumbnail_local_result_fence.cpp`，仅一次 MSVC x64 编译和一次执行。编译 PID26536 自然0、7.2738943 s，stderr 0；测试 PID10164 自然0、0.1957047 s，stderr 0，唯一 marker `THUMBNAIL_LOCAL_RESULT_FENCE_PASS identity_drifts=4 residency_drift=1 stable=1 legacy=1`。四类 identity/extent/mtime变动、一次 resident丢失、稳定及旧委托分支通过。冻结 AMD64 EXE SHA256 `F27CBBD84231820F37236431B4B488DF09B3B0FA042A880E00C189A8683F93A6` /13824 B；汇总 `01820B6B6BAE45A12ABB7438F6AB8FFA2067489A6F46B8684D63B6372D676CBB` /2900 B，独立复核通过。
2. 实际生产 `CloudSyncThumbnail` 目标等价的 CMake 隔离投影（完整 translation unit、header、.def；与原 target相同 x64 C++20、Unicode、MSVC /utf-8 /W4、链接依赖），只 configure 一次（PID34324 自然0，5.9501371 s）和 Release 单目标 build 一次（PID12668 自然0，7.5273235 s），两者 stderr0、controllerIssues空。实际 PE AMD64 DLL SHA256 `2703512D000058DAC03A56B7ACF1FA8D5010B4250C35F64E08D6F70A4ED35BCF` /97280 B；汇总 `5A82162FF8DC10825CE21ABA5534A457FB300B3C859C5CAE926BEEE476EA0598` /2178 B。配置终态 `ADF7F3A74810CEDEADCB22C7EB2294637108BE4791B3D6F9690D6B8AA58DEADA` /666 B；构建终态 `C49276E93890A65D3B986E20C210A6E6522227EAE17675C2AF3BD71AB05BDA8F` /658 B，独立复核通过。

本次未加载、运行、注册或安装 DLL，未触发其他生产目标，未重跑已验收的 P1/P2 真实图像或旧缩略图顺序测试。源及本次定向验证不代表新的整包发行；已交付安装器仍对应此前实际 b05f。