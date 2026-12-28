#pragma once
// Read-only presentation; not a capability probe or a publication grant.
namespace explorer_processing_notice {
constexpr wchar_t const* title(bool zh) noexcept {
    return zh?L"资源管理器状态标记":L"Explorer status badges";
}
constexpr wchar_t const* scope_and_status(bool zh) noexcept {
    return zh
        ? L"仅在 Windows 已注册并显示 CloudSync 自定义状态时：纳入与排除是同步范围标记；圆圈减号表示排除，红色叉号表示不可恢复的同步失败，警告三角形表示同步冲突。Windows 自身的按需可用性、同步中、暂停或重试等状态独立显示，具体取决于该工作区支持的状态。"
        : L"When Windows displays registered CloudSync custom states: included and excluded are sync-scope badges; a circled minus means excluded, a red cross means unrecoverable sync failure, and a warning triangle means sync conflict. Windows availability and transfer progress are separate (for example online-only, syncing, paused or retry, when supported by the workspace).";
}
constexpr wchar_t const* policy_and_split(bool zh) noexcept {
    return zh
        ? L"内容加密、压缩、小文件打包和自托管缩略图标记表示有效处理策略，不证明单个文件实际完成了转换。透明大文件分片及其资源管理器标记尚未启用；未显示标记也不能证明文件状态。"
        : L"Content encryption, compression, small-file packing and self-hosted thumbnail badges describe effective processing policy, not proof that a particular file was transformed. Transparent large-file splitting and its Explorer badge are not enabled; a missing badge does not prove file state.";
}
constexpr wchar_t const* managed(bool zh) noexcept {
    return zh
        ? L"压缩和内容加密是仓库设置，不证明每个文件已转换。当前窗口不配置透明大文件分片；独立的手动分片导出不会加入同步目录或启用自动同步。"
        : L"Compression and content encryption are repository settings, not proof that every file was transformed. This window does not configure transparent large-file splitting; a separate manual split export does not attach to the synchronized catalogue or enable automatic sync.";
}
}