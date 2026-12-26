#pragma once
#include <string_view>
namespace s3_publication_notice {
inline constexpr std::string_view startup_event="DIRECT-STARTUP 1 index S3_PUBLICATION_UNRESOLVED";
inline constexpr wchar_t reason[]=L"S3_PUBLICATION_UNRESOLVED";
inline constexpr std::string_view error_event="SYNC ERROR S3_PUBLICATION_UNRESOLVED: Direct S3 publication outcome unresolved; protective conflict requires qualified recovery";
constexpr bool watch_match(bool typed_reason,std::string_view error) noexcept{return typed_reason&&error==error_event;}
struct Copy {const wchar_t* en;const wchar_t* zh;};
inline constexpr Copy detail{
    L"S3 upload outcome is unresolved. Automatic retries are suspended to protect data. Preserve the local and remote versions and the original index; qualified recovery is required before resuming. [S3_PUBLICATION_UNRESOLVED]",
    L"S3 上传结果尚未确认，已暂停自动重试以保护数据。请保留本地和远端版本及原索引，核实并安全恢复后才能继续同步。[S3_PUBLICATION_UNRESOLVED]"};
static_assert(startup_event=="DIRECT-STARTUP 1 index S3_PUBLICATION_UNRESOLVED");
static_assert(watch_match(true,error_event));
static_assert(!watch_match(false,error_event));
static_assert(!watch_match(true,"SYNC ERROR S3_PUBLICATION_UNRESOLVED: different detail"));
static_assert(!watch_match(true,"SYNC ERROR WEBDAV_MOVE_UNRESOLVED"));
static_assert(std::wstring_view(detail.en).find(L"Automatic retries are suspended")!=std::wstring_view::npos);
static_assert(std::wstring_view(detail.zh).find(L"已暂停自动重试以保护数据")!=std::wstring_view::npos);
}
