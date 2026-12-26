#include "../windows/webdav_move_notice.h"
#include <iostream>
using namespace webdav_move_notice;
static_assert(startup_event=="DIRECT-STARTUP 1 index WEBDAV_MOVE_UNRESOLVED");
static_assert(watch_match(true,error_event));
static_assert(!watch_match(false,error_event));
static_assert(!watch_match(true,"SYNC ERROR WEBDAV_MOVE_UNRESOLVED: different detail"));
static_assert(!watch_match(true,"SYNC ERROR other"));
static_assert(std::wstring_view(detail.en).find(L"will not retry automatically")!=std::wstring_view::npos);
static_assert(std::wstring_view(detail.zh).find(L"不会自动重试")!=std::wstring_view::npos);
static_assert(std::wstring_view(detail.en).find(L"local and remote versions and the original index")!=std::wstring_view::npos);
static_assert(std::wstring_view(detail.zh).find(L"本地和远端版本及原索引")!=std::wstring_view::npos);
int main(){std::cout << "WEBDAV_MOVE_NOTICE_PASS 9\n";}
