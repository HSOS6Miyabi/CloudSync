#include <string_view>
#include <iostream>
#include <stdexcept>
#include "../windows/explorer_processing_notice.h"
using namespace explorer_processing_notice;
void require(bool value){if(!value)throw std::runtime_error("Explorer processing notice contract");}
int main(){
    auto en=std::wstring_view(scope_and_status(false)),zh=std::wstring_view(scope_and_status(true));
    require(en.find(L"When Windows displays registered") != en.npos && en.find(L"circled minus") != en.npos && en.find(L"unrecoverable sync failure") != en.npos && en.find(L"sync conflict") != en.npos && en.find(L"transfer progress are separate") != en.npos);
    require(zh.find(L"仅在 Windows 已注册并显示") != zh.npos && zh.find(L"圆圈减号") != zh.npos && zh.find(L"不可恢复的同步失败") != zh.npos && zh.find(L"同步冲突") != zh.npos && zh.find(L"独立显示") != zh.npos);
    en=policy_and_split(false);zh=policy_and_split(true);
    require(en.find(L"effective processing policy") != en.npos && en.find(L"not proof") != en.npos && en.find(L"not enabled") != en.npos && en.find(L"missing badge does not prove") != en.npos);
    require(zh.find(L"有效处理策略") != zh.npos && zh.find(L"不证明") != zh.npos && zh.find(L"尚未启用") != zh.npos && zh.find(L"不能证明") != zh.npos);
    en=managed(false);zh=managed(true);
    require(en.find(L"repository settings") != en.npos && en.find(L"does not configure") != en.npos && en.find(L"does not attach") != en.npos && en.find(L"automatic sync") != en.npos);
    require(zh.find(L"仓库设置") != zh.npos && zh.find(L"不配置") != zh.npos && zh.find(L"不会加入同步目录") != zh.npos && zh.find(L"自动同步") != zh.npos);
    std::cout<<"EXPLORER_PROCESSING_NOTICE_PURE_PASS\n";
}