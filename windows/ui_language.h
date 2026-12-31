// Simplified Chinese UI localization for CloudSync Desktop.
// Keys remain English literals at the call sites; this table maps them at the
// presentation boundary. Config keys, registry names, CLI arguments and the
// agent protocol are never translated.
#pragma once
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include "wps_startup_diagnostic.h"
#include "direct_deletion_notice.h"

namespace ui {
inline bool g_chinese=false;
inline bool chinese(){return g_chinese;}
inline std::wstring language_code(){return g_chinese?L"zh-CN":L"en-US";}
inline void set_language(std::wstring const& code){g_chinese=code==L"zh-CN"||code==L"zh"||code.starts_with(L"zh-");}
inline std::wstring system_language_code(){
    auto id=GetUserDefaultUILanguage();
    return PRIMARYLANGID(id)==LANG_CHINESE?L"zh-CN":L"en-US";
}
inline std::wstring const& static_empty(){static const std::wstring empty;return empty;}

#ifdef CLOUDSYNC_UI_LANGUAGE_EXTERNAL_IMPL
std::wstring_view lookup_view(std::wstring_view english);
inline std::wstring lookup(std::wstring const& english){
    auto view=lookup_view(english);
    return view.empty()?std::wstring{}:std::wstring(view);
}
std::wstring tr_impl(std::wstring const& english);
inline std::wstring tr(std::wstring const& english){
    if(!g_chinese)return english;
    return tr_impl(english);
}
#else
inline std::wstring_view lookup_view(std::wstring_view english){
    static constexpr std::pair<std::wstring_view,std::wstring_view> kEntries[]={
#include "ui_language_table.inc"
    };
    static const auto table=[]{
        std::unordered_map<std::wstring_view,std::wstring_view> m;
        m.reserve(std::size(kEntries)*2);
        for(auto const& [k,v]:kEntries)m.emplace(k,v);
        return m;
    }();
    auto found=table.find(english);
    return found==table.end()?std::wstring_view{}:found->second;
}
inline std::wstring lookup(std::wstring const& english){
    auto view=lookup_view(english);
    return view.empty()?std::wstring{}:std::wstring(view);
}
inline std::wstring tr(std::wstring const& english){
    if(!g_chinese)return english;
    auto exact=lookup_view(english);
    if(!exact.empty())return std::wstring(exact);
    static constexpr std::pair<std::wstring_view,std::wstring_view> kPrefixes[]={
#include "ui_language_prefixes.inc"
    };
    for(auto const& [prefix,replacement]:kPrefixes){
        if(english.size()>=prefix.size()&&std::wstring_view(english).substr(0,prefix.size())==prefix){
            auto suffix=english.substr(prefix.size());
            return suffix.empty()?std::wstring(replacement):(std::wstring(replacement)+tr(suffix));
        }
    }
    return english;
}
#endif

inline hstring htr(std::wstring const& english){return hstring(tr(english));}
inline hstring htr(wchar_t const* english){return hstring(tr(std::wstring(english)));}
inline std::wstring tr_multiline(std::wstring const& text){
    if(!g_chinese||text.empty())return text;
    std::wstring out;out.reserve(text.size()+16);size_t start=0;
    while(start<=text.size()){
        auto end=text.find(L'\n',start);if(end==std::wstring::npos)end=text.size();
        auto line=text.substr(start,end-start);bool hadCr=!line.empty()&&line.back()==L'\r';if(hadCr)line.pop_back();
        auto translated=tr(line);out+=translated;if(hadCr)out.push_back(L'\r');if(end<text.size())out.push_back(L'\n');
        if(end==text.size())break;start=end+1;
    }
    return out;
}
} // namespace ui
