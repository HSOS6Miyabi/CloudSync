#pragma once
#include <string_view>
#include <cstdint>
namespace storage_sftp_literal {
// Match the existing ordinary agent's root requirements, not the dormant
// stricter SSH mapping syntax. Unicode is not normalized or case folded.
inline bool valid_text(std::wstring_view v)noexcept{
    for(std::size_t i=0;i<v.size();++i){
        auto c=static_cast<std::uint32_t>(v[i]);
        if(c<0x20||(c>=0x7f&&c<=0x9f))return false;
        if(c>=0xd800&&c<=0xdbff){
            if(++i==v.size())return false;
            auto low=static_cast<std::uint32_t>(v[i]);
            if(low<0xdc00||low>0xdfff)return false;
        }else if(c>=0xdc00&&c<=0xdfff)return false;
    }
    return true;
}
inline bool root(std::wstring_view v)noexcept{
    return !v.empty()&&v.front()==L'/'&&v.find(L'\\')==std::wstring_view::npos&&valid_text(v);
}
inline bool port(std::wstring_view v)noexcept{
    // URL syntax permits an empty optional port and numeric 0. The agent
    // remains responsible for resolved endpoint reachability.
    std::uint32_t n=0;
    for(auto c:v){
        if(c<L'0'||c>L'9'||n>(65535u-static_cast<unsigned>(c-L'0'))/10u)return false;
        n=n*10u+static_cast<unsigned>(c-L'0');
    }
    return true;
}
// Local shape check only. The actual Rust URL parser remains authoritative
// for host/IPv6 syntax, percent encodings, and canonicalization.
inline bool endpoint_shape(std::wstring_view v)noexcept{
    constexpr std::wstring_view scheme=L"sftp://";
    if(v.size()<=scheme.size()||v.substr(0,scheme.size())!=scheme||!valid_text(v)||
       v.find_first_of(L"?#\\<>^|")!=std::wstring_view::npos)return false;
    v.remove_prefix(scheme.size());
    auto slash=v.find(L'/');
    if(slash!=std::wstring_view::npos){if(v.substr(slash)!=L"/")return false;v=v.substr(0,slash);}
    auto at=v.find(L'@');
    if(at!=std::wstring_view::npos){
        // Empty username/no password is accepted by the ordinary agent.
        if(at!=0||v.find(L'@',1)!=std::wstring_view::npos)return false;
        v.remove_prefix(1);
    }
    if(v.empty()||v.find(L' ')!=std::wstring_view::npos)return false;
    if(v.front()==L'['){
        auto end=v.find(L']');
        if(end==std::wstring_view::npos||end<=1)return false;
        auto tail=v.substr(end+1);
        return tail.empty()||(tail.front()==L':'&&port(tail.substr(1)));
    }
    if(v.find_first_of(L"[]")!=std::wstring_view::npos)return false;
    auto colon=v.find(L':');
    return colon==std::wstring_view::npos||(colon>0&&port(v.substr(colon+1)));
}
}
