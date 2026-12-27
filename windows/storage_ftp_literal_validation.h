#pragma once
#include "storage_sftp_literal_validation.h"
namespace storage_ftp_literal {
inline bool root(std::wstring_view v) noexcept {
    // The native FTP agent permits an absolute root and rejects controls.
    // Unlike the SFTP root contract it does not reject a literal backslash.
    return !v.empty()&&v.front()==L'/'&&storage_sftp_literal::valid_text(v);
}
inline bool endpoint_shape(std::wstring_view v,bool tls) noexcept {
    const std::wstring_view scheme=tls?L"ftps://":L"ftp://";
    if(v.size()<=scheme.size()||v.substr(0,scheme.size())!=scheme||!storage_sftp_literal::valid_text(v)||
       v.find_first_of(L"?#\\<>^|")!=std::wstring_view::npos)return false;
    v.remove_prefix(scheme.size());
    auto slash=v.find(L'/');
    if(slash!=std::wstring_view::npos){if(v.substr(slash)!=L"/")return false;v=v.substr(0,slash);}
    auto at=v.find(L'@');
    if(at!=std::wstring_view::npos){
        // Preserve the agent's empty-username/no-password URL shape.
        if(at!=0||v.find(L'@',1)!=std::wstring_view::npos)return false;
        v.remove_prefix(1);
    }
    if(v.empty()||v.find(L' ')!=std::wstring_view::npos)return false;
    if(v.front()==L'['){
        auto end=v.find(L']');
        if(end==std::wstring_view::npos||end<=1)return false;
        auto tail=v.substr(end+1);
        return tail.empty()||(tail.front()==L':'&&storage_sftp_literal::port(tail.substr(1)));
    }
    if(v.find_first_of(L"[]")!=std::wstring_view::npos)return false;
    auto colon=v.find(L':');
    return colon==std::wstring_view::npos||(colon>0&&storage_sftp_literal::port(v.substr(colon+1)));
}
}
