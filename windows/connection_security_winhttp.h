#pragma once
// Actual WinHTTP Native Server connection probe. Every redirect is a fresh
// bodyless GET, with no implicit authentication, cookie state or downgrade.
#include "connection_security_settings.h"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winhttp.h>
#include <shlwapi.h>
#include <array>
#include <optional>
#include <string>
#include <string_view>
#include <vector>
#include <utility>

namespace connection_security_winhttp {
inline constexpr size_t max_url_chars=8192;
inline constexpr unsigned max_redirects=10;

struct Target{
    bool https=false;
    unsigned short port=0;
    std::wstring absolute,host,origin_host,route;
};

inline bool invalid_url_char(wchar_t c) noexcept{
    return c<=0x20||c==0x7f||c==L'\\';
}

inline std::wstring canonical_host(std::wstring host){
    // WinHTTP and Rust must compare the effective host, not textual port
    // spelling or the case of ASCII DNS labels. Numeric address aliases are
    // normalized only when the OS recognizes the full literal.
    IN6_ADDR v6{};IN_ADDR v4{};wchar_t text[INET6_ADDRSTRLEN]{};
    if(InetPtonW(AF_INET6,host.c_str(),&v6)==1&&InetNtopW(AF_INET6,&v6,text,INET6_ADDRSTRLEN))
        return text;
    if(InetPtonW(AF_INET,host.c_str(),&v4)==1&&InetNtopW(AF_INET,&v4,text,INET6_ADDRSTRLEN))
        return text;
    for(auto& c:host)if(c>=L'A'&&c<=L'Z')c=wchar_t(c+(L'a'-L'A'));
    return host;
}

inline std::optional<Target> parse_target(std::wstring raw){
    if(raw.empty()||raw.size()>max_url_chars)return {};
    for(auto c:raw)if(invalid_url_char(c))return {};
    // Fragments are not part of an HTTP request. Userinfo isn't allowed in
    // either origin or redirect, including when forwarding was opted in.
    if(auto fragment=raw.find(L'#');fragment!=std::wstring::npos)raw.resize(fragment);
    URL_COMPONENTS parts{};parts.dwStructSize=sizeof(parts);
    parts.dwSchemeLength=parts.dwHostNameLength=parts.dwUserNameLength=
        parts.dwPasswordLength=parts.dwUrlPathLength=parts.dwExtraInfoLength=DWORD(-1);
    if(!WinHttpCrackUrl(raw.c_str(),static_cast<DWORD>(raw.size()),ICU_REJECT_USERPWD,&parts)||
        (parts.nScheme!=INTERNET_SCHEME_HTTP&&parts.nScheme!=INTERNET_SCHEME_HTTPS)||
        !parts.lpszHostName||!parts.dwHostNameLength||!parts.nPort||
        parts.dwUserNameLength||parts.dwPasswordLength)return {};
    Target out;out.https=parts.nScheme==INTERNET_SCHEME_HTTPS;out.port=parts.nPort;
    out.host.assign(parts.lpszHostName,parts.dwHostNameLength);
    if(out.host.size()>2&&out.host.front()==L'['&&out.host.back()==L']')
        out.host=out.host.substr(1,out.host.size()-2);
    if(out.host.empty())return {};
    for(auto c:out.host)if(invalid_url_char(c)||c==L'@'||c==L'/'||c==L'%'||c==L'?'||c==L'#'||c==L'['||c==L']')return {};
    if(out.host.find(L':')!=std::wstring::npos){
        IN6_ADDR ip{};
        if(InetPtonW(AF_INET6,out.host.c_str(),&ip)!=1)return {};
    }
    out.origin_host=canonical_host(out.host);
    if(parts.lpszUrlPath&&parts.dwUrlPathLength)out.route.assign(parts.lpszUrlPath,parts.dwUrlPathLength);
    if(out.route.empty())out.route=L"/";
    if(out.route.front()!=L'/')return {};
    if(parts.lpszExtraInfo&&parts.dwExtraInfoLength)out.route.append(parts.lpszExtraInfo,parts.dwExtraInfoLength);
    out.absolute=std::move(raw);
    return out;
}

inline bool same_origin(Target const& a,Target const& b) noexcept{
    return a.https==b.https&&a.port==b.port&&a.origin_host==b.origin_host;
}

struct Hop{Target target;bool forward_current_token=false;};
inline std::optional<Hop> redirect_hop(Target const& from,std::wstring const& location,
    ::connection_security_ui::Settings const& policy,bool current_token,unsigned completed_hops){
    if(!policy.flags[1]||completed_hops>=max_redirects||location.empty()||
        location.size()>max_url_chars||location.front()==L'#')return {};
    for(auto c:location)if(invalid_url_char(c))return {};
    std::array<wchar_t,max_url_chars+1> combined{};
    DWORD count=static_cast<DWORD>(combined.size());
    if(FAILED(UrlCombineW(from.absolute.c_str(),location.c_str(),combined.data(),&count,URL_DONT_ESCAPE_EXTRA_INFO)))return {};
    auto target=parse_target(combined.data());
    if(!target||from.https&&!target->https)return {};
    // Match the Rust shared policy: no fragment-only loop or implicit query
    // inheritance onto a redirected URL.
    if((same_origin(from,*target)&&from.route==target->route)||
        (target->route.find(L'?')!=std::wstring::npos&&location.find(L'?')==std::wstring::npos))return {};
    bool same=same_origin(from,*target);
    if(!same&&!policy.flags[2])return {};
    // Once anonymous, always use only that hop's remaining authority.
    bool send=current_token&&policy.flags[3]&&(same||target->https);
    return Hop{std::move(*target),send};
}

struct Handle{
    HINTERNET value=nullptr;
    explicit Handle(HINTERNET h):value(h){}
    ~Handle(){if(value)WinHttpCloseHandle(value);}
    Handle(Handle const&)=delete;Handle& operator=(Handle const&)=delete;
};
struct Secret{
    std::wstring text;
    explicit Secret(std::wstring v={}):text(std::move(v)){}
    ~Secret(){clear();}
    void clear(){if(!text.empty())SecureZeroMemory(text.data(),text.size()*sizeof(wchar_t));text.clear();}
};

struct Reply{
    DWORD status=0,error=0;
    bool terminal=false,token_sent=false;
};

inline bool redirect_status(DWORD status) noexcept{
    return status==301||status==302||status==303||status==307||status==308;
}

inline std::optional<std::wstring> single_location(HINTERNET request){
    DWORD size=0,index=0;
    if(WinHttpQueryHeaders(request,WINHTTP_QUERY_LOCATION,WINHTTP_HEADER_NAME_BY_INDEX,nullptr,&size,&index)||
        GetLastError()!=ERROR_INSUFFICIENT_BUFFER||!size||size>(max_url_chars+1)*sizeof(wchar_t))return {};
    std::vector<wchar_t> value(size/sizeof(wchar_t)+1);
    DWORD actual=size;index=0;
    if(!WinHttpQueryHeaders(request,WINHTTP_QUERY_LOCATION,WINHTTP_HEADER_NAME_BY_INDEX,value.data(),&actual,&index)||
        actual%sizeof(wchar_t)||actual>size)return {};
    std::wstring location(value.data(),actual/sizeof(wchar_t));
    if(!location.empty()&&location.back()==L'\0')location.pop_back();
    if(location.find(L'\0')!=std::wstring::npos||location.empty())return {};
    DWORD duplicate=0;
    if(WinHttpQueryHeaders(request,WINHTTP_QUERY_LOCATION,WINHTTP_HEADER_NAME_BY_INDEX,nullptr,&duplicate,&index)||
        GetLastError()!=ERROR_WINHTTP_HEADER_NOT_FOUND)return {};
    return location;
}

// This is the product probe transport; explicit no-proxy is available solely
// to dedicated owned loopback tests. The normal caller retains the existing
// automatic/default system proxy selection.
inline Reply get(std::wstring absolute,std::wstring token,::connection_security_ui::Settings const& policy,
    wchar_t const* agent,DWORD access=WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY){
    Reply out;Secret bearer(std::move(token));
    auto target=parse_target(std::move(absolute));
    if(!target||bearer.text.empty())return out;
    for(auto c:bearer.text)if(c<0x20||c==0x7f)return out;
    HINTERNET handle=WinHttpOpen(agent,access,WINHTTP_NO_PROXY_NAME,WINHTTP_NO_PROXY_BYPASS,0);
    if(!handle&&access==WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY)
        handle=WinHttpOpen(agent,WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,WINHTTP_NO_PROXY_NAME,WINHTTP_NO_PROXY_BYPASS,0);
    if(!handle){out.error=GetLastError();return out;}
    Handle session(handle);
    WinHttpSetTimeouts(session.value,5000,5000,8000,8000);
    // TLS options are session-scoped; older Windows may support TLS1.2 only.
    // Neither explicit certificate opt-in nor redirection enables legacy TLS.
    DWORD protocols=WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2|WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
    if(!WinHttpSetOption(session.value,WINHTTP_OPTION_SECURE_PROTOCOLS,&protocols,sizeof(protocols))){
        protocols=WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
        if(!WinHttpSetOption(session.value,WINHTTP_OPTION_SECURE_PROTOCOLS,&protocols,sizeof(protocols))){
            out.error=GetLastError();return out;
        }
    }
    bool carry=true;
    for(unsigned hops=0;;++hops){
        Handle connection(WinHttpConnect(session.value,target->host.c_str(),target->port,0));
        if(!connection.value){out.error=GetLastError();return out;}
        Handle request(WinHttpOpenRequest(connection.value,L"GET",target->route.c_str(),nullptr,WINHTTP_NO_REFERER,
            WINHTTP_DEFAULT_ACCEPT_TYPES,target->https?WINHTTP_FLAG_SECURE:0));
        if(!request.value){out.error=GetLastError();return out;}
        DWORD redirect=WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
        DWORD disable=WINHTTP_DISABLE_REDIRECTS|WINHTTP_DISABLE_COOKIES|WINHTTP_DISABLE_AUTHENTICATION;
        DWORD autologon=WINHTTP_AUTOLOGON_SECURITY_LEVEL_HIGH;
        if(!WinHttpSetOption(request.value,WINHTTP_OPTION_REDIRECT_POLICY,&redirect,sizeof(redirect))||
            !WinHttpSetOption(request.value,WINHTTP_OPTION_DISABLE_FEATURE,&disable,sizeof(disable))||
            !WinHttpSetOption(request.value,WINHTTP_OPTION_AUTOLOGON_POLICY,&autologon,sizeof(autologon))){
            out.error=GetLastError();return out;
        }
        if(target->https&&policy.flags[0]){
            DWORD security=SECURITY_FLAG_IGNORE_UNKNOWN_CA|SECURITY_FLAG_IGNORE_CERT_CN_INVALID|
                SECURITY_FLAG_IGNORE_CERT_DATE_INVALID|SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE;
            if(!WinHttpSetOption(request.value,WINHTTP_OPTION_SECURITY_FLAGS,&security,sizeof(security))){
                out.error=GetLastError();return out;
            }
        }
        {
            Secret headers(L"Accept: application/json\r\n");
            if(carry){
                headers.text+=L"Authorization: Bearer ";
                headers.text+=bearer.text;
                headers.text+=L"\r\n";
            }
            BOOL sent=WinHttpSendRequest(request.value,headers.text.c_str(),static_cast<DWORD>(headers.text.size()),
                WINHTTP_NO_REQUEST_DATA,0,0,0);
            if(!sent){out.error=GetLastError();return out;}
        }
        if(!WinHttpReceiveResponse(request.value,nullptr)){out.error=GetLastError();return out;}
        DWORD status=0,size=sizeof(status);
        if(!WinHttpQueryHeaders(request.value,WINHTTP_QUERY_STATUS_CODE|WINHTTP_QUERY_FLAG_NUMBER,
            WINHTTP_HEADER_NAME_BY_INDEX,&status,&size,WINHTTP_NO_HEADER_INDEX)){
            out.error=GetLastError();return out;
        }
        out.status=status;out.token_sent=carry;
        if(!redirect_status(status)){out.terminal=true;return out;}
        auto location=single_location(request.value);
        if(!location)return out;
        auto next=redirect_hop(*target,*location,policy,carry,hops);
        if(!next)return out;
        carry=next->forward_current_token;
        if(!carry)bearer.clear();
        target=std::move(next->target);
        // Request/connection are destroyed here before opening the next hop.
    }
}
} // namespace connection_security_winhttp
