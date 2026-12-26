#pragma once
// Desktop cloud-media transport; independently executable through the owned
// loopback fixture without starting the GUI or accessing a real profile.
#include <windows.h>
#include <winhttp.h>
#include <optional>
#include <string>

namespace cloudsync_desktop_cloud_http {
struct CloudHttpResponse{
    DWORD status=0;bool complete=false;std::string body;std::wstring contentType,thumbnailSource,error;
    // WinHTTP header visibility, not a claim about the original wire.
    bool content_length_visible=false,duplicate_content_length_visible=false,transfer_encoding_visible=false;
    bool has_success_body() const {return complete&&status==200&&!body.empty();}
};
inline CloudHttpResponse cloud_http_get(std::wstring const& pathAndQuery,unsigned short port,std::wstring const& token,size_t maxBytes){
    CloudHttpResponse out;
    HINTERNET session=WinHttpOpen(L"CloudSyncDesktop/1.0",WINHTTP_ACCESS_TYPE_NO_PROXY,WINHTTP_NO_PROXY_NAME,WINHTTP_NO_PROXY_BYPASS,0);
    if(!session){out.error=L"cannot initialize the local HTTP client";return out;}
    WinHttpSetTimeouts(session,5000,5000,20000,20000);
    HINTERNET connection=nullptr,request=nullptr;
    auto close=[&](){if(request)WinHttpCloseHandle(request);if(connection)WinHttpCloseHandle(connection);WinHttpCloseHandle(session);};
    connection=WinHttpConnect(session,L"127.0.0.1",port,0);
    if(!connection){out.error=L"cannot connect to the local cloud media server";close();return out;}
    request=WinHttpOpenRequest(connection,L"GET",pathAndQuery.c_str(),nullptr,WINHTTP_NO_REFERER,WINHTTP_DEFAULT_ACCEPT_TYPES,0);
    if(!request){out.error=L"cannot create the local cloud media request";close();return out;}
    DWORD redirect_policy=WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
    if(!WinHttpSetOption(request,WINHTTP_OPTION_REDIRECT_POLICY,&redirect_policy,sizeof(redirect_policy))){out.error=L"cannot disable local cloud media redirects";close();return out;}
    std::wstring headers=L"Authorization: Bearer "+token+L"\r\nAccept: application/json, image/*\r\nCache-Control: no-store\r\n";
    if(!WinHttpSendRequest(request,headers.c_str(),static_cast<DWORD>(headers.size()),WINHTTP_NO_REQUEST_DATA,0,0,0)||!WinHttpReceiveResponse(request,nullptr)){
        out.error=L"the local cloud media server did not respond";close();return out;
    }
    DWORD status=0,statusSize=sizeof(status);
    if(!WinHttpQueryHeaders(request,WINHTTP_QUERY_STATUS_CODE|WINHTTP_QUERY_FLAG_NUMBER,WINHTTP_HEADER_NAME_BY_INDEX,&status,&statusSize,WINHTTP_NO_HEADER_INDEX)){
        out.error=L"the local cloud media server returned an invalid response";close();return out;
    }
    out.status=status;
    // A status and a nonempty body are not proof of complete HTTP framing.
    std::optional<size_t> declared;
    wchar_t length_text[32]{};
    DWORD length_size=sizeof(length_text),length_index=0;
    if(WinHttpQueryHeaders(request,WINHTTP_QUERY_CONTENT_LENGTH,WINHTTP_HEADER_NAME_BY_INDEX,length_text,&length_size,&length_index)){
        out.content_length_visible=true;
        size_t n=0;bool valid=length_size<sizeof(length_text)&&length_text[0]!=L'\0'&&length_text[31]==L'\0';
        for(const wchar_t* c=length_text;valid&&*c;++c){
            if(*c<L'0'||*c>L'9'){valid=false;break;}
            size_t digit=static_cast<size_t>(*c-L'0');
            if(digit>maxBytes||n>(maxBytes-digit)/10){valid=false;break;}
            n=n*10+digit;
        }
        if(!valid){out.error=L"the local cloud media server returned an invalid content length";close();return out;}
        wchar_t duplicate[32]{};DWORD duplicate_size=sizeof(duplicate);
        if(WinHttpQueryHeaders(request,WINHTTP_QUERY_CONTENT_LENGTH,WINHTTP_HEADER_NAME_BY_INDEX,duplicate,&duplicate_size,&length_index)){
            out.duplicate_content_length_visible=true;out.error=L"the local cloud media server returned duplicate content lengths";close();return out;
        }
        const DWORD duplicate_error=GetLastError();
        if(duplicate_error!=ERROR_WINHTTP_HEADER_NOT_FOUND){
            out.duplicate_content_length_visible=duplicate_error==ERROR_INSUFFICIENT_BUFFER;
            out.error=L"the local cloud media server returned duplicate content lengths";close();return out;
        }
        declared=n;
    }else if(GetLastError()!=ERROR_WINHTTP_HEADER_NOT_FOUND){out.error=L"the local cloud media server returned an invalid content length";close();return out;}
    // Reject ambiguous *visible* transfer framing. WinHTTP may normalize or
    // reject wire headers itself; do not reconstruct a raw HTTP parser here.
    DWORD transfer_size=0;
    if(WinHttpQueryHeaders(request,WINHTTP_QUERY_TRANSFER_ENCODING,WINHTTP_HEADER_NAME_BY_INDEX,nullptr,&transfer_size,WINHTTP_NO_HEADER_INDEX)){
        out.transfer_encoding_visible=true;
    }else{
        const DWORD transfer_error=GetLastError();
        if(transfer_error==ERROR_INSUFFICIENT_BUFFER)out.transfer_encoding_visible=true;
        else if(transfer_error!=ERROR_WINHTTP_HEADER_NOT_FOUND){out.error=L"the local cloud media server returned invalid transfer encoding";close();return out;}
    }
    if(out.content_length_visible&&out.transfer_encoding_visible){out.error=L"the local cloud media server returned ambiguous transfer framing";close();return out;}
    auto read_header=[&](wchar_t const* name,std::wstring& target){
        DWORD size=0;WinHttpQueryHeaders(request,WINHTTP_QUERY_CUSTOM,name,nullptr,&size,WINHTTP_NO_HEADER_INDEX);
        if(GetLastError()!=ERROR_INSUFFICIENT_BUFFER||!size)return;
        std::wstring value(size/sizeof(wchar_t)+1,L'\0');
        if(WinHttpQueryHeaders(request,WINHTTP_QUERY_CUSTOM,name,value.data(),&size,WINHTTP_NO_HEADER_INDEX)){
            while(!value.empty()&&value.back()==L'\0')value.pop_back();target=value;
        }
    };
    read_header(L"Content-Type",out.contentType);read_header(L"x-cloudsync-thumbnail-source",out.thumbnailSource);
    // A successful zero-byte ReadData is EOF. One bounded buffer and one
    // extra byte at the cap distinguish an oversized chunked response.
    char chunk[64*1024]{};
    for(;;){
        const size_t remaining=maxBytes-out.body.size();
        DWORD requested=static_cast<DWORD>(remaining>=sizeof(chunk)?sizeof(chunk):remaining+1);
        DWORD read=0;
        if(!WinHttpReadData(request,chunk,requested,&read)){out.error=L"the local cloud media response was interrupted";close();return out;}
        if(!read)break;
        if(read>requested||read>remaining){out.error=L"the response is too large to display";close();return out;}
        out.body.append(chunk,read);
        if(declared&&out.body.size()>*declared){out.error=L"the local cloud media response exceeded its content length";close();return out;}
    }
    if(declared&&out.body.size()!=*declared){out.error=L"the local cloud media response was interrupted";close();return out;}
    // With no declared length, clean transport EOF also supports legitimate
    // close-delimited responses. It cannot prove semantic completeness of a
    // server's intended payload; callers must still validate the representation.
    out.complete=true;
    close();return out;
}
} // namespace cloudsync_desktop_cloud_http
