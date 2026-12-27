#include "direct_deletion_notice.h"
#include "storage_ftp_literal_validation.h"
#include <cstdlib>
#include <iostream>
void require(bool b){if(!b)std::exit(1);}
int main(){
    require(direct_deletion_ui::can_request(L"local"));
    for(auto backend:{L"s3",L"webdav",L"sftp",L"ftp",L"ftps"}){
        require(!direct_deletion_ui::can_request(backend)&&direct_deletion_ui::network(backend));
        require(std::wstring_view(direct_deletion_ui::unavailable(backend,true,false)).find(L"saved On preference is preserved")!=std::wstring_view::npos);
        require(std::wstring_view(direct_deletion_ui::unavailable(backend,false,false)).find(L"retain destination copies")!=std::wstring_view::npos);
    }
    require(!direct_deletion_ui::can_request(L"")&&!direct_deletion_ui::can_request(L"unknown"));
    require(std::wstring_view(direct_deletion_ui::unavailable(L"",true,false)).find(L"saved preference is unchanged")!=std::wstring_view::npos);
    using namespace storage_ftp_literal;
    require(root(L"/")&&root(L"/documents/课题")&&root(L"/a\\b"));
    require(!root(L"")&&!root(L"relative")&&!root(L"/a\n"));
    require(endpoint_shape(L"ftp://example.com",false)&&endpoint_shape(L"ftps://example.com:21/",true));
    require(endpoint_shape(L"ftp://[::1]:65535/",false)&&endpoint_shape(L"ftps://@host",true));
    require(endpoint_shape(L"ftp://host:",false)&&endpoint_shape(L"ftp://host:0",false));
    require(!endpoint_shape(L"ftp://",false)&&!endpoint_shape(L"ftp://host/path",false)&&!endpoint_shape(L"ftps://host",false));
    require(!endpoint_shape(L"ftp://user@host",false)&&!endpoint_shape(L"ftps://user:pw@host",true));
    require(!endpoint_shape(L"ftp://host?",false)&&!endpoint_shape(L"ftps://host#",true)&&!endpoint_shape(L"ftp://host:65536",false));
    require(!endpoint_shape(L"ftp://host:bad",false)&&!endpoint_shape(L"ftps://[::1",true)&&!endpoint_shape(L"ftp://host:1:2",false));
    std::cout<<"DIRECT_PROVIDER_UI_CONTRACT_PURE_PASS\n";
}
