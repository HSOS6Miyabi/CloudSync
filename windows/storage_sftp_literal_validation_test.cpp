#include "storage_sftp_literal_validation.h"
#include <iostream>
#include <cstdlib>
using namespace storage_sftp_literal;
void require(bool b){if(!b)std::exit(1);}
int main(){
    require(root(L"/")&&root(L"/documents/\u8bfe\u9898")&&root(L"/a/../b/"));
    require(!root(L"")&&!root(L"relative")&&!root(L"/a\\b")&&!root(L"/a\n"));
    require(endpoint_shape(L"sftp://example.com")&&endpoint_shape(L"sftp://example.com:22/"));
    require(endpoint_shape(L"sftp://[::1]:65535/")&&endpoint_shape(L"sftp://@host"));
    require(endpoint_shape(L"sftp://host:")&&endpoint_shape(L"sftp://host:0"));
    require(!endpoint_shape(L"sftp://")&&!endpoint_shape(L"sftp:///")&&!endpoint_shape(L"sftp://host/path"));
    require(!endpoint_shape(L"sftp://user@host")&&!endpoint_shape(L"sftp://user:pw@host"));
    require(!endpoint_shape(L"sftp://host?")&&!endpoint_shape(L"sftp://host#")&&!endpoint_shape(L"sftp://host:65536"));
    require(!endpoint_shape(L"sftp://host:bad")&&!endpoint_shape(L"sftp://[::1")&&!endpoint_shape(L"sftp://host:1:2"));
    std::cout<<"SFTP_LITERAL_VALIDATION_PURE_PASS\n";
}
