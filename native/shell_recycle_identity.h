#pragma once
// Shared native Shell item, ordinary singleton metadata and exact held identity.
// Included only inside a private namespace; no pathname confers recycle authority.
struct Handle{HANDLE value=INVALID_HANDLE_VALUE;~Handle(){if(value!=INVALID_HANDLE_VALUE)CloseHandle(value);}};
struct Stamp { FILE_ID_INFO id{}; FILE_STANDARD_INFO standard{}; FILE_BASIC_INFO basic{}; };
bool stamp(HANDLE h,Stamp& s,uint32_t* why=nullptr,uint32_t* err=nullptr,uint32_t* attrs=nullptr) noexcept {
    if(!GetFileInformationByHandleEx(h,FileIdInfo,&s.id,sizeof(s.id))){if(why)*why=1;if(err)*err=GetLastError();return false;}
    if(!GetFileInformationByHandleEx(h,FileStandardInfo,&s.standard,sizeof(s.standard))){if(why)*why=2;if(err)*err=GetLastError();return false;}
    if(!GetFileInformationByHandleEx(h,FileBasicInfo,&s.basic,sizeof(s.basic))){if(why)*why=3;if(err)*err=GetLastError();return false;}
    if(attrs)*attrs=s.basic.FileAttributes;
    if(s.standard.Directory){if(why)*why=4;return false;}
    if(s.standard.DeletePending){if(why)*why=5;return false;}
    if(s.standard.NumberOfLinks!=1){if(why)*why=6;return false;}
    if(s.basic.FileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DEVICE|
            FILE_ATTRIBUTE_OFFLINE|FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS|FILE_ATTRIBUTE_RECALL_ON_OPEN)){if(why)*why=7;return false;}
    if(s.standard.EndOfFile.QuadPart<0){if(why)*why=8;return false;}
    if(why)*why=0;return true;
}
bool same(const Stamp& a,const Stamp& b) noexcept {
    return a.id.VolumeSerialNumber==b.id.VolumeSerialNumber &&
        std::memcmp(a.id.FileId.Identifier,b.id.FileId.Identifier,16)==0 &&
        a.standard.EndOfFile.QuadPart==b.standard.EndOfFile.QuadPart &&
        a.basic.LastWriteTime.QuadPart==b.basic.LastWriteTime.QuadPart;
}
bool matches_path(LPCWSTR path,const Stamp& expected,uint32_t* why=nullptr,uint32_t* err=nullptr,uint32_t* attrs=nullptr) noexcept {
    if(!path||!*path){if(why)*why=10;return false;}
    Handle h{CreateFileW(path,FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
        nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr)};
    Stamp actual{};
    if(h.value==INVALID_HANDLE_VALUE){if(why)*why=11;if(err)*err=GetLastError();return false;}
    if(!stamp(h.value,actual,why,err,attrs))return false;
    if(!same(expected,actual)){if(why)*why=12;return false;}
    return true;
}
bool same_item(IShellItem* a,IShellItem* b,uint32_t* status=nullptr) noexcept {
    int comparison=1;
    if(!a||!b)return false;
    const HRESULT hr=a->Compare(b,SICHINT_CANONICAL,&comparison);
    if(status)*status=static_cast<uint32_t>(hr);
    return hr==S_OK&&comparison==0;
}
bool absent(LPCWSTR path,uint32_t* status=nullptr) noexcept {
    SetLastError(ERROR_SUCCESS);
    const auto attrs=GetFileAttributesW(path);
    const auto err=GetLastError();
    if(status)*status=err;
    return attrs==INVALID_FILE_ATTRIBUTES&&err==ERROR_FILE_NOT_FOUND;
}
struct Apartment{
    HRESULT hr=CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED|COINIT_DISABLE_OLE1DDE);
    ~Apartment(){if(SUCCEEDED(hr))CoUninitialize();}
};
struct TaskMem { void* p=nullptr;~TaskMem(){if(p)CoTaskMemFree(p);} };
