#pragma once
// Test-only, included in the opt-in recycle candidate translation unit.
// Never deserialize saved receipts or enumerate any namespace.
extern "C" uint32_t cs_restore_fixture_unelevated() noexcept {
    HANDLE token=nullptr;
    if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token))return 0;
    TOKEN_ELEVATION elevation{};
    DWORD size=0;
    BOOL queried=GetTokenInformation(token,TokenElevation,&elevation,sizeof(elevation),&size);
    CloseHandle(token);
    return queried && size==sizeof(elevation) && !elevation.TokenIsElevated;
}
namespace {
#include "shell_restore_sink.h"
struct RestoreLocalMem{HLOCAL p=nullptr;~RestoreLocalMem(){if(p)LocalFree(p);}};
bool restore_exact_acl(HANDLE file,std::wstring& out) noexcept{
    try{
        PSID owner=nullptr,group=nullptr;PACL acl=nullptr;PSECURITY_DESCRIPTOR sd=nullptr;
        constexpr SECURITY_INFORMATION flags=OWNER_SECURITY_INFORMATION|GROUP_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION;
        const auto err=GetSecurityInfo(file,SE_FILE_OBJECT,flags,&owner,&group,&acl,nullptr,&sd);
        RestoreLocalMem cleanup{sd};
        if(err!=ERROR_SUCCESS||!sd||!owner||!group||!acl)return false;
        LPWSTR text=nullptr;ULONG chars=0;
        const BOOL ok=ConvertSecurityDescriptorToStringSecurityDescriptorW(sd,SDDL_REVISION_1,flags,&text,&chars);
        RestoreLocalMem text_cleanup{text};
        if(!ok||!text||!chars||chars>65536)return false;
        out.assign(text,chars);return true;
    }catch(...){return false;}
}


}
// Only called synchronously with the current successful diagnostic's exact PIDL.
// Stage numbers are diagnostics, never authority for a retry.
extern "C" uint32_t cs_restore_fixture_once(LPCWSTR target,HANDLE held,
    const uint8_t* bytes,uint32_t size,uint32_t* diagnostic,uint32_t count) noexcept {
    if(!diagnostic || count!=8)return 11;
    if(!cs_restore_fixture_unelevated() || !target || !bytes || size<=2 || size>65536)return 1;
    uint32_t offset=0;
    while(offset<=size-2){
        uint16_t cb=0;
        std::memcpy(&cb,bytes+offset,sizeof(cb));
        if(!cb)break;
        if(cb<2 || cb>size-offset-2)return 2;
        offset+=cb;
    }
    if(offset!=size-2)return 2;
    auto slash=wcsrchr(target,L'\\');
    if(!slash || wcscmp(slash+1,L"owned-synthetic-recycle-leaf.bin")!=0)return 3;
    auto dir=std::unique_ptr<wchar_t[]>(new(std::nothrow) wchar_t[slash-target+1]);
    if(!dir)return 3;
    wmemcpy(dir.get(),target,slash-target);
    dir[slash-target]=0;
    Apartment apartment;
    if(FAILED(apartment.hr))return 4;
    Stamp before{};
    std::wstring acl_before;
    if(!restore_exact_acl(held,acl_before))return 60;
    ComPtr<IShellItem> source,parent;
    if(!stamp(held,before) || !absent(target) ||
       SHCreateItemFromIDList(reinterpret_cast<PCIDLIST_ABSOLUTE>(bytes),IID_PPV_ARGS(&source))!=S_OK ||
       !restore_source(source.Get(),before))return 5;
    // Actual destination directory native identity, not a drive letter or
    // path guess. Pin no-delete sharing through the diagnostic operation.
    Handle destination_parent{CreateFileW(dir.get(),FILE_READ_ATTRIBUTES|FILE_LIST_DIRECTORY,
        FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr)};
    FILE_ID_INFO parent_id{};FILE_ATTRIBUTE_TAG_INFO parent_attrs{};
    if(destination_parent.value==INVALID_HANDLE_VALUE||
       !GetFileInformationByHandleEx(destination_parent.value,FileIdInfo,&parent_id,sizeof(parent_id))||
       !GetFileInformationByHandleEx(destination_parent.value,FileAttributeTagInfo,&parent_attrs,sizeof(parent_attrs))||
       !(parent_attrs.FileAttributes&FILE_ATTRIBUTE_DIRECTORY)||
       (parent_attrs.FileAttributes&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_OFFLINE))||
       parent_id.VolumeSerialNumber!=before.id.VolumeSerialNumber)return 58;
    if(SHCreateItemFromParsingName(dir.get(),nullptr,IID_PPV_ARGS(&parent))!=S_OK || !parent)return 6;
    ComPtr<RestoreSink> sink;
    sink.Attach(new(std::nothrow) RestoreSink(source.Get(),parent.Get(),target,slash+1,before));
    ComPtr<IFileOperation> op;
    if(!sink || CoCreateInstance(CLSID_FileOperation,nullptr,CLSCTX_INPROC_SERVER,IID_PPV_ARGS(&op))!=S_OK || !op)return 7;
    // Never grant overwrite confirmation. A collision rename cannot pass
    // the exact callback and final identity checks.
    auto hr=op->SetOperationFlags(FOF_SILENT|FOF_NOERRORUI|FOFX_EARLYFAILURE|FOF_RENAMEONCOLLISION);
    if(hr!=S_OK){diagnostic[0]=hr;return 12;}
    hr=op->MoveItem(source.Get(),parent.Get(),slash+1,sink.Get());
    if(hr!=S_OK){diagnostic[0]=hr;return 13;}
    if(!absent(target))return 14;
    BOOL aborted=TRUE;
    hr=op->PerformOperations();
    auto query=op->GetAnyOperationsAborted(&aborted);
    diagnostic[0]=hr;
    diagnostic[1]=query;
    diagnostic[2]=aborted;
    diagnostic[3]=sink->pre;
    diagnostic[4]=sink->post;
    diagnostic[5]=sink->leaf_kind;
    diagnostic[6]=sink->move_hr;
    diagnostic[7]=sink->finish_hr;
    if(sink->failure)return sink->failure;
    if(hr!=S_OK)return FAILED(hr)?50:51;
    if(query!=S_OK)return FAILED(query)?52:53;
    if(aborted)return 54;
    if(sink->pre!=1)return 55;
    if(sink->post!=1 || !sink->verified)return 56;
    FILE_ID_INFO final_parent{};
    if(!GetFileInformationByHandleEx(destination_parent.value,FileIdInfo,&final_parent,sizeof(final_parent))||
       final_parent.VolumeSerialNumber!=parent_id.VolumeSerialNumber||
       std::memcmp(final_parent.FileId.Identifier,parent_id.FileId.Identifier,16)!=0)return 59;
    std::wstring acl_after;
    if(!restore_exact_acl(held,acl_after)||acl_after!=acl_before)return 61;
    return matches_path(target,before)?0:57;
}
