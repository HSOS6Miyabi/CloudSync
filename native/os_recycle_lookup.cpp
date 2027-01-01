#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <shobjidl.h>
#include <shlobj.h>
#include <knownfolders.h>
#include <propsys.h>
#include <wrl/client.h>
#include <cstdint>
#include <cstring>
#include <string>
#include "cloudsync_blake3.h"

namespace {
using Microsoft::WRL::ComPtr;
#include "shell_recycle_identity.h"

constexpr unsigned max_items=100000;
constexpr size_t max_path=32767;
bool equal_ordinal(LPCWSTR a,LPCWSTR b) noexcept {
    return a&&b&&CompareStringOrdinal(a,-1,b,-1,FALSE)==CSTR_EQUAL;
}
bool present_string(LPCWSTR p) noexcept {return p&&*p&&wcsnlen_s(p,max_path)<max_path;}
uint64_t ticks(FILETIME t) noexcept{return (static_cast<uint64_t>(t.dwHighDateTime)<<32)|t.dwLowDateTime;}

// A virtual known-folder item is not inferred from a $R/$I path. Never
// enumerate physical recycle directories or read other items' payloads. The
// only namespace-wide property is the filename selector; original location,
// time and length are examined only for exact filename matches.
struct ExactCandidate{
    ComPtr<IShellItem> item;
    std::wstring backing;
    uint64_t when=0;
};
// No mutation, so every qualification failure means fall back without any
// external dispatch. A full enumeration is required for uniqueness.
bool lookup(LPCWSTR parent,LPCWSTR leaf,uint64_t min_when,uint64_t max_when,
            uint64_t expected_size,ExactCandidate& found){
    PROPERTYKEY name{},from{},date{},size{};
    if(PSGetPropertyKeyFromName(L"System.FileName",&name)!=S_OK||
        PSGetPropertyKeyFromName(L"System.Recycle.DeletedFrom",&from)!=S_OK||
        PSGetPropertyKeyFromName(L"System.Recycle.DateDeleted",&date)!=S_OK||
        PSGetPropertyKeyFromName(L"System.Size",&size)!=S_OK)return false;
    ComPtr<IShellItem> bin;
    if(SHGetKnownFolderItem(FOLDERID_RecycleBinFolder,KF_FLAG_DEFAULT,nullptr,IID_PPV_ARGS(&bin))!=S_OK||!bin)return false;
    ComPtr<IEnumShellItems> items;
    if(bin->BindToHandler(nullptr,BHID_EnumItems,IID_PPV_ARGS(&items))!=S_OK||!items)return false;
    unsigned matching=0;
    for(unsigned inspected=0;inspected<max_items;++inspected){
        ComPtr<IShellItem> item;ULONG count=0;
        const auto next=items->Next(1,item.ReleaseAndGetAddressOf(),&count);
        if(next==S_FALSE)return count==0&&matching==1;
        if(next!=S_OK||count!=1||!item)return false;
        ComPtr<IShellItem2> p;
        if(item.As(&p)!=S_OK||!p)return false;
        PWSTR item_name=nullptr;
        HRESULT r=p->GetString(name,&item_name);TaskMem name_mem{item_name};
        if(r!=S_OK||!present_string(item_name)){
            // A Shell directory/unsupported virtual item cannot qualify as an
            // ordinary file. Unknown name cannot establish complete uniqueness.
            return false;
        }
        if(!equal_ordinal(item_name,leaf))continue;
        PWSTR original_parent=nullptr;
        r=p->GetString(from,&original_parent);TaskMem parent_mem{original_parent};
        if(r!=S_OK||!present_string(original_parent))return false;
        if(!equal_ordinal(original_parent,parent))continue;
        FILETIME when{};ULONGLONG bytes=0;
        if(p->GetFileTime(date,&when)!=S_OK||p->GetUInt64(size,&bytes)!=S_OK)return false;
        const auto deleted=ticks(when);
        if(deleted<min_when||deleted>max_when||bytes!=expected_size)continue;
        // Even same content does not resolve two recycled instances.
        if(++matching!=1)return false;
        SFGAOF attrs=0;
        if(item->GetAttributes(SFGAO_FILESYSTEM|SFGAO_STREAM,&attrs)!=S_OK||
            attrs!=(SFGAO_FILESYSTEM|SFGAO_STREAM))return false;
        PWSTR backing=nullptr;
        r=item->GetDisplayName(SIGDN_FILESYSPATH,&backing);TaskMem backing_mem{backing};
        if(r!=S_OK||!present_string(backing))return false;
        found.item=item;found.backing=backing;found.when=deleted;
    }
    return false; // capped scan is never a complete inventory
}
bool normal_digest(const char* text) noexcept {
    if(!text)return false;
    for(size_t i=0;i<64;++i){const char c=text[i];if(!((c>='0'&&c<='9')||(c>='a'&&c<='f')))return false;}
    return text[64]==0;
}
}
extern "C" {
struct CsOsRecycleObserved{
    uint64_t volume;
    uint8_t file_id[16];
    uint64_t deleted_filetime;
    uint64_t bytes;
};
// Read-only observation; no production restore is armed here. This runs on
// a caller's dedicated blocking STA worker, never the UI/Explorer thread. A
// same-scope durable journal will consume/requalify the native receipt before
// any future MoveItem. Do not persist PIDLs or physical Bin paths as authority.
uint32_t cs_os_recycle_lookup(const wchar_t* parent,const wchar_t* leaf,
    uint64_t min_when,uint64_t max_when,uint64_t volume,uint64_t bytes,const char* digest,
    const uint8_t* exact_file_id,CsOsRecycleObserved* out) noexcept {
    if(!out)return 0;
    *out={};
    try{
        if(!present_string(parent)||!present_string(leaf)||wcspbrk(leaf,L"\\/:")||
           !min_when||min_when>max_when||!volume||!normal_digest(digest))return 0;
        Apartment apartment;if(FAILED(apartment.hr))return 0;
        ExactCandidate candidate;
        if(!lookup(parent,leaf,min_when,max_when,bytes,candidate))return 0;
        Handle source{CreateFileW(candidate.backing.c_str(),GENERIC_READ,
            FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_SEQUENTIAL_SCAN,nullptr)};
        if(source.value==INVALID_HANDLE_VALUE)return 0;
        Stamp before{},after{};
        if(!stamp(source.value,before)||before.id.VolumeSerialNumber!=volume||
            before.standard.EndOfFile.QuadPart<0||static_cast<uint64_t>(before.standard.EndOfFile.QuadPart)!=bytes||
            (exact_file_id&&memcmp(exact_file_id,before.id.FileId.Identifier,16)))return 0;
        // Shared accelerated native BLAKE3 implementation, one exact count+EOF
        // stream only. No copy, no exclusive source or network work.
        if(cloudsync_blake3_file_hex(source.value,bytes)!=digest)return 0;
        if(!stamp(source.value,after)||!same(before,after)||
            before.basic.ChangeTime.QuadPart!=after.basic.ChangeTime.QuadPart||
            !matches_path(candidate.backing.c_str(),after))return 0;
        out->volume=after.id.VolumeSerialNumber;
        memcpy(out->file_id,after.id.FileId.Identifier,16);
        out->deleted_filetime=candidate.when;out->bytes=bytes;
        return 1;
    }catch(...){return 0;}
}
}
