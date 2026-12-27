#pragma once
#include <windows.h>
#include <objbase.h>
#include <cstdint>
#include <cstring>

// New joint roots only. Both the WinRT Context and CFAPI SyncRootIdentity
// retain these exact bytes, including a fresh per-registration generation.
namespace cs_registration {
inline constexpr GUID provider_id{0x47fd9afa,0x242a,0x4437,{0x91,0xf3,0x9a,0x5b,0x89,0x56,0x82,0x1c}};
inline constexpr char legacy[]="CloudSync.Native";
struct Identity {
    char magic[20]="CloudSync.Joint.v2";
    GUID provider=provider_id;
    GUID generation{};
    DWORD volume=0, high=0, low=0;
};
static_assert(sizeof(Identity)==64);
inline bool decode(const void* bytes,size_t len,const BY_HANDLE_FILE_INFORMATION& f,Identity& out){
    if(len!=sizeof(Identity)||!bytes)return false;
    Identity value{};
    memcpy(&value,bytes,sizeof value);
    const Identity expected{};
    if(memcmp(value.magic,expected.magic,sizeof value.magic)!=0||
       !IsEqualGUID(value.provider,provider_id)||IsEqualGUID(value.generation,GUID_NULL)||
       value.volume!=f.dwVolumeSerialNumber||value.high!=f.nFileIndexHigh||value.low!=f.nFileIndexLow)return false;
    out=value;
    return true;
}
inline bool is_legacy(const void* bytes,size_t len){
    return len==sizeof legacy && bytes && memcmp(bytes,legacy,sizeof legacy)==0;
}
}
