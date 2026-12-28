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
// Separate V3 wire identity. The legacy decode/lifecycle paths above must
// continue rejecting this version rather than reconnecting or retiring it.
struct IdentityV3 {
    char magic[20]="CloudSync.Joint.v3";
    GUID provider=provider_id;
    GUID generation{};
    DWORD volume=0, high=0, low=0;
};
static_assert(sizeof(IdentityV3)==64);
inline bool decode_v3(const void* bytes,size_t len,const BY_HANDLE_FILE_INFORMATION& f,IdentityV3& out){
    if(len!=sizeof(IdentityV3)||!bytes)return false;
    IdentityV3 value{};
    memcpy(&value,bytes,sizeof value);
    const IdentityV3 expected{};
    if(memcmp(value.magic,expected.magic,sizeof value.magic)!=0||
       !IsEqualGUID(value.provider,provider_id)||IsEqualGUID(value.generation,GUID_NULL)||
       !value.volume||!(value.high||value.low)||
       value.volume!=f.dwVolumeSerialNumber||value.high!=f.nFileIndexHigh||value.low!=f.nFileIndexLow)return false;
    out=value;
    return true;
}
// A separate fresh-only V3 schema preparation. These are descriptive inputs
// from a future authenticated owner: this builder does not establish root
// absence, grant policy, generate a GUID, register or open any existing root.
enum class FreshV3Request : uint32_t { Off, ExplicitNewRoot };
enum class RegistrationPresence : uint32_t { Unknown, Absent, Present };
struct FreshV3Admission {
    FreshV3Request request=FreshV3Request::Off;
    RegistrationPresence registry=RegistrationPresence::Unknown;
    RegistrationPresence by_id=RegistrationPresence::Unknown;
    RegistrationPresence by_folder=RegistrationPresence::Unknown;
    RegistrationPresence cf=RegistrationPresence::Unknown;
    bool ordinary_empty_held=false;
    bool actual_current_policy=false;
    bool exact_seven_resources=false;
    BY_HANDLE_FILE_INFORMATION held{};
};
inline constexpr int joint_v3_definition_count=7;
inline constexpr int joint_v3_split_property_id=7;
inline constexpr unsigned short joint_v3_split_resource_id=245;
inline constexpr wchar_t joint_v3_split_property_name[]=L"CloudSync large-file splitting / \u5927\u6587\u4EF6\u5206\u7247";
constexpr bool fresh_v3_preflight(FreshV3Admission const& a) noexcept {
    return a.request==FreshV3Request::ExplicitNewRoot&&
        a.registry==RegistrationPresence::Absent&&a.by_id==RegistrationPresence::Absent&&
        a.by_folder==RegistrationPresence::Absent&&a.cf==RegistrationPresence::Absent&&
        a.ordinary_empty_held&&a.actual_current_policy&&a.exact_seven_resources&&
        a.held.dwVolumeSerialNumber&&(a.held.nFileIndexHigh||a.held.nFileIndexLow)&&
        (a.held.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)&&!(a.held.dwFileAttributes&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_OFFLINE|0x40000u|0x400000u));
}
// Prepare only the exact V3 context bytes for later in-memory WinRT/CF
// configuration. An invalid request leaves the caller's output unchanged.
// No registration code consumes this preparation until an authenticated
// user route owns the actual root and policy for the complete operation.
inline bool prepare_fresh_v3_identity(FreshV3Admission const& a,GUID const& generation,IdentityV3& out) noexcept {
    if(!fresh_v3_preflight(a)||IsEqualGUID(generation,GUID_NULL))return false;
    IdentityV3 prepared{};
    prepared.generation=generation;
    prepared.volume=a.held.dwVolumeSerialNumber;prepared.high=a.held.nFileIndexHigh;prepared.low=a.held.nFileIndexLow;
    IdentityV3 decoded{};
    if(!decode_v3(&prepared,sizeof prepared,a.held,decoded))return false;
    out=decoded;return true;
}
// Capability 2 explicitly requests the V2 schema, not a best-effort set
// of definitions. A CF-only fallback cannot establish that schema.
constexpr bool fresh_scope_schema_allowed(int capability,bool existing,bool resource_qualified) noexcept {
    return existing||capability!=2||resource_qualified;
}
constexpr bool fresh_scope_fallback_allowed(int capability) noexcept {
    return capability!=2;
}
constexpr bool fresh_scope_terminal_allowed(int capability,long shell_result) noexcept {
    return capability!=2||shell_result==0;
}
// A descriptive repair inspection result. None authorizes registration,
// unregistration, migration, queue reset or any claim of visible pixels.
enum class SchemaView : uint32_t { Other, Empty, ScopeOnly, CompleteJointV2 };
enum class ExistingSchema : uint32_t {
    Unknown, LegacyNoDefinitions, LegacyScopeOnly, JointV2Empty,
    JointV2Complete, JointV2ResourceUnavailable
};
constexpr ExistingSchema classify_existing_schema(bool is_legacy_id,bool v2,SchemaView a,SchemaView b,bool resources) noexcept {
    if(is_legacy_id==v2||a!=b)return ExistingSchema::Unknown;
    if(is_legacy_id){
        if(a==SchemaView::Empty)return ExistingSchema::LegacyNoDefinitions;
        if(a==SchemaView::ScopeOnly)return ExistingSchema::LegacyScopeOnly;
    }else if(v2){
        if(a==SchemaView::Empty)return ExistingSchema::JointV2Empty;
        if(a==SchemaView::CompleteJointV2)return resources?ExistingSchema::JointV2Complete:ExistingSchema::JointV2ResourceUnavailable;
    }
    return ExistingSchema::Unknown;
}
constexpr bool complete_joint_schema_pair(bool by_id,bool by_folder) noexcept {
    return by_id&&by_folder;
}
inline bool is_legacy(const void* bytes,size_t len){
    return len==sizeof legacy && bytes && memcmp(bytes,legacy,sizeof legacy)==0;
}
}
