#pragma once
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Data.Json.h>
#include <cstdint>
#include <string>
struct TransportCapabilities {bool confirmed=false,http2=false,http3=false,webdavCa=false,managedManual=false,managedSyncOnce=false,managedContinuous=false,managedPackedPreviews=false;};
inline TransportCapabilities parse_transport_capabilities(std::string const& raw){
    if(raw.empty()||raw.size()>4096)return {};
    try{
        auto value=winrt::Windows::Data::Json::JsonObject::Parse(winrt::to_hstring(raw));
        if(!value.HasKey(L"webdav_http2")||!value.HasKey(L"webdav_http3"))return {};
        bool hasCa=value.HasKey(L"webdav_tls_ca"),hasManual=value.HasKey(L"managed_local_manual"),hasOnce=value.HasKey(L"managed_local_sync_once"),hasContinuous=value.HasKey(L"managed_local_continuous_auto");
        // Current companions also report these separately consumed workspace
        // lifecycle capabilities. Validate known additive booleans, without
        // rejecting the entire transport/manual capability object.
        bool hasPreviews=value.HasKey(L"managed_local_packed_previews");
        uint32_t lifecycleFields=0;
        for (auto name:{L"workspace_retirement_v1",L"workspace_remove_local_recovery_v1",L"workspace_remove_local_cloud_partial_v1",L"workspace_finish_retired_keep_local_v1"}){
            if(value.HasKey(name)){(void)value.GetNamedBoolean(name);++lifecycleFields;}
        }
        if(value.Size()!=2u+hasCa+hasManual+hasOnce+hasContinuous+hasPreviews+lifecycleFields)return {};
        bool packedPreviews=hasPreviews&&value.GetNamedBoolean(L"managed_local_packed_previews");
        TransportCapabilities result{true,value.GetNamedBoolean(L"webdav_http2"),value.GetNamedBoolean(L"webdav_http3"),hasCa&&value.GetNamedBoolean(L"webdav_tls_ca")};
        // All three managed fields must be explicitly present and correctly
        // typed. Older companions retain WebDAV support but no managed entry.
        if(hasManual&&hasOnce&&hasContinuous){
            result.managedManual=value.GetNamedBoolean(L"managed_local_manual");
            result.managedSyncOnce=result.managedManual&&value.GetNamedBoolean(L"managed_local_sync_once");
            result.managedContinuous=result.managedManual&&value.GetNamedBoolean(L"managed_local_continuous_auto");
            result.managedPackedPreviews=result.managedSyncOnce&&packedPreviews;
        }
        return result;
    }catch(...){return {};}
}

inline bool parse_processor_policy_capability(std::string const& raw){
    if(raw.empty()||raw.size()>4096)return false;
    try{
        auto obj=winrt::Windows::Data::Json::JsonObject::Parse(winrt::to_hstring(raw));
        return obj.Size()==1&&obj.HasKey(L"processor_policy_rules_v1")&&obj.GetNamedBoolean(L"processor_policy_rules_v1");
    }catch(...){return false;}
}
// Independent capability protocol, never broaden the older transport receipt.
struct ResticFormatCapabilities {
    bool confirmed=false,nativeBlake3=false,standardSha256=false;
    bool permits(bool standard,bool unchanged)const noexcept{
        return confirmed&&unchanged&&(standard?standardSha256:nativeBlake3);
    }
};
inline ResticFormatCapabilities parse_restic_format_capabilities(std::string const& raw){
    if(raw.empty()||raw.size()>4096)return {};
    try{
        auto obj=winrt::Windows::Data::Json::JsonObject::Parse(winrt::to_hstring(raw));
        if(obj.Size()!=2||!obj.HasKey(L"restic_native_blake3_repository_v1")||!obj.HasKey(L"restic_standard_sha256_repository_v1"))return {};
        return {true,obj.GetNamedBoolean(L"restic_native_blake3_repository_v1"),obj.GetNamedBoolean(L"restic_standard_sha256_repository_v1")};
    }catch(...){return {};}
}
