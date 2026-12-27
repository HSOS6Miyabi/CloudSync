#include "transport_capabilities_parse.h"
#include <cassert>
#include <cstdio>
int main(){
    winrt::init_apartment();
    auto old=parse_transport_capabilities(R"({"webdav_http2":true,"webdav_http3":false})");
    assert(old.confirmed&&old.http2&&!old.managedManual&&!old.managedPackedPreviews);
    auto legacy=parse_transport_capabilities(R"({"webdav_http2":true,"webdav_http3":false,"managed_local_manual":true,"managed_local_sync_once":true,"managed_local_continuous_auto":false})");
    assert(legacy.confirmed&&legacy.managedManual&&legacy.managedSyncOnce&&!legacy.managedPackedPreviews);
    auto current=parse_transport_capabilities(R"({"webdav_http2":true,"webdav_http3":true,"webdav_tls_ca":true,"managed_local_manual":true,"managed_local_sync_once":true,"managed_local_continuous_auto":false,"workspace_retirement_v1":true,"workspace_remove_local_recovery_v1":true,"workspace_remove_local_cloud_partial_v1":true,"workspace_finish_retired_keep_local_v1":true})");
    assert(current.confirmed&&current.managedManual&&current.managedSyncOnce&&!current.managedPackedPreviews);
    auto supported=parse_transport_capabilities(R"({"webdav_http2":true,"webdav_http3":true,"managed_local_manual":true,"managed_local_sync_once":true,"managed_local_continuous_auto":false,"managed_local_packed_previews":true,"workspace_retirement_v1":true,"workspace_remove_local_recovery_v1":true,"workspace_remove_local_cloud_partial_v1":true,"workspace_finish_retired_keep_local_v1":true})");
    assert(supported.confirmed&&supported.managedPackedPreviews);
    auto noSync=parse_transport_capabilities(R"({"webdav_http2":true,"webdav_http3":true,"managed_local_manual":true,"managed_local_sync_once":false,"managed_local_continuous_auto":false,"managed_local_packed_previews":true})");
    assert(noSync.confirmed&&!noSync.managedPackedPreviews);
    assert(!parse_transport_capabilities(R"({"webdav_http2":true,"webdav_http3":false,"workspace_retirement_v1":"yes"})").confirmed);
    assert(!parse_transport_capabilities(R"({"webdav_http2":true,"webdav_http3":false,"managed_local_packed_previews":1})").confirmed);
    assert(!parse_transport_capabilities(R"({"webdav_http2":true,"webdav_http3":false,"unknown":true})").confirmed);
    std::puts("PASS: old/current/preview companion capability gates and typed known flags (8 cases)");
    winrt::uninit_apartment();
}