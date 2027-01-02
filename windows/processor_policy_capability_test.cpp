#include "transport_capabilities_parse.h"
#include <cassert>
int main(){
    winrt::init_apartment();
    assert(parse_processor_policy_capability(R"({"processor_policy_rules_v1":true})"));
    assert(!parse_processor_policy_capability(R"({"processor_policy_rules_v1":false})"));
    assert(!parse_processor_policy_capability(R"({"processor_policy_rules_v1":1})"));
    assert(!parse_processor_policy_capability(R"({"processor_policy_rules_v1":true,"extra":true})"));
    assert(!parse_processor_policy_capability("{}"));
    assert(!parse_processor_policy_capability(std::string(4097,'x')));
    assert(!parse_transport_capabilities(R"({"webdav_http2":true,"webdav_http3":false,"processor_policy_rules_v1":true})").confirmed);
    auto absent=parse_restic_format_capabilities("{}");
    assert(!absent.permits(false,true)&&!absent.permits(true,true));
    auto standard=parse_restic_format_capabilities(R"({"restic_native_blake3_repository_v1":false,"restic_standard_sha256_repository_v1":true})");
    assert(standard.confirmed&&!standard.permits(false,true)&&standard.permits(true,true)&&!standard.permits(true,false));
    auto both=parse_restic_format_capabilities(R"({"restic_native_blake3_repository_v1":true,"restic_standard_sha256_repository_v1":true})");
    assert(both.permits(false,true)&&both.permits(true,true)&&!both.permits(false,false));
    assert(!parse_restic_format_capabilities(R"({"restic_native_blake3_repository_v1":true,"restic_standard_sha256_repository_v1":1})").confirmed);
    assert(!parse_restic_format_capabilities(R"({"restic_native_blake3_repository_v1":true,"restic_standard_sha256_repository_v1":true,"extra":true})").confirmed);
    assert(!parse_restic_format_capabilities(std::string(4097,'x')).confirmed);
    winrt::uninit_apartment();
}