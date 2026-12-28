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
    winrt::uninit_apartment();
}