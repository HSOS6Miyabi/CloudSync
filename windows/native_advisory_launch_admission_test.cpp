#include "native_advisory_launch_admission.h"
#include <iostream>
#include <cstdlib>
using namespace native_advisory_launch;
void require(bool value){if(!value)std::exit(1);}
int main(){
    require(exact_reply(capability_reply));
    require(!exact_reply(R"({"native_transfer_advisory_v2":true,"max_frame":8192,"max_active":64})"));
    require(exact_reply(std::string(capability_reply)+"\n"));
    require(exact_reply(std::string(capability_reply)+"\r\n"));
    require(!exact_reply(std::string(capability_reply)+"\n\n"));
    require(!exact_reply(R"({"native_transfer_advisory_v2":false,"max_frame":8192,"max_active":64})"));
    require(!exact_reply(R"({"native_transfer_advisory_v2":true,"max_frame":8192,"max_active":64,"writer":4})"));
    require(!exact_reply(R"({"native_transfer_advisory_v2":true,"max_frame":8192,"max_active":65})"));
    require(!exact_reply(std::string("legacy ")+std::string(capability_reply)));
    constexpr LaunchFacts normal{0,false,true,false,false};
    constexpr LaunchFacts cloudNative{0,true,true,false,false};
    static_assert(ordinary_native(normal));
    static_assert(!ordinary_native(cloudNative));
    static_assert(native_watch(normal));
    static_assert(native_watch(cloudNative));
    static_assert(shipping_admission(normal,true));
    static_assert(shipping_admission(cloudNative,true));
    static_assert(!shipping_admission(normal,false));
    static_assert(!shipping_admission({1,false,true,false,false},true));
    static_assert(!shipping_admission({3,false,true,false,false},true));
    static_assert(!shipping_admission({0,false,false,false,false},true));
    static_assert(!shipping_admission({0,false,true,true,false},true));
    static_assert(!shipping_admission({0,false,true,false,true},true));
    static_assert(exact_inherited_writers.size()==2);
    static_assert(exact_inherited_writers[0]==EndpointRole::ActivityWriter&&
        exact_inherited_writers[1]==EndpointRole::AdvisoryWriter);
    std::cout<<"F1_CPP_NATIVE_LAUNCH_ADMISSION_PURE_PASS\n";
}
