#include "../native/joint_registration.h"
#include <cassert>
#include <cstddef>
#include <initializer_list>

int main(){
    using namespace cs_registration;
    // Existing roots retain the normal lifecycle route. Fresh joint V2 has
    // no CF-only or missing-resource fallback; ordinary/legacy remains intact.
    assert(fresh_scope_schema_allowed(0,false,false));
    assert(fresh_scope_schema_allowed(1,false,false));
    assert(fresh_scope_schema_allowed(2,true,false));
    assert(!fresh_scope_schema_allowed(2,false,false));
    assert(fresh_scope_schema_allowed(2,false,true));
    assert(fresh_scope_fallback_allowed(0)&&fresh_scope_fallback_allowed(1));
    assert(!fresh_scope_fallback_allowed(2));
    assert(fresh_scope_terminal_allowed(0,-1)&&fresh_scope_terminal_allowed(1,-1));
    assert(fresh_scope_terminal_allowed(2,0));
    assert(!fresh_scope_terminal_allowed(2,-1)&&!fresh_scope_terminal_allowed(2,1));
    using V=SchemaView;using E=ExistingSchema;
    assert(classify_existing_schema(true,false,V::Empty,V::Empty,false)==E::LegacyNoDefinitions);
    assert(classify_existing_schema(true,false,V::ScopeOnly,V::ScopeOnly,false)==E::LegacyScopeOnly);
    assert(classify_existing_schema(false,true,V::Empty,V::Empty,true)==E::JointV2Empty);
    assert(classify_existing_schema(false,true,V::CompleteJointV2,V::CompleteJointV2,true)==E::JointV2Complete);
    assert(classify_existing_schema(false,true,V::CompleteJointV2,V::CompleteJointV2,false)==E::JointV2ResourceUnavailable);
    assert(classify_existing_schema(false,true,V::CompleteJointV2,V::Empty,true)==E::Unknown);
    assert(classify_existing_schema(false,true,V::Other,V::Other,true)==E::Unknown);
    assert(classify_existing_schema(false,false,V::Empty,V::Empty,true)==E::Unknown);
    assert(classify_existing_schema(true,true,V::Empty,V::Empty,true)==E::Unknown);
    assert(complete_joint_schema_pair(true,true)&&!complete_joint_schema_pair(true,false)&&!complete_joint_schema_pair(false,true));
    static_assert(sizeof(IdentityV3)==sizeof(Identity));
    static_assert(offsetof(IdentityV3,generation)==36);
    static_assert(offsetof(IdentityV3,volume)==52);
    BY_HANDLE_FILE_INFORMATION physical{};
    physical.dwVolumeSerialNumber=41;
    physical.nFileIndexHigh=42;
    physical.nFileIndexLow=43;
    IdentityV3 v3{},result{};
    v3.volume=41;v3.high=42;v3.low=43;v3.generation.Data1=7;
    Identity v2{},old{};
    v2.volume=41;v2.high=42;v2.low=43;v2.generation.Data1=7;
    assert(decode_v3(&v3,sizeof v3,physical,result));
    assert(memcmp(&v3,&result,sizeof v3)==0);
    assert(decode(&v2,sizeof v2,physical,old));
    assert(!decode(&v3,sizeof v3,physical,old));
    assert(!decode_v3(&v2,sizeof v2,physical,result));
    assert(!decode_v3(legacy,sizeof legacy,physical,result));
    assert(!decode_v3(&v3,sizeof v3-1,physical,result));
    assert(!decode_v3(&v3,sizeof v3+1,physical,result));
    auto accepts=[&](IdentityV3 const& candidate){
        return decode_v3(&candidate,sizeof candidate,physical,result);
    };
    auto wrong=v3;wrong.magic[19]=1;assert(!accepts(wrong));
    wrong=v3;wrong.generation=GUID_NULL;assert(!accepts(wrong));
    wrong=v3;wrong.provider=GUID_NULL;assert(!accepts(wrong));
    wrong=v3;wrong.low++;assert(!accepts(wrong));
    wrong=v3;wrong.volume++;assert(!accepts(wrong));
    auto zero=physical;zero.nFileIndexHigh=0;zero.nFileIndexLow=0;
    wrong=v3;wrong.high=0;wrong.low=0;
    assert(!decode_v3(&wrong,sizeof wrong,zero,result));
    zero=physical;zero.dwVolumeSerialNumber=0;
    wrong=v3;wrong.volume=0;
    assert(!decode_v3(&wrong,sizeof wrong,zero,result));
    // V3 preparation remains opt-in fresh only; all four actual absence
    // observations, held object, current policy and resource proof needed.
    FreshV3Admission admission{};
    IdentityV3 prepared{};
    const auto valid_generation=v3.generation;
    auto rejected=[&](FreshV3Admission const& x,GUID const& g=GUID_NULL){
        IdentityV3 before=prepared;
        assert(!prepare_fresh_v3_identity(x,g,prepared));
        assert(memcmp(&before,&prepared,sizeof before)==0);
    };
    rejected(admission,valid_generation);
    admission.request=FreshV3Request::ExplicitNewRoot;
    admission.registry=admission.by_id=admission.by_folder=admission.cf=RegistrationPresence::Absent;
    admission.ordinary_empty_held=admission.actual_current_policy=admission.exact_seven_resources=true;
    admission.held=physical;admission.held.dwFileAttributes=FILE_ATTRIBUTE_DIRECTORY;
    assert(fresh_v3_preflight(admission));
    rejected(admission);
    assert(prepare_fresh_v3_identity(admission,valid_generation,prepared));
    assert(decode_v3(&prepared,sizeof prepared,physical,result));
    Identity rejected_as_v2{};
    assert(!decode(&prepared,sizeof prepared,physical,rejected_as_v2));
    static_assert(joint_v3_definition_count==7&&joint_v3_split_property_id==7&&joint_v3_split_resource_id==245);
    for(auto member:{&FreshV3Admission::registry,&FreshV3Admission::by_id,&FreshV3Admission::by_folder,&FreshV3Admission::cf}){
        auto changed=admission;changed.*member=RegistrationPresence::Unknown;rejected(changed,valid_generation);
        changed.*member=RegistrationPresence::Present;rejected(changed,valid_generation);
    }
    for(auto member:{&FreshV3Admission::ordinary_empty_held,&FreshV3Admission::actual_current_policy,&FreshV3Admission::exact_seven_resources}){
        auto changed=admission;changed.*member=false;rejected(changed,valid_generation);
    }
    auto changed=admission;changed.request=FreshV3Request::Off;rejected(changed,valid_generation);
    changed=admission;changed.held.dwFileAttributes|=FILE_ATTRIBUTE_REPARSE_POINT;rejected(changed,valid_generation);
    changed=admission;changed.held.dwFileAttributes=FILE_ATTRIBUTE_NORMAL;rejected(changed,valid_generation);
    changed=admission;changed.held.dwFileAttributes|=FILE_ATTRIBUTE_OFFLINE;rejected(changed,valid_generation);
    changed=admission;changed.held.dwVolumeSerialNumber=0;rejected(changed,valid_generation);
    changed=admission;changed.held.nFileIndexHigh=changed.held.nFileIndexLow=0;rejected(changed,valid_generation);
    return 0;
}
