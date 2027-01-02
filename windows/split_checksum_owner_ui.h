#pragma once
#include "owner_qualification_ui.h"
// Whole-workspace checksum preference, not a generic default-policy edit.
namespace split_checksum_owner_ui {
using namespace owner_qualification_ui;
inline bool valid(std::wstring_view s){return s==L"off"||s==L"rclone_md5_open_list_sha256"||s==L"rclone_sha1_open_list_sha256";}
inline std::optional<std::wstring> draft(bool on,int index){
    if(!on)return std::wstring(L"off");
    if(index==0)return std::wstring(L"rclone_md5_open_list_sha256");
    if(index==1)return std::wstring(L"rclone_sha1_open_list_sha256");
    return {};
}
struct Observation{
    Binding binding;std::optional<std::wstring> value;
    bool confirmed=false,editable=false,preferenceOnly=false;
};
inline J request(Binding const& scope,std::optional<std::wstring> const& value={}){
    if(!valid_scope(scope)||(value&&!valid(*value)))throw std::runtime_error("invalid checksum policy scope");
    J j;auto put=[&](wchar_t const* k,std::wstring const& v){j.Insert(k,V::CreateStringValue(hstring(v)));};
    put(L"action",value?L"checksum-compatibility-set":L"checksum-compatibility-observe");
    put(L"root",scope.root);put(L"state",scope.state);put(L"storage",scope.storage);
    j.Insert(L"expected_control_generation",V::CreateNumberValue(static_cast<double>(scope.revision.control)));
    j.Insert(L"expected_revision",V::CreateNumberValue(static_cast<double>(scope.revision.policy)));
    j.Insert(L"expected_split_revision",V::CreateNumberValue(static_cast<double>(scope.revision.split)));
    if(value)put(L"split_checksum_compatibility",*value);
    return j;
}
inline Observation decode(J const& j,Binding const& scope){
    try{
        if(!valid_scope(scope)||!same_revision(j,scope)||!j.HasKey(L"split_checksum_compatibility"))return {};
        auto raw=j.GetNamedValue(L"split_checksum_compatibility");std::optional<std::wstring> value;
        if(raw.ValueType()==T::String){value=std::wstring(raw.GetString());if(!valid(*value))return {};}
        else if(raw.ValueType()!=T::Null)return {};
        bool editable=j.GetNamedBoolean(L"split_checksum_compatibility_editable");
        bool preferenceOnly=j.GetNamedBoolean(L"split_checksum_preference_only");
        if(editable&&!value)return {};
        return {scope,value,true,editable,preferenceOnly};
    }catch(...){return {};}
}
inline Observation applied(J const& j,Observation const& old,std::wstring const& wanted){
    if(!old.confirmed||!old.editable||!old.value||!valid(wanted)||!valid_scope(old.binding))return {};
    auto expected=old.binding;
    if(*old.value!=wanted){
        if(expected.revision.control>=maxExact||expected.revision.split>=maxExact)return {};
        ++expected.revision.control;++expected.revision.split;
    }
    auto actual=decode(j,expected);
    if(!actual.confirmed||actual.value!=wanted||actual.preferenceOnly!=old.preferenceOnly)return {};
    return actual;
}
}
