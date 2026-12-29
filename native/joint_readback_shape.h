#pragma once
#include <cstdint>
#include <cstddef>
#include <string_view>

// Production ACK wire reader only. Unavailable is not known absence, and
// malformed is not a transient readback witness.
namespace cs_joint_readback {
enum class BlobState { Readable, Unavailable, Malformed };
constexpr BlobState classify_blob(long hr,bool empty_type,bool supported_type,bool has_bytes,
                                  std::size_t length) noexcept {
    if(hr<0||hr==1)return BlobState::Unavailable; // failed read or S_FALSE
    if(hr!=0)return BlobState::Malformed;
    if(empty_type||(supported_type&&length==0))return BlobState::Unavailable;
    if(!supported_type||!has_bytes||length>1024*1024)return BlobState::Malformed;
    return BlobState::Readable;
}
constexpr bool same_provider(std::wstring_view actual,std::wstring_view expected) noexcept {
    return !expected.empty()&&actual==expected;
}
 // Native SetAsync emits this exact module spelling and a decimal negative
 // group resource. A same-number resource from another module is not an ACK.
 constexpr bool same_icon_module(std::wstring_view reference,std::wstring_view module) noexcept {
     if(module.empty()||!reference.starts_with(module)||reference.size()<=module.size()+2)return false;
     const auto suffix=reference.substr(module.size());
     if(suffix[0]!=L','||suffix[1]!=L'-'||suffix[2]<L'1'||suffix[2]>L'9')return false;
     for(auto ch:suffix.substr(2))if(ch<L'0'||ch>L'9')return false;
     return true;
 }
constexpr bool vector_counts(std::size_t ids,std::size_t values,std::size_t icons) noexcept {
    return ids>=1&&ids<=6&&ids==values&&ids==icons;
}
constexpr bool projected_empty(bool authenticated_outer_fqid,bool ids_empty,
                               bool values_empty,bool icons_empty) noexcept {
    return authenticated_outer_fqid&&ids_empty&&values_empty&&icons_empty;
}
constexpr int canonical_display_id(std::wstring_view raw,int previous) noexcept {
    if(raw.size()!=1||raw[0]<L'1'||raw[0]>L'6')return 0;
    const int id=static_cast<int>(raw[0]-L'0');
    return id>previous?id:0;
}
static_assert(projected_empty(true,true,true,true));
static_assert(!projected_empty(false,true,true,true)&&!projected_empty(true,false,true,true)
    &&!projected_empty(true,true,false,true)&&!projected_empty(true,true,true,false));
static_assert(canonical_display_id(L"3",0)==3&&canonical_display_id(L"2",3)==0);
constexpr int canonical_id(std::wstring_view raw,int previous) noexcept {
    if(raw.size()!=1||raw[0]<L'1'||raw[0]>L'6')return 0;
    const int id=static_cast<int>(raw[0]-L'0');
    return (id>previous&&(previous!=0||id==1))?id:0;
}
static_assert(classify_blob(0,false,true,true,1)==BlobState::Readable);
static_assert(classify_blob(0,true,false,false,0)==BlobState::Unavailable);
static_assert(classify_blob(0,false,false,false,1)==BlobState::Malformed);
static_assert(classify_blob(0,false,true,true,1024*1024+1)==BlobState::Malformed);
static_assert(vector_counts(1,1,1)&&vector_counts(6,6,6)&&!vector_counts(0,0,0));
static_assert(canonical_id(L"1",0)==1&&canonical_id(L"2",1)==2&&canonical_id(L"1junk",0)==0);

// Joint V3 display projection omits ONLY Included ID1 (resource 202) while
// preserving logical scope/ID1 registration, Excluded ID1 (resource 231),
// ID2 failures/conflicts, and ID3..ID7 in exact ascending order.
constexpr bool omit_from_v3_display_projection(uint8_t prop_id,uint16_t icon_id) noexcept {
    return prop_id==1&&icon_id==202;
}
static_assert(omit_from_v3_display_projection(1,202));
static_assert(!omit_from_v3_display_projection(1,231));
static_assert(!omit_from_v3_display_projection(2,232)&&!omit_from_v3_display_projection(2,233));
static_assert(!omit_from_v3_display_projection(3,241)&&!omit_from_v3_display_projection(4,242));
static_assert(!omit_from_v3_display_projection(5,243)&&!omit_from_v3_display_projection(6,244));
static_assert(!omit_from_v3_display_projection(7,245));

// Strict inner serialized property store classifier for Joint V3 readback.
// Windows SetAsync with an empty vector commits a serialized store carrying
// exactly 1 property (exact SyncRoot FQID, PKEY 119) and VT_EMPTY 121/122/123,
// distinct from an untouched/unreadable item whose outer PKEY 120 is VT_EMPTY.
enum class V3StoreShape { ConfirmedEmpty, NonEmpty, Malformed };
constexpr V3StoreShape classify_v3_inner_store(
    bool outer_fqid_exact,bool inner_fqid_exact,uint32_t prop_count,
    bool ids_empty,bool vals_empty,bool icons_empty,
    bool ids_readable,bool vals_readable,bool icons_readable) noexcept {
    if(!outer_fqid_exact||!inner_fqid_exact)return V3StoreShape::Malformed;
    if(prop_count==1&&ids_empty&&vals_empty&&icons_empty&&!ids_readable&&!vals_readable&&!icons_readable){
        return V3StoreShape::ConfirmedEmpty;
    }
    if(prop_count==4&&!ids_empty&&!vals_empty&&!icons_empty&&ids_readable&&vals_readable&&icons_readable){
        return V3StoreShape::NonEmpty;
    }
    return V3StoreShape::Malformed;
}
static_assert(classify_v3_inner_store(true,true,1,true,true,true,false,false,false)==V3StoreShape::ConfirmedEmpty);
static_assert(classify_v3_inner_store(true,true,4,false,false,false,true,true,true)==V3StoreShape::NonEmpty);
static_assert(classify_v3_inner_store(false,true,1,true,true,true,false,false,false)==V3StoreShape::Malformed);
static_assert(classify_v3_inner_store(true,false,1,true,true,true,false,false,false)==V3StoreShape::Malformed);
static_assert(classify_v3_inner_store(true,true,0,true,true,true,false,false,false)==V3StoreShape::Malformed);
static_assert(classify_v3_inner_store(true,true,2,true,true,true,false,false,false)==V3StoreShape::Malformed);
static_assert(classify_v3_inner_store(true,true,3,false,false,false,true,true,true)==V3StoreShape::Malformed);
static_assert(classify_v3_inner_store(true,true,5,false,false,false,true,true,true)==V3StoreShape::Malformed);
static_assert(classify_v3_inner_store(true,true,1,false,true,true,true,false,false)==V3StoreShape::Malformed);
}
