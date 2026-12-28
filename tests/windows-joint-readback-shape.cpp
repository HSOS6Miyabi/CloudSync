#include "../native/joint_readback_shape.h"
#include <cassert>

int main(){
    using namespace cs_joint_readback;
    assert(classify_blob(-1,false,false,false,0)==BlobState::Unavailable);
    assert(classify_blob(1,false,false,false,0)==BlobState::Unavailable);
    assert(classify_blob(0,true,false,false,0)==BlobState::Unavailable);
    assert(classify_blob(0,false,true,false,0)==BlobState::Unavailable);
    assert(classify_blob(0,false,true,true,32768)==BlobState::Readable);
    assert(classify_blob(0,false,true,false,32768)==BlobState::Malformed);
    assert(classify_blob(0,false,false,true,1)==BlobState::Malformed);
    assert(classify_blob(0,false,true,true,1024*1024+1)==BlobState::Malformed);
    assert(classify_blob(2,false,true,true,16)==BlobState::Malformed);
    constexpr auto root=L"CloudSync!S-1-5-21-1!12345678-0000000000000042";
    assert(same_provider(root,root));
    assert(!same_provider(L"CloudSync!S-1-5-21-1!12345678-0000000000000043",root));
    assert(!same_provider(L"CloudSync!S-1-5-21-2!12345678-0000000000000042",root));
    assert(!same_provider(L"CloudSync!S-1-5-21-1",root)&&!same_provider(L"",root));
    assert(!same_provider(root,L""));
    constexpr auto module=L"C:\\CloudSync\\CloudSyncDesktop.exe";
    assert(same_icon_module(L"C:\\CloudSync\\CloudSyncDesktop.exe,-202",module));
    assert(!same_icon_module(L"C:\\Other\\CloudSyncDesktop.exe,-202",module));
    assert(!same_icon_module(L"C:\\CloudSync\\CloudSyncDesktop.exe.old,-202",module));
    assert(!same_icon_module(L"C:\\CloudSync\\CloudSyncDesktop.exe,-0202",module));
    assert(!same_icon_module(L"C:\\CloudSync\\CloudSyncDesktop.exe,-202junk",module));
    assert(!same_icon_module(L"C:\\CloudSync\\CloudSyncDesktop.exe,-202",L""));
    assert(vector_counts(1,1,1)&&vector_counts(6,6,6));
    assert(!vector_counts(0,0,0)&&!vector_counts(4,4,3)&&!vector_counts(7,7,7));
    assert(canonical_id(L"1",0)==1&&canonical_id(L"6",1)==6);
    assert(canonical_id(L"2",0)==0&&canonical_id(L"7",6)==0);
    assert(canonical_id(L"1 ",0)==0&&canonical_id(L"1junk",0)==0);
    assert(canonical_id(L"01",0)==0&&canonical_id(L"1",1)==0);
    assert(canonical_id(L"3",5)==0);

    // R3-8 Joint V3 display projection & confirmed-empty inner store classification.
    assert(omit_from_v3_display_projection(1,202));
    assert(!omit_from_v3_display_projection(1,231));
    assert(!omit_from_v3_display_projection(2,232));
    assert(!omit_from_v3_display_projection(2,233));
    assert(!omit_from_v3_display_projection(3,241));
    assert(!omit_from_v3_display_projection(4,242));
    assert(!omit_from_v3_display_projection(5,243));
    assert(!omit_from_v3_display_projection(6,244));
    assert(!omit_from_v3_display_projection(7,245));

    assert(classify_v3_inner_store(true,true,1,true,true,true,false,false,false)==V3StoreShape::ConfirmedEmpty);
    assert(classify_v3_inner_store(true,true,4,false,false,false,true,true,true)==V3StoreShape::NonEmpty);
    assert(classify_v3_inner_store(false,true,1,true,true,true,false,false,false)==V3StoreShape::Malformed);
    assert(classify_v3_inner_store(true,false,1,true,true,true,false,false,false)==V3StoreShape::Malformed);
    assert(classify_v3_inner_store(true,true,0,true,true,true,false,false,false)==V3StoreShape::Malformed);
    assert(classify_v3_inner_store(true,true,2,true,true,true,false,false,false)==V3StoreShape::Malformed);
    assert(classify_v3_inner_store(true,true,3,false,false,false,true,true,true)==V3StoreShape::Malformed);
    assert(classify_v3_inner_store(true,true,5,false,false,false,true,true,true)==V3StoreShape::Malformed);
    assert(classify_v3_inner_store(true,true,1,false,true,true,true,false,false)==V3StoreShape::Malformed);
    assert(classify_v3_inner_store(true,true,4,true,false,false,false,true,true)==V3StoreShape::Malformed);
    return 0;
}
