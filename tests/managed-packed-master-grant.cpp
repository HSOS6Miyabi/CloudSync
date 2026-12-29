#include "../windows/managed_packed_master_grant.h"
#include <cassert>
#pragma comment(lib,"crypt32.lib")
#ifdef NDEBUG
#error Explicit assertion-enabled fixture required
#endif
int main(){
    using namespace managed_packed_master_grant;
    Binding b{L"synthetic-marker2",std::wstring(64,L'a'),std::wstring(64,L'b'),L"00000001:0000000000000001",L"00000001:0000000000000002",L"00000001:0000000000000003",L"00000001:0000000000000004",L"00000001:0000000000000005",std::wstring(64,L'c'),L"00000001:0000000000000006",std::wstring(64,L'd'),std::wstring(64,L'e'),1};
    ReviewFacts facts{true,true,true,true,true,true,true};
    std::wstring synthetic=L"synthetic marker2 grant only";managed_master_cache::Wipe clear{synthetic};
    auto encrypted=protect_explicit(synthetic,b,facts);assert(!encrypted.empty());int called=0;
    auto recheck=[](){return true;};
    auto use=[&](std::wstring_view value){++called;return value==synthetic;};
    assert(with_master(encrypted,b,facts,recheck,use));assert(called==1);
    auto altered=b;altered.state_id=L"00000001:0000000000000009";
    assert(!with_master(encrypted,altered,facts,recheck,use));assert(called==1);
    altered=b;altered.profile_digest=std::wstring(64,L'f');assert(!with_master(encrypted,altered,facts,recheck,use));
    altered=b;altered.profile=L"other-synthetic";assert(!with_master(encrypted,altered,facts,recheck,use));
    facts.userExplicit=false;assert(!with_master(encrypted,b,facts,recheck,use));facts.userExplicit=true;
    assert(!with_master(encrypted,b,facts,[](){return false;},use));assert(called==1);
    assert(!managed_master_cache::unprotect(encrypted,b.profile,b.repository));
    return 0;
}
