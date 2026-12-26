#include "wps_test_target.h"
#include <cassert>
int main(){
    using wps_test_target::qualified;
    auto q=[](bool scope=true,bool verified=true,bool truncated=false,std::size_t missing=0,
      std::size_t selected=1,std::size_t effective=1,bool exact=true,bool folder=true,
      long long group=3,long long id=5,std::wstring_view path=L"Team/owned"){
        return qualified(scope,verified,truncated,missing,selected,effective,exact,folder,group,id,path);
    };
    assert(q());
    assert(!q(false));                          // whole drive
    assert(!q(true,false));                     // stale/missing verification
    assert(!q(true,true,true));                 // truncated tree
    assert(!q(true,true,false,1));              // missing saved selection
    assert(!q(true,true,false,0,2,1));          // parent masks checked child
    assert(!q(true,true,false,0,2,2));          // multiple folders
    assert(!q(true,true,false,0,0,0));          // no folder
    assert(!q(true,true,false,0,1,1,false));    // selected/effective key mismatch
    assert(!q(true,true,false,0,1,1,true,false,3,0)); // team root
    assert(!q(true,true,false,0,1,1,true,true,0,5));
    assert(!q(true,true,false,0,1,1,true,true,3,0));
    assert(!q(true,true,false,0,1,1,true,true,3,5,L""));
    assert(!q(true,true,false,0,1,1,true,true,3,5,L"Team\nspoof"));
    auto name=[](std::wstring_view path){return qualified(true,true,false,0,1,1,true,true,3,5,path);};
    assert(!name(L"Team/\u202Espoof")); // RLO
    assert(!name(L"Team/\u2067spoof")); // RLI
    assert(!name(L"Team/\u200Espoof")); // LRM
    assert(!name(L"Team/\u061Cspoof")); // ALM
    assert(!name(L"Team/\u0085spoof")); // C1 next line
    assert(!name(L"Team/\u200Bspoof")); // zero width space
    assert(!name(L"Team/\uFEFFspoof")); // BOM
    assert(!name(L"Team/\U000E0020spoof")); // supplementary tag
    assert(name(L"Team/\u6587\u4EF6\U0001F600")); // legitimate Unicode/emoji
    wchar_t broken[]={static_cast<wchar_t>(0xd800),0};
    assert(!name(std::wstring_view(broken,1)));
}
