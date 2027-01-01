#include "../windows/processor_history_ui.h"
#include <cstdlib>
#include <iostream>
using namespace processor_history_ui;
int main(){
    unsigned cases=0;
    auto check=[&](bool v){++cases;if(!v){std::cerr<<"FAIL history_ui case "<<cases<<"\n";std::exit(1);}};
    State off,on;on.enabled=true;on.maxVersions=3;
    Capability native{true,false,true,true,true,NativeHistory::Native};
    Capability plain=native;plain.native=NativeHistory::Unsupported;
    Capability unknown=plain;unknown.native=NativeHistory::Unknown;
    Capability restic=native;restic.restic=true;
    check(!off.enabled&&!off.maxVersions&&off.strategy==Strategy::MoveAndArchive);
    check(parse_strategy(L"move_and_archive")==Strategy::MoveAndArchive);
    check(!parse_strategy(L"unknown"));
    check(decide(off,on,native,true,false,false)==Decision::NeedNativeConfirmation);
    check(decide(off,on,native,true,true,false)==Decision::NeedRetentionPreview);
    check(decide(off,on,native,true,true,true)==Decision::Ready);
    check(decide(off,on,unknown,true,true,true)==Decision::Hold);
    check(decide(off,on,restic,true,true,true)==Decision::Hold);
    check(decide(off,on,plain,false,true,true)==Decision::Hold);
    State stopped=on;stopped.enabled=false;
    check(decide(on,stopped,native,true,false,false)==Decision::Ready);
    State lower=stopped;lower.maxVersions=2;
    check(decide(stopped,lower,native,true,false,false)==Decision::NeedRetentionPreview);
    check(decide(stopped,lower,native,true,false,true)==Decision::Ready);
    check(access(native,stopped,true).purge);
    auto noMove=native;noMove.reliableMove=false;
    check(!access(noMove,stopped,true).enable&&access(noMove,stopped,true).purge);
    auto noDelete=native;noDelete.permanentDelete=false;
    check(!access(noDelete,stopped,true).enable&&!access(noDelete,stopped,true).purge);
    check(decide(on,stopped,noDelete,true,false,false)==Decision::Ready);
    State wrong=on;wrong.strategy.reset();check(decide(off,wrong,plain,true,true,true)==Decision::Hold);
    State noLimit=on;noLimit.maxVersions.reset();check(decide(off,noLimit,plain,true,true,true)==Decision::Hold);
    PurgePreview good{true,2,{},L"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"};
    check(purge_confirmable(native,stopped,true,good));
    check(!purge_confirmable(noDelete,stopped,true,good));
    good.count=0;check(!purge_confirmable(native,stopped,true,good));
    std::cout<<"PASS history_ui "<<cases<<"\n";
}
