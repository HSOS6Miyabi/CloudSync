#include "launch_path_snapshot.h"
#include <cstdlib>
#include <iostream>
void require(bool b){if(!b)std::exit(1);}
int main(){
    using namespace launch_path_snapshot;
    auto original=fs::current_path();
    auto gui=fs::path(L"C:\\synthetic-launch\\GUI working directory");
    auto child=fs::path(L"C:\\synthetic-launch\\agent directory");
    require(gui.is_absolute()&&child.is_absolute()&&gui!=child);
    require(in_caller(L"root",gui)==gui/L"root"&&in_caller(L"state",gui)==gui/L"state");
    require(in_caller(L"state",gui)!=in_caller(L"state",child));
    auto config=fs::path(L"config with spaces.json");
    require(in_caller(config,gui)==gui/config);
    auto legacy=legacy_child_config(config,gui,child);
    require(legacy&&*legacy==child/config&&*legacy!=in_caller(config,gui));
    auto same=legacy_child_config(config,gui,gui);
    require(same&&*same==in_caller(config,gui));
    auto absolute=fs::path(L"C:\\literal\\..\\unchanged.json");
    require(in_caller(absolute,gui).native()==absolute.native());
    require(legacy_child_config(absolute,gui,child)==absolute);
    require(in_caller({},gui).empty()&&legacy_child_config({},gui,child)->empty());
    require(!legacy_child_config(L"C:relative.json",gui,child));
    require(!legacy_child_config(L"\\relative.json",gui,child));
    require(fs::current_path()==original);
    std::cout<<"LAUNCH_PATH_SNAPSHOT_PURE_PASS\n";
}
