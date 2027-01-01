// Pure protected receipt grammar tests; no registry/profile/DPAPI or launch.
#include "managed_selection_settings_receipt.h"
#include <cassert>
namespace sr=managed_selection_settings_receipt;namespace p=managed_picker_pair;
int main(){
 std::string raw="Schema=2\nComplete=1\nNormalPackage=1\nDedicatedLaunchIsolation=1\nArchitecture=x64\nSourceHead="+std::string(40,'a')+"\nSourceTree="+std::string(40,'b')+"\nDesktopBlake3="+std::string(64,'c')+"\nDesktopBytes=100\nCompanionBlake3="+std::string(64,'d')+"\nCompanionBytes=200\nSettingsHostBlake3="+std::string(64,'e')+"\nSettingsHostBytes=300\nBootstrapBlake3="+std::string(64,'f')+"\nBootstrapBytes=400\n";
 auto obsolete=raw;obsolete.replace(0,8,"Schema=1");assert(!sr::parse(obsolete,p::Architecture::X64));
 auto parsed=sr::parse(raw,p::Architecture::X64);assert(parsed&&parsed->settingsHost.bytes==300&&parsed->bootstrap.bytes==400);
 assert(!sr::parse(raw,p::Architecture::Arm64));auto incomplete=raw;incomplete.replace(incomplete.find("Complete=1"),10,"Complete=0");assert(!sr::parse(incomplete,p::Architecture::X64));
 auto unqualified=raw;unqualified.replace(unqualified.find("DedicatedLaunchIsolation=1"),26,"DedicatedLaunchIsolation=0");assert(!sr::parse(unqualified,p::Architecture::X64));
 auto missing=raw.substr(0,raw.find("BootstrapBlake3="));assert(!sr::parse(missing,p::Architecture::X64));assert(!sr::parse(raw+"Unknown=1\n",p::Architecture::X64));
 auto duplicate=raw;duplicate.replace(duplicate.find(std::string(64,'e')),64,std::string(64,'c'));assert(!sr::parse(duplicate,p::Architecture::X64));
 auto alias=raw;alias.replace(alias.find("DesktopBytes=100"),16,"DesktopBytes=0100");assert(!sr::parse(alias,p::Architecture::X64));
 return 0;
}