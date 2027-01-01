#pragma once
// New separate protected three-image receipt. Do not add registry marker
// values/subkeys or change the older CompanionPairV1 contract.
#include "managed_picker_pair_receipt.h"
namespace managed_selection_settings_receipt {
namespace p=managed_picker_pair;
inline constexpr wchar_t directory[]=L"CompanionSettingsHostV1";
inline constexpr wchar_t file[]=L"pair.txt";
inline constexpr std::size_t max_bytes=2048;
struct Receipt{
    p::Architecture architecture{p::Architecture::Unknown};std::wstring sourceHead,sourceTree;
    p::Binary desktop,companion,settingsHost,bootstrap;
};
inline bool valid(Receipt const& r,p::Architecture expected){return expected!=p::Architecture::Unknown&&r.architecture==expected&&p::hex(r.sourceHead,40)&&p::hex(r.sourceTree,40)&&p::valid(r.desktop)&&p::valid(r.companion)&&p::valid(r.settingsHost)&&p::valid(r.bootstrap)&&r.desktop.blake3!=r.companion.blake3&&r.desktop.blake3!=r.settingsHost.blake3&&r.companion.blake3!=r.settingsHost.blake3;}
inline std::optional<Receipt> parse(std::string_view raw,p::Architecture expected){
    if(raw.empty()||raw.size()>max_bytes)return std::nullopt;
    auto take=[&](std::string_view prefix)->std::optional<std::string_view>{auto end=raw.find('\n');if(end==raw.npos)return {};auto line=raw.substr(0,end);raw.remove_prefix(end+1);if(!line.starts_with(prefix))return {};return line.substr(prefix.size());};
    auto schema=take("Schema="),complete=take("Complete="),normal=take("NormalPackage="),dedicated=take("DedicatedLaunchIsolation="),arch=take("Architecture="),head=take("SourceHead="),tree=take("SourceTree=");
    auto d=take("DesktopBlake3="),db=take("DesktopBytes="),c=take("CompanionBlake3="),cb=take("CompanionBytes="),h=take("SettingsHostBlake3="),hb=take("SettingsHostBytes="),b=take("BootstrapBlake3="),bb=take("BootstrapBytes=");
    // This completion/qualification field must be emitted only by a later
    // separately verified normal installer after real dedicated-host tests.
    // No runtime caller or fixture can write this protected receipt.
    if(!schema||*schema!="2"||!complete||*complete!="1"||!normal||*normal!="1"||!dedicated||*dedicated!="1"||!arch||!head||!tree||!d||!db||!c||!cb||!h||!hb||!b||!bb||!raw.empty())return {};
    auto size=[](std::string_view v){std::uint64_t n=0;if(v.empty()||v.front()=='0'||v.size()>10)return n;for(char q:v){if(q<'0'||q>'9')return std::uint64_t{};n=n*10+static_cast<unsigned>(q-'0');if(n>p::max_binary_bytes)return std::uint64_t{};}return n;};
    Receipt r{*arch=="x64"?p::Architecture::X64:*arch=="arm64"?p::Architecture::Arm64:p::Architecture::Unknown,std::wstring(head->begin(),head->end()),std::wstring(tree->begin(),tree->end()),{std::wstring(d->begin(),d->end()),size(*db)},{std::wstring(c->begin(),c->end()),size(*cb)},{std::wstring(h->begin(),h->end()),size(*hb)},{std::wstring(b->begin(),b->end()),size(*bb)}};
    return valid(r,expected)?std::optional<Receipt>(std::move(r)):std::nullopt;
}
}