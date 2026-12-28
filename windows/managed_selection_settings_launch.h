#pragma once
// Ordinary Desktop hands only the non-secret profile identifier to the
// exact protected normal helper. No inherited handle or parent master env.
#include "managed_selection_settings_installed.h"
#include "managed_master_cache.h"
#include "paired_cli_system_environment.h"
#include <map>
namespace managed_selection_settings_launch {
namespace installed=managed_selection_settings_installed;namespace tr=managed_workspace_picker::transport;namespace fs=std::filesystem;
inline std::optional<std::wstring> clean_environment(){try{
    wchar_t system[32768]{};auto n=GetSystemWindowsDirectoryW(system,32768);if(!n||n>=32768)return {};
    std::wstring windows(system,n),drive=paired_cli_system_environment::system_drive(windows);if(drive.empty())return {};
    machine_install_admission::known_folder local(FOLDERID_LocalAppData),roaming(FOLDERID_RoamingAppData),profile(FOLDERID_Profile);if(!local.value||!roaming.value||!profile.value)return {};
    auto temp=fs::path(local.value)/L"Temp";if(!machine_install_admission::ordinary_directory(temp))return {};
    std::map<std::wstring,std::wstring> values{{L"APPDATA",roaming.value},{L"LOCALAPPDATA",local.value},{L"USERPROFILE",profile.value},{L"WINDIR",windows},{L"SystemRoot",windows},{L"SystemDrive",drive},{L"PATH",windows+L"\\System32;"+windows},{L"COMSPEC",windows+L"\\System32\\cmd.exe"},{L"TEMP",temp.wstring()},{L"TMP",temp.wstring()}};
    // Windows environment blocks are ordinal case-insensitive sorted. Use
    // a fixed uppercase naming convention and no ambient provider variables.
    std::map<std::wstring,std::wstring> sorted;for(auto const& [k,v]:values){auto upper=k;for(auto& c:upper)if(c>=L'a'&&c<=L'z')c-=L'a'-L'A';if(v.find(L'\0')!=v.npos)return {};sorted.emplace(std::move(upper),v);}
    std::wstring block;for(auto const& [k,v]:sorted){block+=k;block+=L'=';block+=v;block+=L'\0';}block+=L'\0';return block;
}catch(...){return {};}}
class OwnedProcess{
    std::shared_ptr<installed::Verified const> installed_;tr::Handle process_,thread_;DWORD pid_{};std::uint64_t birth_{};bool resumed_{},unknown_{};std::optional<DWORD> terminal_;
 public:
    explicit OwnedProcess(std::shared_ptr<installed::Verified const> verified):installed_(std::move(verified)){}
    OwnedProcess(OwnedProcess const&)=delete;OwnedProcess& operator=(OwnedProcess const&)=delete;
    static std::shared_ptr<OwnedProcess> launch(std::shared_ptr<installed::Verified const> const& verified,std::wstring const& profile){
        if(!verified||verified->role()!=installed::Role::DesktopParent||!verified->recheck()||!managed_master_cache::valid_profile(profile))return {};
        auto environment=clean_environment();if(!environment)return {};auto executable=verified->host_path();auto command=tr::quote_arg(executable.wstring())+L" --profile "+tr::quote_arg(profile);std::vector<wchar_t> args(command.begin(),command.end());args.push_back(L'\0');
        // Reserve owner before process creation. No secret in argv or the
        // explicit environment, no handle inheritance and no shell dispatch.
        auto owner=std::make_shared<OwnedProcess>(verified);STARTUPINFOW si{};si.cb=sizeof(si);PROCESS_INFORMATION pi{};
        if(!verified->recheck()||!CreateProcessW(executable.c_str(),args.data(),nullptr,nullptr,FALSE,CREATE_SUSPENDED|CREATE_UNICODE_ENVIRONMENT,environment->data(),verified->root().c_str(),&si,&pi))return {};
        owner->process_=tr::Handle(pi.hProcess);owner->thread_=tr::Handle(pi.hThread);owner->pid_=pi.dwProcessId;
        FILETIME creation{},exit{},kernel{},user{};if(GetProcessTimes(owner->process_.value,&creation,&exit,&kernel,&user))owner->birth_=(std::uint64_t(creation.dwHighDateTime)<<32)|creation.dwLowDateTime;
        // After CREATE_SUSPENDED every failure retains this exact owner.
        // Do not resume a mismatched image or force a termination/relaunch.
        if(!owner->pid_||!owner->birth_||GetProcessId(owner->process_.value)!=owner->pid_||!verified->recheck()||!tr::same_child_image(owner->process_.value,verified->host_handle())){owner->unknown_=true;return owner;}
        auto previous=ResumeThread(owner->thread_.value);if(previous!=1){owner->unknown_=true;return owner;}
        owner->resumed_=true;owner->thread_.reset();return owner;
    }
    DWORD pid()const noexcept{return pid_;}std::uint64_t birth()const noexcept{return birth_;}bool resumed()const noexcept{return resumed_;}bool unknown()const noexcept{return unknown_;}
    std::optional<DWORD> poll()noexcept{if(terminal_)return terminal_;if(!process_)return {};auto wait=WaitForSingleObject(process_.value,0);if(wait==WAIT_TIMEOUT)return {};if(wait!=WAIT_OBJECT_0){unknown_=true;return {};}DWORD code{};if(!GetExitCodeProcess(process_.value,&code)){unknown_=true;return {};}terminal_=code;return terminal_;}
    bool live()noexcept{return !poll().has_value();}
};
}