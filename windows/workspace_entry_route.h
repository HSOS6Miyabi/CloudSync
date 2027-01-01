#pragma once
#include <windows.h>
#include <objbase.h>
#include <optional>
#include <string>
#include <string_view>
#include <vector>
#include "workspace_name_syntax.h"

namespace cloudsync::workspace_entry_route {
enum class Kind { legacy, invalid, workspace, create, manage };
struct Route { Kind kind{Kind::legacy}; std::wstring id,generation; };
inline constexpr auto generation_value=L"WorkspaceEntryGenerationV1";
constexpr bool valid_generation(std::wstring_view value) noexcept{
    if(value.size()!=32)return false;
    for(auto c:value)if(!((c>=L'0'&&c<=L'9')||(c>=L'a'&&c<=L'f')))return false;
    return true;
}
struct Key {
    HKEY handle{};
    ~Key(){if(handle)RegCloseKey(handle);}
};
inline bool absent_value(HKEY key,wchar_t const* name) noexcept{
    DWORD bytes=0;return RegQueryValueExW(key,name,nullptr,nullptr,nullptr,&bytes)==ERROR_FILE_NOT_FOUND;
}
inline bool default_saved_metadata(HKEY key) noexcept{
    // The default HKCU key can also contain global preferences. UiLanguage,
    // Mode by itself or the generation value itself cannot prove a workspace.
    for(auto name:{L"Root",L"State",L"RegisteredRoot",L"RegisteredState",L"SetupWizardPendingWps",L"SetupWizardCompleted"}){
        DWORD bytes=0,type=0;
        if(RegQueryValueExW(key,name,nullptr,&type,nullptr,&bytes)==ERROR_SUCCESS&&
           type==REG_SZ&&bytes>sizeof(wchar_t))return true;
    }
    return false;
}
inline bool eligible(HKEY key,bool defaultProfile) noexcept{
    return key&&absent_value(key,L"WorkspaceRetiredV1")&&
        absent_value(key,L"WorkspaceRetirementPendingV1")&&(!defaultProfile||default_saved_metadata(key));
}
inline std::optional<std::wstring> read_generation(HKEY key) noexcept{
    try{
        wchar_t b[33]{};DWORD bytes=sizeof b,type=0;
        if(RegQueryValueExW(key,generation_value,nullptr,&type,reinterpret_cast<BYTE*>(b),&bytes)!=ERROR_SUCCESS||
           type!=REG_SZ||bytes!=sizeof b||b[32]!=0)return {};
        std::wstring s(b,32);if(!valid_generation(s))return {};return s;
    }catch(...){return {};}
}
// Raw read is also used by retirement cleanup, after a retirement marker was
// written. Activation has its own stricter eligibility check.
inline std::optional<std::wstring> read_generation(std::wstring const& keyPath) noexcept{
    Key key;if(RegOpenKeyExW(HKEY_CURRENT_USER,keyPath.c_str(),0,KEY_QUERY_VALUE,&key.handle)!=ERROR_SUCCESS)return {};
    return read_generation(key.handle);
}
inline bool matches_generation(std::wstring const& keyPath,std::wstring_view expected,bool defaultProfile) noexcept{
    if(!valid_generation(expected))return false;
    Key key;
    return RegOpenKeyExW(HKEY_CURRENT_USER,keyPath.c_str(),0,KEY_QUERY_VALUE,&key.handle)==ERROR_SUCCESS&&
        eligible(key.handle,defaultProfile)&&read_generation(key.handle)==expected;
}
inline std::optional<std::wstring> ensure_generation(std::wstring const& keyPath,bool defaultProfile=false) noexcept{
    try{
        // Open an existing key only. A retained HKEY cannot silently become a
        // different incarnation when forced removal deletes/recreates the key.
        Key key;
        if(RegOpenKeyExW(HKEY_CURRENT_USER,keyPath.c_str(),0,KEY_QUERY_VALUE|KEY_SET_VALUE,&key.handle)!=ERROR_SUCCESS||
           !eligible(key.handle,defaultProfile))return {};
        if(auto existing=read_generation(key.handle))return existing;
        if(!absent_value(key.handle,generation_value))return {}; // malformed: never overwrite
        // One short, cross-session metadata initialization gate. Failures and
        // contention leave the workspace usable; the shell entry is omitted.
        struct Gate{HANDLE h{};bool owned=false;~Gate(){if(h){if(owned)ReleaseMutex(h);CloseHandle(h);}}} gate;
        gate.h=CreateMutexW(nullptr,FALSE,L"Global\\CloudSync.WorkspaceEntryGenerationV1");
        if(!gate.h)return {};
        auto wait=WaitForSingleObject(gate.h,0);
        gate.owned=wait==WAIT_OBJECT_0||wait==WAIT_ABANDONED;
        if(!gate.owned)return {};
        if(!eligible(key.handle,defaultProfile))return {};
        if(auto existing=read_generation(key.handle))return existing;
        if(!absent_value(key.handle,generation_value))return {};
        GUID guid{};if(FAILED(CoCreateGuid(&guid)))return {};
        constexpr auto digits=L"0123456789abcdef";
        std::wstring generation;
        for(size_t i=0;i<sizeof guid;++i){
            const auto byte=reinterpret_cast<unsigned char const*>(&guid)[i];
            generation+=digits[byte>>4];generation+=digits[byte&15];
        }
        if(RegSetValueExW(key.handle,generation_value,0,REG_SZ,reinterpret_cast<BYTE const*>(generation.c_str()),
            static_cast<DWORD>((generation.size()+1)*sizeof(wchar_t)))!=ERROR_SUCCESS)return {};
        return matches_generation(keyPath,generation,defaultProfile)?std::optional<std::wstring>{generation}:std::nullopt;
    }catch(...){return {};}
}

// These entry switches are commands, not additional options. In particular an
// invalid shortcut must not fall through to a fresh profile or another action.
// The established --profile and --workspace-chooser forms stay compatible.
inline Route parse(std::vector<std::wstring> const& args) {
    bool entry=false,create=false;
    for(auto const& arg:args){
        if(arg.starts_with(L"--workspace-entry=")||arg.starts_with(L"--new-workspace="))
            return {Kind::invalid,{},{}};
        entry=entry||arg==L"--workspace-entry";
        create=create||arg==L"--new-workspace";
    }
    if(entry){
        if(create||args.size()!=4||args[0]!=L"--profile"||
           args[2]!=L"--workspace-entry"||!workspace_name_ui::valid_syntax(args[1])||
           !valid_generation(args[3]))
            return {Kind::invalid,{},{}};
        return {Kind::workspace,args[1],args[3]};
    }
    if(create)return {args.size()==1?Kind::create:Kind::invalid,{},{}};
    if(args.size()==1&&args[0]==L"--workspace-chooser")return {Kind::manage,{},{}};
    return {};
}
}
