#pragma once
// Protected normal installed helper qualification, no writer or fallback.
#include "managed_selection_settings_receipt.h"
#include "machine_install_admission.h"
#include "managed_workspace_picker_transport.h"
namespace managed_selection_settings_installed {
namespace fs=std::filesystem;namespace tr=managed_workspace_picker::transport;namespace sr=managed_selection_settings_receipt;namespace p=managed_picker_pair;
enum class Role {DesktopParent,SettingsHost};
inline p::Architecture expected_architecture(){
#if defined(_M_ARM64)
    return p::Architecture::Arm64;
#elif defined(_M_X64)
    return p::Architecture::X64;
#else
    return p::Architecture::Unknown;
#endif
}
inline bool exact_pe(HANDLE file,p::Architecture expected,bool dll=false){
    LARGE_INTEGER pos{},length{};if(!GetFileSizeEx(file,&length)||length.QuadPart<sizeof(IMAGE_DOS_HEADER)||!SetFilePointerEx(file,pos,nullptr,FILE_BEGIN))return false;
    IMAGE_DOS_HEADER dos{};DWORD n{};if(!ReadFile(file,&dos,sizeof(dos),&n,nullptr)||n!=sizeof(dos)||dos.e_magic!=IMAGE_DOS_SIGNATURE||dos.e_lfanew<static_cast<LONG>(sizeof(dos))||dos.e_lfanew>1024*1024||dos.e_lfanew+sizeof(DWORD)+sizeof(IMAGE_FILE_HEADER)>length.QuadPart)return false;
    pos.QuadPart=dos.e_lfanew;if(!SetFilePointerEx(file,pos,nullptr,FILE_BEGIN))return false;DWORD signature{};IMAGE_FILE_HEADER header{};
    if(!ReadFile(file,&signature,sizeof(signature),&n,nullptr)||n!=sizeof(signature)||signature!=IMAGE_NT_SIGNATURE||!ReadFile(file,&header,sizeof(header),&n,nullptr)||n!=sizeof(header))return false;
    auto machine=expected==p::Architecture::X64?IMAGE_FILE_MACHINE_AMD64:expected==p::Architecture::Arm64?IMAGE_FILE_MACHINE_ARM64:0;
    return machine&&header.Machine==machine&&(header.Characteristics&IMAGE_FILE_EXECUTABLE_IMAGE)&&((header.Characteristics&IMAGE_FILE_DLL)!=0)==dll;
}
inline bool qualifies_binary(HANDLE file,p::Binary const& expected,p::Architecture architecture,bool dll=false){
    BY_HANDLE_FILE_INFORMATION info{};return GetFileInformationByHandle(file,&info)&&info.nNumberOfLinks==1&&!(info.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT))&&machine_install_admission::qualify_acl(file,FILE_GENERIC_READ|FILE_GENERIC_EXECUTE,FILE_GENERIC_READ|FILE_GENERIC_EXECUTE)&&exact_pe(file,architecture,dll)&&tr::held_sha256(file,expected.bytes)==std::optional<std::wstring>(expected.sha256);
}
class Verified;
inline std::shared_ptr<Verified const> read(Role role);
class Verified{
    friend std::shared_ptr<Verified const> read(Role role);
    Role role_;std::shared_ptr<machine_install_admission::lease> machine_;sr::Receipt receipt_;fs::path root_,receiptPath_,desktopPath_,companionPath_,hostPath_,bootstrapPath_;
    std::vector<tr::Handle> ancestry_;tr::Handle receiptFile_,desktop_,companion_,host_,bootstrap_;
    Verified(Role role,std::shared_ptr<machine_install_admission::lease> machine,sr::Receipt receipt,fs::path root,fs::path path,std::vector<tr::Handle> ancestry,tr::Handle receiptFile,tr::Handle desktop,tr::Handle companion,tr::Handle host,tr::Handle bootstrap):
        role_(role),machine_(std::move(machine)),receipt_(std::move(receipt)),root_(std::move(root)),receiptPath_(std::move(path)),desktopPath_(root_/L"CloudSyncDesktop.exe"),companionPath_(root_/L"cloudsync.exe"),hostPath_(root_/L"CloudSyncSelectionSettings.exe"),bootstrapPath_(root_/L"Microsoft.WindowsAppRuntime.Bootstrap.dll"),ancestry_(std::move(ancestry)),receiptFile_(std::move(receiptFile)),desktop_(std::move(desktop)),companion_(std::move(companion)),host_(std::move(host)),bootstrap_(std::move(bootstrap)){}
 public:
    Role role()const noexcept{return role_;}fs::path const& root()const{return root_;}fs::path const& host_path()const{return hostPath_;}HANDLE host_handle()const noexcept{return host_.value;}
    tr::PairEvidence pair()const{return {desktopPath_,companionPath_,receipt_.desktop.sha256,receipt_.companion.sha256,receipt_.desktop.bytes,receipt_.companion.bytes,true,true};}
    tr::DedicatedHostEvidence host()const{return {hostPath_,receipt_.settingsHost.sha256,receipt_.settingsHost.bytes};}
    bool recheck()const noexcept{try{
        if(!machine_||machine_->installed_root()!=root_||!machine_install_admission::marker_matches(root_)||!machine_install_admission::qualify_directory(root_,false)||!machine_install_admission::qualify_directory(receiptPath_.parent_path(),false)||!tr::same_named_file(receiptPath_,receiptFile_.value)||!machine_install_admission::qualify_acl(receiptFile_.value,FILE_GENERIC_READ,FILE_GENERIC_READ))return false;
        if(!tr::same_named_file(desktopPath_,desktop_.value)||!tr::same_named_file(companionPath_,companion_.value)||!tr::same_named_file(hostPath_,host_.value)||!tr::same_named_file(bootstrapPath_,bootstrap_.value))return false;
        // These exact held images denied write/delete from initial full hash.
        // Recheck protected ACL and actual current named image role as well.
        auto protectedExe=[](HANDLE h){return machine_install_admission::qualify_acl(h,FILE_GENERIC_READ|FILE_GENERIC_EXECUTE,FILE_GENERIC_READ|FILE_GENERIC_EXECUTE);};
        if(!protectedExe(desktop_.value)||!protectedExe(companion_.value)||!protectedExe(host_.value)||!protectedExe(bootstrap_.value))return false;
        wchar_t module[32768]{};auto n=GetModuleFileNameW(nullptr,module,32768);if(!n||n>=32768)return false;return fs::path(std::wstring(module,n))==(role_==Role::DesktopParent?desktopPath_:hostPath_);
    }catch(...){return false;}}
};
inline std::shared_ptr<Verified const> read(Role role){try{
    auto machine=std::make_shared<machine_install_admission::lease>();if(machine->acquire(machine_install_admission::role::desktop)!=machine_install_admission::outcome::admitted)return {};
    auto root=machine->installed_root(),dir=root/sr::directory,path=dir/sr::file;std::vector<tr::Handle> ancestors;
    if(root.empty()||!tr::hold_ancestors(dir,ancestors)||!machine_install_admission::qualify_directory(root,false)||!machine_install_admission::qualify_directory(dir,false))return {};
    auto receiptFile=tr::held_ordinary_file(path);if(!receiptFile||!machine_install_admission::qualify_acl(receiptFile->value,FILE_GENERIC_READ,FILE_GENERIC_READ))return {};
    BY_HANDLE_FILE_INFORMATION info{};LARGE_INTEGER size{};if(!GetFileInformationByHandle(receiptFile->value,&info)||info.nNumberOfLinks!=1||!GetFileSizeEx(receiptFile->value,&size)||size.QuadPart<=0||size.QuadPart>static_cast<LONGLONG>(sr::max_bytes))return {};
    std::string raw(static_cast<std::size_t>(size.QuadPart),'\0');DWORD n{};if(!ReadFile(receiptFile->value,raw.data(),static_cast<DWORD>(raw.size()),&n,nullptr)||n!=raw.size())return {};
    auto arch=expected_architecture();auto parsed=sr::parse(raw,arch);if(!parsed)return {};
    auto desktop=tr::held_ordinary_file(root/L"CloudSyncDesktop.exe"),companion=tr::held_ordinary_file(root/L"cloudsync.exe"),host=tr::held_ordinary_file(root/L"CloudSyncSelectionSettings.exe"),bootstrap=tr::held_ordinary_file(root/L"Microsoft.WindowsAppRuntime.Bootstrap.dll");
    if(!desktop||!companion||!host||!bootstrap||!qualifies_binary(desktop->value,parsed->desktop,arch)||!qualifies_binary(companion->value,parsed->companion,arch)||!qualifies_binary(host->value,parsed->settingsHost,arch)||!qualifies_binary(bootstrap->value,parsed->bootstrap,arch,true))return {};
    auto owner=std::shared_ptr<Verified const>(new Verified(role,std::move(machine),std::move(*parsed),std::move(root),std::move(path),std::move(ancestors),std::move(*receiptFile),std::move(*desktop),std::move(*companion),std::move(*host),std::move(*bootstrap)));
    return owner->recheck()?owner:std::shared_ptr<Verified const>{};
}catch(...){return {};}}
}
namespace managed_workspace_picker::transport {
// Only an independently protected installed receipt bearing the completed
// dedicated-isolation qualification can issue this normal host gate. The
// ordinary Desktop parent may not use it for its in-process WinUI/WebView.
struct ManagedPickerLaunchIntegration{
    struct Dedicated{std::shared_ptr<CompanionAdmission> pair;std::shared_ptr<InheritanceGate> gate;};
    static std::optional<Dedicated> admit_dedicated(std::shared_ptr<managed_selection_settings_installed::Verified const> const& owner){
        if(!owner||owner->role()!=managed_selection_settings_installed::Role::SettingsHost||!owner->recheck())return {};
        auto pair=std::shared_ptr<CompanionAdmission>(new CompanionAdmission(owner->pair(),owner));pair->dedicatedHost_=owner->host();
        auto gate=std::shared_ptr<InheritanceGate>(new InheritanceGate(InheritanceGate::Coverage::DedicatedSettingsHost));
        if(!pair->qualified()||!gate->qualified())return {};return Dedicated{std::move(pair),std::move(gate)};
    }
};
}