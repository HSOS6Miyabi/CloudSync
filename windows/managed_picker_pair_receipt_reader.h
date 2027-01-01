#pragma once
// Future installed proof lookup under existing shared maintenance admission.
// No old marker or installer change; missing receipt only limits new picker.
#include "managed_picker_pair_receipt.h"
#include "machine_install_admission.h"
#include "managed_workspace_picker_transport.h"
namespace managed_picker_pair {
namespace tr=managed_workspace_picker::transport;
struct InstalledPair{
    std::shared_ptr<machine_install_admission::lease> held;
    tr::PairEvidence pair;
};
inline Architecture expected_architecture(){
#if defined(_M_ARM64)
    return Architecture::Arm64;
#elif defined(_M_X64)
    return Architecture::X64;
#else
    return Architecture::Unknown;
#endif
}
inline std::optional<InstalledPair> read_installed_pair(){
    try{
        auto lease=std::make_shared<machine_install_admission::lease>();
        if(lease->acquire(machine_install_admission::role::desktop)!=machine_install_admission::outcome::admitted)return std::nullopt;
        auto root=lease->installed_root();if(root.empty()||!machine_install_admission::marker_matches(root))return std::nullopt;
        auto dir=root/receipt_directory;auto path=dir/receipt_file;
        std::vector<tr::Handle> heldDirs;
        if(!tr::hold_ancestors(dir,heldDirs)||!machine_install_admission::qualify_directory(root,false)||!machine_install_admission::qualify_directory(dir,false))return std::nullopt;
        auto file=tr::held_ordinary_file(path);if(!file||!machine_install_admission::qualify_acl(file->value,FILE_GENERIC_READ,FILE_GENERIC_READ))return std::nullopt;
        BY_HANDLE_FILE_INFORMATION info{};LARGE_INTEGER size{};
        if(!GetFileInformationByHandle(file->value,&info)||info.nNumberOfLinks!=1||!GetFileSizeEx(file->value,&size)||size.QuadPart<=0||size.QuadPart>static_cast<LONGLONG>(max_receipt_bytes))return std::nullopt;
        std::string raw(static_cast<std::size_t>(size.QuadPart),'\0');DWORD read=0;
        if(!ReadFile(file->value,raw.data(),static_cast<DWORD>(raw.size()),&read,nullptr)||read!=raw.size())return std::nullopt;
        auto r=parse(raw,expected_architecture());if(!r||!tr::same_named_file(path,file->value)||!machine_install_admission::marker_matches(root))return std::nullopt;
        tr::PairEvidence evidence;
        evidence.desktop=root/L"CloudSyncDesktop.exe";evidence.companion=root/L"cloudsync.exe";
        evidence.desktopBlake3=r->desktop.blake3;evidence.companionBlake3=r->companion.blake3;
        evidence.desktopBytes=r->desktop.bytes;evidence.companionBytes=r->companion.bytes;
        evidence.normalNonTest=true;evidence.verifiedSourceReceipt=true;
        // Future startup caller retains machine lease and exact held executable
        // identities across admission and every transaction. No token minted.
        return InstalledPair{std::move(lease),std::move(evidence)};
    }catch(...){return std::nullopt;}
}
}
