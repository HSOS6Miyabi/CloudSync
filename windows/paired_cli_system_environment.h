#pragma once
#include <filesystem>
#include <string>
namespace paired_cli_system_environment {
// A restricted installed CLI environment still needs the OS SystemDrive
// expansion for SHGetKnownFolderPath(ProgramData). Derive this single known
// value from GetSystemWindowsDirectoryW, never arbitrary parent variables.
inline std::wstring system_drive(std::wstring const& system){
    auto drive=std::filesystem::path(system).root_name().wstring();
    if(drive.size()!=2||drive[1]!=L':'||!((drive[0]>=L'A'&&drive[0]<=L'Z')||(drive[0]>=L'a'&&drive[0]<=L'z')))return {};
    return drive;
}
}
