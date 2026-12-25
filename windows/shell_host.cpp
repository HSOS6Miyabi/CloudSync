#include <windows.h>
#include <filesystem>
#include <string>
#include "machine_install_admission.h"
int WINAPI wWinMain(HINSTANCE,HINSTANCE,LPWSTR,int){
    machine_install_admission::lease machineAdmission;
    auto machineState=machineAdmission.acquire(machine_install_admission::role::shell_host);
    if(machineState!=machine_install_admission::outcome::portable&&machineState!=machine_install_admission::outcome::admitted){
        machineAdmission.release();machine_install_admission::explain(machineState);return 79;
    }
    wchar_t buffer[32768]{};auto n=GetModuleFileNameW(nullptr,buffer,32768);if(!n||n>=32768)return 1;
    auto exe=(machineState==machine_install_admission::outcome::admitted?machineAdmission.installed_root():std::filesystem::path(std::wstring(buffer,n)).parent_path())/L"CloudSyncDesktop.exe";
    auto cmd=L"\""+exe.wstring()+L"\"";STARTUPINFOW si{};si.cb=sizeof si;PROCESS_INFORMATION pi{};
    if(!CreateProcessW(exe.c_str(),cmd.data(),nullptr,nullptr,FALSE,0,nullptr,exe.parent_path().c_str(),&si,&pi))return 1;
    CloseHandle(pi.hThread);CloseHandle(pi.hProcess);return 0;
}
