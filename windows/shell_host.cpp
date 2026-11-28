#include <windows.h>
#include <filesystem>
#include <string>
int WINAPI wWinMain(HINSTANCE,HINSTANCE,LPWSTR,int){
    wchar_t buffer[32768]{};auto n=GetModuleFileNameW(nullptr,buffer,32768);if(!n||n>=32768)return 1;
    auto exe=std::filesystem::path(std::wstring(buffer,n)).parent_path()/L"CloudSyncDesktop.exe";
    auto cmd=L"\""+exe.wstring()+L"\"";STARTUPINFOW si{};si.cb=sizeof si;PROCESS_INFORMATION pi{};
    if(!CreateProcessW(exe.c_str(),cmd.data(),nullptr,nullptr,FALSE,0,nullptr,exe.parent_path().c_str(),&si,&pi))return 1;
    CloseHandle(pi.hThread);CloseHandle(pi.hProcess);return 0;
}
