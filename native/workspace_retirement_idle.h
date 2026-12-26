#pragma once
#include <windows.h>
#include <tlhelp32.h>
#include <cwchar>

// Shared by the early UI check and the authoritative agent checks under lock.
namespace workspace_retirement {
struct Handle {
    HANDLE value;
    explicit Handle(HANDLE h) noexcept : value(h) {}
    Handle(Handle const&) = delete;
    Handle& operator=(Handle const&) = delete;
    ~Handle() { if (*this) CloseHandle(value); }
    operator HANDLE() const noexcept { return value; }
    explicit operator bool() const noexcept { return value && value != INVALID_HANDLE_VALUE; }
};
// Only the dedicated IPC command publishes this versioned, reserved pipe.
// Check the kernel-reported server PID on the open handle. A stale or busy
// endpoint, another process imitating the name, or a legacy agent fails closed.
// No command is sent and no process is stopped or inspected for credentials.
inline bool is_query_process(DWORD pid) noexcept{
    if(!pid)return false;
    wchar_t name[96]{};
    if(swprintf_s(name,L"\\\\.\\pipe\\CloudSync!DesktopQueryV1!%lu",static_cast<unsigned long>(pid))<0)return false;
    Handle pipe(CreateFileW(name,GENERIC_WRITE,0,nullptr,OPEN_EXISTING,
                            SECURITY_SQOS_PRESENT|SECURITY_ANONYMOUS,nullptr));
    ULONG server=0;
    return pipe&&GetNamedPipeServerProcessId(pipe,&server)&&server==pid;
}
inline HRESULT check_idle() noexcept{
    Handle snapshot(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0));
    if(!snapshot)return HRESULT_FROM_WIN32(GetLastError());
    PROCESSENTRY32W entry{};entry.dwSize=sizeof(entry);
    if(!Process32FirstW(snapshot,&entry))return HRESULT_FROM_WIN32(GetLastError());
    do{
        if(entry.th32ProcessID==GetCurrentProcessId())continue;
        if((_wcsicmp(entry.szExeFile,L"cloudsync.exe")==0&&!is_query_process(entry.th32ProcessID))||
           _wcsicmp(entry.szExeFile,L"cloudsync-mount-helper.exe")==0)
            return HRESULT_FROM_WIN32(ERROR_BUSY);
    }while(Process32NextW(snapshot,&entry));
    auto e=GetLastError();
    return e==ERROR_NO_MORE_FILES?S_OK:HRESULT_FROM_WIN32(e);
}
} // namespace workspace_retirement
