#pragma once
// Called only by the production machine desktop after admission, before WinUI.
#include <windows.h>
#include "modern_dialog.h"
#include <shellapi.h>
// ShellExecute is also an IShellDispatch2 member. Keep the declarations
// and the call in the same macro context, including standalone builds.
#pragma push_macro("ShellExecute")
#undef ShellExecute
#include <shlobj.h>
#include <shlguid.h>
#include <exdisp.h>
#include <shldisp.h>
#include <winrt/base.h>
#include <optional>
#include <string_view>
#include <cwchar>
#pragma comment(lib,"oleaut32.lib")
#pragma comment(lib,"uuid.lib")

namespace cloudsync_installer_launch {
template<typename T> using ComPtr=winrt::com_ptr<T>;

struct Handle {
    HANDLE value{};
    ~Handle(){if(value)CloseHandle(value);}
    Handle()=default;
    Handle(const Handle&)=delete;
    Handle& operator=(const Handle&)=delete;
};

struct Identity {
    alignas(TOKEN_USER) BYTE user[sizeof(TOKEN_USER)+SECURITY_MAX_SID_SIZE]{};
    DWORD session{};
    PSID sid() const {return reinterpret_cast<const TOKEN_USER*>(user)->User.Sid;}
    bool read(HANDLE process,bool ordinary){
        Handle token;
        if(!OpenProcessToken(process,TOKEN_QUERY,&token.value))return false;
        DWORD bytes{};
        auto query=[&](TOKEN_INFORMATION_CLASS kind,void* dst,DWORD size){
            return GetTokenInformation(token.value,kind,dst,size,&bytes)!=FALSE;
        };
        if(!query(TokenUser,user,sizeof user)||!IsValidSid(sid())||
           !query(TokenSessionId,&session,sizeof session)||!session)return false;
        if(!ordinary)return true;
        TOKEN_ELEVATION level{};
        DWORD uiAccess{};
        alignas(TOKEN_MANDATORY_LABEL) BYTE label[sizeof(TOKEN_MANDATORY_LABEL)+SECURITY_MAX_SID_SIZE]{};
        if(!query(TokenElevation,&level,sizeof level)||level.TokenIsElevated||
           !query(TokenUIAccess,&uiAccess,sizeof uiAccess)||uiAccess||
           !query(TokenIntegrityLevel,label,sizeof label))return false;
        auto integrity=reinterpret_cast<const TOKEN_MANDATORY_LABEL*>(label)->Label.Sid;
        return IsValidSid(integrity)&&*GetSidSubAuthorityCount(integrity)==1&&
               *GetSidSubAuthority(integrity,0)==SECURITY_MANDATORY_MEDIUM_RID;
    }
};

struct Desktop {
    HWND window=GetShellWindow();
    DWORD pid{};
    Handle process;
    bool current(HWND candidate) const {
        DWORD owner{};
        return window&&window==GetShellWindow()&&candidate&&
            GetWindowThreadProcessId(candidate,&owner)&&owner==pid&&
            WaitForSingleObject(process.value,0)==WAIT_TIMEOUT;
    }
    bool verify(bool child){
        if(!window||!GetWindowThreadProcessId(window,&pid)||!pid)return false;
        process.value=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION|SYNCHRONIZE,FALSE,pid);
        wchar_t path[MAX_PATH]{},expected[MAX_PATH]{};
        DWORD size=MAX_PATH;
        const UINT n=GetSystemWindowsDirectoryW(expected,MAX_PATH);
        Identity caller,explorer;
        return process.value&&n&&n<MAX_PATH&&wcscat_s(expected,L"\\explorer.exe")==0&&
            QueryFullProcessImageNameW(process.value,0,path,&size)&&
            CompareStringOrdinal(path,-1,expected,-1,TRUE)==CSTR_EQUAL&&
            caller.read(GetCurrentProcess(),child)&&explorer.read(process.value,true)&&
            caller.session==explorer.session&&EqualSid(caller.sid(),explorer.sid())&&current(window);
    }
};

struct Text {
    VARIANT value{};
    explicit Text(const wchar_t* text){value.vt=VT_BSTR;value.bstrVal=SysAllocString(text);}
    ~Text(){VariantClear(&value);}
    Text(const Text&)=delete;
    Text& operator=(const Text&)=delete;
};

inline bool delegate_to_desktop(const Desktop& desktop){
    if(FAILED(CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED)))return false;
    struct Apartment {~Apartment(){CoUninitialize();}} apartment;
    // Obtain the application object of the *desktop view*. A new Shell.Application
    // in the installer process would not establish the Explorer launch context.
    ComPtr<IShellWindows> windows;
    ComPtr<IDispatch> dispatch,background,application;
    ComPtr<IServiceProvider> services;
    ComPtr<IShellBrowser> browser;
    ComPtr<IShellView> view;
    ComPtr<IShellFolderViewDual> folder;
    ComPtr<IShellDispatch2> shell;
    VARIANT empty{};
    long hwnd{};
    if(FAILED(CoCreateInstance(CLSID_ShellWindows,nullptr,CLSCTX_LOCAL_SERVER,IID_PPV_ARGS(windows.put())))||
       windows->FindWindowSW(&empty,&empty,SWC_DESKTOP,&hwnd,SWFO_NEEDDISPATCH,dispatch.put())!=S_OK||
       !dispatch||!desktop.current(reinterpret_cast<HWND>(LongToHandle(hwnd)))||FAILED(dispatch->QueryInterface(IID_PPV_ARGS(services.put())))||
       FAILED(services->QueryService(SID_STopLevelBrowser,IID_PPV_ARGS(browser.put())))||!browser||
       FAILED(browser->QueryActiveShellView(view.put()))||!view||
       FAILED(view->GetItemObject(SVGIO_BACKGROUND,IID_PPV_ARGS(background.put())))||!background||
       FAILED(background->QueryInterface(IID_PPV_ARGS(folder.put())))||FAILED(folder->get_Application(application.put()))||
       !application||FAILED(application->QueryInterface(IID_PPV_ARGS(shell.put()))))return false;
    wchar_t image[MAX_PATH]{};
    const auto len=GetModuleFileNameW(nullptr,image,MAX_PATH);
    if(!len||len>=MAX_PATH)return false;
    Text file(image),args(L"--installer-user-launch"),verb(L"open");
    VARIANT show{};show.vt=VT_I4;show.lVal=SW_SHOWNORMAL;
    return file.value.bstrVal&&args.value.bstrVal&&verb.value.bstrVal&&
        desktop.current(reinterpret_cast<HWND>(LongToHandle(hwnd)))&&
        shell->ShellExecute(file.value.bstrVal,args.value,empty,verb.value,show)==S_OK;
}

inline std::optional<int> handle(bool admitted) noexcept {
    int count{};
    auto argv=CommandLineToArgvW(GetCommandLineW(),&count);
    if(!argv)return ERROR_INVALID_PARAMETER;
    bool broker=false,child=false;
    for(int i=1;i<count;++i){
        broker|=std::wstring_view(argv[i])==L"--installer-launch";
        child|=std::wstring_view(argv[i])==L"--installer-user-launch";
    }
    LocalFree(argv);
    if(!broker&&!child)return std::nullopt;
    if(count!=2||!admitted)return ERROR_INVALID_PARAMETER;
    for(int attempt=0;attempt<20;++attempt){
        Desktop desktop;
        if(!child&&desktop.verify(true))return std::nullopt;
        if(desktop.verify(child)){
            if(child)return std::nullopt;
            if(delegate_to_desktop(desktop))return 0;
        }else if(desktop.window&&desktop.process.value){
            // Explorer is present and running, so retrying will not resolve a
            // permanent SID, session, or integrity mismatch.
            break;
        }
        if(attempt+1<20)Sleep(200);
    }
    const bool zh=PRIMARYLANGID(GetUserDefaultUILanguage())==LANG_CHINESE;
    modern_dialog::alert(nullptr,L"CloudSync",
        zh?L"无法通过当前用户启动 CloudSync":L"CloudSync could not start from your desktop",
        zh?L"请从开始菜单正常打开 CloudSync，不要选择“以管理员身份运行”。":
        L"Open CloudSync normally from Start without using Run as administrator.",
        modern_dialog::icon::information);
    return ERROR_NOT_SUPPORTED;
}
}
#pragma pop_macro("ShellExecute")
