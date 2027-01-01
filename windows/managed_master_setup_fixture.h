#pragma once
#include "managed_master_binding.h"
#include "managed_master_cache.h"
// Independent developer-only managed Local fixture helper. Not wired into the
// product or test launch until the managed-local CLI contract is verified.
namespace managed_master_fixture {
struct Handle {
    HANDLE value{};
    Handle()=default;Handle(Handle const&)=delete;Handle& operator=(Handle const&)=delete;
    ~Handle(){if(value&&value!=INVALID_HANDLE_VALUE)CloseHandle(value);}
};
struct Wipe {
    std::wstring& value;~Wipe(){if(!value.empty())SecureZeroMemory(value.data(),value.size()*sizeof(wchar_t));}
};
struct BlockWipe {
    std::vector<wchar_t>& value;~BlockWipe(){if(!value.empty())SecureZeroMemory(value.data(),value.size()*sizeof(wchar_t));}
};
enum class Command { Init, Attach, List };
struct Result{bool success=false;std::wstring repositoryId;uint64_t generation=0,fileCount=0,directoryCount=0;std::string failure="not-run";};
// Code accepts only the three explicitly reviewed developer fixture verbs;
// all paths are independently created below the known temporary test root.
// No raw stderr, child arguments, or master may be displayed or logged.
inline Result run(Command verb,fs::path const& fixture,fs::path const& state,fs::path const& workspace,fs::path const& repository,std::wstring const& profile,fs::path const& storage,std::wstring master){
    Wipe masterWipe{master};if(master.empty()||master.size()>2048||master.find(L'\0')!=std::wstring::npos)throw std::runtime_error("invalid synthetic master");
    auto contained=[&](fs::path const& path){return setup_ui::path_within(path.wstring(),fixture.wstring())&&path!=fixture&&path.is_absolute();};
    if(!setup_ui::path_within(fixture.wstring(),fs::temp_directory_path().wstring())||!contained(state)||!contained(workspace)||!contained(repository)||!contained(storage)||!managed_master_cache::valid_profile(profile))
        throw std::runtime_error("managed test requires isolated physical roots");
    auto executable=executable_dir()/L"cloudsync.exe";
    auto command=quote(executable.wstring())+L" --desktop-profile "+quote(profile)+L" --processor-family cloudsync"+(verb==Command::List?std::wstring{}:L" --enroll-processor-family")+L" managed-local --root "+quote(workspace.wstring())+L" --state "+quote(state.wstring())+L" --storage "+quote(storage.wstring());
    if(verb==Command::Init)command+=L" init --workspace "+quote(workspace.wstring())+L" --repository "+quote(repository.wstring())+L" --compression zstd --content-crypt";
    else if(verb==Command::Attach)command+=L" attach --workspace "+quote(workspace.wstring())+L" --repository "+quote(repository.wstring());
    else command+=L" list";
    auto ordinary=child_environment(L"");BlockWipe ordinaryWipe{ordinary};
    // Build a service-specific environment from already-filtered values,
    // copying only Windows runtime variables required by the executable.
    constexpr wchar_t const* allowed[]={L"SystemRoot=",L"WINDIR=",L"PATH=",L"TEMP=",L"TMP=",L"USERPROFILE=",L"LOCALAPPDATA=",L"APPDATA=",L"PROGRAMDATA=",L"SystemDrive=",L"HOMEDRIVE=",L"HOMEPATH="};
    std::vector<wchar_t> env;BlockWipe envWipe{env};
    std::vector<std::wstring> entries;struct EntriesWipe{std::vector<std::wstring>& entries;~EntriesWipe(){for(auto& entry:entries)if(!entry.empty())SecureZeroMemory(entry.data(),entry.size()*sizeof(wchar_t));}} entriesWipe{entries};
    for(auto p=ordinary.data();*p;p+=wcslen(p)+1){
        if(std::any_of(std::begin(allowed),std::end(allowed),[&](auto prefix){return _wcsnicmp(p,prefix,wcslen(prefix))==0;}))entries.emplace_back(p);
    }
    auto newVariable=std::wstring(L"CLOUDSYNC_MANAGED_MASTER=")+master;Wipe variableWipe{newVariable};entries.push_back(newVariable);
    std::sort(entries.begin(),entries.end(),[](auto const& a,auto const& b){return _wcsicmp(a.c_str(),b.c_str())<0;});
    for(auto const& entry:entries){env.insert(env.end(),entry.begin(),entry.end());env.push_back(0);}env.push_back(0);
    SECURITY_ATTRIBUTES sa{sizeof(sa),nullptr,TRUE};Handle reader,writer;
    if(!CreatePipe(&reader.value,&writer.value,&sa,0)||!SetHandleInformation(reader.value,HANDLE_FLAG_INHERIT,0))throw std::runtime_error("cannot create managed command pipe");
    STARTUPINFOEXW startup{};startup.StartupInfo.cb=sizeof(startup);startup.StartupInfo.dwFlags=STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdOutput=writer.value;startup.StartupInfo.hStdError=writer.value;
    SIZE_T required=0;InitializeProcThreadAttributeList(nullptr,1,0,&required);if(!required)throw std::runtime_error("cannot allocate managed handle restriction");
    std::vector<unsigned char> attributesBuffer(required);startup.lpAttributeList=reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attributesBuffer.data());
    if(!InitializeProcThreadAttributeList(startup.lpAttributeList,1,0,&required))throw std::runtime_error("cannot restrict managed command handles");
    struct Attributes{LPPROC_THREAD_ATTRIBUTE_LIST value;~Attributes(){DeleteProcThreadAttributeList(value);}} attributes{startup.lpAttributeList};
    HANDLE inherited[]={writer.value};
    if(!UpdateProcThreadAttribute(startup.lpAttributeList,0,PROC_THREAD_ATTRIBUTE_HANDLE_LIST,inherited,sizeof(inherited),nullptr,nullptr))throw std::runtime_error("cannot apply managed handle restriction");
    PROCESS_INFORMATION pi{};Handle process,thread;
    BOOL started=CreateProcessW(executable.c_str(),command.data(),nullptr,nullptr,TRUE,CREATE_NO_WINDOW|CREATE_UNICODE_ENVIRONMENT|EXTENDED_STARTUPINFO_PRESENT,
        env.data(),executable.parent_path().c_str(),&startup.StartupInfo,&pi);
    SecureZeroMemory(env.data(),env.size()*sizeof(wchar_t));SecureZeroMemory(newVariable.data(),newVariable.size()*sizeof(wchar_t));for(auto& entry:entries)if(!entry.empty())SecureZeroMemory(entry.data(),entry.size()*sizeof(wchar_t));
    if(!started){Result failed;failed.failure="spawn-win32-"+std::to_string(GetLastError());return failed;}
    process.value=pi.hProcess;thread.value=pi.hThread;CloseHandle(writer.value);writer.value=nullptr;
    auto deadline=GetTickCount64()+30000;std::string raw;bool valid=true;
    for(;;){
        DWORD available=0;if(PeekNamedPipe(reader.value,nullptr,0,nullptr,&available,nullptr)&&available){
            char buffer[4096]{};DWORD n=0;if(!ReadFile(reader.value,buffer,std::min<DWORD>(available,sizeof(buffer)),&n,nullptr)){valid=false;break;}
            if(raw.size()+n>65536){SecureZeroMemory(buffer,sizeof(buffer));valid=false;break;}raw.append(buffer,n);SecureZeroMemory(buffer,sizeof(buffer));continue;
        }
        if(WaitForSingleObject(process.value,0)==WAIT_OBJECT_0)break;
        if(GetTickCount64()>=deadline){valid=false;break;}Sleep(15);
    }
    if(!valid){TerminateProcess(process.value,1);WaitForSingleObject(process.value,5000);}
    DWORD exitCode=1;if(!GetExitCodeProcess(process.value,&exitCode))valid=false;
    // Never expose raw failure text or any arbitrary non-JSON output to UI.
    if(!valid||exitCode!=0){if(!raw.empty())SecureZeroMemory(raw.data(),raw.size());Result failed;failed.failure=valid?"agent-exit-"+std::to_string(exitCode):"agent-bounded-read-failed";return failed;}
    Result result;
    try{
        auto json=winrt::Windows::Data::Json::JsonObject::Parse(winrt::to_hstring(raw));
        auto profile=verb==Command::List?json.GetNamedObject(L"profile"):json;
        if(profile.GetNamedString(L"mode")!=L"managed_local_v1")throw std::runtime_error("unknown managed receipt mode");
        result.repositoryId=std::wstring(profile.GetNamedString(L"repository_id"));
        if(!valid_repository_id(result.repositoryId))throw std::runtime_error("invalid managed repository ID");
        auto generation=profile.GetNamedNumber(L"generation");
        if(!std::isfinite(generation)||generation<0||generation>9007199254740991.0||std::floor(generation)!=generation)throw std::runtime_error("invalid managed generation");
        result.generation=static_cast<uint64_t>(generation);
        if(verb==Command::List){result.fileCount=json.GetNamedArray(L"files").Size();result.directoryCount=json.GetNamedArray(L"directories").Size();}
        result.success=true;result.failure.clear();
    }catch(...){result=Result{};result.failure="invalid-fixed-receipt";}
    if(!raw.empty())SecureZeroMemory(raw.data(),raw.size());
    return result; // Fixed typed fields only; never arbitrary provider text.
}
}