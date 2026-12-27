#include <windows.h>
#include <shlobj.h>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>
#include <array>
#include <algorithm>
#include <cstdio>
#include <fstream>
namespace fs=std::filesystem;
struct Handle {HANDLE h=INVALID_HANDLE_VALUE;~Handle(){if(h&&h!=INVALID_HANDLE_VALUE)CloseHandle(h);} };
static std::wstring env(const wchar_t* key){
 wchar_t v[32768]{};auto n=GetEnvironmentVariableW(key,v,32768);return n&&n<32768?std::wstring(v,n):std::wstring{};
}
static bool fixture_name(std::wstring const& leaf){
 constexpr std::wstring_view prefix=L"CloudSyncMachineCF-";
 return leaf.starts_with(prefix)&&leaf.size()==prefix.size()+32&&std::all_of(leaf.begin()+prefix.size(),leaf.end(),[](wchar_t c){return (c>=L'0'&&c<=L'9')||(c>=L'a'&&c<=L'f');});
}
static bool ordinary_dir(fs::path const&p){
 auto a=GetFileAttributesW(p.c_str());return a!=INVALID_FILE_ATTRIBUTES&&(a&FILE_ATTRIBUTE_DIRECTORY)&&!(a&FILE_ATTRIBUTE_REPARSE_POINT);
}
static std::wstring quote(std::wstring const&s){
 // All arguments here are fixed names or an explicitly qualified synthetic
 // path without quote characters, not general caller-supplied commands.
 if(s.find(L'"')!=s.npos||s.empty()||s.back()==L'\\')throw std::exception{};
 return L"\""+s+L"\"";
}
static bool write_atomic(fs::path const&path,std::string const&text){
 auto temp=path;temp+=L".tmp";
 {Handle f;f.h=CreateFileW(temp.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL|FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
  if(f.h==INVALID_HANDLE_VALUE)return false;DWORD wrote=0;if(!WriteFile(f.h,text.data(),(DWORD)text.size(),&wrote,nullptr)||wrote!=text.size()||!FlushFileBuffers(f.h))return false;}
 return MoveFileExW(temp.c_str(),path.c_str(),MOVEFILE_WRITE_THROUGH)!=0;
}
static uint64_t birth(HANDLE p){
 FILETIME a{},b{},c{},d{};if(!GetProcessTimes(p,&a,&b,&c,&d))return 0;
 return (uint64_t(a.dwHighDateTime)<<32)|a.dwLowDateTime;
}
static bool membership(DWORD child=0){
 std::array<DWORD,8> members{};auto n=GetConsoleProcessList(members.data(),(DWORD)members.size());
 if(n!=(child?2u:1u))return false;
 bool self=false,other=false;for(DWORD i=0;i<n;i++){self|=members[i]==GetCurrentProcessId();other|=members[i]==child;}
 return self&&(!child||other);
}
static bool matches_image(HANDLE process,fs::path const&agent){
 wchar_t image[32768]{};DWORD size=32768;
 if(!QueryFullProcessImageNameW(process,0,image,&size))return false;
 return CompareStringOrdinal(image,size,agent.c_str(),(int)agent.native().size(),TRUE)==CSTR_EQUAL;
}
static bool stop_requested(fs::path const&path){
 DWORD attrs=GetFileAttributesW(path.c_str());if(attrs==INVALID_FILE_ATTRIBUTES)return false;
 if(attrs&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT))throw std::exception{};
 Handle f;f.h=CreateFileW(path.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
 if(f.h==INVALID_HANDLE_VALUE)return false;char bytes[8]{};DWORD n=0;
 if(!ReadFile(f.h,bytes,sizeof bytes,&n,nullptr)||n!=4||std::string_view(bytes,n)!="stop")throw std::exception{};
 return true;
}
int wmain(int argc,wchar_t** argv){
 try{
  auto token=env(L"CLOUDSYNC_TOKEN");if(argc!=4||env(L"GITHUB_ACTIONS")!=L"true"||env(L"RUNNER_ENVIRONMENT")!=L"github-hosted"||token.size()!=32||!std::all_of(token.begin(),token.end(),[](wchar_t c){return (c>=L'0'&&c<=L'9')||(c>=L'a'&&c<=L'f');}))return 64;
  auto fixture=fs::path(argv[1]);std::wstring role=argv[2],port=argv[3];
  if(!fixture.is_absolute()||!fixture_name(fixture.filename().wstring())||!ordinary_dir(fixture)||!ordinary_dir(fixture.parent_path())||
     (role!=L"initial"&&role!=L"reconnect")||port.empty()||port.size()>5||
     !std::all_of(port.begin(),port.end(),[](wchar_t c){return c>=L'0'&&c<=L'9';})||std::stoul(port)<1024||std::stoul(port)>65535)return 65;
  if(env(L"LOCALAPPDATA")!=(fixture/L"app").wstring())return 65;
  for(auto name:{L"app",L"local",L"index",L"peer",L"peer-index"})if(!ordinary_dir(fixture/name))return 65;
  PWSTR pf=nullptr;if(FAILED(SHGetKnownFolderPath(FOLDERID_ProgramFiles,KF_FLAG_DEFAULT,nullptr,&pf))||!pf)return 66;
  auto agent=fs::path(pf)/L"CloudSync"/L"cloudsync.exe";CoTaskMemFree(pf);
  DWORD attrs=GetFileAttributesW(agent.c_str());if(attrs==INVALID_FILE_ATTRIBUTES||(attrs&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT)))return 66;
  auto fail=[&](int code,DWORD error=0,DWORD childPid=0,DWORD childExit=STILL_ACTIVE){
   char bytes[256]{};
   sprintf_s(bytes,"{\"stage\":%d,\"win32\":%lu,\"childPid\":%lu,\"childExit\":%lu}\n",code,error,childPid,childExit);
   (void)write_atomic(fixture/(role+L".controller-failure.json"),bytes);
   return code;
  };
  // Detach only THIS helper from its inherited console. Allocate a brand-new
  // private console, never attach or signal an existing user's console.
  FreeConsole();if(!AllocConsole())return fail(67,GetLastError());if(!membership())return fail(67);
  if(auto hwnd=GetConsoleWindow())ShowWindow(hwnd,SW_HIDE);
  SECURITY_ATTRIBUTES inherit{sizeof(inherit),nullptr,TRUE};
  Handle out,err,nul;
  out.h=CreateFileW((fixture/(role+L".stdout")).c_str(),GENERIC_WRITE,FILE_SHARE_READ,&inherit,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr);
  if(out.h==INVALID_HANDLE_VALUE)return fail(681,GetLastError());
  err.h=CreateFileW((fixture/(role+L".stderr")).c_str(),GENERIC_WRITE,FILE_SHARE_READ,&inherit,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr);
  if(err.h==INVALID_HANDLE_VALUE)return fail(682,GetLastError());
  nul.h=CreateFileW(L"NUL",GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE,&inherit,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr);
  if(nul.h==INVALID_HANDLE_VALUE)return fail(683,GetLastError());
  STARTUPINFOEXW si{};si.StartupInfo.cb=sizeof(si);si.StartupInfo.dwFlags=STARTF_USESTDHANDLES;si.StartupInfo.hStdOutput=out.h;si.StartupInfo.hStdError=err.h;si.StartupInfo.hStdInput=nul.h;
  SIZE_T bytes=0;InitializeProcThreadAttributeList(nullptr,1,0,&bytes);if(!bytes)return fail(69,GetLastError());
  std::vector<unsigned char> buffer(bytes);si.lpAttributeList=reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(buffer.data());
  if(!InitializeProcThreadAttributeList(si.lpAttributeList,1,0,&bytes))return fail(691,GetLastError());
  struct Attributes{LPPROC_THREAD_ATTRIBUTE_LIST p;~Attributes(){DeleteProcThreadAttributeList(p);}} guard{si.lpAttributeList};
  HANDLE inherited[]={out.h,err.h,nul.h};
  if(!UpdateProcThreadAttribute(si.lpAttributeList,0,PROC_THREAD_ATTRIBUTE_HANDLE_LIST,inherited,sizeof inherited,nullptr,nullptr))return fail(692,GetLastError());
  std::wstring cmd=quote(agent.wstring());
  cmd+=L" server --root "+quote((fixture/L"peer").wstring())+L" --state "+quote((fixture/L"peer-index").wstring())+L" --listen 127.0.0.1:"+port+L" --interval 1";
  PROCESS_INFORMATION pi{};if(!CreateProcessW(agent.c_str(),cmd.data(),nullptr,nullptr,TRUE,EXTENDED_STARTUPINFO_PRESENT,nullptr,fixture.c_str(),&si.StartupInfo,&pi))return fail(70,GetLastError());
  Handle child,thread;child.h=pi.hProcess;thread.h=pi.hThread;auto started=birth(child.h);
  auto terminal_code=[&](){DWORD result=STILL_ACTIVE;if(WaitForSingleObject(child.h,0)==WAIT_OBJECT_0&&GetExitCodeProcess(child.h,&result))return result;return STILL_ACTIVE;};
  if(!started){DWORD error=GetLastError();return fail(711,error,pi.dwProcessId,terminal_code());}
  if(!matches_image(child.h,agent))return fail(712,0,pi.dwProcessId,terminal_code());
  // Console association may be reported after CreateProcess returns. Poll
  // only this exact new console, still requiring precisely our own helper
  // and retained child; never issue a signal until the strict equality.
  auto joinDeadline=GetTickCount64()+2000;
  for(;;){
   std::array<DWORD,8> members{};
   auto count=GetConsoleProcessList(members.data(),(DWORD)members.size());
   auto self=GetCurrentProcessId();
   if(count==2&&((members[0]==self&&members[1]==pi.dwProcessId)||(members[1]==self&&members[0]==pi.dwProcessId)))break;
   // A solo observation is the only pending state. Any other membership holds.
   if(count!=1||members[0]!=self)return fail(715,count?0:GetLastError(),pi.dwProcessId,terminal_code());
   auto state=WaitForSingleObject(child.h,20);
   if(state!=WAIT_TIMEOUT||GetTickCount64()>=joinDeadline)return fail(713,0,pi.dwProcessId,terminal_code());
   if(birth(child.h)!=started||!matches_image(child.h,agent))return fail(714,0,pi.dwProcessId,terminal_code());
  }
  // Token was not printed; receipt binds one retained child of this fresh
  // console and this helper. Parent determines readiness by actual endpoint.
  char start[256]{};sprintf_s(start,"{\"pid\":%lu,\"birth\":\"%llu\",\"privateConsole\":true}\n",pi.dwProcessId,(unsigned long long)started);
  if(!write_atomic(fixture/(role+L".started.json"),start))return fail(72,GetLastError(),pi.dwProcessId,terminal_code());
  bool requested=false;DWORD exitCode=1;
  auto deadline=GetTickCount64()+300000;
  while(GetTickCount64()<deadline){
   auto wait=WaitForSingleObject(child.h,100);if(wait==WAIT_OBJECT_0)break;if(wait!=WAIT_TIMEOUT)return 73;
   if(stop_requested(fixture/(role+L".stop.request"))){
    if(birth(child.h)!=started||!matches_image(child.h,agent)||!membership(pi.dwProcessId))return 74;
    // CTRL_C_EVENT targets only the exact two members of this new console.
    // Never force-stop an uncertain or nonterminal child.
    if(!SetConsoleCtrlHandler(nullptr,TRUE)||!GenerateConsoleCtrlEvent(CTRL_C_EVENT,0))return 75;
    requested=true;if(WaitForSingleObject(child.h,30000)!=WAIT_OBJECT_0)return 76;break;
   }
  }
  if(WaitForSingleObject(child.h,0)!=WAIT_OBJECT_0||!GetExitCodeProcess(child.h,&exitCode))return 77;
  char terminal[256]{};sprintf_s(terminal,"{\"pid\":%lu,\"birth\":\"%llu\",\"natural\":true,\"requestedOwnStop\":%s,\"exit\":%lu}\n",pi.dwProcessId,(unsigned long long)started,requested?"true":"false",exitCode);
  if(!write_atomic(fixture/(role+L".terminal.json"),terminal))return 78;
  FreeConsole();return requested&&exitCode==0?0:79;
 }catch(...){return 80;}
}
