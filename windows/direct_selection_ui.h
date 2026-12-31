#pragma once
// Product adapter for the already registered, disconnected Direct profile.
// The helper has no provider credentials, arbitrary root argument, or network
// operation. Its exact adjacent companion revalidates the local binding.
#include "selection_dialog.h"
#include "paired_cli_system_environment.h"
#include <winrt/Windows.Data.Json.h>
#include "child_pipe_iocp.h"
#include "managed_picker_inheritance_window.h"
#include <chrono>
#include <mutex>
#include <filesystem>
namespace direct_selection_ui {
namespace json=winrt::Windows::Data::Json;
namespace fs=std::filesystem;
using winrt::hstring;
struct Handle{HANDLE value=nullptr;~Handle(){close();}void close(){if(value&&value!=INVALID_HANDLE_VALUE)CloseHandle(value);value=nullptr;}};
inline bool valid_profile(std::wstring_view s){return !s.empty()&&s.size()<=64&&s.find_first_not_of(L"abcdefghijklmnopqrstuvwxyz0123456789-")==s.npos;}
inline std::vector<wchar_t> environment(){
    wchar_t system[32768]{};auto systemLength=GetSystemWindowsDirectoryW(system,32768);if(!systemLength||systemLength>=32768)throw std::runtime_error("System environment unavailable");std::wstring systemPath(system,systemLength);auto drive=paired_cli_system_environment::system_drive(systemPath);if(drive.empty())throw std::runtime_error("System environment unavailable");std::vector<std::wstring> entries{L"Path="+systemPath+L"\\System32",L"SystemDrive="+drive,L"SystemRoot="+systemPath,L"WINDIR="+systemPath};for(auto name:{L"TEMP",L"TMP",L"LOCALAPPDATA"}){
        wchar_t value[32768]{};auto n=GetEnvironmentVariableW(name,value,32768);if(n&&n<32768){entries.push_back(std::wstring(name)+L"="+std::wstring(value,n));SecureZeroMemory(value,n*sizeof(wchar_t));}}
    std::sort(entries.begin(),entries.end(),[](auto const& a,auto const& b){return _wcsicmp(a.c_str(),b.c_str())<0;});std::vector<wchar_t> out;for(auto const& entry:entries){out.insert(out.end(),entry.begin(),entry.end());out.push_back(0);}out.push_back(0);if(out.size()==1)out.push_back(0);return out;
}
struct Pipe{
    using Stream=child_pipe_iocp::Stream;
    Handle process;
    child_pipe_iocp::Pump pump;
    bool started=false;
    std::mutex lock;std::string buffer;bool failed=false;
    Pipe(fs::path const& exe,std::wstring const& profile){
        if(!valid_profile(profile)||exe.filename()!=L"cloudsync.exe"||!fs::is_regular_file(exe))throw std::runtime_error("Direct selector unavailable");
        auto inheritance=managed_picker_inheritance::enter();
        SECURITY_ATTRIBUTES sa{sizeof(sa),nullptr,TRUE};Handle childRead,childWrite,stderrNull,thread;
        if(!pump.open(Stream::In,&childRead.value)||!pump.open(Stream::Out,&childWrite.value))winrt::throw_last_error();
        stderrNull.value=CreateFileW(L"NUL",GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE,&sa,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr);if(stderrNull.value==INVALID_HANDLE_VALUE)winrt::throw_last_error();
        STARTUPINFOEXW startup{};startup.StartupInfo.cb=sizeof(startup);startup.StartupInfo.dwFlags=STARTF_USESTDHANDLES | STARTF_FORCEOFFFEEDBACK;startup.StartupInfo.hStdInput=childRead.value;startup.StartupInfo.hStdOutput=childWrite.value;startup.StartupInfo.hStdError=stderrNull.value;
        SIZE_T required=0;InitializeProcThreadAttributeList(nullptr,1,0,&required);if(!required)winrt::throw_last_error();std::vector<unsigned char> attributes(required);startup.lpAttributeList=reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attributes.data());if(!InitializeProcThreadAttributeList(startup.lpAttributeList,1,0,&required))winrt::throw_last_error();
        struct Attr{LPPROC_THREAD_ATTRIBUTE_LIST value;~Attr(){DeleteProcThreadAttributeList(value);}} attr{startup.lpAttributeList};HANDLE inherited[]={childRead.value,childWrite.value,stderrNull.value};if(!UpdateProcThreadAttribute(startup.lpAttributeList,0,PROC_THREAD_ATTRIBUTE_HANDLE_LIST,inherited,sizeof(inherited),nullptr,nullptr))winrt::throw_last_error();
        auto env=environment();auto command=L"\""+exe.wstring()+L"\" direct-selection --profile "+profile;PROCESS_INFORMATION info{};
        if(!CreateProcessW(exe.c_str(),command.data(),nullptr,nullptr,TRUE,CREATE_NO_WINDOW|CREATE_UNICODE_ENVIRONMENT|EXTENDED_STARTUPINFO_PRESENT,env.data(),exe.parent_path().c_str(),&startup.StartupInfo,&info))winrt::throw_last_error();process.value=info.hProcess;thread.value=info.hThread;
    }
    ~Pipe(){pump.cancel_and_drain();if(process.value&&WaitForSingleObject(process.value,500)!=WAIT_OBJECT_0){TerminateProcess(process.value,1);WaitForSingleObject(process.value,500);}}
    Pipe(Pipe const&)=delete;Pipe& operator=(Pipe const&)=delete;
    struct CallResult{bool ok=false;json::JsonObject value{nullptr};std::wstring code;};
    static std::wstring extract_code(json::JsonObject const& response){
        for(auto key:{L"reason",L"code"}){
            if(response.HasKey(key)&&response.GetNamedValue(key).ValueType()==json::JsonValueType::String){
                auto raw=std::wstring(response.GetNamedString(key));
                if(!raw.empty()&&raw.size()<=64&&raw.find_first_not_of(L"abcdefghijklmnopqrstuvwxyz0123456789_-")==std::wstring::npos)return raw;
            }
        }
        return {};
    }
    CallResult call_detailed(json::JsonObject const& request){
        std::lock_guard guard(lock);if(failed)throw std::runtime_error("Selector is closed; reopen to verify policy");
        auto wire=winrt::to_string(request.Stringify())+"\n";
        struct WipeWire{std::string& s;~WipeWire(){if(!s.empty())SecureZeroMemory(s.data(),s.size());}} wipeWire{wire};
        if(wire.size()>1024*1024+1024)throw std::runtime_error("Selection request too large");
        using Clock=std::chrono::steady_clock;
        const auto deadline=Clock::now()+std::chrono::seconds(15);
        try{
            if(!started){
                if(!pump.start({},true))throw std::runtime_error("Selector response failed");
                started=true;
            }
            if(!pump.write(wire))throw std::runtime_error("Selector request failed");
            auto delim=buffer.find('\n');
            bool tooLarge=false;
            while(!pump.write_idle()||delim==std::string::npos){
                if(pump.status(Stream::In).error)throw std::runtime_error("Selector request failed");
                if(pump.status(Stream::Out).error||(pump.status(Stream::Out).done&&delim==std::string::npos))
                    throw std::runtime_error("Selector response failed");
                auto left=std::chrono::ceil<std::chrono::milliseconds>(deadline-Clock::now());
                if(left.count()<=0)throw std::runtime_error("Selector timed out");
                (void)pump.poll(static_cast<DWORD>(left.count()),[&](Stream,std::string_view chunk){
                    auto offset=buffer.size();
                    if(chunk.size()>8*1024*1024-offset){tooLarge=true;return;}
                    buffer.append(chunk);
                    if(delim==std::string::npos)delim=buffer.find('\n',offset);
                });
                if(tooLarge)throw std::runtime_error("Selector response too large");
            }
            if(pump.status(Stream::Out).error)throw std::runtime_error("Selector response failed");
            auto line=buffer.substr(0,delim);buffer.erase(0,delim+1);
            auto response=json::JsonObject::Parse(winrt::to_hstring(line));
            if(Clock::now()>=deadline)throw std::runtime_error("Selector timed out");
            // A typed negative application reply does not itself corrupt the
            // transport. No raw helper error prose is passed to the user.
            if(!response.GetNamedBoolean(L"ok"))return {false,json::JsonObject{nullptr},extract_code(response)};
            return {true,response.GetNamedObject(L"value"),{}};
        }catch(...){
            // A lost commit acknowledgement is uncertain. Reap all completions
            // before wiping the borrowed request or releasing the call lock.
            failed=true;
            if(process.value)TerminateProcess(process.value,1);
            pump.cancel_and_drain();
            throw;
        }
    }
    json::JsonObject call(json::JsonObject const& request){
        auto res=call_detailed(request);
        return res.ok?res.value:json::JsonObject{nullptr};
    }
};
inline json::JsonObject request(wchar_t const* op){json::JsonObject o;o.Insert(L"op",json::JsonValue::CreateStringValue(op));return o;}
inline void put(json::JsonObject const& o,wchar_t const* key,std::wstring const& value){o.Insert(key,json::JsonValue::CreateStringValue(hstring(value)));}
inline std::wstring str(json::JsonObject const& o,wchar_t const* key){return std::wstring(o.GetNamedString(key));}
inline selection_ui::Binding binding(json::JsonObject const& o){return {str(o,L"backend"),str(o,L"instance"),str(o,L"root")};}
inline json::JsonObject binding(selection_ui::Binding const& b){json::JsonObject o;put(o,L"backend",b.backend);put(o,L"instance",b.instance);put(o,L"root",b.root);return o;}
inline selection_ui::Node node(json::JsonObject const& o){return {str(o,L"cursor"),str(o,L"relative"),str(o,L"label"),o.GetNamedBoolean(L"has_children")};}
inline uint64_t revision(std::wstring const& value){if(value.empty()||value.size()>20||value.find_first_not_of(L"0123456789")!=value.npos)throw std::runtime_error("Invalid selector revision");size_t n=0;auto r=std::stoull(value,&n);if(n!=value.size())throw std::runtime_error("Invalid selector revision");return r;}
inline selection_ui::Draft draft(json::JsonObject const& object){
    selection_ui::Draft d;auto mode=str(object,L"mode");if(mode==L"all")return d;
    if(mode==L"only"){d.default_include=false;for(auto const& v:object.GetNamedArray(L"value")){std::wstring path(v.GetString());if(path.empty()||!selection_ui::relative_path(path)||!d.overrides.emplace(path,true).second)throw std::runtime_error("Invalid saved selection");}return d;}
    if(mode!=L"overrides")throw std::runtime_error("Unknown saved selection");auto value=object.GetNamedObject(L"value");d.default_include=value.GetNamedBoolean(L"default_include");for(auto const& v:value.GetNamedArray(L"prefix")){auto pair=v.GetArray();if(pair.Size()!=2)throw std::runtime_error("Invalid saved selection");std::wstring path(pair.GetStringAt(0));if(path.empty()||!selection_ui::relative_path(path)||!d.overrides.emplace(path,pair.GetBooleanAt(1)).second)throw std::runtime_error("Invalid saved selection");}return d;
}
inline json::JsonObject selection(selection_ui::Draft const& d,selection_ui::Draft const& initial,json::JsonObject const& original){
    if(d==initial)return original;json::JsonObject result;
    if(d.default_include&&d.overrides.empty()){put(result,L"mode",L"all");return result;}
    if(!d.default_include&&std::all_of(d.overrides.begin(),d.overrides.end(),[](auto const& p){return p.second;})){put(result,L"mode",L"only");json::JsonArray roots;for(auto const& [path,_]:d.overrides)roots.Append(json::JsonValue::CreateStringValue(hstring(path)));result.Insert(L"value",roots);return result;}
    put(result,L"mode",L"overrides");json::JsonObject value;value.Insert(L"default_include",json::JsonValue::CreateBooleanValue(d.default_include));json::JsonArray entries;for(auto const& [path,include]:d.overrides){json::JsonArray pair;pair.Append(json::JsonValue::CreateStringValue(hstring(path)));pair.Append(json::JsonValue::CreateBooleanValue(include));entries.Append(pair);}value.Insert(L"prefix",entries);result.Insert(L"value",value);return result;
}
inline std::wstring tr(std::wstring_view s,bool chinese){if(!chinese)return std::wstring(s);static const std::map<std::wstring_view,std::wstring_view> labels={
    {L"Cancel",L"取消"},{L"Close",L"关闭"},{L"Changing selection does not delete files on either side. Existing manual exclusions remain in effect.",L"调整选择范围不会删除任一端的文件；已有手工排除规则仍然生效。"},
    {L"Choose a folder",L"请选择文件夹"},{L"Choose folders to synchronize",L"选择要同步的文件夹"},{L"Clear search",L"清除搜索"},{L"Collapse folder",L"折叠文件夹"},{L"Collapse",L"折叠"},
    {L"Could not load folders. Existing selections were kept. Try again.",L"无法加载文件夹，已保留当前选择；请重试。"},{L"Default: exclude all",L"默认排除全部"},{L"Default: include all",L"默认同步全部"},
    {L"Exclude all",L"排除全部"},{L"Exclude",L"排除"},{L"Excluded",L"已排除"},{L"Expand folder",L"展开文件夹"},{L"Expand",L"展开"},{L"explicit selections",L"项显式选择"},{L"Folder list",L"文件夹列表"},
    {L"Folder response did not match this workspace. Existing selections were kept.",L"返回的文件夹不属于当前工作区，已保留选择。"},{L"Include all",L"同步全部"},{L"Include",L"同步"},{L"Included",L"已包含"},{L"Load more",L"加载更多"},{L"Restart listing",L"从第一页重新加载"},
    {L"No matching folders.",L"没有匹配的文件夹。"},{L"No matches on this page. Choose Load more to continue.",L"本页没有匹配结果，可选择“加载更多”。"},
    {L"Loading folders…",L"正在加载文件夹…"},{L"Partially selected",L"部分选择"},{L"Review changes",L"检查变更"},{L"Save selection",L"保存选择"},{L"Search authorized folders",L"搜索当前工作区文件夹"},{L"Search is too long.",L"搜索内容过长。"},{L"Search",L"搜索"},
    {L"Optional: decrypt encrypted folder names",L"可选：解密透明加密的文件夹名称"},
    {L"For rclone / OpenList transparent encryption: enter the key to display readable folder names. Leave empty to display raw names as-is; unencrypted folders stay unchanged.",L"若部分文件夹启用了透明加密（rclone / OpenList crypt），可输入密钥以显示解密后的可读名称；留空则原样显示混乱名称，未加密文件夹保持不变。"},
    {L"Decryption key (optional)",L"解密密钥（可选，留空原样显示）"},
    {L"Optional salt (password2)",L"可选盐值（password2 / salt）"},
    {L"Filename encryption format",L"目录名称加密格式"},
    {L"Auto (rclone / OpenList)",L"自动识别（rclone / OpenList）"},
    {L"Standard · Base32",L"Standard · Base32（rclone 默认）"},
    {L"Standard · Base64",L"Standard · Base64（OpenList 默认）"},
    {L"Standard · Base32768",L"Standard · Base32768"},
    {L"Obfuscate",L"Obfuscate（名称混淆）"},
    {L"Apply key",L"应用密钥"},
    {L"Clear key",L"清除密钥"},
    {L"No decryption key applied. Folder names are shown as-is.",L"未提供解密密钥，文件夹名称按原样显示。"},
    {L"Decryption key active: ",L"已应用解密密钥：当前已解密 "},
    {L" loaded folder(s) decrypted; unmatched folders shown as-is.",L" 个已加载文件夹；未加密或未匹配的文件夹原样显示。"},
    {L"Could not apply decryption key. Showing raw folder names.",L"无法应用解密密钥，文件夹名称按原样显示。"},
    {L"Applying decryption key…",L"正在应用解密密钥…"},
    {L"Enter the decryption key to use with the salt.",L"请输入与盐值配合使用的解密密钥。"},
    {L"Cleared display key locally; helper did not confirm reset.",L"已在界面清除密钥，但配套程序未确认重置。"},
    {L"Encrypted name: ",L"远端加密原名："},
    {selection_ui::uncertain_commit_message,L"无法确认保存结果。请关闭并重新打开，以核对当前选择。"},{L"Unable to review selection. No changes saved.",L"无法检查选择，未保存更改。"}};auto it=labels.find(s);return it==labels.end()?std::wstring(s):std::wstring(it->second);}
inline std::wstring refusal_message(std::wstring_view code,bool chinese){
    if(code==L"revision-conflict"||code==L"revision_conflict"||code==L"stale-revision")
        return chinese?L"同步范围版本已变更。请关闭并重新打开文件夹选择器以核对当前选择。":L"Selection revision changed. Close and reopen the folder picker to review the current selection.";
    if(code==L"binding-changed"||code==L"binding_changed"||code==L"workspace-changed")
        return chinese?L"工作区绑定已变化。请关闭并重新打开文件夹选择器。":L"Workspace binding changed. Close and reopen the folder picker.";
    if(code==L"workspace-busy"||code==L"workspace_busy"||code==L"locked")
        return chinese?L"工作区正被占用。请确保已断开同步后重试。":L"Workspace is busy. Disconnect synchronization and try again.";
    if(code==L"invalid-selection"||code==L"invalid_selection"||code==L"limit-exceeded")
        return chinese?L"所选规则超出限制或包含无效路径，未保存更改。":L"Selection exceeds limits or contains an invalid path. No changes saved.";
    if(code==L"invalid-cipher"||code==L"invalid_cipher")
        return chinese?L"解密密钥或格式配置无效。":L"Invalid decryption key or format configuration.";
    return tr(L"Unable to review selection. No changes saved.",chinese);
}
struct BoundSource{std::shared_ptr<Pipe> pipe;selection_ui::Source source;};
inline BoundSource open(fs::path const& exe,std::wstring const& profile,fs::path const& savedRoot,fs::path const& savedState,bool chinese){
    auto pipe=std::make_shared<Pipe>(exe,profile);auto hello=pipe->call(request(L"hello"));if(!hello)throw std::runtime_error("Selection helper unavailable");
    auto root=fs::path(str(hello,L"configured_root")),state=fs::path(str(hello,L"configured_state"));if(savedRoot.empty()||savedState.empty()||!fs::equivalent(root,savedRoot)||!fs::equivalent(state,savedState))throw std::runtime_error("Saved workspace registration changed");
    selection_ui::Source source;source.binding=binding(hello.GetNamedObject(L"binding"));source.root=node(hello.GetNamedObject(L"root"));source.revision=revision(str(hello,L"revision"));if(source.binding.backend!=L"direct")throw std::runtime_error("Wrong selector mode");
    auto initial=source.initial=draft(hello.GetNamedObject(L"selection"));auto original=hello.GetNamedObject(L"selection");auto bound=source.binding;
    source.translate=[chinese](std::wstring_view key){return tr(key,chinese);};
    source.configure_name_cipher=[pipe,bound](std::wstring_view pw,std::wstring_view salt,transparent_name_crypt::Mode mode){
        auto o=request(L"set_name_cipher");o.Insert(L"binding",binding(bound));
        std::wstring pwCopy(pw),saltCopy(salt);
        struct Wipe{std::wstring& a;std::wstring& b;~Wipe(){transparent_name_crypt::wipe_wstring(a);transparent_name_crypt::wipe_wstring(b);}} wipe{pwCopy,saltCopy};
        put(o,L"password",pwCopy);put(o,L"password2",saltCopy);
        put(o,L"mode",transparent_name_crypt::mode_wire_name(mode));
        auto res=pipe->call_detailed(o);
        if(!res.ok)throw std::runtime_error("Name cipher configuration refused by helper");
    };
    source.load=[pipe,bound](selection_ui::Query const& q){auto o=request(L"load");o.Insert(L"binding",binding(bound));json::JsonObject query;put(query,L"parent_cursor",q.parent_cursor);put(query,L"continuation",q.continuation);put(query,L"search",q.search);o.Insert(L"query",query);auto answer=pipe->call(o);if(!answer)throw std::runtime_error("Folder request refused");selection_ui::Page page{binding(answer.GetNamedObject(L"binding")),str(answer,L"parent_cursor"),str(answer,L"search"),{},str(answer,L"continuation")};auto entries=answer.GetNamedArray(L"entries");if(entries.Size()>256)throw std::runtime_error("Invalid folder page");for(auto const& v:entries)page.entries.push_back(node(v.GetObject()));return page;};
    auto proposal=[initial,original](wchar_t const* op,selection_ui::Proposal const& p){auto o=request(op);o.Insert(L"binding",binding(p.binding));put(o,L"expected_revision",std::to_wstring(p.expected_revision));o.Insert(L"selection",selection(p.selection,initial,original));return o;};
    source.preview=[pipe,proposal,chinese](selection_ui::Proposal const& p){auto res=pipe->call_detailed(proposal(L"preview",p));if(!res.ok||!res.value)return selection_ui::Preview{false,refusal_message(res.code,chinese)};auto const& v=res.value;if(revision(str(v,L"expected_revision"))!=p.expected_revision||v.GetNamedBoolean(L"default_include")!=p.selection.default_include)throw std::runtime_error("Selector preview mismatch");auto count=[](double q){if(!(q>=0&&q<=4096))throw std::runtime_error("Invalid preview count");auto n=static_cast<uint64_t>(q);if(static_cast<double>(n)!=q)throw std::runtime_error("Invalid preview count");return n;};auto changes=count(v.GetNamedNumber(L"added_or_changed")),removed=count(v.GetNamedNumber(L"removed"));return selection_ui::Preview{true,(chinese?L"将新增或修改 ":L"Add or change ")+std::to_wstring(changes)+(chinese?L" 项，移除 ":L" rules; remove ")+std::to_wstring(removed)+(chinese?L" 项选择规则。不会删除文件。":L" previous rules. No files will be deleted.")};};
    source.commit=[pipe,proposal,chinese](selection_ui::Proposal const& p){try{auto res=pipe->call_detailed(proposal(L"commit",p));if(res.ok&&res.value){auto const& v=res.value;auto result=str(v,L"result");auto r=revision(str(v,L"revision"));if((result==L"committed"&&p.expected_revision!=UINT64_MAX&&r==p.expected_revision+1)||(result==L"unchanged"&&r==p.expected_revision))return selection_ui::Commit{true,r,chinese?L"已保存选择。":L"Selection saved."};}}catch(...){}return selection_ui::Commit{false,0,tr(selection_ui::uncertain_commit_message,chinese)};};
    return {pipe,std::move(source)};
}
}
