#pragma once
// Standalone test bridge only. It launches the fixed synthetic Rust fixture,
// never a product command, user root, network endpoint, or credential reader.
#include <windows.h>
#include <mutex>
#include <filesystem>
#include <winrt/Windows.Data.Json.h>
namespace physical_fixture {
namespace json=winrt::Windows::Data::Json;
using winrt::hstring;
struct Pipe {
    HANDLE output=nullptr,input=nullptr,process=nullptr;
    std::mutex lock;
    std::string buffered;
    explicit Pipe(std::filesystem::path const& executable){
        if(!std::filesystem::is_regular_file(executable)||executable.filename()!=L"selection-tree-fixture-service.exe")
            throw std::runtime_error("Invalid synthetic service executable");
        SECURITY_ATTRIBUTES sa{sizeof(sa),nullptr,TRUE};
        HANDLE childRead=nullptr,childWrite=nullptr;
        auto close=[](HANDLE& h){if(h){CloseHandle(h);h=nullptr;}};
        try{
            if(!CreatePipe(&childRead,&input,&sa,0)||!CreatePipe(&output,&childWrite,&sa,0))
                winrt::throw_last_error();
            if(!SetHandleInformation(input,HANDLE_FLAG_INHERIT,0)||!SetHandleInformation(output,HANDLE_FLAG_INHERIT,0))
                winrt::throw_last_error();
            STARTUPINFOW si{};si.cb=sizeof(si);si.dwFlags=STARTF_USESTDHANDLES;
            si.hStdInput=childRead;si.hStdOutput=childWrite;si.hStdError=childWrite;
            PROCESS_INFORMATION pi{};
            auto command=L"\""+executable.wstring()+L"\" --synthetic-physical-selector";
            if(!CreateProcessW(executable.c_str(),command.data(),nullptr,nullptr,TRUE,CREATE_NO_WINDOW,nullptr,nullptr,&si,&pi))
                winrt::throw_last_error();
            process=pi.hProcess;CloseHandle(pi.hThread);close(childRead);close(childWrite);
        }catch(...){close(childRead);close(childWrite);close(input);close(output);close(process);throw;}
    }
    Pipe(Pipe const&)=delete;Pipe& operator=(Pipe const&)=delete;
    ~Pipe(){
        if(input){CloseHandle(input);input=nullptr;}
        if(output){CloseHandle(output);output=nullptr;}
        if(process){WaitForSingleObject(process,10000);CloseHandle(process);process=nullptr;}
    }
    json::JsonObject call(json::JsonObject const& request){
        std::lock_guard guard(lock);
        auto wire=winrt::to_string(request.Stringify())+"\n";
        for(size_t offset=0;offset<wire.size();){
            DWORD n=0,sz=static_cast<DWORD>(std::min<size_t>(wire.size()-offset,65536));
            if(!WriteFile(input,wire.data()+offset,sz,&n,nullptr)||!n)throw std::runtime_error("Synthetic service request failed");
            offset+=n;
        }
        auto delim=buffered.find('\n');
        while(delim==std::string::npos){
            char block[8192];DWORD got=0;
            if(!ReadFile(output,block,sizeof(block),&got,nullptr)||!got)throw std::runtime_error("Synthetic service response failed");
            buffered.append(block,got);
            if(buffered.size()>8*1024*1024)throw std::runtime_error("Synthetic service response too large");
            delim=buffered.find('\n');
        }
        auto line=buffered.substr(0,delim);buffered.erase(0,delim+1);
        auto response=json::JsonObject::Parse(winrt::to_hstring(line));
        if(!response.GetNamedBoolean(L"ok"))throw std::runtime_error(winrt::to_string(response.GetNamedString(L"error")));
        return response.GetNamedObject(L"value");
    }
};
inline json::JsonObject request(wchar_t const* op){
    json::JsonObject object;object.Insert(L"op",json::JsonValue::CreateStringValue(op));return object;
}
inline void set(json::JsonObject const& o,wchar_t const* key,std::wstring const& value){o.Insert(key,json::JsonValue::CreateStringValue(hstring(value)));}
inline std::wstring str(json::JsonObject const& o,wchar_t const* key){return std::wstring(o.GetNamedString(key));}
inline json::JsonObject binding(selection_ui::Binding const& b){
    json::JsonObject o;set(o,L"backend",b.backend);set(o,L"instance",b.instance);set(o,L"root",b.root);return o;
}
inline selection_ui::Binding binding(json::JsonObject const& o){return {str(o,L"backend"),str(o,L"instance"),str(o,L"root")};}
inline selection_ui::Node node(json::JsonObject const& o){return {str(o,L"cursor"),str(o,L"relative"),str(o,L"label"),o.GetNamedBoolean(L"has_children")};}
inline json::JsonObject proposal(wchar_t const* op,selection_ui::Proposal const& p){
    auto o=request(op);o.Insert(L"binding",binding(p.binding));set(o,L"expected_revision",std::to_wstring(p.expected_revision));
    json::JsonObject sel,value;set(sel,L"mode",L"overrides");
    value.Insert(L"default_include",json::JsonValue::CreateBooleanValue(p.selection.default_include));
    json::JsonArray prefix;
    for(auto const& [path,include]:p.selection.overrides){
        json::JsonArray pair;pair.Append(json::JsonValue::CreateStringValue(hstring(path)));pair.Append(json::JsonValue::CreateBooleanValue(include));prefix.Append(pair);
    }
    value.Insert(L"prefix",prefix);sel.Insert(L"value",value);o.Insert(L"selection",sel);return o;
}
template<typename Counters>
selection_ui::Source source(std::shared_ptr<Pipe> pipe,std::shared_ptr<Counters> counts){
    auto hello=pipe->call(request(L"hello"));selection_ui::Source source;
    source.binding=binding(hello.GetNamedObject(L"binding"));source.root=node(hello.GetNamedObject(L"root"));
    source.revision=std::stoull(str(hello,L"revision"));
    if(str(hello.GetNamedObject(L"selection"),L"mode")!=L"all")throw std::runtime_error("Fixture did not start unconfigured");
    auto bound=source.binding;
    source.load=[pipe,counts,bound](selection_ui::Query const& q){
        ++counts->loads;auto o=request(L"load");o.Insert(L"binding",binding(bound));
        json::JsonObject query;set(query,L"parent_cursor",q.parent_cursor);set(query,L"continuation",q.continuation);set(query,L"search",q.search);o.Insert(L"query",query);
        auto answer=pipe->call(o);
        selection_ui::Page page{binding(answer.GetNamedObject(L"binding")),str(answer,L"parent_cursor"),str(answer,L"search"),{},str(answer,L"continuation")};
        for(auto const& v:answer.GetNamedArray(L"entries"))page.entries.push_back(node(v.GetObject()));
        return page;
    };
    source.preview=[pipe,counts](selection_ui::Proposal const& p){
        ++counts->previews;auto v=pipe->call(proposal(L"preview",p));
        auto changes=static_cast<uint64_t>(v.GetNamedNumber(L"added_or_changed"));
        auto removed=static_cast<uint64_t>(v.GetNamedNumber(L"removed"));
        return selection_ui::Preview{true,L"Actual policy preview: "+std::to_wstring(changes)+L" changed, "+std::to_wstring(removed)+L" removed; no file deletion"};
    };
    source.commit=[pipe,counts](selection_ui::Proposal const& p){
        ++counts->commits;auto v=pipe->call(proposal(L"commit",p));auto result=str(v,L"result");
        return selection_ui::Commit{result==L"committed"||result==L"unchanged",static_cast<uint64_t>(v.GetNamedNumber(L"revision")),L"Actual policy saved"};
    };
    return source;
}
}
