#pragma once
// The shared media server consumes a closed marker in its exact state directory.
// Do not overwrite a prior marker or delete any file whose created identity is unknown.
#include "manual_exclusions_editor.h"
#include <objbase.h>
namespace cloud_media_stop {
namespace fs=std::filesystem;
using manual_exclusions_ui::Handle;
using manual_exclusions_ui::same_id;
using manual_exclusions_ui::same_name;
enum class Publication { Published, Existing, Uncertain, Hold };
enum class Observation { Running, Terminal, Unknown };
constexpr Observation classify_wait(DWORD result) noexcept{
    return result==WAIT_TIMEOUT?Observation::Running:result==WAIT_OBJECT_0?Observation::Terminal:Observation::Unknown;
}
static_assert(classify_wait(WAIT_TIMEOUT)==Observation::Running);
static_assert(classify_wait(WAIT_OBJECT_0)==Observation::Terminal);
static_assert(classify_wait(WAIT_FAILED)==Observation::Unknown);
static_assert(classify_wait(WAIT_ABANDONED)==Observation::Unknown);
class StateLease {
    fs::path state_;
    Handle directory_;
    FILE_ID_INFO id_{};
    static std::wstring normal_name(std::wstring text){
        if(text.starts_with(L"\\\\?\\UNC\\"))return L"\\\\"+text.substr(8);
        if(text.starts_with(L"\\\\?\\"))return text.substr(4);
        return text;
    }
    static fs::path ordinary_path(fs::path path){
        auto text=normal_name(path.wstring());
        fs::path clean(text);
        if(!clean.is_absolute()||!same_name(clean.lexically_normal().wstring(),text))
            throw std::runtime_error("Cloud media state path is not ordinary");
        return path; // Keep a canonical extended DOS/UNC prefix for Win32 long paths.
    }
    static FILE_ID_INFO identity(HANDLE h,fs::path const& path,bool directory){
        FILE_ATTRIBUTE_TAG_INFO tag{};FILE_ID_INFO id{};wchar_t name[32768]{};
        auto n=GetFinalPathNameByHandleW(h,name,32768,FILE_NAME_NORMALIZED|VOLUME_NAME_DOS);
        if(n==0||n>=32768||!same_name(normal_name(name),normal_name(path.wstring()))||
           !GetFileInformationByHandleEx(h,FileAttributeTagInfo,&tag,sizeof(tag))||
           bool(tag.FileAttributes&FILE_ATTRIBUTE_DIRECTORY)!=directory||
           (tag.FileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)||tag.ReparseTag||
           !GetFileInformationByHandleEx(h,FileIdInfo,&id,sizeof(id)))
            throw std::runtime_error("Cloud media state or marker identity changed");
        if(!directory){BY_HANDLE_FILE_INFORMATION info{};if(!GetFileInformationByHandle(h,&info)||info.nNumberOfLinks!=1)
            throw std::runtime_error("Cloud media marker identity is not ordinary");}
        return id;
    }
    static Handle dir_handle(fs::path const& path){
        Handle h(CreateFileW(path.c_str(),FILE_READ_ATTRIBUTES|FILE_LIST_DIRECTORY,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,
                             FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
        if(!h)throw std::runtime_error("Cloud media state is unavailable");
        (void)identity(h.value,path,true);return h;
    }
    static bool dispose_created(HANDLE handle) noexcept {
        FILE_DISPOSITION_INFO disposition{TRUE};
        return SetFileInformationByHandle(handle,FileDispositionInfo,&disposition,sizeof(disposition))!=FALSE;
    }
    static bool dispose_exact(fs::path const& stage,FILE_ID_INFO const& id) noexcept {
        try{
            Handle h(CreateFileW(stage.c_str(),DELETE|FILE_READ_ATTRIBUTES,0,nullptr,OPEN_EXISTING,
                                 FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
            return h&&same_id(id,identity(h.value,stage,false))&&dispose_created(h.value);
        }catch(...){return false;}
    }
public:
    explicit StateLease(fs::path const& path):state_(ordinary_path(path)),
        directory_(dir_handle(state_)),id_(identity(directory_.value,state_,true)){}
    StateLease(StateLease const&)=delete;StateLease& operator=(StateLease const&)=delete;
    StateLease(StateLease&&)=default;StateLease& operator=(StateLease&&)=default;
    fs::path const& state()const noexcept{return state_;}
    bool unchanged()const noexcept{
        try{
            if(!directory_||!same_id(id_,identity(directory_.value,state_,true)))return false;
            auto current=dir_handle(state_);
            return current&&same_id(id_,identity(current.value,state_,true));
        }catch(...){return false;}
    }
    bool marker_absent()const noexcept{
        if(!unchanged())return false;
        try{return manual_exclusions_ui::missing(state_/L"cloud-media.stop.request");}
        catch(...){return false;}
    }
    Publication publish()const noexcept{
        try{
            if(!unchanged())return Publication::Hold;
            auto target=state_/L"cloud-media.stop.request";
            auto attributes=GetFileAttributesW(target.c_str());
            if(attributes!=INVALID_FILE_ATTRIBUTES)return Publication::Existing;
            if(GetLastError()!=ERROR_FILE_NOT_FOUND)return Publication::Hold;
            GUID guid{};wchar_t unique[40]{};
            if(FAILED(CoCreateGuid(&guid))||!StringFromGUID2(guid,unique,40))return Publication::Hold;
            auto stage=state_/(std::wstring(L"cloud-media.stop.stage-")+unique+L".tmp");
            Handle file(CreateFileW(stage.c_str(),GENERIC_WRITE|GENERIC_READ|DELETE,0,nullptr,CREATE_NEW,
                                    FILE_ATTRIBUTE_NORMAL|FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
            if(!file)return Publication::Hold;
            FILE_ID_INFO created{};
            try{
                created=identity(file.value,stage,false);
                constexpr char content[]="stop\n";DWORD wrote=0;
                if(!WriteFile(file.value,content,sizeof(content)-1,&wrote,nullptr)||wrote!=sizeof(content)-1||
                   !FlushFileBuffers(file.value)||!same_id(created,identity(file.value,stage,false))||!unchanged()){
                    dispose_created(file.value);return Publication::Hold;
                }
            }catch(...){dispose_created(file.value);return Publication::Hold;}
            file.close(); // No open writer is ever observable through the final marker name.
            if(!unchanged()){dispose_exact(stage,created);return Publication::Hold;}
            // Reopen just the closed unique stage to verify physical identity. Close
            // that metadata handle too before the consumer can see the final name.
            try{
                Handle verify(CreateFileW(stage.c_str(),FILE_READ_ATTRIBUTES,0,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
                if(!verify||!same_id(created,identity(verify.value,stage,false)))return Publication::Hold;
            }catch(...){return Publication::Hold;}
            if(!MoveFileExW(stage.c_str(),target.c_str(),MOVEFILE_WRITE_THROUGH)){
                auto error=GetLastError();const bool stagedStillOwned=dispose_exact(stage,created);
                if(error==ERROR_ALREADY_EXISTS||error==ERROR_FILE_EXISTS)return Publication::Existing;
                return stagedStillOwned?Publication::Hold:Publication::Uncertain;
            }
            return unchanged()?Publication::Published:Publication::Uncertain;
        }catch(...){return Publication::Hold;}
    }
};
}