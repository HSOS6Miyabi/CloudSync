#pragma once
#include <string>
#include <string_view>
#include <utility>
#include <algorithm>
#include <array>

// Only fixed protocol names map to UI messages. No provider message, ID,
// path, HTTP response or arbitrary JSON field is displayed or logged here.
namespace wps_startup_ui {
enum class Kind{Stage,Error,Retry,Warning};
// Generic scope failure can include an ambiguous root mapping; it is not a confirmed cause.
inline constexpr wchar_t scope_unverified_text_en[]=L"CloudSync could not verify the selected WPS folder scope. Check the selected folders; if multiple selections refer to the same folder or map to ambiguous local names, choose distinct roots.";
inline constexpr wchar_t scope_unverified_text_zh[]=L"CloudSync 无法验证选定的 WPS 文件夹范围。请检查所选文件夹；如果重复选择了同一文件夹，或不同选择映射到有歧义的本地名称，请改选明确不同的根目录。";
inline wchar_t const* stage_text(std::wstring_view key){
    static constexpr std::pair<std::wstring_view,wchar_t const*> stages[]={
        {L"environment",L"Preparing the local environment"},
        {L"configuration",L"Reading the WPS storage configuration"},
        {L"options",L"Validating WPS synchronization options"},
        {L"registration",L"Registering the synchronization workspace"},
        {L"workspace",L"Opening the local workspace"},
        {L"session-configuration",L"Preparing the WPS sign-in configuration"},
        {L"sign-in",L"Signing in to WPS 365"},
        {L"spaces",L"Listing authorized WPS spaces"},
        {L"scope",L"Verifying the selected WPS folders"},
        {L"binding",L"Checking the selected scope and account identity"},
        {L"index",L"Opening the WPS synchronization index"},
        {L"transforms",L"Checking workspace preprocessing settings"},
        {L"cloud-provider",L"Preparing Files On-Demand"},
        {L"synchronization",L"Starting synchronization"}
    };
    for(auto const& item:stages)if(key==item.first)return item.second;
    return nullptr;
}
inline wchar_t const* code_text(std::wstring_view key){
    static constexpr std::pair<std::wstring_view,wchar_t const*> codes[]={
        {L"environment-unavailable",L"The local environment could not be prepared."},
        {L"configuration-invalid",L"The WPS storage configuration is missing or invalid."},
        {L"options-invalid",L"The WPS synchronization options are invalid."},
        {L"registration-failed",L"The workspace could not be registered. Check for an existing workspace registration."},
        {L"workspace-unavailable",L"CloudSync could not open the local workspace or index directory."},
        {L"session-configuration-invalid",L"CloudSync could not prepare the saved WPS sign-in configuration."},
        {L"sign-in-failed",L"CloudSync could not verify the WPS sign-in."},
        {L"list-spaces-failed",L"CloudSync could not list the authorized WPS spaces."},
        {L"scope-unverified",scope_unverified_text_en},
        {L"binding-invalid",L"CloudSync could not verify the workspace identity."},
        {L"index-unavailable",L"CloudSync could not open or read the WPS synchronization index."},
        {L"transform-invalid",L"CloudSync could not verify preprocessing settings for the workspace."},
        {L"cloud-provider-unavailable",L"The Files On-Demand provider could not be prepared."},
        {L"upload-type-denied",L"WPS does not allow this file type."},
        {L"upload-block-failed",L"WPS could not finish the multipart upload. The local file is intact."},
        {L"upload-send-failed",L"WPS did not confirm receipt of the upload data."},
        {L"upload-commit-pending",L"The WPS upload result still needs verification."},
        {L"file-locked",L"Another application is using the file."},
        {L"file-protection",L"Windows blocked access to the file. Check protection history."},
        {L"synchronization-failed",L"The synchronization attempt failed."},
        {L"reconciliation-required",L"An unresolved WPS operation needs reconciliation; automatic replacement or resubmission is blocked."},
        {L"authentication-required",L"WPS sign-in needs to be renewed through the normal sign-in setup."},
        {L"access-denied",L"Access was denied. Check access permissions before retrying."},
        {L"network-unavailable",L"The WPS network request could not connect or timed out."},
        {L"request-failed",L"A WPS service request failed."},
        {L"metadata-invalid",L"WPS returned invalid or inconsistent file information."},
        {L"identity-invalid",L"WPS did not confirm the selected item's identity."},
        {L"selection-group-mismatch",L"The selected WPS folder belongs to a different group."},
        {L"selection-not-folder",L"The selected WPS item is not a folder."},
        {L"selection-type-unconfirmed",L"WPS could not confirm that the selected item is a folder."},
        {L"selection-parent-missing",L"WPS omitted the folder type and parent; the selected folder cannot be safely verified."},
        {L"scope-unavailable",L"The selected WPS scope is not accessible."},
        {L"reserved-root-name",L"A selected folder uses CloudSync's reserved local metadata name."},
        {L"state-binding-mismatch",L"This index belongs to a different account or selection. Use the original selection or a new index directory."},
        {L"transform-mismatch",L"This index uses different preprocessing settings. Restore its original settings or use a new index directory."}
    };
    for(auto const& item:codes)if(key==item.first)return item.second;
    return nullptr;
}
enum class MetadataType{None,File,Shortcut,OtherNonempty,Missing,AliasConflict};
// Only an exact, coherent terminal scope diagnostic may explain the type.
constexpr MetadataType metadata_category(Kind kind,std::wstring_view stage,std::wstring_view reason,std::wstring_view value){
    if(kind!=Kind::Error||stage!=L"scope")return MetadataType::None;
    if(reason==L"selection-not-folder"){
        if(value==L"file")return MetadataType::File;
        if(value==L"shortcut")return MetadataType::Shortcut;
        if(value==L"other-nonempty")return MetadataType::OtherNonempty;
    }
    if((reason==L"selection-type-unconfirmed"||reason==L"selection-parent-missing")&&value==L"missing")return MetadataType::Missing;
    if(reason==L"metadata-invalid"&&value==L"alias-conflict")return MetadataType::AliasConflict;
    return MetadataType::None;
}
inline wchar_t const* metadata_message(MetadataType value,bool chinese){
    switch(value){
    case MetadataType::File:return chinese?L"WPS 将该项目报告为文件。请重新选择专用文件夹。":L"WPS reported this item as a file. Select the dedicated folder again.";
    case MetadataType::Shortcut:return chinese?L"WPS 将该项目报告为快捷方式。请重新选择专用文件夹。":L"WPS reported this item as a shortcut. Select the dedicated folder again.";
    case MetadataType::OtherNonempty:return chinese?L"WPS 返回了无法识别为文件夹的项目类型。为保护同步范围，连接已拒绝。":L"WPS returned a type not recognized as a folder. The connection was refused to protect the selected scope.";
    case MetadataType::Missing:return chinese?L"WPS 缺少可确认的文件夹类型信息。请重新选择并验证专用文件夹。":L"WPS did not provide enough folder-type evidence. Select and verify the dedicated folder again.";
    case MetadataType::AliasConflict:return chinese?L"WPS 返回的项目类型信息相互矛盾。为保护同步范围，连接已拒绝。":L"WPS returned conflicting item-type information. The connection was refused to protect the selected scope.";
    default:return nullptr;
    }
}
static_assert(metadata_category(Kind::Error,L"scope",L"selection-not-folder",L"file")==MetadataType::File);
static_assert(metadata_category(Kind::Error,L"scope",L"selection-not-folder",L"shortcut")==MetadataType::Shortcut);
static_assert(metadata_category(Kind::Error,L"scope",L"selection-not-folder",L"other-nonempty")==MetadataType::OtherNonempty);
static_assert(metadata_category(Kind::Error,L"scope",L"selection-type-unconfirmed",L"missing")==MetadataType::Missing);
static_assert(metadata_category(Kind::Error,L"scope",L"selection-parent-missing",L"missing")==MetadataType::Missing);
static_assert(metadata_category(Kind::Error,L"scope",L"metadata-invalid",L"alias-conflict")==MetadataType::AliasConflict);
static_assert(metadata_category(Kind::Error,L"scope",L"selection-not-folder",L"arbitrary-value")==MetadataType::None);
static_assert(metadata_category(Kind::Retry,L"scope",L"selection-not-folder",L"file")==MetadataType::None);
static_assert(metadata_category(Kind::Error,L"sign-in",L"selection-not-folder",L"file")==MetadataType::None);
static_assert(metadata_category(Kind::Error,L"scope",L"selection-not-folder",L"missing")==MetadataType::None);
struct State {
    std::wstring stage,code,detail;
    MetadataType metadata=MetadataType::None;
    bool terminal=false,retrying=false,cloudFallback=false;
    static std::wstring sanitize_detail(std::wstring_view raw){
        std::wstring out;
        out.reserve(std::min<size_t>(raw.size(),320));
        for(wchar_t c:raw){
            if(c==L'\r'||c==L'\n'||c==L'\t')c=L' ';
            else if(c<0x20||c==0x7f)continue;
            if(out.size()>=320)break;
            out.push_back(c);
        }
        while(!out.empty()&&out.back()==L' ')out.pop_back();
        size_t first=0;while(first<out.size()&&out[first]==L' ')++first;
        return first?out.substr(first):out;
    }
    void reset(){stage.clear();code.clear();detail.clear();metadata=MetadataType::None;terminal=retrying=cloudFallback=false;}
    bool accept(Kind kind,std::wstring_view backend,std::wstring_view next,std::wstring_view reason={},std::wstring_view metadataType={},std::wstring_view detailText={}){
        if(backend!=L"wps"||!stage_text(next))return false;
        if(kind!=Kind::Stage&&!code_text(reason))return false;
        if(reason==L"reconciliation-required"&&(next!=L"synchronization"||kind==Kind::Stage||kind==Kind::Warning))return false;
        if(kind==Kind::Warning){
            if(next!=L"cloud-provider"||reason!=L"cloud-provider-unavailable")return false;
            cloudFallback=true;return true;
        }
        if(terminal)return false;
        stage=next;
        metadata=metadata_category(kind,next,reason,metadataType);
        if(kind==Kind::Stage){code.clear();detail.clear();retrying=false;return true;}
        code=reason;
        detail=sanitize_detail(detailText);
        terminal=kind==Kind::Error;retrying=kind==Kind::Retry;return true;
    }
    // A following retry attempt must never display the previous attempt's
    // error as if it were newly received.
    void next_attempt(){if(retrying&&!terminal){code.clear();detail.clear();metadata=MetadataType::None;retrying=false;}}
    void success(){stage.clear();code.clear();detail.clear();metadata=MetadataType::None;terminal=retrying=false;}
    wchar_t const* phase()const{return stage_text(stage);}
    wchar_t const* reason()const{return code_text(code);}
};
}
