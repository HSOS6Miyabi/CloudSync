// WPS 365 onboarding support: cookie hygiene, bounded inspection parsing,
// temporary candidate configurations and the wizard state container.
//
// Cookie values are never written to logs or status text. Temporary candidate
// files exist only for the duration of one wps-inspect / storage-test call and
// are removed even when the command fails.
#pragma once
#include <climits>
#include <map>
#include <memory>
#include "connection_security_ui.h"
#include <optional>
#include <string_view>
#include <set>
#include "wps_deletion_intent.h"
#include "wps_existing_edit_contract.h"
#include "wps_deletion_display.h"
#include "transparent_name_crypt.h"

namespace wps_ui {
constexpr wchar_t sign_in_url[]=L"https://www.kdocs.cn/latest";
constexpr wchar_t login_url[]=L"https://account.wps.cn/v1/accountlogin?keeponline=true&loginpageiframe=true";
constexpr size_t max_cookie_chars=64*1024;
constexpr size_t max_inspect_depth=8;
constexpr size_t max_inspect_nodes=2000;

inline void zero_string(std::wstring& value){
    if(!value.empty()){SecureZeroMemory(value.data(),value.size()*sizeof(wchar_t));value.clear();}
}
inline std::wstring trim_copy(std::wstring value){
    size_t first=0,last=value.size();
    while(first<last&&iswspace(value[first]))++first;
    while(last>first&&iswspace(value[last-1]))--last;
    return value.substr(first,last-first);
}
// Accept the raw Cookie request header value, including a copied "Cookie:"
// prefix and wrapped newlines. Other control characters are rejected rather
// than silently corrupting the header.
inline std::wstring normalize_cookie(std::wstring const& input){
    auto value=trim_copy(input);
    if(value.size()>=7&&_wcsnicmp(value.c_str(),L"Cookie:",7)==0)value=trim_copy(value.substr(7));
    std::wstring cleaned;
    cleaned.reserve(value.size());
    for(wchar_t ch:value){
        if(ch==L'\r'||ch==L'\n')continue;
        if(ch==L'\t'){cleaned.push_back(L' ');continue;}
        cleaned.push_back(ch);
    }
    value=trim_copy(std::move(cleaned));
    if(value.empty())throw std::runtime_error("Paste your WPS cookie request header first.");
    if(value.size()>max_cookie_chars)throw std::runtime_error("The WPS cookie is too large (maximum 64 KiB).");
    for(wchar_t ch:value){
        if(ch<0x20||ch==0x7f)throw std::runtime_error("The WPS cookie contains control characters. Copy the Cookie request header value again.");
    }
    const auto utf8=to_string(hstring(value));
    if(utf8.size()>max_cookie_chars)throw std::runtime_error("The WPS cookie is too large (maximum 64 KiB).");
    return value;
}

struct InspectSpace{
    std::wstring kind,name;
    long long group_id=0,company_id=0;
};
struct InspectFolder{
    std::wstring kind,root_kind,name,path;
    long long group_id=0,file_id=0,parent_id=0;
    int depth=0;
    bool is_space()const{return kind==L"space";}
};
struct InspectAccount{
    long long userid=0,companyid=0;
    bool is_company_account=false,is_plus=false;
    std::wstring loginmode;
};
struct InspectResult{
    int version=0;
    InspectAccount account;
    std::vector<InspectSpace> spaces;
    std::vector<InspectFolder> folders;
    bool truncated=false;
};
inline std::wstring folder_key(long long group_id,long long file_id){
    return std::to_wstring(group_id)+L":"+std::to_wstring(file_id);
}
inline std::wstring folder_key(InspectFolder const& folder){return folder_key(folder.group_id,folder.file_id);}
inline std::vector<std::wstring> split_folders(std::wstring const& value){
    std::vector<std::wstring> result;
    size_t start=0;
    while(start<=value.size()){
        auto end=value.find(L',',start);
        if(end==std::wstring::npos)end=value.size();
        auto part=trim_copy(value.substr(start,end-start));
        if(!part.empty()&&std::find(result.begin(),result.end(),part)==result.end())result.push_back(std::move(part));
        if(end==value.size())break;
        start=end+1;
    }
    return result;
}
inline std::wstring join_folders(std::vector<std::wstring> const& values){
    std::wstring result;
    for(auto const& value:values){if(value.empty())continue;if(!result.empty())result.push_back(L',');result+=value;}
    return result;
}
inline long long parse_exact_decimal_identifier(std::wstring const& value){
    auto invalid=[](){return std::runtime_error("The WPS folder listing contains an out-of-range identifier.");};
    if(value.empty()||value.size()>20)throw invalid();
    const bool negative=value[0]==L'-';
    const size_t first=negative?1:0;
    if(first==value.size()||(value[first]==L'0'&&(negative||value.size()>1)))throw invalid();
    const unsigned long long positiveLimit=static_cast<unsigned long long>(LLONG_MAX);
    const unsigned long long limit=negative?positiveLimit+1ull:positiveLimit;
    unsigned long long magnitude=0;
    for(size_t i=first;i<value.size();++i){
        if(value[i]<L'0'||value[i]>L'9')throw invalid();
        const unsigned long long digit=static_cast<unsigned long long>(value[i]-L'0');
        if(magnitude>(limit-digit)/10ull)throw invalid();
        magnitude=magnitude*10ull+digit;
    }
    if(negative&&magnitude==positiveLimit+1ull)return LLONG_MIN;
    return negative?-static_cast<long long>(magnitude):static_cast<long long>(magnitude);
}
inline long long json_integer(StorageJson const& object,wchar_t const* key){
    const std::wstring field(key);
    const auto exactKey=hstring(field+L"_decimal");
    const bool identity=field==L"group_id"||field==L"file_id"||field==L"parent_id"||
                        field==L"userid"||field==L"companyid"||field==L"company_id";
    if(identity&&object.HasKey(exactKey)){
        const auto result=parse_exact_decimal_identifier(std::wstring(object.GetNamedString(exactKey)));
        if(object.HasKey(key)){
            const auto number=object.GetNamedNumber(key);
            if(!std::isfinite(number)||number!=static_cast<double>(result))
                throw std::runtime_error("The WPS folder listing contains an out-of-range identifier.");
        }
        return result;
    }
    if(!object.HasKey(key))return 0;
    const auto number=object.GetNamedNumber(key);
    constexpr double maxSafeInteger=9007199254740991.0;
    if(!std::isfinite(number)||number< -maxSafeInteger||number>maxSafeInteger)
        throw std::runtime_error("The WPS folder listing contains an out-of-range identifier.");
    const auto converted=static_cast<long long>(number);
    if(static_cast<double>(converted)!=number)
        throw std::runtime_error("The WPS folder listing contains an out-of-range identifier.");
    return converted;
}
inline long long json_required_identifier(StorageJson const& object,wchar_t const* key,bool positive=false){
    const auto exactKey=hstring(std::wstring(key)+L"_decimal");
    if(!object.HasKey(key)&&!object.HasKey(exactKey))
        throw std::runtime_error("The WPS folder listing contains an out-of-range identifier.");
    const auto value=json_integer(object,key);
    if(value<0||(positive&&value==0))
        throw std::runtime_error("The WPS folder listing contains an out-of-range identifier.");
    return value;
}
inline std::wstring json_text(StorageJson const& object,wchar_t const* key){
    return object.HasKey(key)?std::wstring(object.GetNamedString(key)):std::wstring{};
}
inline InspectResult parse_inspect(std::wstring const& payload){
    auto json=StorageJson::Parse(hstring(payload));
    InspectResult result;
    if(json_integer(json,L"version")!=1)throw std::runtime_error("Unsupported WPS folder listing version. Update CloudSync and try again.");
    result.version=1;
    if(json.HasKey(L"account")){
        auto account=json.GetNamedObject(L"account");
        result.account.userid=json_integer(account,L"userid");
        result.account.companyid=json_integer(account,L"companyid");
        if(account.HasKey(L"is_company_account"))result.account.is_company_account=account.GetNamedBoolean(L"is_company_account");
        if(account.HasKey(L"is_plus"))result.account.is_plus=account.GetNamedBoolean(L"is_plus");
        result.account.loginmode=json_text(account,L"loginmode");
    }
    if(json.HasKey(L"truncated"))result.truncated=json.GetNamedBoolean(L"truncated");
    if(json.HasKey(L"spaces"))for(auto const& item:json.GetNamedArray(L"spaces")){
        auto space=item.GetObject();InspectSpace row;row.kind=json_text(space,L"kind");row.name=json_text(space,L"name");
        row.group_id=json_required_identifier(space,L"group_id",true);row.company_id=json_integer(space,L"company_id");result.spaces.push_back(std::move(row));
    }
    if(json.HasKey(L"folders"))for(auto const& item:json.GetNamedArray(L"folders")){
        auto object=item.GetObject();InspectFolder folder;folder.kind=json_text(object,L"kind");folder.root_kind=json_text(object,L"root_kind");
        folder.group_id=json_required_identifier(object,L"group_id",true);folder.file_id=json_required_identifier(object,L"file_id");folder.parent_id=json_required_identifier(object,L"parent_id");
        if((folder.is_space()&&(folder.file_id!=0||folder.parent_id!=0))||(!folder.is_space()&&(folder.kind!=L"folder"||folder.file_id==0)))
            throw std::runtime_error("The WPS folder listing contains an out-of-range identifier.");
        const auto depth=json_integer(object,L"depth");
        folder.depth=depth>=0&&depth<=64?static_cast<int>(depth):0;
        folder.name=json_text(object,L"name");folder.path=json_text(object,L"path");
        result.folders.push_back(std::move(folder));
    }
    return result;
}
inline std::wstring account_summary(InspectResult const& inspect){
    std::wstring text=ui::tr(L"WPS 365 sign-in verified");
    text+=ui::tr(inspect.account.is_company_account?L" · Company account":L" · Personal account");
    if(inspect.account.is_plus)text+=ui::tr(L" · WPS Plus");
    size_t folders=0;for(auto const& folder:inspect.folders)if(folder.kind==L"folder")++folders;
    text+=L" · "+std::to_wstring(inspect.spaces.size())+ui::tr(L" spaces · ")+std::to_wstring(folders)+ui::tr(L" folders");
    if(inspect.truncated)text+=ui::tr(L" · folder list truncated");
    return text;
}
inline std::wstring space_label(InspectFolder const& folder){
    if(folder.is_space()){
        if(folder.root_kind==L"team")return ui::tr(L"Team space: ")+folder.name;
        if(folder.root_kind==L"private")return ui::tr(L"Private space: ")+folder.name;
        return ui::tr(L"Space: ")+folder.name;
    }
    return folder.name;
}
inline std::wstring display_space_label(
    InspectFolder const& folder,
    std::optional<transparent_name_crypt::NameCipher> const& cipher)
{
    if(folder.is_space()||!cipher)return space_label(folder);
    return cipher->decrypt_segment_lossy(folder.name);
}
inline std::wstring display_folder_path(
    InspectFolder const& folder,
    std::optional<transparent_name_crypt::NameCipher> const& cipher)
{
    if(folder.is_space()||!cipher||folder.path.empty())return folder.path;
    auto slash=folder.path.find(L'/');
    if(slash==std::wstring::npos)return cipher->decrypt_segment_lossy(folder.path);
    // Preserve leading WPS space prefix segment verbatim; decrypt nested folder segments lossily.
    return folder.path.substr(0,slash+1)+cipher->decrypt_path_lossy(std::wstring_view(folder.path).substr(slash+1));
}

// Preserve raw policy keys. Only exact off is supported as a versioned mode.
struct LegacyDeletion {
    std::optional<std::wstring> remote,local,remoteMode,localMode;
    bool unsupported=false;
    // Match the engine's trim and ASCII case folding, but preserve raw text.
    static std::optional<bool> parse(std::optional<std::wstring> const& value){
        if(!value)return true; // existing engine default
        auto space=[](wchar_t c){
            return (c>=0x0009&&c<=0x000D)||c==0x20||c==0x85||c==0xA0||c==0x1680||
                   (c>=0x2000&&c<=0x200A)||c==0x2028||c==0x2029||c==0x202F||c==0x205F||c==0x3000;
        };
        std::wstring_view word=*value;
        while(!word.empty()&&space(word.front()))word.remove_prefix(1);
        while(!word.empty()&&space(word.back()))word.remove_suffix(1);
        auto is=[word](std::wstring_view expected){
            if(word.size()!=expected.size())return false;
            for(size_t i=0;i<word.size();++i){
                auto c=word[i];if(c>=L'A'&&c<=L'Z')c=wchar_t(c+L'a'-L'A');
                if(c!=expected[i])return false;
            }
            return true;
        };
        if(is(L"true")||is(L"1")||is(L"yes")||is(L"on"))return true;
        if(is(L"false")||is(L"0")||is(L"no")||is(L"off"))return false;
        return std::nullopt;
    }
    static LegacyDeletion read(StorageMap const& o){
        LegacyDeletion d;
        if(auto i=o.find(L"delete_remote");i!=o.end())d.remote=i->second;
        if(auto i=o.find(L"delete_local");i!=o.end())d.local=i->second;
        if(auto i=o.find(L"delete_remote_mode");i!=o.end())d.remoteMode=i->second;
        if(auto i=o.find(L"delete_local_mode");i!=o.end())d.localMode=i->second;
        const bool missingDirection=(d.remoteMode||d.localMode)&&
            ((!d.remoteMode&&!d.remote)||(!d.localMode&&!d.local));
        d.unsupported=missingDirection||!d.remote_enabled().has_value()||!d.local_enabled().has_value();
        return d;
    }
    bool operator==(LegacyDeletion const&) const=default;
    static std::optional<bool> effective(std::optional<std::wstring> const& legacy,std::optional<std::wstring> const& mode){
        if(!mode)return parse(legacy);
        if(legacy||*mode!=L"off")return std::nullopt;
        return false;
    }
    std::optional<bool> remote_enabled() const{return effective(remote,remoteMode);}
    std::optional<bool> local_enabled() const{return effective(local,localMode);}
    bool both() const{return !unsupported&&remote_enabled().value_or(false)&&local_enabled().value_or(false);}
    bool asymmetrical() const{return !unsupported&&remote_enabled()!=local_enabled();}
    bool edited_after_toggle(bool now) const noexcept {
        return cloudsync::wps_deletion_intent::edited_after_toggle(!unsupported,asymmetrical(),both(),now);
    }
    bool explicit_off_available(bool edited,bool on) const noexcept {
        return cloudsync::wps_deletion_intent::explicit_off_available(!unsupported,asymmetrical(),edited,on);
    }
    static void replace_both(StorageMap& options,bool enabled){
        // Never write a legacy flag alongside the versioned mode for that direction.
        options.erase(L"delete_remote_mode");
        options.erase(L"delete_local_mode");
        options[L"delete_remote"]=enabled?L"true":L"false";
        options[L"delete_local"]=enabled?L"true":L"false";
    }
    void copy_to(StorageJson& options) const{
        if(unsupported)throw std::runtime_error("Unsupported WPS deletion policy");
        if(remoteMode)options.Insert(L"delete_remote_mode",StorageValue::CreateStringValue(hstring(*remoteMode)));
        if(localMode)options.Insert(L"delete_local_mode",StorageValue::CreateStringValue(hstring(*localMode)));
        if(remote)options.Insert(L"delete_remote",StorageValue::CreateStringValue(hstring(*remote)));
        if(local)options.Insert(L"delete_local",StorageValue::CreateStringValue(hstring(*local)));
    }
};
inline constexpr wchar_t legacy_deletion_hold[]=L"WPS deletion settings are not supported by this version. The saved settings have not been changed.";
inline constexpr wchar_t legacy_deletion_changed[]=L"WPS deletion settings changed since they were opened. Reopen the configuration and review it before continuing.";
inline constexpr wchar_t legacy_deletion_preserved[]=L"The saved deletion directions are different and will be kept unchanged unless you change the deletion setting.";
inline std::wstring legacy_deletion_preserved_detail(LegacyDeletion const& d){
    const auto remote=d.remote_enabled(),local=d.local_enabled();
    if(d.unsupported||!remote||!local)return ui::tr(legacy_deletion_hold);
    auto note=ui::tr(legacy_deletion_preserved);
    if(*remote&&!*local)note+=ui::chinese()?L" 本地删除→WPS 删除：开启；WPS 删除→本地删除：关闭。":L" Local deletion → WPS deletion: On; WPS deletion → local deletion: Off.";
    else if(!*remote&&*local)note+=ui::chinese()?L" 本地删除→WPS 删除：关闭；WPS 删除→本地删除：开启（未修改的本地副本可能永久删除）。":L" Local deletion → WPS deletion: Off; WPS deletion → local deletion: On (unchanged local copies may be permanently removed).";
    return note;
}

inline cloudsync::wps_deletion_display::Summary saved_deletion_summary(LegacyDeletion const& deletion){
    const auto remote=deletion.remote_enabled(),local=deletion.local_enabled();
    return cloudsync::wps_deletion_display::describe(!deletion.unsupported&&remote.has_value()&&local.has_value(),
        remote.value_or(false),local.value_or(false),ui::chinese());
}
// Build the WPS storage configuration. Saved configurations carry only the
// managed DPAPI variable name in credentials.cookie; disposable candidate
// files use a random child-only environment reference, never plaintext.
inline std::optional<std::wstring> rapid_upload_value(StorageMap const& options){
    auto it=options.find(L"enable_rapid_upload");if(it==options.end())return std::nullopt;return it->second;
}
inline std::optional<bool> rapid_upload_enabled(StorageMap const& options){
    auto value=rapid_upload_value(options);if(!value||*value==L"true")return true;if(*value==L"false")return false;return std::nullopt;
}
inline StorageJson make_config(std::wstring const& cookie,bool folders_scope,std::wstring const& folders,
                               bool delete_both,bool plaintext_cookie,std::wstring const& managed_name={},bool cloud_files=false,
                               std::wstring const& conflict_policy=L"copy",LegacyDeletion const* unchanged=nullptr,bool enable_rapid_upload=true,connection_security_ui::Settings const& security={}){
    StorageJson options;
    options.Insert(L"scope",StorageValue::CreateStringValue(folders_scope?L"folders":L"drive"));
    if(folders_scope)options.Insert(L"folders",StorageValue::CreateStringValue(hstring(folders)));
    if(unchanged)unchanged->copy_to(options);
    else{
        options.Insert(L"delete_remote",StorageValue::CreateStringValue(delete_both?L"true":L"false"));
        options.Insert(L"delete_local",StorageValue::CreateStringValue(delete_both?L"true":L"false"));
    }
    options.Insert(L"cloud_files",StorageValue::CreateStringValue(cloud_files?L"true":L"false"));
    options.Insert(L"conflict_policy",StorageValue::CreateStringValue(conflict_policy==L"latest"?L"latest":L"copy")); options.Insert(L"enable_rapid_upload",StorageValue::CreateStringValue(enable_rapid_upload?L"true":L"false"));
    connection_security_card_ui::write_json_options(options,security,connection_security_ui::Transport::Http);
    if(plaintext_cookie)options.Insert(L"cookie",StorageValue::CreateStringValue(hstring(cookie)));
    StorageJson result;
    result.Insert(L"processor_family",StorageValue::CreateStringValue(L"cloudsync"));
    result.Insert(L"backend",StorageValue::CreateStringValue(L"wps"));
    result.Insert(L"options",options);
    if(!plaintext_cookie){
        StorageJson credentials;
        credentials.Insert(L"cookie",StorageValue::CreateStringValue(hstring(managed_name)));
        result.Insert(L"credentials",credentials);
    }
    return result;
}

struct TemporaryFile{
    fs::path path;
    bool active=false;
    TemporaryFile()=default;
    TemporaryFile(TemporaryFile const&)=delete;
    TemporaryFile& operator=(TemporaryFile const&)=delete;
    ~TemporaryFile(){if(active){std::error_code ec;fs::remove(path,ec);}}
};
inline fs::path temporary_candidate_path(){
    wchar_t buffer[32768]{};auto n=GetTempPathW(32768,buffer);
    if(!n||n>=32768)throw std::runtime_error("Cannot locate the temporary folder for the WPS candidate configuration.");
    return fs::path(std::wstring(buffer,n))/(L"cloudsync-wps-"+storage_id()+L".json");
}
inline void write_candidate(StorageJson const& json,TemporaryFile& target){
    auto options=json.GetNamedObject(L"options");
    auto credentials=json.GetNamedObject(L"credentials");
    const std::wstring prefix=L"CLOUDSYNC_WPS_CANDIDATE_";
    auto name=std::wstring(credentials.GetNamedString(L"cookie"));
    if(options.HasKey(L"cookie")||name.find(prefix)!=0||name.size()!=prefix.size()+32||
       name.substr(prefix.size()).find_first_not_of(L"0123456789abcdefABCDEF")!=std::wstring::npos)
        throw std::runtime_error("WPS candidate requires a child-only credential reference");
    auto path=temporary_candidate_path();
    auto data=to_string(json.Stringify());
    try{
        std::ofstream output(path,std::ios::binary|std::ios::trunc);
        output.write(data.data(),static_cast<std::streamsize>(data.size()));output.close();
        if(!output)throw std::runtime_error("Cannot write the temporary WPS configuration file.");
        target.path=path;target.active=true;
    }catch(...){
        std::error_code ec;fs::remove(path,ec);throw;
    }
    if(!data.empty())SecureZeroMemory(data.data(),data.size());
}
inline void remove_candidate(TemporaryFile& target){
    if(target.active){std::error_code ec;fs::remove(target.path,ec);target.active=false;target.path.clear();}
}

// State for the WPS 365 onboarding dialog. The dialog is rebuilt for every
// open; cookie copies are zeroed when the state is released.
struct WpsSetup;
struct WpsFolderRow{
    CheckBox check{nullptr};
    Button expand{nullptr};
    InspectFolder folder;
    int parent=-1;
    int depth=0;
    bool expanded=false,loaded=false,loading=false;
};
struct WpsSetup{
    ContentDialog dialog{nullptr};
    ScrollViewer scroll{nullptr};
    ScrollViewer folderScroll{nullptr};
    StackPanel form{nullptr},folderPanel{nullptr},reviewPanel{nullptr};
    TextBlock accountStatus{nullptr},folderHint{nullptr},status{nullptr},reviewHint{nullptr};
    ProgressRing progress{nullptr};
    PasswordBox cookie{nullptr};
    Button openSignIn{nullptr},paste{nullptr},verify{nullptr},test{nullptr},defaultIndex{nullptr};
    Button webSignIn{nullptr},deleteBothOff{nullptr};
    RadioButton scopeDrive{nullptr},scopeFolders{nullptr};
    Expander decryptExpander{nullptr};
    PasswordBox decryptPassword{nullptr},decryptSalt{nullptr};
    ComboBox decryptMode{nullptr};
    Button decryptApply{nullptr},decryptClear{nullptr};
    TextBlock decryptStatus{nullptr};
    std::optional<transparent_name_crypt::NameCipher> nameCipher;
    TextBox root{nullptr},state{nullptr},interval{nullptr};
    ToggleSwitch deleteBoth{nullptr};
    std::optional<LegacyDeletion> savedDeletion;
    bool deleteChanged=false;
    ToggleSwitch cloudFiles{nullptr};
    TextBlock cloudNote{nullptr};
    ToggleSwitch conflictCopies{nullptr};
    ToggleSwitch rapidUpload{nullptr};
    ToggleSwitch trackOriginal{nullptr},restoreOriginal{nullptr};
    TextBlock originalRecoveryNote{nullptr};
    cloudsync::wps_existing_edit::RecoveryOptions openedOriginalRecovery;
    bool originalRecoveryUntransformed=true,originalRecoveryCloudKnown=true,suppressOriginalRecovery=false;
    std::optional<std::wstring> savedRapidUpload;
    std::unique_ptr<connection_security_card_ui::Card> security;
    connection_security_ui::Settings openedSecurity,verifiedSecurity;
    std::optional<cloudsync::wps_existing_edit::Scope> openedEditScope;
    std::optional<std::wstring> openedCookieReference;
    std::optional<std::wstring> openedCloudFiles,openedConflictPolicy;
    bool savedCookieFromReference=false;
    bool rapidUploadUnsupported=false;
    std::vector<WpsFolderRow> rows;
    std::vector<std::wstring> selectedKeys;
    InspectResult inspect;
    // Lazy folder tree: `nodes` holds every loaded folder/space, `childKeys`
    // its loaded direct children in display order and `rootKeys` the spaces.
    // `loadedKeys` records parents whose children were fully listed (a space is
    // loaded once its first-level folders arrived), `expandedKeys` the rows
    // currently showing their subtree and `expandingKey` the single in-flight
    // child fetch. Folders already present in a full inspect response are
    // cached here too, so expanding them never refetches.
    std::map<std::wstring,InspectFolder> nodes;
    std::map<std::wstring,std::vector<std::wstring>> childKeys;
    std::vector<std::wstring> rootKeys;
    std::set<std::wstring> expandedKeys,loadedKeys;
    std::map<std::wstring,std::wstring> loadErrors;
    std::wstring expandingKey;
    int treeGeneration=0;
    std::wstring existingConfigPath,savedCookie,existingManagedCookie,verifiedCookie;
    bool treeLoaded=false,verifying=false,testing=false,saving=false,closed=false,saved=false,savedFresh=false,autoVerified=false;
    int missingSaved=0,statusKind=0;
    bool cloudPreferred=false,cloudAvailable=false,suppressCloud=false,cloudChangedByUser=false;
    winrt::event_token themeToken{};
    bool themeHooked=false;
    void clear_sensitive_ui_controls(){
        if(nameCipher){nameCipher->clear();nameCipher.reset();}
        try{
            if(cookie)cookie.Password(L"");
            if(decryptPassword)decryptPassword.Password(L"");
            if(decryptSalt)decryptSalt.Password(L"");
        }catch(...){}
    }
    ~WpsSetup(){
        if(nameCipher){nameCipher->clear();nameCipher.reset();}
        zero_string(savedCookie);zero_string(verifiedCookie);
        zero_string(existingManagedCookie);
    }
};
} // namespace wps_ui
