#include "search_scope_readiness.h"
// Search scope is advisory to Explorer hydration display, never a sync prerequisite.
// Included after the shell lifecycle qualification helpers.
namespace {
// Persisted states are an ownership journal, not a request queue.
// pending is created durably before AddDefaultScopeRule/SaveAll;
// only exact readback promotes it to owned. Ambiguous pending is never
// replayed. detach_pending arms cleanup; removal requires verified unregister,
// and suppressed remembers a user/policy change rather than recreating it.
enum class SearchReceiptState : uint32_t { pending=1, owned=2, detach_pending=3, suppressed=4 };
struct SearchReceiptHeader {
    uint32_t magic=0x43534931u, state=0, url_chars=0, context_bytes=0;
    int32_t parent_version=0;
    uint32_t has_parent_version=0;
};
struct SearchReceipt {
    SearchReceiptState state=SearchReceiptState::pending;
    std::wstring url;
    std::vector<uint8_t> context;
    LONG version=0;
    bool has_version=false;
};
constexpr wchar_t search_receipt_base[]=L"Software\\CloudSync\\HydrationIndexV1\\";
constexpr wchar_t search_receipt_value[]=L"Receipt";
std::mutex search_scope_mutex;
struct SearchRegKey {
    HKEY key=nullptr;
    ~SearchRegKey(){if(key)RegCloseKey(key);}
};
bool search_equal(std::wstring_view a,std::wstring_view b) noexcept {
    return a.size()==b.size()&&a.size()<=32768&&
        CompareStringOrdinal(a.data(),static_cast<int>(a.size()),b.data(),static_cast<int>(b.size()),TRUE)==CSTR_EQUAL;
}
bool search_prefix(std::wstring_view a,std::wstring_view b) noexcept {
    return a.size()>=b.size()&&search_equal(a.substr(0,b.size()),b);
}
bool search_component_prefix(std::wstring_view a,std::wstring_view b) noexcept {
    return search_prefix(a,b)&&(a.size()==b.size()||b.back()==L'/'||a[b.size()]==L'/');
}
bool search_service_running() noexcept {
    // Avoid triggering COM/service activation when Windows Search is stopped,
    // disabled, absent or its current state is unavailable.
    return std::string_view(read_search_prerequisite().state)=="running";
}
struct SearchRootPath {
    Handle held;
    std::wstring id,url;
    bool no_content_index=false;
    SearchRootPath()=default;
};
bool search_root_path(const wchar_t* root,SearchRootPath& out){
    if(!root||!*root)return false;
    // Hold the physical root against rename until the action has been decided.
    out.held=Handle{CreateFileW(root,FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,
        nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr)};
    if(out.held.h==INVALID_HANDLE_VALUE)return false;
    BY_HANDLE_FILE_INFORMATION f{};
    if(!GetFileInformationByHandle(out.held.h,&f)||!(f.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY))return false;
    if(f.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT){
        FILE_ATTRIBUTE_TAG_INFO tag{};
        if(!GetFileInformationByHandleEx(out.held.h,FileAttributeTagInfo,&tag,sizeof(tag))||
            (tag.ReparseTag&0xffff0ffful)!=0x9000001aul)return false;
    }
    out.no_content_index=(f.dwFileAttributes&FILE_ATTRIBUTE_NOT_CONTENT_INDEXED)!=0;
    DWORD n=GetFinalPathNameByHandleW(out.held.h,nullptr,0,FILE_NAME_NORMALIZED|VOLUME_NAME_DOS);
    if(!n||n>32768)return false;
    std::vector<wchar_t> buf(n+1);
    DWORD got=GetFinalPathNameByHandleW(out.held.h,buf.data(),n+1,FILE_NAME_NORMALIZED|VOLUME_NAME_DOS);
    if(!got||got>n)return false;
    auto path=shell_path(buf.data());
    for(auto& ch:path){if(ch==L'\\')ch=L'/';if(ch<32||ch==L'%'||ch==L'#'||ch==L'?'||ch==L'*')return false;}
    while(path.size()>3&&path.back()==L'/')path.pop_back();
    if(path.size()<=3||path[1]!=L':'||path[2]!=L'/'||
        !((path[0]>=L'A'&&path[0]<=L'Z')||(path[0]>=L'a'&&path[0]<=L'z')))return false;
    wchar_t drive[]={path[0],L':',L'\\',0};
    if(GetDriveTypeW(drive)!=DRIVE_FIXED)return false;
    const auto observed=folder_id(root);
    if(observed.dwVolumeSerialNumber!=f.dwVolumeSerialNumber||
       observed.nFileIndexHigh!=f.nFileIndexHigh||observed.nFileIndexLow!=f.nFileIndexLow)return false;
    out.id=root_id(root);
    out.url=L"file:///"+path+L"/";
    return true;
}
// Convert an enumerated *fully decoded* local file rule to one inert comparison
// form. Unknown file URL forms are not treated as evidence of absence.
bool search_rule_url(std::wstring_view raw,std::wstring& canonical,bool& file_rule){
    canonical.clear();
    file_rule=search_prefix(raw,L"file:");
    if(!file_rule)return false;
    if(!search_prefix(raw,L"file://"))return false;
    auto path=std::wstring(raw.substr(7));
    for(auto& ch:path){if(ch==L'\\')ch=L'/';if(ch<32||ch==L'%'||ch==L'#'||ch==L'?')return false;}
    while(!path.empty()&&path.front()==L'/')path.erase(path.begin());
    // Some Search providers prefix per-user local paths with the SID.
    const auto slash=path.find(L'/');
    if(slash!=std::wstring::npos&&(search_prefix(path,L"S-1-")||search_prefix(path,L"{S-1-")))
        path.erase(0,slash+1);
    if(path.size()<3||path[1]!=L':'||path[2]!=L'/')return false;
    if(!((path[0]>=L'A'&&path[0]<=L'Z')||(path[0]>=L'a'&&path[0]<=L'z')))return false;
    while(path.size()>3&&path.back()==L'/')path.pop_back();
    canonical=L"file:///"+path;
    if(canonical.back()!=L'/')canonical.push_back(L'/');
    return true;
}
struct SearchScopeFacts {
    bool included=false, exact_default=false, conflict=false;
    CLUSION_REASON reason=CLUSIONREASON_UNKNOWNSCOPE;
    uint32_t exact=0;
    bool has_version=false;
    LONG version=0;
};
bool search_scope_permitted_reason(SearchScopeFacts const& facts) noexcept {
    return facts.reason==CLUSIONREASON_UNKNOWNSCOPE||facts.reason==CLUSIONREASON_DEFAULT;
}
bool search_scope_can_enroll(SearchScopeFacts const& facts) noexcept {
    return search_scope_allows_enrollment(facts.included,facts.exact!=0,facts.conflict,
                                          search_scope_permitted_reason(facts));
}
winrt::com_ptr<ISearchCrawlScopeManager> search_scope_manager(){
    winrt::com_ptr<ISearchManager> manager;
    check_hresult(CoCreateInstance(__uuidof(CSearchManager),nullptr,CLSCTX_LOCAL_SERVER,
        __uuidof(ISearchManager),manager.put_void()));
    winrt::com_ptr<ISearchCatalogManager> catalog;
    check_hresult(manager->GetCatalog(L"SystemIndex",catalog.put()));
    winrt::com_ptr<ISearchCrawlScopeManager> scope;
    check_hresult(catalog->GetCrawlScopeManager(scope.put()));
    return scope;
}
SearchScopeFacts search_scope_facts(ISearchCrawlScopeManager* scope,const std::wstring& url){
    SearchScopeFacts result;
    BOOL included=FALSE;
    check_hresult(scope->IncludedInCrawlScopeEx(url.c_str(),&included,&result.reason));
    result.included=included!=FALSE;
    BOOL child=FALSE;
    check_hresult(scope->HasChildScopeRule(url.c_str(),&child));
    // Do not change an inclusion which has explicit child rules; ambiguity is
    // less harmful than changing a user's configured indexing boundary.
    result.conflict=child!=FALSE;
    winrt::com_ptr<IEnumSearchScopeRules> rules;
    check_hresult(scope->EnumerateScopeRules(rules.put()));
    for(unsigned scanned=0;;++scanned){
        if(scanned>=65536)throw_hresult(E_FAIL);
        winrt::com_ptr<ISearchScopeRule> rule;ULONG count=0;
        auto hr=rules->Next(1,rule.put(),&count);
        if(hr==S_FALSE&&count==0)break;
        if(hr!=S_OK||count!=1||!rule)throw_hresult(FAILED(hr)?hr:E_FAIL);
        LPWSTR text=nullptr;
        check_hresult(rule->get_PatternOrURL(&text));
        struct FreeText{LPWSTR p;~FreeText(){CoTaskMemFree(p);}} free_text{text};
        if(!text)throw_hresult(E_FAIL);
        BOOL standard=FALSE,include=FALSE;DWORD follows=0;
        check_hresult(rule->get_IsDefault(&standard));
        check_hresult(rule->get_IsIncluded(&include));
        std::wstring normalized;bool file_rule=false;
        if(!search_rule_url(text,normalized,file_rule)){
            // A file rule with unfamiliar URL syntax could cover this root.
            if(file_rule&&!standard)result.conflict=true;
            continue;
        }
        if(search_equal(url,normalized)){
            ++result.exact;
            // Older Search implementations expose exact default/inclusion but
            // do not implement the optional FollowFlags readback. Only known
            // nonzero flags or other getter errors invalidate this exact rule.
            // Unknown flags never confer ownership; the independently persisted
            // marker and unchanged version are still required for cleanup.
            const auto follow_hr=rule->get_FollowFlags(&follows);
            if(follow_hr!=E_NOTIMPL)check_hresult(follow_hr);
            const bool supported=follow_hr!=E_NOTIMPL;
            static std::atomic<bool> noted{false};
            if(!supported&&!noted.exchange(true))
                std::fprintf(stderr,"CloudSync: Search FollowFlags readback unsupported; exact default rule qualification remains marker/version bound.\n");
            const bool flags_qualified=!supported||follows==0;
            result.exact_default=standard&&include&&flags_qualified;
            if(!standard||!include||!flags_qualified)result.conflict=true;
            continue;
        }
        // A wildcard's literal prefix conservatively bounds possible matches.
        const auto wildcard=normalized.find(L'*');
        const auto prefix=std::wstring_view(normalized).substr(0,wildcard);
        if(prefix.empty())continue;
        const bool overlaps=wildcard==std::wstring::npos?
            search_component_prefix(url,prefix)||search_component_prefix(prefix,url):
            search_prefix(url,prefix)||search_prefix(prefix,url);
        // An inherited default exclusion is ordinary 'not indexed' state;
        // adding a new exact default may be useful. Never touch a user rule
        // or a descendant/default exclusion within our own scope.
        if(overlaps&&(!standard||(!include&&search_prefix(prefix,url))))result.conflict=true;
    }
    result.has_version=SUCCEEDED(scope->GetParentScopeVersionId(url.c_str(),&result.version));
    return result;
}
std::wstring search_receipt_key(const SearchRootPath& path){return std::wstring(search_receipt_base)+path.id;}
enum class SearchRead { missing,valid,unknown };
SearchRead read_search_receipt(const SearchRootPath& path,SearchReceipt& out){
    SearchRegKey key;
    const auto open=RegOpenKeyExW(HKEY_CURRENT_USER,search_receipt_key(path).c_str(),0,KEY_QUERY_VALUE,&key.key);
    if(open==ERROR_FILE_NOT_FOUND||open==ERROR_PATH_NOT_FOUND)return SearchRead::missing;
    if(open!=ERROR_SUCCESS)return SearchRead::unknown;
    DWORD size=0,type=0;
    if(RegQueryValueExW(key.key,search_receipt_value,nullptr,&type,nullptr,&size)!=ERROR_SUCCESS||
        type!=REG_BINARY||size<sizeof(SearchReceiptHeader)||size>128*1024)return SearchRead::unknown;
    std::vector<uint8_t> raw(size);
    if(RegQueryValueExW(key.key,search_receipt_value,nullptr,&type,raw.data(),&size)!=ERROR_SUCCESS||
        type!=REG_BINARY||size!=raw.size())return SearchRead::unknown;
    SearchReceiptHeader h{};memcpy(&h,raw.data(),sizeof(h));
    if(h.magic!=0x43534931u||h.state<1||h.state>4||h.url_chars==0||h.url_chars>32768||
        h.context_bytes==0||h.context_bytes>1024||h.has_parent_version>1||
        sizeof(h)+static_cast<size_t>(h.url_chars)*sizeof(wchar_t)+h.context_bytes!=raw.size())return SearchRead::unknown;
    out.state=static_cast<SearchReceiptState>(h.state);
    out.url.resize(h.url_chars);
    memcpy(out.url.data(),raw.data()+sizeof(h),h.url_chars*sizeof(wchar_t));
    out.context.assign(raw.begin()+sizeof(h)+h.url_chars*sizeof(wchar_t),raw.end());
    out.has_version=h.has_parent_version!=0;out.version=h.parent_version;
    if(!search_equal(out.url,path.url))return SearchRead::unknown;
    return SearchRead::valid;
}
bool write_search_receipt(const SearchRootPath& path,const SearchReceipt& receipt,bool fresh=false){
    if(receipt.url.empty()||receipt.url.size()>32768||receipt.context.empty()||receipt.context.size()>1024)return false;
    SearchReceiptHeader h{};h.state=static_cast<uint32_t>(receipt.state);
    h.url_chars=static_cast<uint32_t>(receipt.url.size());h.context_bytes=static_cast<uint32_t>(receipt.context.size());
    h.has_parent_version=receipt.has_version?1u:0u;h.parent_version=receipt.version;
    std::vector<uint8_t> raw(sizeof(h)+receipt.url.size()*sizeof(wchar_t)+receipt.context.size());
    memcpy(raw.data(),&h,sizeof(h));
    memcpy(raw.data()+sizeof(h),receipt.url.data(),receipt.url.size()*sizeof(wchar_t));
    memcpy(raw.data()+sizeof(h)+receipt.url.size()*sizeof(wchar_t),receipt.context.data(),receipt.context.size());
    SearchRegKey key;
    if(fresh){
        DWORD disposition=0;
        if(RegCreateKeyExW(HKEY_CURRENT_USER,search_receipt_key(path).c_str(),0,nullptr,REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE|KEY_QUERY_VALUE,nullptr,&key.key,&disposition)!=ERROR_SUCCESS||disposition!=REG_CREATED_NEW_KEY)return false;
    }else if(RegOpenKeyExW(HKEY_CURRENT_USER,search_receipt_key(path).c_str(),0,KEY_SET_VALUE,&key.key)!=ERROR_SUCCESS)return false;
    return RegSetValueExW(key.key,search_receipt_value,0,REG_BINARY,raw.data(),static_cast<DWORD>(raw.size()))==ERROR_SUCCESS&&
        RegFlushKey(key.key)==ERROR_SUCCESS;
}
bool search_receipt_matches(const SearchReceipt& receipt,const SearchScopeFacts& facts) noexcept {
    return facts.included&&facts.exact==1&&facts.exact_default&&!facts.conflict&&
        receipt.has_version&&facts.has_version&&receipt.version==facts.version;
}
void erase_search_receipt(const SearchRootPath& path) noexcept {
    try{(void)RegDeleteKeyW(HKEY_CURRENT_USER,search_receipt_key(path).c_str());}catch(...){}
}
bool joint_v3_registration_exact(const wchar_t*,HANDLE,BY_HANDLE_FILE_INFORMATION const&,std::wstring const&,cs_registration::IdentityV3 const&);
std::wstring final_name(HANDLE);
bool search_index_owned_context(const wchar_t* root,const std::wstring& id,std::vector<uint8_t>& context){
    if(!registry_root(id,root))return false;
    auto by_id=StorageProviderSyncRootManager::GetSyncRootInformationForId(id);
    auto folder=StorageFolder::GetFolderFromPathAsync(shell_path(root)).get();
    auto by_folder=StorageProviderSyncRootManager::GetSyncRootInformationForFolder(folder);

    winrt::com_array<uint8_t> a,b;
    CryptographicBuffer::CopyToByteArray(by_id.Context(),a);
    CryptographicBuffer::CopyToByteArray(by_folder.Context(),b);
    if(a.empty()||a.size()>1024||a.size()!=b.size()||memcmp(a.data(),b.data(),a.size()))return false;
    if(cs_root_owned(root)==S_OK){
        if(!same_lifecycle_registration(by_id,root)||!same_lifecycle_registration(by_folder,root))return false;
    }else{
        Handle held{CreateFileW(root,FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,
            nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr)};
        BY_HANDLE_FILE_INFORMATION physical{};
        cs_registration::IdentityV3 expected{};
        if(held.h==INVALID_HANDLE_VALUE||!GetFileInformationByHandle(held.h,&physical)||
           !cs_registration::decode_v3(a.data(),a.size(),physical,expected)||
           !joint_v3_registration_exact(root,held.h,physical,final_name(held.h),expected))return false;
    }
    context.assign(a.begin(),a.end());
    return true;
}
void search_scope_enroll_verified(const wchar_t* root,const uint8_t* context,size_t context_size) noexcept {
    try{
        if(!context||!context_size||context_size>1024||!search_service_running())return;
        std::lock_guard<std::mutex> guard(search_scope_mutex);
        SearchRootPath path;
        if(!search_root_path(root,path)||path.no_content_index)return;
        auto scope=search_scope_manager();
        auto facts=search_scope_facts(scope.get(),path.url);
        SearchReceipt receipt;
        const auto found=read_search_receipt(path,receipt);
        // Existing markers never authorize new mutations on reconnect; a
        // changed or user-removed rule must not be silently recreated.
        if(found!=SearchRead::missing){
            if(found==SearchRead::valid&&receipt.state==SearchReceiptState::owned&&
               !search_receipt_matches(receipt,facts)){
                receipt.state=SearchReceiptState::suppressed;
                (void)write_search_receipt(path,receipt);
            }
            return;
        }
        if(!search_scope_can_enroll(facts))return;
        receipt.url=path.url;receipt.context.assign(context,context+context_size);
        receipt.state=SearchReceiptState::pending;
        if(!write_search_receipt(path,receipt,true))return;
        // Re-read immediately before adding: no replace/overrides even if
        // the user's rule set changed since the first check.
        scope=search_scope_manager();facts=search_scope_facts(scope.get(),path.url);
        if(!search_scope_can_enroll(facts))return;
        check_hresult(scope->AddDefaultScopeRule(path.url.c_str(),TRUE,0));
        check_hresult(scope->SaveAll());
        auto fresh=search_scope_manager();
        const auto verified=search_scope_facts(fresh.get(),path.url);
        if(!verified.included||verified.exact!=1||!verified.exact_default||verified.conflict||!verified.has_version)return;
        receipt.has_version=true;receipt.version=verified.version;receipt.state=SearchReceiptState::owned;
        (void)write_search_receipt(path,receipt);
    }catch(...){std::fprintf(stderr,"CloudSync: exact Search index enrollment unavailable; synchronization continues.\n");}
}
void search_scope_enroll_ordinary(const wchar_t* root,StorageProviderSyncRootInfo const& info) noexcept {
    try{
        if(cs_root_owned(root)!=S_OK)return;
        winrt::com_array<uint8_t> context;
        CryptographicBuffer::CopyToByteArray(info.Context(),context);
        search_scope_enroll_verified(root,context.data(),context.size());
    }catch(...){}
}
void search_scope_prepare_detach(const wchar_t* root,const uint8_t* context,size_t context_size) noexcept {
    try{
        if(!context||!context_size)return;
        std::lock_guard<std::mutex> guard(search_scope_mutex);
        SearchRootPath path;if(!search_root_path(root,path))return;
        SearchReceipt receipt;
        if(read_search_receipt(path,receipt)!=SearchRead::valid||receipt.state!=SearchReceiptState::owned||
            receipt.context.size()!=context_size||memcmp(receipt.context.data(),context,context_size))return;

        receipt.state=SearchReceiptState::detach_pending;
        (void)write_search_receipt(path,receipt);
    }catch(...){/* Retain receipt; detach is independent of Search. */}
}
void search_scope_prepare_ordinary_detach(const wchar_t* root,StorageProviderSyncRootInfo const& info) noexcept {
    try{
        winrt::com_array<uint8_t> context;
        CryptographicBuffer::CopyToByteArray(info.Context(),context);
        search_scope_prepare_detach(root,context.data(),context.size());
    }catch(...){}
}
bool search_winrt_definitely_absent(const wchar_t* root,const std::wstring& id){
    if(registry_root(id,root)||cs_sync_root_definitely_absent(root)!=S_OK)return false;
    bool by_id=false,by_folder=false;
    try{by_id=!StorageProviderSyncRootManager::GetSyncRootInformationForId(id);}
    catch(hresult_error const& e){by_id=e.code()==HRESULT_FROM_WIN32(ERROR_NOT_FOUND);}
    try{auto folder=StorageFolder::GetFolderFromPathAsync(shell_path(root)).get();
        by_folder=!StorageProviderSyncRootManager::GetSyncRootInformationForFolder(folder);}
    catch(hresult_error const& e){by_folder=e.code()==HRESULT_FROM_WIN32(ERROR_NOT_FOUND);}
    return by_id&&by_folder;
}
void search_scope_cleanup_after_detach(const wchar_t* root) noexcept {
    try{
        if(!search_service_running())return;
        std::lock_guard<std::mutex> guard(search_scope_mutex);
        SearchRootPath path;if(!search_root_path(root,path))return;
        SearchReceipt receipt;
        if(read_search_receipt(path,receipt)!=SearchRead::valid||receipt.state!=SearchReceiptState::detach_pending||!search_winrt_definitely_absent(root,path.id))return;
        auto scope=search_scope_manager();auto facts=search_scope_facts(scope.get(),path.url);
        if(facts.exact==0){erase_search_receipt(path);return;}
        // A detach receipt is not permission to remove a user's replacement
        // rule. Match exact default-rule ownership and the observed parent
        // version before SaveAll; leave ambiguous cleanup pending.
        if(!search_receipt_matches(receipt,facts))return;
        check_hresult(scope->RemoveDefaultScopeRule(path.url.c_str()));
        check_hresult(scope->SaveAll());
        auto fresh=search_scope_manager();
        if(search_scope_facts(fresh.get(),path.url).exact==0)erase_search_receipt(path);
    }catch(...){std::fprintf(stderr,"CloudSync: owned Search scope cleanup pending; workspace detach unaffected.\n");}
}
// Advisory startup reconciliation: only receipts already armed by an exact
// checked detach may be considered, and the normal cleanup revalidates every
// surface again. Never reconstruct a deleted or moved root from an old URL.
bool search_pending_root_candidate(const std::wstring& id,std::wstring& candidate,SearchRootPath& verified){
    SearchRegKey key;
    if(RegOpenKeyExW(HKEY_CURRENT_USER,(std::wstring(search_receipt_base)+id).c_str(),0,KEY_QUERY_VALUE,&key.key)!=ERROR_SUCCESS)return false;
    DWORD size=0,type=0;
    if(RegQueryValueExW(key.key,search_receipt_value,nullptr,&type,nullptr,&size)!=ERROR_SUCCESS||
       type!=REG_BINARY||size<sizeof(SearchReceiptHeader)||size>128*1024)return false;
    std::vector<uint8_t> raw(size);
    if(RegQueryValueExW(key.key,search_receipt_value,nullptr,&type,raw.data(),&size)!=ERROR_SUCCESS||
       type!=REG_BINARY||size!=raw.size())return false;
    SearchReceiptHeader h{};memcpy(&h,raw.data(),sizeof(h));
    if(h.magic!=0x43534931u||h.state!=static_cast<uint32_t>(SearchReceiptState::detach_pending)||
       h.url_chars<=8||h.url_chars>32768||h.context_bytes==0||h.context_bytes>1024||h.has_parent_version!=1||
       sizeof(h)+static_cast<size_t>(h.url_chars)*sizeof(wchar_t)+h.context_bytes!=raw.size())return false;
    std::wstring url(h.url_chars,L'\0');memcpy(url.data(),raw.data()+sizeof(h),h.url_chars*sizeof(wchar_t));
    if(!search_prefix(url,L"file:///")||url.back()!=L'/'||url.find(L'\0')!=std::wstring::npos)return false;
    candidate=url.substr(8,url.size()-9);
    for(auto& c:candidate)if(c==L'/')c=L'\\';
    return search_root_path(candidate.c_str(),verified)&&search_equal(verified.id,id)&&search_equal(verified.url,url);
}
void search_scope_reconcile_pending(const wchar_t* current_root) noexcept {
    try{
        if(!search_service_running())return;
        // If re-registering the same retired root, first reconcile its own
        // marker while all four surfaces are still absent. Other roots are
        // scanned at most once per process and with bounded registry work.
        search_scope_cleanup_after_detach(current_root);
        static std::atomic<bool> attempted{false};
        if(attempted.exchange(true))return;
        auto base=std::wstring(search_receipt_base);base.pop_back();
        SearchRegKey key;
        if(RegOpenKeyExW(HKEY_CURRENT_USER,base.c_str(),0,KEY_ENUMERATE_SUB_KEYS,&key.key)!=ERROR_SUCCESS)return;
        std::vector<std::wstring> keys;
        const auto started=GetTickCount64();
        for(DWORD i=0;i<32&&GetTickCount64()-started<100;++i){
            wchar_t sub[512]{};DWORD count=static_cast<DWORD>(std::size(sub));
            const auto rc=RegEnumKeyExW(key.key,i,sub,&count,nullptr,nullptr,nullptr,nullptr);
            if(rc==ERROR_NO_MORE_ITEMS)break;
            if(rc==ERROR_SUCCESS&&count)keys.emplace_back(sub,count);
            else if(rc!=ERROR_MORE_DATA)break;
        }
        unsigned admissions=0;
        for(auto const& id:keys){
            if(admissions>=2||GetTickCount64()-started>=250)break;
            std::wstring candidate;
            SearchRootPath held;
            if(!search_pending_root_candidate(id,candidate,held))continue;
            ++admissions;
            search_scope_cleanup_after_detach(candidate.c_str());
        }
    }catch(...){/* Deferred cleanup is independent of registration. */}
}
} // namespace
extern "C" int32_t cs_shell_hydration_indexed(const wchar_t* root){
    try{
        if(!search_service_running())return S_FALSE;
        Apartment apartment;
        SearchRootPath path;
        std::vector<uint8_t> context;
        if(!search_root_path(root,path)||path.no_content_index||!search_index_owned_context(root,path.id,context))return S_FALSE;
        auto scope=search_scope_manager();BOOL included=FALSE;
        return SUCCEEDED(scope->IncludedInCrawlScope(path.url.c_str(),&included))&&included?S_OK:S_FALSE;
    }catch(...){return S_FALSE;}
}
extern "C" int32_t cs_shell_hydration_index_scope(const wchar_t* root,int32_t* included,uint32_t* exact,int32_t* exact_default,int32_t* owned){
    if(!included||!exact||!exact_default||!owned)return E_INVALIDARG;
    *included=0;*exact=0;*exact_default=0;*owned=0;
    try{
        if(!search_service_running())return S_FALSE;
        Apartment apartment;
        SearchRootPath path;if(!search_root_path(root,path))return S_FALSE;
        auto scope=search_scope_manager();const auto facts=search_scope_facts(scope.get(),path.url);
        *included=facts.included;*exact=facts.exact;*exact_default=facts.exact==1&&facts.exact_default;
        SearchReceipt receipt;std::vector<uint8_t> context;
        if(read_search_receipt(path,receipt)==SearchRead::valid&&receipt.state==SearchReceiptState::owned&&
           search_receipt_matches(receipt,facts)&&search_index_owned_context(root,path.id,context)&&context==receipt.context)*owned=1;
        return S_OK;
    }catch(...){return S_FALSE;}
}
extern "C" int32_t cs_shell_hydration_index_cleanup(const wchar_t* root){
    try{Apartment apartment;search_scope_cleanup_after_detach(root);return S_OK;}
    catch(...){return S_FALSE;}
}

// The ticket contains only exact physical root ID and existing registration
// context; it is not a new registration authority. No mutation on capture.
extern "C" int32_t cs_shell_search_scope_capture(const wchar_t* root,SearchScopeTicket* out) noexcept {
    if(!out)return E_INVALIDARG;
    try{
        Apartment apartment;
        SearchRootPath path;std::vector<uint8_t> context;
        if(!search_root_path(root,path)){
            std::fprintf(stderr,"CloudSync search scope capture: invalid or unresolvable root path\n");
            return S_FALSE;
        }
        if(!search_index_owned_context(root,path.id,context)){
            std::fprintf(stderr,"CloudSync search scope capture: owned SyncRootManager/WinRT context unavailable\n");
            return S_FALSE;
        }
        SearchScopeTicket ticket;ticket.root=root;ticket.id=path.id;ticket.context=std::move(context);
        *out=std::move(ticket);return S_OK;
    }catch(...){
        std::fprintf(stderr,"CloudSync search scope capture: exception during qualification\n");
        return S_FALSE;
    }
}
namespace {
// Caller serializes maintenance per connection. The global scope mutex is
// held only while taking a rule/receipt snapshot; release before enrollment
// (which takes its own lock) or the single non-repairing readback.
SearchReadiness search_scope_maintenance_locked(const SearchScopeTicket& ticket,bool permit_repair){
    SearchRootPath path;std::vector<uint8_t> context;
    if(ticket.root.empty()||ticket.id.empty()||ticket.context.empty()||
       !search_root_path(ticket.root.c_str(),path)||!search_equal(path.id,ticket.id)||
       !search_index_owned_context(ticket.root.c_str(),path.id,context)||context!=ticket.context)
        return SearchReadiness::root_unqualified;
    SearchReadinessEvidence evidence;evidence.exact_root=true;evidence.no_content_index=path.no_content_index;
    evidence.permit_repair=permit_repair;
    const auto service=read_search_prerequisite();
    const std::string_view state(service.state),startup(service.startup);
    if(state=="missing")evidence.service=SearchServiceState::missing;
    else if(startup=="disabled")evidence.service=SearchServiceState::disabled;
    else if(state=="stopped"||state=="transitioning"||state=="paused")evidence.service=SearchServiceState::deferred;
    else if(state=="running")evidence.service=SearchServiceState::running;
    else evidence.service=SearchServiceState::unavailable;
    if(evidence.no_content_index||evidence.service!=SearchServiceState::running)
        return classify_search_readiness(evidence).state;
    {
        std::lock_guard<std::mutex> guard(search_scope_mutex);
        auto scope=search_scope_manager();const auto facts=search_scope_facts(scope.get(),path.url);
        SearchReceipt receipt;const auto found=read_search_receipt(path,receipt);
        evidence.scope_query_ok=true;evidence.included=facts.included;
        evidence.marker_absent=found==SearchRead::missing;evidence.exact_rule=facts.exact!=0;
        evidence.conflict=facts.conflict;
        evidence.permitted_reason=search_scope_permitted_reason(facts);
    }
    const auto decision=classify_search_readiness(evidence);
    if(!decision.enroll)return decision.state;
    // Existing enrollment repeats full exact query, writes pending marker first,
    // and cannot restore a user-removed/suppressed/deferred-detach rule.
    search_scope_enroll_verified(ticket.root.c_str(),context.data(),context.size());
    const auto verified=search_scope_maintenance_locked(ticket,false);
    // A failure before a pending receipt exists may be retried; a pending
    // marker itself is still ambiguous and cannot be replayed.
    return verified==SearchReadiness::scope_missing_manual?SearchReadiness::query_unavailable:verified;
}
}
extern "C" SearchReadiness cs_shell_search_scope_maintain(const SearchScopeTicket* ticket,bool permit_repair) noexcept {
    if(!ticket)return SearchReadiness::root_unqualified;
    try{Apartment apartment;return search_scope_maintenance_locked(*ticket,permit_repair);}
    catch(...){return SearchReadiness::query_unavailable;}
}