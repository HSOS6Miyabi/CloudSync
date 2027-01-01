// Production Joint V3 (7-definition) fresh-root lifecycle, same-object full
// property vector publication (ID1..ID7), and strict PKEY custom-state ACK
// readback. Existing V1/V2 paths remain untouched and never auto-upgrade.
namespace {
bool joint_v3_schema_icons(ScopeIcons& icons){
    if(!joint_schema_icons(icons))return false;
    if(!icons.image.value||!FindResourceW(icons.image.value,
        MAKEINTRESOURCEW(cs_registration::joint_v3_split_resource_id),MAKEINTRESOURCEW(14))){
        icons=ScopeIcons{};
        return false;
    }
    return true;
}

bool joint_v3_normalized_dir_path(const wchar_t* dir,std::wstring& out){
    if(!dir||!*dir)return false;
    Handle h{CreateFileW(dir,FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
        nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS,nullptr)};
    if(h.h==INVALID_HANDLE_VALUE)return false;
    DWORD needed=GetFinalPathNameByHandleW(h.h,nullptr,0,FILE_NAME_NORMALIZED);
    if(!needed||needed>32768)return false;
    std::vector<wchar_t> buf(needed+1);
    DWORD written=GetFinalPathNameByHandleW(h.h,buf.data(),needed+1,FILE_NAME_NORMALIZED);
    if(!written||written>needed)return false;
    out.assign(buf.data(),written);
    while(out.size()>1&&out.back()==L'\\'&&out[out.size()-2]!=L':')out.pop_back();
    return !out.empty();
}

bool joint_v3_is_appdata_descendant(const wchar_t* candidate){
    std::wstring normRoot;
    if(!joint_v3_normalized_dir_path(candidate,normRoot))return false;
    const auto under=[&](const std::wstring& base)->bool{
        if(base.empty()||normRoot.size()<base.size()||base.size()>32767)return false;
        return CompareStringOrdinal(normRoot.c_str(),static_cast<int>(base.size()),
            base.c_str(),static_cast<int>(base.size()),TRUE)==CSTR_EQUAL&&
            (normRoot.size()==base.size()||normRoot[base.size()]==L'\\');
    };
    const KNOWNFOLDERID known[]={FOLDERID_LocalAppData,FOLDERID_RoamingAppData,FOLDERID_LocalAppDataLow};
    for(const auto& fid:known){
        PWSTR kf=nullptr;
        if(SUCCEEDED(SHGetKnownFolderPath(fid,KF_FLAG_DONT_VERIFY,nullptr,&kf))&&kf){
            struct FreeKf{PWSTR p;~FreeKf(){if(p)CoTaskMemFree(p);}} freeKf{kf};
            std::wstring normBase;
            if(joint_v3_normalized_dir_path(kf,normBase)&&under(normBase))return true;
        }
    }
    PWSTR profile=nullptr;
    if(SUCCEEDED(SHGetKnownFolderPath(FOLDERID_Profile,KF_FLAG_DONT_VERIFY,nullptr,&profile))&&profile){
        struct FreeProfile{PWSTR p;~FreeProfile(){if(p)CoTaskMemFree(p);}} freeProfile{profile};
        auto appData=(std::filesystem::path(profile)/L"AppData").wstring();
        std::wstring normAppData;
        if(joint_v3_normalized_dir_path(appData.c_str(),normAppData)&&under(normAppData))return true;
    }
    return false;
}

bool joint_v3_registry_key_absent(std::wstring const& id){
    const auto key=L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\SyncRootManager\\"+id;
    HKEY hk=nullptr;
    const auto rc=RegOpenKeyExW(HKEY_LOCAL_MACHINE,key.c_str(),0,KEY_READ|KEY_WOW64_64KEY,&hk);
    if(hk)RegCloseKey(hk);
    return rc==ERROR_FILE_NOT_FOUND||rc==ERROR_PATH_NOT_FOUND;
}

bool joint_v3_directory_empty_verified(const wchar_t* root,HANDLE held,uint64_t expected_volume,uint64_t expected_file){
    if(!identity(held,expected_volume,expected_file))return false;
    const auto before=folder_id(root);
    if(before.dwVolumeSerialNumber!=expected_volume||
       ((uint64_t(before.nFileIndexHigh)<<32)|before.nFileIndexLow)!=expected_file)return false;
    WIN32_FIND_DATAW ffd{};
    const auto pattern=(std::filesystem::path(root)/L"*").wstring();
    HANDLE find=FindFirstFileExW(pattern.c_str(),FindExInfoBasic,&ffd,FindExSearchNameMatch,nullptr,0);
    if(find==INVALID_HANDLE_VALUE)return false;
    struct CloseFind{HANDLE h;~CloseFind(){if(h!=INVALID_HANDLE_VALUE)FindClose(h);}} closeFind{find};
    do{
        if(wcscmp(ffd.cFileName,L".")!=0&&wcscmp(ffd.cFileName,L"..")!=0)return false;
    }while(FindNextFileW(find,&ffd));
    if(GetLastError()!=ERROR_NO_MORE_FILES)return false;
    const auto after=folder_id(root);
    return identity(held,expected_volume,expected_file)&&
        after.dwVolumeSerialNumber==expected_volume&&
        ((uint64_t(after.nFileIndexHigh)<<32)|after.nFileIndexLow)==expected_file;
}

bool root_witness_v3(HANDLE h,uint64_t root_file,cs_registration::IdentityV3 const& binding){
    std::vector<uint8_t> buffer(8192);DWORD used=0;
    const auto hr=CfGetSyncRootInfoByHandle(h,CF_SYNC_ROOT_INFO_STANDARD,buffer.data(),static_cast<DWORD>(buffer.size()),&used);
    constexpr size_t offset=offsetof(CF_SYNC_ROOT_STANDARD_INFO,SyncRootIdentity);
    if(FAILED(hr)||used<offset+sizeof(binding)||used>buffer.size())return false;
    const auto* r=reinterpret_cast<CF_SYNC_ROOT_STANDARD_INFO const*>(buffer.data());
    return uint64_t(r->SyncRootFileId.QuadPart)==root_file&&
        r->SyncRootIdentityLength==sizeof(binding)&&
        memcmp(r->SyncRootIdentity,&binding,sizeof(binding))==0;
}

constexpr wchar_t joint_v3_split_item_value[]=
    L"Large-file splitting active / \u5DF2\u91C7\u7528\u5927\u6587\u4EF6\u5206\u7247";

bool map_joint_v3_property_entry(uint8_t prop_id,uint16_t icon_id,std::wstring const& module,StorageProviderItemProperty& out){
    if(prop_id==cs_registration::joint_v3_split_property_id&&
       icon_id==cs_registration::joint_v3_split_resource_id){
        out.Id(cs_registration::joint_v3_split_property_id);
        out.Value(joint_v3_split_item_value);
        out.IconResource(module+L",-245");
        return true;
    }
    if(prop_id==2&&icon_id==239){
        out.Id(2);
        out.Value(L"Waiting for file lock to be released / \u7B49\u5F85\u6587\u4EF6\u9501\u91CA\u653E");
        out.IconResource(module+L",-239");
        return true;
    }
    return map_joint_property_entry(prop_id,icon_id,module,out);
}

bool expected_joint_v3_state_tuple(int id,std::wstring const& value,std::wstring const& icon_ref,
    std::wstring const& module,uint16_t& out_icon){
    struct Row { int id; uint16_t icon; const wchar_t* label; };
    static constexpr Row table[]={
        {1,202,L"Included in sync scope / \u5DF2\u7EB3\u5165\u540C\u6B65\u8303\u56F4"},
        {1,231,L"Excluded from sync / \u5DF2\u6392\u9664\u540C\u6B65"},
        {2,232,L"Sync failed / \u540C\u6B65\u5931\u8D25"},
        {2,233,L"Sync conflict / \u540C\u6B65\u51B2\u7A81"},
        {2,239,L"Waiting for file lock to be released / \u7B49\u5F85\u6587\u4EF6\u9501\u91CA\u653E"},
        {3,241,L"Encryption enabled / \u5DF2\u542F\u7528\u52A0\u5BC6"},
        {4,242,L"Compression enabled / \u5DF2\u542F\u7528\u538B\u7F29"},
        {5,243,L"Packing enabled / \u5DF2\u542F\u7528\u6253\u5305"},
        {6,244,L"Self-hosted preview enabled / \u5DF2\u542F\u7528\u81EA\u6258\u7BA1\u7F29\u7565\u56FE"},
        {7,245,joint_v3_split_item_value},
    };
    for(const auto& r:table){
        if(r.id!=id)continue;
        if(value!=r.label)continue;
        const auto expected_ref=module+L",-"+std::to_wstring(r.icon);
        if(same_path(icon_ref,expected_ref)){
            out_icon=r.icon;
            return true;
        }
    }
    return false;
}

int canonical_joint_v3_id(std::wstring const& raw,int prior){
    if(raw.size()!=1||raw[0]<L'1'||raw[0]>L'7')return 0;
    const int v=static_cast<int>(raw[0]-L'0');
    return v>prior?v:0;
}

bool joint_v3_known_tuple(uint8_t prop_id,uint16_t icon_id){
    switch(prop_id){
        case 1: return icon_id==202||icon_id==231;
        case 2: return icon_id==232||icon_id==233||icon_id==239;
        case 3: return icon_id==241;
        case 4: return icon_id==242;
        case 5: return icon_id==243;
        case 6: return icon_id==244;
        case 7: return icon_id==245;
        default: return false;
    }
}

bool validate_joint_v3_vector_shape(const uint8_t* prop_ids,const uint16_t* icon_ids,uint32_t count,bool is_directory){
    if(count==0)return true;
    if(!prop_ids||!icon_ids||count>7)return false;
    const bool excluded=(prop_ids[0]==1&&icon_ids[0]==231);
    if(excluded&&count>1)return false;
    bool has_pack=false,has_split=false;
    uint8_t prev=0;
    for(uint32_t i=0;i<count;++i){
        const uint8_t pid=prop_ids[i];
        const uint16_t iid=icon_ids[i];
        if(pid<=prev||pid<1||pid>7||!joint_v3_known_tuple(pid,iid))return false;
        if(pid==1&&iid==231&&i!=0)return false;
        prev=pid;
        if(iid==239&&(pid!=2||is_directory))return false;
        if(pid==5){
            if(is_directory||iid!=243)return false;
            has_pack=true;
        }
        if(pid==7){
            if(is_directory||iid!=245)return false;
            has_split=true;
        }
    }
    // Small-file DataPack (ID5) and large-file Split (ID7) are distinct product
    // layouts and must never both appear on the same single file vector.
    if(has_pack&&has_split)return false;
    return true;
}

bool validate_joint_v3_readback_vector_shape(const uint8_t* prop_ids,const uint16_t* icon_ids,uint32_t count,bool is_directory){
    if(!prop_ids||!icon_ids||count==0||count>7)return false;
    bool has_pack=false,has_split=false;
    uint8_t prev=0;
    for(uint32_t i=0;i<count;++i){
        const uint8_t pid=prop_ids[i];
        const uint16_t iid=icon_ids[i];
        if(pid<=prev||pid<1||pid>7)return false;
        prev=pid;
        if(pid==1){
            if(iid==231&&count>1)return false;
            if(iid!=202&&iid!=231)return false;
        }
        if(iid==239&&(pid!=2||is_directory))return false;
        if(pid==5){
            if(is_directory||iid!=243)return false;
            has_pack=true;
        }
        if(pid==7){
            if(is_directory||iid!=245)return false;
            has_split=true;
        }
    }
    if(has_pack&&has_split)return false;
    return true;
}

bool joint_v3_plain_tree_verified(std::filesystem::path const& dir,size_t depth){
    if(depth>32)return false;
    constexpr DWORD forbidden=FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_OFFLINE|0x40000u|0x400000u;
    WIN32_FIND_DATAW ffd{};
    const auto pattern=(dir/L"*").wstring();
    HANDLE find=FindFirstFileExW(pattern.c_str(),FindExInfoBasic,&ffd,FindExSearchNameMatch,nullptr,0);
    if(find==INVALID_HANDLE_VALUE)return false;
    struct CloseFind{HANDLE h;~CloseFind(){if(h!=INVALID_HANDLE_VALUE)FindClose(h);}} closeFind{find};
    do{
        if(wcscmp(ffd.cFileName,L".")==0||wcscmp(ffd.cFileName,L"..")==0)continue;
        if(ffd.dwFileAttributes&forbidden)return false;
        const auto child=dir/ffd.cFileName;
        if(ffd.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY){
            if(!joint_v3_plain_tree_verified(child,depth+1))return false;
        }
    }while(FindNextFileW(find,&ffd));
    return GetLastError()==ERROR_NO_MORE_FILES;
}

bool joint_v3_registration_exact(const wchar_t* root,HANDLE held,BY_HANDLE_FILE_INFORMATION const& physical,
    std::wstring const& initial_name,cs_registration::IdentityV3 const& expected){
    const uint64_t root_file=(uint64_t(physical.nFileIndexHigh)<<32)|physical.nFileIndexLow;
    const auto id=root_id(root);
    if(!registry_root(id,root)||!registry_provider_admitted(id)||
       !identity(held,physical.dwVolumeSerialNumber,root_file)||!same_path(final_name(held),initial_name))return false;
    const auto named=folder_id(root);
    if(named.dwVolumeSerialNumber!=physical.dwVolumeSerialNumber||
       named.nFileIndexHigh!=physical.nFileIndexHigh||named.nFileIndexLow!=physical.nFileIndexLow)return false;
    auto by_id=StorageProviderSyncRootManager::GetSyncRootInformationForId(id);
    cs_registration::IdentityV3 id_binding{};
    if(!joint_v3_view(by_id,root,physical,id_binding)||memcmp(&id_binding,&expected,sizeof expected)!=0)return false;
    auto by_folder=StorageProviderSyncRootManager::GetSyncRootInformationForFolder(by_id.Path());
    cs_registration::IdentityV3 folder_binding{};
    if(!joint_v3_view(by_folder,root,physical,folder_binding)||memcmp(&folder_binding,&expected,sizeof expected)!=0)return false;
    return root_witness_v3(held,root_file,expected);
}
} // namespace

extern "C" int32_t cs_shell_register_fresh_joint_v3(const wchar_t* root,const uint8_t* requested_generation,
    uint64_t expected_volume,uint64_t expected_file,int32_t* pre_register_failure){
    if(!pre_register_failure)return E_INVALIDARG;
    *pre_register_failure=1;
    const char* operation="initialize fresh V3 registration";
    try{
        if(!root||!*root||!requested_generation||!expected_volume||!expected_file)return E_INVALIDARG;
        if(!std::filesystem::path(root).is_absolute())return E_INVALIDARG;
        GUID gen{};
        memcpy(&gen,requested_generation,sizeof(GUID));
        if(IsEqualGUID(gen,GUID_NULL))return E_INVALIDARG;
        if(joint_v3_is_appdata_descendant(root)){
            std::fprintf(stderr,"CloudSync Explorer V3 sync root under AppData is unsupported by Windows StorageProviderSyncRootManager\n");
            return HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED);
        }
        Apartment apartment;
        ScopeIcons icons;
        if(!joint_v3_schema_icons(icons)){
            std::fprintf(stderr,"CloudSync Explorer fresh V3 seven-icon resource qualification unavailable\n");
            return HRESULT_FROM_WIN32(ERROR_NOT_READY);
        }
        Handle held{CreateFileW(root,FILE_LIST_DIRECTORY|FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,
            nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr)};
        if(held.h==INVALID_HANDLE_VALUE)return HRESULT_FROM_WIN32(GetLastError());
        BY_HANDLE_FILE_INFORMATION physical{};
        FILE_ATTRIBUTE_TAG_INFO tag{};
        if(!GetFileInformationByHandle(held.h,&physical)||
           !GetFileInformationByHandleEx(held.h,FileAttributeTagInfo,&tag,sizeof tag))
            return HRESULT_FROM_WIN32(GetLastError());
        constexpr DWORD forbidden=FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_OFFLINE|0x40000u|0x400000u;
        const uint64_t actual_file=(uint64_t(physical.nFileIndexHigh)<<32)|physical.nFileIndexLow;
        if(!(physical.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)||(physical.dwFileAttributes&forbidden)||
           tag.ReparseTag!=0||physical.dwVolumeSerialNumber!=expected_volume||actual_file!=expected_file)
            return E_ACCESSDENIED;
        const auto initial_name=final_name(held.h);
        if(initial_name.empty()||!joint_v3_directory_empty_verified(root,held.h,expected_volume,expected_file))
            return E_ACCESSDENIED;

        const auto id=root_id(root);
        search_scope_reconcile_pending(root);
        if(!joint_v3_registry_key_absent(id))return E_ACCESSDENIED;

        operation="check WinRT ById absence";
        try{
            auto existing_by_id=StorageProviderSyncRootManager::GetSyncRootInformationForId(id);
            if(existing_by_id)return E_ACCESSDENIED;
        }catch(hresult_error const& e){
            if(e.code()!=HRESULT_FROM_WIN32(ERROR_NOT_FOUND))return e.code();
        }

        operation="open storage folder for fresh V3 root";
        auto folder=StorageFolder::GetFolderFromPathAsync(shell_path(root)).get();
        if(!folder||!same_path(folder.Path().c_str(),shell_path(root)))return E_ACCESSDENIED;
        operation="check WinRT ByFolder absence";
        try{
            auto existing_by_folder=StorageProviderSyncRootManager::GetSyncRootInformationForFolder(folder);
            if(existing_by_folder)return E_ACCESSDENIED;
        }catch(hresult_error const& e){
            if(e.code()!=HRESULT_FROM_WIN32(ERROR_NOT_FOUND))return e.code();
        }

        std::vector<uint8_t> cf_buf(8192);DWORD cf_used=0;
        const auto cf_before=CfGetSyncRootInfoByHandle(held.h,CF_SYNC_ROOT_INFO_STANDARD,
            cf_buf.data(),static_cast<DWORD>(cf_buf.size()),&cf_used);
        if(SUCCEEDED(cf_before))return E_ACCESSDENIED;
        const bool cold_cf_volume=(cf_before==HRESULT_FROM_WIN32(ERROR_INVALID_FUNCTION));
        if(!cold_cf_volume&&
           cf_before!=HRESULT_FROM_WIN32(ERROR_NOT_A_CLOUD_FILE)&&
           cf_before!=HRESULT_FROM_WIN32(ERROR_CLOUD_FILE_NOT_UNDER_SYNC_ROOT)){
            return cf_before;
        }

        cs_registration::FreshV3Admission admission{};
        admission.request=cs_registration::FreshV3Request::ExplicitNewRoot;
        admission.registry=cs_registration::RegistrationPresence::Absent;
        admission.by_id=cs_registration::RegistrationPresence::Absent;
        admission.by_folder=cs_registration::RegistrationPresence::Absent;
        admission.cf=cs_registration::RegistrationPresence::Absent;
        admission.ordinary_empty_held=true;
        admission.actual_current_policy=true;
        admission.exact_seven_resources=true;
        admission.held=physical;

        cs_registration::IdentityV3 expected_identity{};
        if(!cs_registration::prepare_fresh_v3_identity(admission,gen,expected_identity))return E_INVALIDARG;

        StorageProviderSyncRootInfo info;
        info.Id(id);
        info.Path(folder);
        info.ProviderId(kProviderId);
        info.DisplayNameResource(L"CloudSync");
        info.IconResource(icon());
        info.Version(L"0.1.0");
        info.AllowPinning(true);
        info.HydrationPolicy(StorageProviderHydrationPolicy::Progressive);
        info.HydrationPolicyModifier(StorageProviderHydrationPolicyModifier::None);
        info.PopulationPolicy(StorageProviderPopulationPolicy::AlwaysFull);
        info.InSyncPolicy(StorageProviderInSyncPolicy::FileLastWriteTime);
        info.HardlinkPolicy(StorageProviderHardlinkPolicy::None);
        info.ShowSiblingsAsGroup(false);
        if(!prepare_fresh_joint_v3_definition(info,admission,gen))return E_INVALIDARG;

        if(!same_path(final_name(held.h),initial_name)||
           !joint_v3_directory_empty_verified(root,held.h,expected_volume,expected_file)||
           !joint_v3_registry_key_absent(id))return E_ACCESSDENIED;

        HRESULT preflight_hr=S_OK;
        if(sync_root_register_preflight(id,root,preflight_hr)!=PreflightOutcome::Ok){
            return FAILED(preflight_hr)?preflight_hr:E_ACCESSDENIED;
        }

        *pre_register_failure=0;
        operation="register fresh V3 sync root";
        if(cold_cf_volume){
            CF_SYNC_REGISTRATION reg{};
            reg.StructSize=sizeof(reg);
            reg.ProviderName=L"CloudSync";
            reg.ProviderVersion=L"0.1";
            reg.ProviderId=cs_registration::provider_id;
            reg.SyncRootIdentity=&expected_identity;
            reg.SyncRootIdentityLength=sizeof(expected_identity);
            CF_SYNC_POLICIES pol{};
            pol.StructSize=sizeof(pol);
            pol.Hydration.Primary=CF_HYDRATION_POLICY_PROGRESSIVE;
            pol.Hydration.Modifier=CF_HYDRATION_POLICY_MODIFIER_AUTO_DEHYDRATION_ALLOWED;
            pol.Population.Primary=CF_POPULATION_POLICY_ALWAYS_FULL;
            pol.InSync=CF_INSYNC_POLICY_TRACK_FILE_ALL;
            const auto attach_hr=CfRegisterSyncRoot(root,&reg,&pol,CF_REGISTER_FLAG_NONE);
            if(FAILED(attach_hr))return attach_hr;
        }
        StorageProviderSyncRootManager::Register(info);

        operation="verify fresh V3 registration readback";
        if(!joint_v3_registration_exact(root,held.h,physical,initial_name,expected_identity)||
           !joint_v3_registration_exact(root,held.h,physical,initial_name,expected_identity)){
            std::fprintf(stderr,"CloudSync Explorer fresh V3 registration dual readback mismatch; preserve evidence\n");
            return E_ACCESSDENIED;
        }
        search_scope_enroll_verified(root,reinterpret_cast<const uint8_t*>(&expected_identity),sizeof expected_identity);
        return S_OK;
    }catch(hresult_error const& e){shell_error(operation,e);return e.code();}
    catch(...){return shell_exception_code();}
}

extern "C" int32_t cs_shell_unregister_joint_v3(const wchar_t* root,const uint8_t* expected_generation,
    uint64_t expected_volume,uint64_t expected_file){
    try{
        if(!root||!*root||!expected_generation||!expected_volume||!expected_file)return E_INVALIDARG;
        GUID gen{};
        memcpy(&gen,expected_generation,sizeof(GUID));
        if(IsEqualGUID(gen,GUID_NULL))return E_INVALIDARG;

        uint8_t observed_gen[16]{};
        uint64_t observed_vol=0,observed_file=0;
        const auto obs=cs_shell_observe_joint_v3_registration(root,observed_gen,&observed_vol,&observed_file);
        if(FAILED(obs))return obs;
        if(obs!=S_OK||memcmp(observed_gen,expected_generation,16)!=0||
           observed_vol!=expected_volume||observed_file!=expected_file){
            return E_ACCESSDENIED;
        }

        int32_t result=E_FAIL;
        std::thread worker([&]{
            const char* operation="unregister V3 sync root";
            try{
                Apartment apartment;
                const auto id=root_id(root);
                Handle held{CreateFileW(root,FILE_LIST_DIRECTORY|FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,
                    nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr)};
                if(held.h==INVALID_HANDLE_VALUE){result=HRESULT_FROM_WIN32(GetLastError());return;}
                BY_HANDLE_FILE_INFORMATION physical{};
                if(!GetFileInformationByHandle(held.h,&physical)){result=HRESULT_FROM_WIN32(GetLastError());return;}
                const uint64_t root_file=(uint64_t(physical.nFileIndexHigh)<<32)|physical.nFileIndexLow;
                if(physical.dwVolumeSerialNumber!=expected_volume||root_file!=expected_file){
                    result=E_ACCESSDENIED;return;
                }
                const auto initial_name=final_name(held.h);
                cs_registration::IdentityV3 expected_identity{};
                expected_identity.generation=gen;
                expected_identity.volume=physical.dwVolumeSerialNumber;
                expected_identity.high=physical.nFileIndexHigh;
                expected_identity.low=physical.nFileIndexLow;

                if(!joint_v3_registration_exact(root,held.h,physical,initial_name,expected_identity)){
                    result=E_ACCESSDENIED;return;
                }

                search_scope_prepare_detach(root,reinterpret_cast<const uint8_t*>(&expected_identity),sizeof expected_identity);
                for(int attempt=0;attempt<3;++attempt){
                    if(!joint_v3_registry_key_absent(id)){
                        try{StorageProviderSyncRootManager::Unregister(id);}
                        catch(hresult_error const& e){
                            if(e.code()!=HRESULT_FROM_WIN32(ERROR_NOT_FOUND))shell_error(operation,e);
                        }
                    }
                    if(root_witness_v3(held.h,expected_file,expected_identity)){
                        const auto cf_hr=CfUnregisterSyncRoot(root);
                        if(FAILED(cf_hr)&&
                           cf_hr!=HRESULT_FROM_WIN32(ERROR_CLOUD_FILE_NOT_UNDER_SYNC_ROOT)&&
                           cf_hr!=HRESULT_FROM_WIN32(ERROR_NOT_A_CLOUD_FILE)){
                            result=cf_hr;return;
                        }
                    }
                    bool by_id_absent=false;
                    try{
                        auto info=StorageProviderSyncRootManager::GetSyncRootInformationForId(id);
                        by_id_absent=(!info);
                    }catch(hresult_error const& e){
                        by_id_absent=(e.code()==HRESULT_FROM_WIN32(ERROR_NOT_FOUND));
                    }
                    bool by_folder_absent=false;
                    try{
                        auto folder=StorageFolder::GetFolderFromPathAsync(shell_path(root)).get();
                        auto info=StorageProviderSyncRootManager::GetSyncRootInformationForFolder(folder);
                        by_folder_absent=(!info);
                    }catch(hresult_error const& e){
                        by_folder_absent=(e.code()==HRESULT_FROM_WIN32(ERROR_NOT_FOUND));
                    }
                    const auto cf_absent=cs_sync_root_definitely_absent(root);
                    if(joint_v3_registry_key_absent(id)&&by_id_absent&&by_folder_absent&&cf_absent==S_OK&&
                       identity(held.h,expected_volume,expected_file)&&same_path(final_name(held.h),initial_name)){
                        search_scope_cleanup_after_detach(root);
                        result=S_OK;return;
                    }
                    Sleep(200*(attempt+1));
                }
            }catch(hresult_error const& e){shell_error(operation,e);result=e.code();}
            catch(...){result=shell_exception_code();}
        });
        worker.join();
        return result;
    }catch(...){return shell_exception_code();}
}

extern "C" int32_t cs_shell_publish_joint_v3_vector(
    const wchar_t* root,const wchar_t* path,const uint8_t* generation,
    uint64_t root_volume,uint64_t root_file,uint64_t volume,uint64_t file,
    int32_t is_directory,const uint8_t* prop_ids,const uint16_t* icon_ids,uint32_t count,
    int32_t(*current_fence)(void*),void* fence_ctx){
    bool attempted=false;
    try{
        if(!root||!path||!generation||(is_directory!=0&&is_directory!=1)||
           !validate_joint_v3_vector_shape(prop_ids,icon_ids,count,is_directory!=0))
            return E_INVALIDARG;
        if(current_fence&&!current_fence(fence_ctx))return S_FALSE;
        ScopeApartment apartment;
        ScopeIcons icons;
        if(!joint_v3_schema_icons(icons))return S_FALSE;

        const auto rp=std::filesystem::path(root),ip=std::filesystem::path(path);
        if(!rp.is_absolute()||!ip.is_absolute())return S_FALSE;
        const auto relative=ip.lexically_relative(rp);
        if(relative.empty()||relative.is_absolute())return S_FALSE;
        size_t depth=0;
        std::wstring expected_rel_slash;
        for(auto const& part:relative){
            const auto text=part.wstring();
            if(text.empty()||text==L"."||text==L".."||text.find(L':')!=std::wstring::npos||++depth>32)return S_FALSE;
            if(!expected_rel_slash.empty())expected_rel_slash.push_back(L'/');
            expected_rel_slash+=text;
        }
        if(!depth)return S_FALSE;

        Handle rh{CreateFileW(root,FILE_LIST_DIRECTORY|FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,
            nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr)};
        if(rh.h==INVALID_HANDLE_VALUE)return S_FALSE;
        BY_HANDLE_FILE_INFORMATION root_phys{};
        if(!GetFileInformationByHandle(rh.h,&root_phys)||!identity(rh.h,root_volume,root_file))return S_FALSE;
        const auto root_final=final_name(rh.h);

        cs_registration::IdentityV3 binding{};
        memcpy(&binding.generation,generation,sizeof(GUID));
        if(IsEqualGUID(binding.generation,GUID_NULL))return S_FALSE;
        binding.volume=root_phys.dwVolumeSerialNumber;
        binding.high=root_phys.nFileIndexHigh;
        binding.low=root_phys.nFileIndexLow;
        if(!joint_v3_registration_exact(root,rh.h,root_phys,root_final,binding))return S_FALSE;

        struct Ancestor { std::unique_ptr<Handle> handle; uint64_t id; std::wstring leaf; };
        std::vector<Ancestor> ancestors;
        std::filesystem::path cursor=rp;auto parent_final=root_final;size_t i=0;
        for(auto const& part:relative){
            if(++i==depth)break;
            cursor/=part;
            std::unique_ptr<Handle> parent(new Handle{INVALID_HANDLE_VALUE});
            parent->h=CreateFileW(cursor.c_str(),FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
            FILE_ATTRIBUTE_TAG_INFO meta{};BY_HANDLE_FILE_INFORMATION physical{};
            if(parent->h==INVALID_HANDLE_VALUE||!GetFileInformationByHandleEx(parent->h,FileAttributeTagInfo,&meta,sizeof meta)||
               !(meta.FileAttributes&FILE_ATTRIBUTE_DIRECTORY)||!cloud_placeholder_or_plain_dir_tag(meta)||
               !GetFileInformationByHandle(parent->h,&physical)||physical.dwVolumeSerialNumber!=root_volume||
               !root_witness_v3(parent->h,root_file,binding))return S_FALSE;
            const auto actual=final_name(parent->h);
            if(!same_path(std::filesystem::path(actual).parent_path().wstring(),parent_final)||
               !same_path(std::filesystem::path(actual).filename().wstring(),part.wstring()))return S_FALSE;
            const uint64_t parent_file=(uint64_t(physical.nFileIndexHigh)<<32)|physical.nFileIndexLow;
            ancestors.push_back(Ancestor{std::move(parent),parent_file,part.wstring()});parent_final=actual;
        }

        Handle ih{CreateFileW(path,FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr)};
        if(ih.h==INVALID_HANDLE_VALUE)return S_FALSE;
        FILE_ATTRIBUTE_TAG_INFO tag{};
        if(!GetFileInformationByHandleEx(ih.h,FileAttributeTagInfo,&tag,sizeof tag)||
           bool(tag.FileAttributes&FILE_ATTRIBUTE_DIRECTORY)!=bool(is_directory!=0)||
           !cloud_placeholder_or_plain_dir_tag(tag))return S_FALSE;

        auto properties=winrt::single_threaded_vector<StorageProviderItemProperty>();
        for(uint32_t k=0;k<count;++k){
            StorageProviderItemProperty prop;
            if(icon_ids[k]==239&&!FindResourceW(icons.image.value,MAKEINTRESOURCEW(239),MAKEINTRESOURCEW(14)))return S_FALSE;
            if(!map_joint_v3_property_entry(prop_ids[k],icon_ids[k],icons.module,prop))return E_INVALIDARG;
            // Display projection only: omit Included ID1 (resource 202) while
            // retaining full logical scope validation, CF exclusion checks,
            // registered ID1 definition, Excluded ID1 (231), ID2, and ID3..ID7.
            if(cs_joint_readback::omit_from_v3_display_projection(prop_ids[k],icon_ids[k]))continue;
            properties.Append(prop);
        }

        auto verify=[&]{
            if(current_fence&&!current_fence(fence_ctx))return false;
            FILE_ATTRIBUTE_TAG_INFO live_tag{};
            if(!GetFileInformationByHandleEx(ih.h,FileAttributeTagInfo,&live_tag,sizeof live_tag)||
               bool(live_tag.FileAttributes&FILE_ATTRIBUTE_DIRECTORY)!=bool(is_directory!=0)||
               !cloud_placeholder_or_plain_dir_tag(live_tag))return false;
            const bool is_excluded_vector=(count==1&&prop_ids[0]==1&&icon_ids[0]==231);
            const uint8_t cf_first_prop=1;
            const uint16_t cf_first_icon=is_excluded_vector?231:202;
            if(!identity(rh.h,root_volume,root_file)||!unlinked_item_identity(ih.h,volume,file,is_directory!=0)||root_volume!=volume||
               !joint_v3_registration_exact(root,rh.h,root_phys,root_final,binding)||
               !root_witness_v3(ih.h,root_file,binding)||
               !joint_cf_item_qualified(ih.h,live_tag,root_file,file,is_directory!=0,expected_rel_slash,cf_first_prop,cf_first_icon)||
               !same_path(final_name(rh.h),root_final))return false;
            Handle reopened{CreateFileW(path,FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
                nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr)};
            if(reopened.h==INVALID_HANDLE_VALUE||!unlinked_item_identity(reopened.h,volume,file,is_directory!=0))return false;
            auto last=root_final;
            for(auto const& parent:ancestors){
                FILE_ATTRIBUTE_TAG_INFO meta{};
                if(!GetFileInformationByHandleEx(parent.handle->h,FileAttributeTagInfo,&meta,sizeof meta)||
                   !(meta.FileAttributes&FILE_ATTRIBUTE_DIRECTORY)||!cloud_placeholder_or_plain_dir_tag(meta)||
                   !identity(parent.handle->h,root_volume,parent.id)||!root_witness_v3(parent.handle->h,root_file,binding))return false;
                const auto actual=std::filesystem::path(final_name(parent.handle->h));
                if(!same_path(actual.parent_path().wstring(),last)||!same_path(actual.filename().wstring(),parent.leaf))return false;
                last=actual.wstring();
            }
            const auto leaf=std::filesystem::path(final_name(ih.h));
            return same_path(last,parent_final)&&same_path(leaf.parent_path().wstring(),last)&&
                same_path(leaf.filename().wstring(),ip.filename().wstring());
        };
        if(!verify())return S_FALSE;
        IStorageItem item=is_directory?
            StorageFolder::GetFolderFromPathAsync(shell_path(path)).get().as<IStorageItem>():
            StorageFile::GetFileFromPathAsync(shell_path(path)).get().as<IStorageItem>();
        if(!same_path(item.Path().c_str(),shell_path(path))||!verify())return S_FALSE;
        attempted=true;
        StorageProviderItemProperties::SetAsync(item,properties).get();
        if(!verify())return HRESULT_FROM_WIN32(ERROR_RETRY);
        notify_joint_property_update(path);
        if(!verify())return HRESULT_FROM_WIN32(ERROR_RETRY);
        return S_OK;
    }catch(...){
        if(attempted)return HRESULT_FROM_WIN32(ERROR_RETRY);
        return static_cast<int32_t>(shell_exception_code());
    }
}

extern "C" int32_t cs_shell_read_joint_v3_custom_states(
    const wchar_t* root,const wchar_t* path,const uint8_t* expected_generation,
    uint64_t root_volume,uint64_t root_file,uint64_t item_volume,uint64_t item_file,
    int32_t is_directory,uint8_t* out,uint32_t cap,uint32_t* written){
    using namespace cs_joint_readback;
    try{
        if(!root||!*root||!path||!*path||!expected_generation||!written||!out||!cap||
           !root_volume||!root_file||!item_volume||!item_file||(is_directory!=0&&is_directory!=1))
            return E_INVALIDARG;
        *written=0;
        const auto rp=std::filesystem::path(root),ip=std::filesystem::path(path);
        if(!rp.is_absolute()||!ip.is_absolute())return S_FALSE;
        const auto relative=ip.lexically_relative(rp);
        if(relative.empty()||relative.is_absolute())return S_FALSE;
        size_t depth=0;
        for(auto const& part:relative){
            const auto text=part.wstring();
            if(text.empty()||text==L"."||text==L".."||text.find(L':')!=std::wstring::npos||++depth>32)return S_FALSE;
        }
        if(!depth)return S_FALSE;

        PropertyApartment apartment;
        ScopeIcons icons_before;
        if(!joint_v3_schema_icons(icons_before))return S_FALSE;
        FILE_ID_INFO module_id_before{};
        if(!GetFileInformationByHandleEx(icons_before.file.h,FileIdInfo,&module_id_before,sizeof module_id_before))return S_FALSE;

        Handle rh{CreateFileW(root,FILE_LIST_DIRECTORY|FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,
            nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr)};
        if(rh.h==INVALID_HANDLE_VALUE)return S_FALSE;
        BY_HANDLE_FILE_INFORMATION root_phys{};
        if(!GetFileInformationByHandle(rh.h,&root_phys)||!identity(rh.h,root_volume,root_file))return S_FALSE;
        const auto root_final=final_name(rh.h);
        cs_registration::IdentityV3 binding{};
        memcpy(&binding.generation,expected_generation,sizeof(GUID));
        if(IsEqualGUID(binding.generation,GUID_NULL))return S_FALSE;
        binding.volume=root_phys.dwVolumeSerialNumber;
        binding.high=root_phys.nFileIndexHigh;
        binding.low=root_phys.nFileIndexLow;

        Handle ih{CreateFileW(path,FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr)};
        if(ih.h==INVALID_HANDLE_VALUE)return S_FALSE;

        auto verify_handles=[&](){
            FILE_ATTRIBUTE_TAG_INFO live_tag{};
            if(!GetFileInformationByHandleEx(ih.h,FileAttributeTagInfo,&live_tag,sizeof live_tag)||
               bool(live_tag.FileAttributes&FILE_ATTRIBUTE_DIRECTORY)!=bool(is_directory!=0)||
               !cloud_placeholder_or_plain_dir_tag(live_tag))return false;
            Handle reopened{CreateFileW(path,FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
                nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr)};
            if(reopened.h==INVALID_HANDLE_VALUE||!unlinked_item_identity(reopened.h,item_volume,item_file,is_directory!=0))return false;
            return root_volume==item_volume&&
                identity(rh.h,root_volume,root_file)&&
                unlinked_item_identity(ih.h,item_volume,item_file,is_directory!=0)&&
                joint_v3_registration_exact(root,rh.h,root_phys,root_final,binding)&&
                root_witness_v3(ih.h,root_file,binding);
        };
        if(!verify_handles())return S_FALSE;

        winrt::com_ptr<IShellItem2> item;
        check_hresult(SHCreateItemFromParsingName(shell_path(path).c_str(),nullptr,__uuidof(IShellItem2),item.put_void()));
        constexpr PROPERTYKEY states_key={{0xFCEFF153,0xE839,0x4CF3,{0xA9,0xE7,0xEA,0x22,0x83,0x20,0x94,0xB8}},120};
        constexpr PROPERTYKEY fqid_key={{0xFCEFF153,0xE839,0x4CF3,{0xA9,0xE7,0xEA,0x22,0x83,0x20,0x94,0xB8}},119};
        constexpr PROPERTYKEY ids_key={{0xFCEFF153,0xE839,0x4CF3,{0xA9,0xE7,0xEA,0x22,0x83,0x20,0x94,0xB8}},121};
        constexpr PROPERTYKEY vals_key={{0xFCEFF153,0xE839,0x4CF3,{0xA9,0xE7,0xEA,0x22,0x83,0x20,0x94,0xB8}},122};
        constexpr PROPERTYKEY icons_key={{0xFCEFF153,0xE839,0x4CF3,{0xA9,0xE7,0xEA,0x22,0x83,0x20,0x94,0xB8}},123};
        auto nonempty=[](const wchar_t* p,size_t max_len,std::wstring& result){
            if(!p)return false;
            const auto n=wcsnlen_s(p,max_len+1);
            if(!n||n>max_len)return false;
            result.assign(p,n);return true;
        };
        const auto expected_root_id=root_id(root);
        PropertyValue outer_fqid;
        const auto outer_fqid_hr=item->GetProperty(fqid_key,&outer_fqid.value);
        std::wstring outer_provider_fqid;
        const bool outer_fqid_exact=outer_fqid_hr==S_OK&&outer_fqid.value.vt==VT_LPWSTR&&
            nonempty(outer_fqid.value.pwszVal,4096,outer_provider_fqid)&&
            same_provider(outer_provider_fqid,expected_root_id);

        PropertyValue blob;
        const auto hr=item->GetProperty(states_key,&blob.value);
        const BYTE* bytes=nullptr;ULONG length=0;
        const bool supported=blob.value.vt==(VT_VECTOR|VT_UI1)||blob.value.vt==VT_BLOB;
        if(hr==S_OK&&blob.value.vt==(VT_VECTOR|VT_UI1)){
            bytes=blob.value.caub.pElems;length=blob.value.caub.cElems;
        }else if(hr==S_OK&&blob.value.vt==VT_BLOB){
            bytes=blob.value.blob.pBlobData;length=blob.value.blob.cbSize;
        }
        // Outer PKEY 120 VT_EMPTY/VT_NULL/0-length is untouched or not-ready
        // (ERROR_NOT_READY -> UnreadableOrUnknown), never ConfirmedEmpty.
        // Only a real serialized inner store with exact FQID and empty 121..123
        // classifies as V3StoreShape::ConfirmedEmpty below.
        const auto shape=classify_blob(hr,blob.value.vt==VT_EMPTY||blob.value.vt==VT_NULL,supported,bytes!=nullptr,length);
        if(shape==BlobState::Unavailable)return FAILED(hr)?hr:HRESULT_FROM_WIN32(ERROR_NOT_READY);
        if(shape!=BlobState::Readable)return S_FALSE;

        winrt::com_ptr<IPropertyStore> store;
        check_hresult(PSCreateMemoryPropertyStore(__uuidof(IPropertyStore),store.put_void()));
        auto persist=store.try_as<IPersistSerializedPropStorage>();
        if(!persist||persist->SetPropertyStorage(reinterpret_cast<PCUSERIALIZEDPROPSTORAGE>(bytes),length)!=S_OK)return S_FALSE;
        DWORD prop_count=0;
        if(store->GetCount(&prop_count)!=S_OK)return S_FALSE;
        PropertyValue fqid,ids,vals,icons;
        if(store->GetValue(fqid_key,&fqid.value)!=S_OK||store->GetValue(ids_key,&ids.value)!=S_OK||
           store->GetValue(vals_key,&vals.value)!=S_OK||store->GetValue(icons_key,&icons.value)!=S_OK)return S_FALSE;

        std::wstring provider_fqid;
        const bool inner_fqid_exact=fqid.value.vt==VT_LPWSTR&&
            nonempty(fqid.value.pwszVal,4096,provider_fqid)&&
            same_provider(provider_fqid,expected_root_id);

        auto is_empty_pv=[](PROPVARIANT const& v){return v.vt==VT_EMPTY;};
        auto is_readable_vec=[](PROPVARIANT const& v){
            return v.vt==VT_LPWSTR||(v.vt==(VT_VECTOR|VT_LPWSTR)&&v.calpwstr.pElems&&v.calpwstr.cElems>0&&v.calpwstr.cElems<=7);
        };
        const auto store_shape=classify_v3_inner_store(
            outer_fqid_exact,inner_fqid_exact,prop_count,
            is_empty_pv(ids.value),is_empty_pv(vals.value),is_empty_pv(icons.value),
            is_readable_vec(ids.value),is_readable_vec(vals.value),is_readable_vec(icons.value));
        if(store_shape==V3StoreShape::Malformed)return S_FALSE;

        std::string json;
        if(store_shape==V3StoreShape::ConfirmedEmpty){
            json="[]";
        }else{
            auto vector7=[&](PROPVARIANT const& v,size_t max_len,std::vector<std::wstring>& result){
                if(v.vt==VT_LPWSTR){
                    std::wstring value;if(!nonempty(v.pwszVal,max_len,value))return false;
                    result.push_back(std::move(value));return true;
                }
                if(v.vt!=(VT_VECTOR|VT_LPWSTR)||!v.calpwstr.pElems||v.calpwstr.cElems==0||v.calpwstr.cElems>7)return false;
                for(ULONG idx=0;idx<v.calpwstr.cElems;++idx){
                    std::wstring value;if(!nonempty(v.calpwstr.pElems[idx],max_len,value))return false;
                    result.push_back(std::move(value));
                }
                return true;
            };
            std::vector<std::wstring> raw_ids,values,references;
            if(!vector7(ids.value,1,raw_ids)||!vector7(vals.value,1024,values)||!vector7(icons.value,8192,references)||
               raw_ids.empty()||raw_ids.size()>7||raw_ids.size()!=values.size()||raw_ids.size()!=references.size())
                return S_FALSE;

            for(auto const& reference:references){
                if(!same_icon_module(reference,icons_before.module))return S_FALSE;
            }

            std::vector<uint8_t> parsed_props;
            std::vector<uint16_t> parsed_icons;
            json="[";
            int prior=0;
            for(size_t k=0;k<raw_ids.size();++k){
                const int id_num=canonical_joint_v3_id(raw_ids[k],prior);
                if(!id_num)return S_FALSE;
                prior=id_num;
                uint16_t icon_num=0;
                if(!expected_joint_v3_state_tuple(id_num,values[k],references[k],icons_before.module,icon_num))return S_FALSE;
                parsed_props.push_back(static_cast<uint8_t>(id_num));
                parsed_icons.push_back(icon_num);
                if(k)json+=",";
                json+="{\"id\":"+std::to_string(id_num)+",\"id_raw\":"+json_string(raw_ids[k])+
                    ",\"value\":"+json_string(values[k])+",\"icon_reference\":"+json_string(references[k])+"}";
            }
            json+="]";
            if(!validate_joint_v3_readback_vector_shape(parsed_props.data(),parsed_icons.data(),
                   static_cast<uint32_t>(parsed_props.size()),is_directory!=0))
                return S_FALSE;
        }

        ScopeIcons icons_after;
        FILE_ID_INFO module_id_after{};
        if(!verify_handles()||!joint_v3_schema_icons(icons_after)||
           !same_path(icons_after.module,icons_before.module)||
           !GetFileInformationByHandleEx(icons_after.file.h,FileIdInfo,&module_id_after,sizeof module_id_after)||
           module_id_before.VolumeSerialNumber!=module_id_after.VolumeSerialNumber||
           memcmp(module_id_before.FileId.Identifier,module_id_after.FileId.Identifier,16)!=0)
            return S_FALSE;

        if(json.size()>cap)return S_FALSE;
        return write_json_buffer(json,out,cap,written);
    }catch(...){return shell_exception_code();}
}

extern "C" int32_t cs_shell_joint_v3_root_fqid(const wchar_t* root,uint8_t* out,uint32_t cap,uint32_t* written){
    try{
        if(!root||!*root||!out||!cap||!written)return E_INVALIDARG;
        *written=0;
        if(!std::filesystem::path(root).is_absolute())return E_INVALIDARG;
        const auto id=root_id(root);
        if(id.empty())return E_FAIL;
        const int utf8_len=WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,id.c_str(),static_cast<int>(id.size()),nullptr,0,nullptr,nullptr);
        if(utf8_len<=0)return E_FAIL;
        if(static_cast<uint32_t>(utf8_len)>cap){
            *written=static_cast<uint32_t>(utf8_len);
            return HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER);
        }
        std::string utf8(static_cast<size_t>(utf8_len),'\0');
        if(WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,id.c_str(),static_cast<int>(id.size()),utf8.data(),utf8_len,nullptr,nullptr)!=utf8_len)
            return E_FAIL;
        return write_json_buffer(utf8,out,cap,written);
    }catch(...){return shell_exception_code();}
}

// Explicit rejoin of a previously cleanly retired Joint V3 root.
// Never touches cs_shell_register_fresh_joint_v3 (which stays empty-dir-only).
// Requires 4-way absence, plain non-reparse directory tree (preserving local
// files), exact physical FileID, and a fresh generation != previous_generation.
extern "C" int32_t cs_shell_rejoin_retired_joint_v3(
    const wchar_t* root,const uint8_t* requested_generation,const uint8_t* previous_generation,
    uint64_t expected_volume,uint64_t expected_file,int32_t* pre_register_failure){
    if(!pre_register_failure)return E_INVALIDARG;
    *pre_register_failure=1;
    const char* operation="initialize retired V3 rejoin";
    try{
        if(!root||!*root||!requested_generation||!previous_generation||!expected_volume||!expected_file)return E_INVALIDARG;
        if(!std::filesystem::path(root).is_absolute())return E_INVALIDARG;
        GUID gen{},prev_gen{};
        memcpy(&gen,requested_generation,sizeof(GUID));
        memcpy(&prev_gen,previous_generation,sizeof(GUID));
        if(IsEqualGUID(gen,GUID_NULL)||IsEqualGUID(prev_gen,GUID_NULL)||IsEqualGUID(gen,prev_gen))return E_INVALIDARG;
        if(joint_v3_is_appdata_descendant(root)){
            std::fprintf(stderr,"CloudSync Explorer V3 rejoin under AppData is unsupported\n");
            return HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED);
        }
        Apartment apartment;
        ScopeIcons icons;
        if(!joint_v3_schema_icons(icons)){
            std::fprintf(stderr,"CloudSync Explorer V3 rejoin seven-icon resource qualification unavailable\n");
            return HRESULT_FROM_WIN32(ERROR_NOT_READY);
        }
        Handle held{CreateFileW(root,FILE_LIST_DIRECTORY|FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,
            nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr)};
        if(held.h==INVALID_HANDLE_VALUE)return HRESULT_FROM_WIN32(GetLastError());
        BY_HANDLE_FILE_INFORMATION physical{};
        FILE_ATTRIBUTE_TAG_INFO tag{};
        if(!GetFileInformationByHandle(held.h,&physical)||
           !GetFileInformationByHandleEx(held.h,FileAttributeTagInfo,&tag,sizeof tag))
            return HRESULT_FROM_WIN32(GetLastError());
        constexpr DWORD forbidden=FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_OFFLINE|0x40000u|0x400000u;
        const uint64_t actual_file=(uint64_t(physical.nFileIndexHigh)<<32)|physical.nFileIndexLow;
        if(!(physical.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)||(physical.dwFileAttributes&forbidden)||
           tag.ReparseTag!=0||physical.dwVolumeSerialNumber!=expected_volume||actual_file!=expected_file)
            return E_ACCESSDENIED;
        const auto initial_name=final_name(held.h);
        if(initial_name.empty()||!joint_v3_plain_tree_verified(std::filesystem::path(root),0))
            return E_ACCESSDENIED;

        const auto id=root_id(root);
        search_scope_reconcile_pending(root);
        if(!joint_v3_registry_key_absent(id))return E_ACCESSDENIED;

        operation="check WinRT ById absence before rejoin";
        try{
            auto existing_by_id=StorageProviderSyncRootManager::GetSyncRootInformationForId(id);
            if(existing_by_id)return E_ACCESSDENIED;
        }catch(hresult_error const& e){
            if(e.code()!=HRESULT_FROM_WIN32(ERROR_NOT_FOUND))return e.code();
        }

        operation="open storage folder before rejoin";
        auto folder=StorageFolder::GetFolderFromPathAsync(shell_path(root)).get();
        if(!folder||!same_path(folder.Path().c_str(),shell_path(root)))return E_ACCESSDENIED;
        operation="check WinRT ByFolder absence before rejoin";
        try{
            auto existing_by_folder=StorageProviderSyncRootManager::GetSyncRootInformationForFolder(folder);
            if(existing_by_folder)return E_ACCESSDENIED;
        }catch(hresult_error const& e){
            if(e.code()!=HRESULT_FROM_WIN32(ERROR_NOT_FOUND))return e.code();
        }

        std::vector<uint8_t> cf_buf(8192);DWORD cf_used=0;
        const auto cf_before=CfGetSyncRootInfoByHandle(held.h,CF_SYNC_ROOT_INFO_STANDARD,
            cf_buf.data(),static_cast<DWORD>(cf_buf.size()),&cf_used);
        if(SUCCEEDED(cf_before))return E_ACCESSDENIED;
        const bool cold_cf_volume=(cf_before==HRESULT_FROM_WIN32(ERROR_INVALID_FUNCTION));
        if(!cold_cf_volume&&
           cf_before!=HRESULT_FROM_WIN32(ERROR_NOT_A_CLOUD_FILE)&&
           cf_before!=HRESULT_FROM_WIN32(ERROR_CLOUD_FILE_NOT_UNDER_SYNC_ROOT)){
            return cf_before;
        }

        cs_registration::IdentityV3 expected_identity{};
        expected_identity.generation=gen;
        expected_identity.volume=physical.dwVolumeSerialNumber;
        expected_identity.high=physical.nFileIndexHigh;
        expected_identity.low=physical.nFileIndexLow;
        cs_registration::IdentityV3 decoded_check{};
        if(!cs_registration::decode_v3(&expected_identity,sizeof expected_identity,physical,decoded_check))
            return E_INVALIDARG;

        StorageProviderSyncRootInfo info;
        info.Id(id);
        info.Path(folder);
        info.ProviderId(kProviderId);
        info.DisplayNameResource(L"CloudSync");
        info.IconResource(icon());
        info.Version(L"0.1.0");
        info.AllowPinning(true);
        info.HydrationPolicy(StorageProviderHydrationPolicy::Progressive);
        info.HydrationPolicyModifier(StorageProviderHydrationPolicyModifier::None);
        info.PopulationPolicy(StorageProviderPopulationPolicy::AlwaysFull);
        info.InSyncPolicy(StorageProviderInSyncPolicy::FileLastWriteTime);
        info.HardlinkPolicy(StorageProviderHardlinkPolicy::None);
        info.ShowSiblingsAsGroup(false);
        const auto bytes=reinterpret_cast<const uint8_t*>(&expected_identity);
        info.Context(CryptographicBuffer::CreateFromByteArray(array_view<const uint8_t>(bytes,bytes+sizeof expected_identity)));
        for(auto const& def:joint_property_definitions){
            StorageProviderItemPropertyDefinition p;
            p.Id(def.id);p.DisplayNameResource(def.name);
            info.StorageProviderItemPropertyDefinitions().Append(p);
        }
        StorageProviderItemPropertyDefinition split;
        split.Id(cs_registration::joint_v3_split_property_id);
        split.DisplayNameResource(cs_registration::joint_v3_split_property_name);
        info.StorageProviderItemPropertyDefinitions().Append(split);
        if(!joint_schema_definition_v3(info))return E_INVALIDARG;

        if(!same_path(final_name(held.h),initial_name)||
           !identity(held.h,expected_volume,expected_file)||
           !joint_v3_plain_tree_verified(std::filesystem::path(root),0)||
           !joint_v3_registry_key_absent(id))return E_ACCESSDENIED;

        HRESULT preflight_hr=S_OK;
        if(sync_root_register_preflight(id,root,preflight_hr)!=PreflightOutcome::Ok){
            return FAILED(preflight_hr)?preflight_hr:E_ACCESSDENIED;
        }

        *pre_register_failure=0;
        operation="rejoin retired V3 sync root";
        if(cold_cf_volume){
            CF_SYNC_REGISTRATION reg{};
            reg.StructSize=sizeof(reg);
            reg.ProviderName=L"CloudSync";
            reg.ProviderVersion=L"0.1";
            reg.ProviderId=cs_registration::provider_id;
            reg.SyncRootIdentity=&expected_identity;
            reg.SyncRootIdentityLength=sizeof(expected_identity);
            CF_SYNC_POLICIES pol{};
            pol.StructSize=sizeof(pol);
            pol.Hydration.Primary=CF_HYDRATION_POLICY_PROGRESSIVE;
            pol.Hydration.Modifier=CF_HYDRATION_POLICY_MODIFIER_AUTO_DEHYDRATION_ALLOWED;
            pol.Population.Primary=CF_POPULATION_POLICY_ALWAYS_FULL;
            pol.InSync=CF_INSYNC_POLICY_TRACK_FILE_ALL;
            const auto attach_hr=CfRegisterSyncRoot(root,&reg,&pol,CF_REGISTER_FLAG_NONE);
            if(FAILED(attach_hr))return attach_hr;
        }
        StorageProviderSyncRootManager::Register(info);

        operation="verify rejoined V3 registration readback";
        if(!joint_v3_registration_exact(root,held.h,physical,initial_name,expected_identity)||
           !joint_v3_registration_exact(root,held.h,physical,initial_name,expected_identity)){
            std::fprintf(stderr,"CloudSync Explorer rejoined V3 registration dual readback mismatch; preserve evidence\n");
            return E_ACCESSDENIED;
        }
        search_scope_enroll_verified(root,reinterpret_cast<const uint8_t*>(&expected_identity),sizeof expected_identity);
        return S_OK;
    }catch(hresult_error const& e){shell_error(operation,e);return e.code();}
    catch(...){return shell_exception_code();}
}
