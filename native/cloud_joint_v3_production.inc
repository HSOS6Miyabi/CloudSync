// Production Joint V3 Cloud Filter ownership check and connection entry.
// Kept strictly isolated from legacy/V2 cs_root_owned and cs_connect so old
// V2 roots never auto-upgrade and V3 roots require explicit 7-definition proof.
extern "C" int32_t cs_shell_observe_joint_v3_registration(const wchar_t*,uint8_t*,uint64_t*,uint64_t*);

extern "C" int32_t cs_root_owned_joint_v3(const wchar_t* root,const uint8_t* expected_generation,
    uint64_t expected_volume,uint64_t expected_file){
    try{
        if(!root||!*root)return E_INVALIDARG;
        auto h=open(root,FILE_READ_ATTRIBUTES,sharing);
        if(!h)return HRESULT_FROM_WIN32(GetLastError());
        BY_HANDLE_FILE_INFORMATION f{};
        if(!GetFileInformationByHandle(h,&f))return HRESULT_FROM_WIN32(GetLastError());
        if(!(f.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY))return E_INVALIDARG;
        const uint64_t fileId=(uint64_t(f.nFileIndexHigh)<<32)|f.nFileIndexLow;
        if(expected_volume&&f.dwVolumeSerialNumber!=expected_volume)return S_FALSE;
        if(expected_file&&fileId!=expected_file)return S_FALSE;
        alignas(CF_SYNC_ROOT_STANDARD_INFO) uint8_t data[8192]{};DWORD used=0;
        const auto hr=CfGetSyncRootInfoByHandle(h,CF_SYNC_ROOT_INFO_STANDARD,data,static_cast<DWORD>(sizeof(data)),&used);
        if(no_sync_root(hr)&&!(f.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT))return S_FALSE;
        if(FAILED(hr))return hr;
        constexpr size_t offset=offsetof(CF_SYNC_ROOT_STANDARD_INFO,SyncRootIdentity);
        if(used<offset||used>sizeof(data))return E_INVALIDARG;
        const auto* i=reinterpret_cast<CF_SYNC_ROOT_STANDARD_INFO const*>(data);
        if(static_cast<uint64_t>(i->SyncRootFileId.QuadPart)!=fileId)return S_FALSE;
        if(i->SyncRootIdentityLength>used-offset)return E_INVALIDARG;
        cs_registration::IdentityV3 v3{};
        if(!cs_registration::decode_v3(i->SyncRootIdentity,i->SyncRootIdentityLength,f,v3))return S_FALSE;
        if(expected_generation){
            GUID gen{};
            memcpy(&gen,expected_generation,sizeof(GUID));
            if(IsEqualGUID(gen,GUID_NULL)||!IsEqualGUID(v3.generation,gen))return S_FALSE;
        }
        return S_OK;
    }catch(const std::bad_alloc&){return E_OUTOFMEMORY;}
    catch(...){return E_UNEXPECTED;}
}

extern "C" int32_t cs_connect_joint_v3(const wchar_t* root,const uint8_t* expected_generation,
    uint64_t expected_volume,uint64_t expected_file,ReadRange read,void* user,
    int32_t reject_initial,void** out){
    if(!root||!*root||!expected_generation||!expected_volume||!expected_file||!read||!out||
       (reject_initial!=0&&reject_initial!=1))return E_INVALIDARG;
    *out=nullptr;
    try{
        GUID gen{};
        memcpy(&gen,expected_generation,sizeof(GUID));
        if(IsEqualGUID(gen,GUID_NULL))return E_INVALIDARG;

        auto own=cs_root_owned_joint_v3(root,expected_generation,expected_volume,expected_file);
        if(FAILED(own))return own;
        if(own!=S_OK)return E_ACCESSDENIED;

        uint8_t observed_gen[16]{};
        uint64_t observed_vol=0,observed_file=0;
        const auto shell_obs=cs_shell_observe_joint_v3_registration(root,observed_gen,&observed_vol,&observed_file);
        if(FAILED(shell_obs))return shell_obs;
        if(shell_obs!=S_OK||memcmp(observed_gen,expected_generation,16)!=0||
           observed_vol!=expected_volume||observed_file!=expected_file){
            return E_ACCESSDENIED;
        }

        auto context=std::make_unique<Context>();
        context->read=read;
        context->user=user;
        // Shared DeferredFetch qualifies ancestors against the actual root.
        context->root_path=root;
        context->hydration_admission.set_pause_reject(reject_initial!=0);
        (void)cs_shell_search_scope_capture(root,&context->search_ticket);
        static const CF_CALLBACK_REGISTRATION callbacks[]={
            {CF_CALLBACK_TYPE_FETCH_DATA,fetch},
            {CF_CALLBACK_TYPE_NOTIFY_DEHYDRATE,notify_dehydrate},
            {CF_CALLBACK_TYPE_NOTIFY_DEHYDRATE_COMPLETION,notify_dehydrate_completion},
            CF_CALLBACK_REGISTRATION_END};
        const auto hr=CfConnectSyncRoot(root,callbacks,context.get(),CF_CONNECT_FLAG_REQUIRE_FULL_FILE_PATH,&context->key);
        if(FAILED(hr))return hr;

        auto close_retained=[&](HRESULT fallback_hr) noexcept -> int32_t {
            // cs_disconnect owns Context destruction only after confirmed close
            // and drain. If terminal close fails, return the retained context to
            // Rust even with a failed HRESULT so its callback holder stays alive.
            auto* retained=context.release();
            const auto close=cs_disconnect(retained,1);
            if(close!=S_OK){
                *out=retained;
                return FAILED(close)?close:E_FAIL;
            }
            return FAILED(fallback_hr)?fallback_hr:E_ACCESSDENIED;
        };

        try{
            own=cs_root_owned_joint_v3(root,expected_generation,expected_volume,expected_file);
        }catch(...){
            return close_retained(E_UNEXPECTED);
        }
        if(own!=S_OK){
            return close_retained(own);
        }
        *out=context.release();
        return S_OK;
    }catch(const std::bad_alloc&){return E_OUTOFMEMORY;}
    catch(...){return E_UNEXPECTED;}
}
