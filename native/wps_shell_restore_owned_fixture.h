#pragma once
// Test-only, included in the opt-in recycle candidate translation unit.
// Never deserialize saved receipts or enumerate any namespace.
extern "C" uint32_t cs_restore_fixture_unelevated() noexcept {
    HANDLE token=nullptr;
    if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token))return 0;
    TOKEN_ELEVATION elevation{};
    DWORD size=0;
    BOOL queried=GetTokenInformation(token,TokenElevation,&elevation,sizeof(elevation),&size);
    CloseHandle(token);
    return queried && size==sizeof(elevation) && !elevation.TokenIsElevated;
}
namespace {
bool restore_source(IShellItem* item,const Stamp& before) noexcept {
    if(!item)return false;
    PWSTR backing=nullptr;
    HRESULT hr=item->GetDisplayName(SIGDN_FILESYSPATH,&backing);
    TaskMem cleanup{backing};
    return hr==S_OK && matches_path(backing,before);
}
class RestoreSink final:public IFileOperationProgressSink {
    std::atomic<ULONG> refs{1};
public:
    IShellItem* source;
    IShellItem* parent;
    LPCWSTR target;
    LPCWSTR name;
    Stamp before;
    unsigned pre=0,post=0;
    bool accepted=false,verified=false;
    uint32_t failure=0,leaf_kind=0;
    HRESULT move_hr=E_PENDING,finish_hr=E_PENDING;
    HRESULT reject(uint32_t reason) noexcept {
        if(!failure)failure=reason;
        return E_ABORT;
    }
    bool original_name(IShellItem* item,SIGDN form) noexcept {
        PWSTR text=nullptr;
        auto hr=item->GetDisplayName(form,&text);
        TaskMem cleanup{text};
        return hr==S_OK && text && wcscmp(text,name)==0;
    }
    RestoreSink(IShellItem* s,IShellItem* p,LPCWSTR t,LPCWSTR n,Stamp b):
        source(s),parent(p),target(t),name(n),before(b){}
    STDMETHODIMP QueryInterface(REFIID iid,void** out) override {
        if(!out)return E_POINTER;
        *out=nullptr;
        if(iid!=IID_IUnknown && iid!=__uuidof(IFileOperationProgressSink))return E_NOINTERFACE;
        *out=static_cast<IFileOperationProgressSink*>(this);
        AddRef();
        return S_OK;
    }
    STDMETHODIMP_(ULONG) AddRef() override{return ++refs;}
    STDMETHODIMP_(ULONG) Release() override{auto n=--refs;if(!n)delete this;return n;}
    STDMETHODIMP StartOperations() override{return S_OK;}
    STDMETHODIMP FinishOperations(HRESULT hr) override{finish_hr=hr;return S_OK;}
    STDMETHODIMP PreMoveItem(DWORD,IShellItem* item,IShellItem* folder,LPCWSTR leaf) override {
        ++pre;
        leaf_kind=!leaf?1:!*leaf?2:wcscmp(leaf,name)==0?3:4;
        if(pre!=1 || failure || post)return reject(20);
        if(!same_item(source,item))return reject(21);
        if(!same_item(parent,folder))return reject(22);
        if(leaf_kind==4)return reject(23);
        // Shell may omit an unchanged name. The queue still explicitly
        // names the leaf. Require an exact full name on the bound item,
        // never infer a hidden extension or search for a matching item.
        if(leaf_kind!=3 && !original_name(item,SIGDN_PARENTRELATIVEEDITING)
            && !original_name(item,SIGDN_NORMALDISPLAY))return reject(leaf?25:24);
        if(!restore_source(item,before))return reject(26);
        if(!absent(target))return reject(27);
        accepted=true;
        return S_OK;
    }
    STDMETHODIMP PostMoveItem(DWORD,IShellItem*,IShellItem* folder,LPCWSTR,HRESULT hr,IShellItem* moved) override {
        move_hr=hr;
        if(++post!=1)return reject(30);
        if(!accepted)return reject(31);
        // The Shell reports no child traversal for this verified ordinary leaf.
        // Still require the exact destination item and held identity below.
        if(hr!=S_OK && hr!=COPYENGINE_S_DONT_PROCESS_CHILDREN)return reject(FAILED(hr)?32:33);
        if(!same_item(parent,folder))return reject(34);
        if(!moved)return reject(35);
        if(!restore_source(moved,before))return reject(36);
        if(!matches_path(target,before))return reject(37);
        verified=true;
        return S_OK;
    }
    STDMETHODIMP PreRenameItem(DWORD,IShellItem*,LPCWSTR) override{return reject(40);}
    STDMETHODIMP PostRenameItem(DWORD,IShellItem*,LPCWSTR,HRESULT,IShellItem*) override{return reject(41);}
    STDMETHODIMP PreCopyItem(DWORD,IShellItem*,IShellItem*,LPCWSTR) override{return reject(42);}
    STDMETHODIMP PostCopyItem(DWORD,IShellItem*,IShellItem*,LPCWSTR,HRESULT,IShellItem*) override{return reject(43);}
    STDMETHODIMP PreDeleteItem(DWORD,IShellItem*) override{return reject(44);}
    STDMETHODIMP PostDeleteItem(DWORD,IShellItem*,HRESULT,IShellItem*) override{return reject(45);}
    STDMETHODIMP PreNewItem(DWORD,IShellItem*,LPCWSTR) override{return reject(46);}
    STDMETHODIMP PostNewItem(DWORD,IShellItem*,LPCWSTR,LPCWSTR,DWORD,HRESULT,IShellItem*) override{return reject(47);}
    STDMETHODIMP UpdateProgress(UINT,UINT) override{return S_OK;}
    STDMETHODIMP ResetTimer() override{return S_OK;}
    STDMETHODIMP PauseTimer() override{return S_OK;}
    STDMETHODIMP ResumeTimer() override{return S_OK;}
};
}
// Only called synchronously with the current successful diagnostic's exact PIDL.
// Stage numbers are diagnostics, never authority for a retry.
extern "C" uint32_t cs_restore_fixture_once(LPCWSTR target,HANDLE held,
    const uint8_t* bytes,uint32_t size,uint32_t* diagnostic,uint32_t count) noexcept {
    if(!diagnostic || count!=8)return 11;
    if(!cs_restore_fixture_unelevated() || !target || !bytes || size<=2 || size>65536)return 1;
    uint32_t offset=0;
    while(offset<=size-2){
        uint16_t cb=0;
        std::memcpy(&cb,bytes+offset,sizeof(cb));
        if(!cb)break;
        if(cb<2 || cb>size-offset-2)return 2;
        offset+=cb;
    }
    if(offset!=size-2)return 2;
    auto slash=wcsrchr(target,L'\\');
    if(!slash || wcscmp(slash+1,L"owned-synthetic-recycle-leaf.bin")!=0)return 3;
    auto dir=std::unique_ptr<wchar_t[]>(new(std::nothrow) wchar_t[slash-target+1]);
    if(!dir)return 3;
    wmemcpy(dir.get(),target,slash-target);
    dir[slash-target]=0;
    Apartment apartment;
    if(FAILED(apartment.hr))return 4;
    Stamp before{};
    ComPtr<IShellItem> source,parent;
    if(!stamp(held,before) || !absent(target) ||
       SHCreateItemFromIDList(reinterpret_cast<PCIDLIST_ABSOLUTE>(bytes),IID_PPV_ARGS(&source))!=S_OK ||
       !restore_source(source.Get(),before))return 5;
    if(SHCreateItemFromParsingName(dir.get(),nullptr,IID_PPV_ARGS(&parent))!=S_OK || !parent)return 6;
    ComPtr<RestoreSink> sink;
    sink.Attach(new(std::nothrow) RestoreSink(source.Get(),parent.Get(),target,slash+1,before));
    ComPtr<IFileOperation> op;
    if(!sink || CoCreateInstance(CLSID_FileOperation,nullptr,CLSCTX_INPROC_SERVER,IID_PPV_ARGS(&op))!=S_OK || !op)return 7;
    // Never grant overwrite confirmation. A collision rename cannot pass
    // the exact callback and final identity checks.
    auto hr=op->SetOperationFlags(FOF_SILENT|FOF_NOERRORUI|FOFX_EARLYFAILURE|FOF_RENAMEONCOLLISION);
    if(hr!=S_OK){diagnostic[0]=hr;return 12;}
    hr=op->MoveItem(source.Get(),parent.Get(),slash+1,sink.Get());
    if(hr!=S_OK){diagnostic[0]=hr;return 13;}
    if(!absent(target))return 14;
    BOOL aborted=TRUE;
    hr=op->PerformOperations();
    auto query=op->GetAnyOperationsAborted(&aborted);
    diagnostic[0]=hr;
    diagnostic[1]=query;
    diagnostic[2]=aborted;
    diagnostic[3]=sink->pre;
    diagnostic[4]=sink->post;
    diagnostic[5]=sink->leaf_kind;
    diagnostic[6]=sink->move_hr;
    diagnostic[7]=sink->finish_hr;
    if(sink->failure)return sink->failure;
    if(hr!=S_OK)return FAILED(hr)?50:51;
    if(query!=S_OK)return FAILED(query)?52:53;
    if(aborted)return 54;
    if(sink->pre!=1)return 55;
    if(sink->post!=1 || !sink->verified)return 56;
    return matches_path(target,before)?0:57;
}
