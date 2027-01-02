#pragma once
// Common exact Shell MoveItem receipt sink; include inside private namespace.
// Does not grant dispatch or authorize path alone.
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
    STDMETHODIMP PreMoveItem(DWORD flags,IShellItem* item,IShellItem* folder,LPCWSTR leaf) override {
        ++pre;
        // Explicit copy/delete is never a move-only candidate. Absence of
        // this flag is NOT a contractual guarantee against internal fallback.
        if(flags&TSF_MOVE_AS_COPY_DELETE)return reject(28);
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
    STDMETHODIMP PostMoveItem(DWORD flags,IShellItem*,IShellItem* folder,LPCWSTR,HRESULT hr,IShellItem* moved) override {
        move_hr=hr;
        if(++post!=1)return reject(30);
        if(flags&TSF_MOVE_AS_COPY_DELETE)return reject(38);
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
