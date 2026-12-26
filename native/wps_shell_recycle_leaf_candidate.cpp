#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <shobjidl.h>
#include <shlobj.h>
#include <shellapi.h>
#include <knownfolders.h>
#include <sherrors.h>
#include <wrl/client.h>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <new>
#include <memory>
#include <array>
#pragma comment(lib,"shell32.lib")
#pragma comment(lib,"ole32.lib")
#pragma comment(lib,"uuid.lib")

// Detached host adapter. Caller must hold independently qualified private
// workspace/parent+ordinary source authority and a durable armed intent.
// This is a path-based Shell operation, NOT a same-handle conditional delete.
// No public route or release activation is supplied. No permanent fallback.
namespace {
using Microsoft::WRL::ComPtr;
struct Handle{HANDLE value=INVALID_HANDLE_VALUE;~Handle(){if(value!=INVALID_HANDLE_VALUE)CloseHandle(value);}};
struct Stamp { FILE_ID_INFO id{}; FILE_STANDARD_INFO standard{}; FILE_BASIC_INFO basic{}; };
bool stamp(HANDLE h,Stamp& s,uint32_t* why=nullptr,uint32_t* err=nullptr,uint32_t* attrs=nullptr) noexcept {
    if(!GetFileInformationByHandleEx(h,FileIdInfo,&s.id,sizeof(s.id))){if(why)*why=1;if(err)*err=GetLastError();return false;}
    if(!GetFileInformationByHandleEx(h,FileStandardInfo,&s.standard,sizeof(s.standard))){if(why)*why=2;if(err)*err=GetLastError();return false;}
    if(!GetFileInformationByHandleEx(h,FileBasicInfo,&s.basic,sizeof(s.basic))){if(why)*why=3;if(err)*err=GetLastError();return false;}
    if(attrs)*attrs=s.basic.FileAttributes;
    if(s.standard.Directory){if(why)*why=4;return false;}
    if(s.standard.DeletePending){if(why)*why=5;return false;}
    if(s.standard.NumberOfLinks!=1){if(why)*why=6;return false;}
    if(s.basic.FileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DEVICE|
            FILE_ATTRIBUTE_OFFLINE|FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS|FILE_ATTRIBUTE_RECALL_ON_OPEN)){if(why)*why=7;return false;}
    if(s.standard.EndOfFile.QuadPart<0){if(why)*why=8;return false;}
    if(why)*why=0;return true;
}
bool same(const Stamp& a,const Stamp& b) noexcept {
    return a.id.VolumeSerialNumber==b.id.VolumeSerialNumber &&
        std::memcmp(a.id.FileId.Identifier,b.id.FileId.Identifier,16)==0 &&
        a.standard.EndOfFile.QuadPart==b.standard.EndOfFile.QuadPart &&
        a.basic.LastWriteTime.QuadPart==b.basic.LastWriteTime.QuadPart;
}
bool matches_path(LPCWSTR path,const Stamp& expected,uint32_t* why=nullptr,uint32_t* err=nullptr,uint32_t* attrs=nullptr) noexcept {
    if(!path||!*path){if(why)*why=10;return false;}
    Handle h{CreateFileW(path,FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
        nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr)};
    Stamp actual{};
    if(h.value==INVALID_HANDLE_VALUE){if(why)*why=11;if(err)*err=GetLastError();return false;}
    if(!stamp(h.value,actual,why,err,attrs))return false;
    if(!same(expected,actual)){if(why)*why=12;return false;}
    return true;
}
bool same_item(IShellItem* a,IShellItem* b,uint32_t* status=nullptr) noexcept {
    int comparison=1;
    if(!a||!b)return false;
    const HRESULT hr=a->Compare(b,SICHINT_CANONICAL,&comparison);
    if(status)*status=static_cast<uint32_t>(hr);
    return hr==S_OK&&comparison==0;
}
bool absent(LPCWSTR path,uint32_t* status=nullptr) noexcept {
    SetLastError(ERROR_SUCCESS);
    const auto attrs=GetFileAttributesW(path);
    const auto err=GetLastError();
    if(status)*status=err;
    return attrs==INVALID_FILE_ATTRIBUTES&&err==ERROR_FILE_NOT_FOUND;
}
class Sink final:public IFileOperationProgressSink{
    std::atomic<ULONG> refs_{1};
public:
    IShellItem* expected; LPCWSTR path; Stamp before;
    ULONG pre=0,post=0; bool pre_ok=false,post_matches=false;HRESULT deleted=E_FAIL;
    uint32_t pre_flags=UINT32_MAX,pre_compare=UINT32_MAX,pre_path_why=UINT32_MAX,pre_path_error=UINT32_MAX,pre_path_attrs=UINT32_MAX,post_compare=UINT32_MAX;
    ComPtr<IShellItem> recycled;
    Sink(IShellItem* e,LPCWSTR p,Stamp s):expected(e),path(p),before(s){}
    STDMETHODIMP QueryInterface(REFIID iid,void** out) override {
        if(!out)return E_POINTER;*out=nullptr;
        if(iid==IID_IUnknown||iid==__uuidof(IFileOperationProgressSink)){*out=static_cast<IFileOperationProgressSink*>(this);AddRef();return S_OK;}
        return E_NOINTERFACE;
    }
    STDMETHODIMP_(ULONG) AddRef() override{return ++refs_;}
    STDMETHODIMP_(ULONG) Release() override{auto n=--refs_;if(!n)delete this;return n;}
    STDMETHODIMP StartOperations() override{return S_OK;}
    STDMETHODIMP FinishOperations(HRESULT) override{return S_OK;}
    STDMETHODIMP PreRenameItem(DWORD,IShellItem*,LPCWSTR) override{return E_ABORT;}
    STDMETHODIMP PostRenameItem(DWORD,IShellItem*,LPCWSTR,HRESULT,IShellItem*) override{return E_ABORT;}
    STDMETHODIMP PreMoveItem(DWORD,IShellItem*,IShellItem*,LPCWSTR) override{return E_ABORT;}
    STDMETHODIMP PostMoveItem(DWORD,IShellItem*,IShellItem*,LPCWSTR,HRESULT,IShellItem*) override{return E_ABORT;}
    STDMETHODIMP PreCopyItem(DWORD,IShellItem*,IShellItem*,LPCWSTR) override{return E_ABORT;}
    STDMETHODIMP PostCopyItem(DWORD,IShellItem*,IShellItem*,LPCWSTR,HRESULT,IShellItem*) override{return E_ABORT;}
    STDMETHODIMP PreDeleteItem(DWORD flags,IShellItem* item) override {
        ++pre;pre_flags=flags;pre_ok=pre==1&&(flags&TSF_DELETE_RECYCLE_IF_POSSIBLE)!=0&&same_item(item,expected,&pre_compare)&&matches_path(path,before,&pre_path_why,&pre_path_error,&pre_path_attrs);return pre_ok?S_OK:E_ABORT;
    }
    STDMETHODIMP PostDeleteItem(DWORD,IShellItem* item,HRESULT hr,IShellItem* newlyCreated) override {
        ++post;post_matches=post==1&&same_item(item,expected,&post_compare);deleted=hr;recycled=newlyCreated;
        return post_matches?S_OK:E_ABORT;
    }
    STDMETHODIMP PreNewItem(DWORD,IShellItem*,LPCWSTR) override{return E_ABORT;}
    STDMETHODIMP PostNewItem(DWORD,IShellItem*,LPCWSTR,LPCWSTR,DWORD,HRESULT,IShellItem*) override{return E_ABORT;}
    STDMETHODIMP UpdateProgress(UINT,UINT) override{return S_OK;}
    STDMETHODIMP ResetTimer() override{return S_OK;}
    STDMETHODIMP PauseTimer() override{return S_OK;}
    STDMETHODIMP ResumeTimer() override{return S_OK;}
};
struct Apartment{
    HRESULT hr=CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED|COINIT_DISABLE_OLE1DDE);
    ~Apartment(){if(SUCCEEDED(hr))CoUninitialize();}
};
struct TaskMem { void* p=nullptr;~TaskMem(){if(p)CoTaskMemFree(p);} };
}

// Same-user narrowly qualified host thread only. A borrowed source handle
// must allow delete sharing (Shell otherwise cannot move it), but owner
// prohibits concurrent writes; callback recheck narrows, not eliminates,
// the pathname race. PIDL is a bounded in-process Shell observation, not
// guaranteed stable across restart, not a filesystem recycle implementation.
// 0 = not submitted; 1 = recycle observed with matching physical file;
// 2 = submitted/unknown, retain durable intent; 3 = fully-deleted incident.
namespace {
constexpr uint32_t DIAGNOSTIC_V1_COUNT=49;
constexpr uint32_t DIAGNOSTIC_V2_COUNT=72;
constexpr uint32_t DIAGNOSTIC_V3_COUNT=73;
// ITransferSource::RecycleItem documents this explicit success-class
// result. Accept it only for a previously qualified ordinary single leaf,
// and only with an actual newly-created item. Never generic SUCCEEDED(hr).
constexpr bool recycle_leaf_status(HRESULT hr,bool ordinary_leaf,bool newly_created) noexcept{
    return ordinary_leaf&&newly_created&&(hr==S_OK||hr==COPYENGINE_S_DONT_PROCESS_CHILDREN);
}
static_assert(recycle_leaf_status(S_OK,true,true));
static_assert(recycle_leaf_status(COPYENGINE_S_DONT_PROCESS_CHILDREN,true,true));
static_assert(!recycle_leaf_status(S_FALSE,true,true));
static_assert(!recycle_leaf_status(COPYENGINE_S_ALREADY_DONE,true,true));
static_assert(!recycle_leaf_status(COPYENGINE_S_DONT_PROCESS_CHILDREN,false,true));
static_assert(!recycle_leaf_status(COPYENGINE_S_DONT_PROCESS_CHILDREN,true,false));
struct FixedDiagnostic{
    uint32_t values[DIAGNOSTIC_V3_COUNT];uint32_t* destination;uint32_t destination_count;
    FixedDiagnostic(uint32_t* out,uint32_t count):
        destination(count==DIAGNOSTIC_V1_COUNT||count==DIAGNOSTIC_V2_COUNT||count==DIAGNOSTIC_V3_COUNT?out:nullptr),
        destination_count(destination?count:0){
        for(auto& v:values)v=UINT32_MAX;values[0]=destination_count==DIAGNOSTIC_V3_COUNT?3:(destination_count==DIAGNOSTIC_V2_COUNT?2:1);
    }
    ~FixedDiagnostic(){if(destination)std::memcpy(destination,values,destination_count*sizeof(uint32_t));}
    uint32_t stop(uint32_t stage,uint32_t disposition) noexcept{values[1]=stage;values[2]=disposition;return disposition;}
};
// Diagnostic only. The callback PIDL was live-rebound but did not establish
// virtual Recycle Bin membership. Observe a possible backing filesystem item
// without granting recycle/restore authority from a pathname or a directory
// name. Every path string stays inside the private stack/temporary memory.
void probe_unqualified_backing(IShellItem* item,HANDLE original,const Stamp& before,
    const wchar_t* old_path,FixedDiagnostic& d) noexcept{
    auto& v=d.values;v[49]=1;
    // Semantic parent comparison is independent of structural ILFindChild.
    // Known folder lookup returns only one well-known object, not enumeration.
    ComPtr<IShellItem> known_bin,semantic_parent;
    const HRESULT known_hr=SHGetKnownFolderItem(FOLDERID_RecycleBinFolder,KF_FLAG_DEFAULT,nullptr,IID_PPV_ARGS(&known_bin));
    v[64]=static_cast<uint32_t>(known_hr);v[65]=known_bin?1:0;
    const HRESULT parent_hr=item->GetParent(&semantic_parent);
    v[66]=static_cast<uint32_t>(parent_hr);v[67]=semantic_parent?1:0;
    if(known_hr==S_OK&&known_bin&&parent_hr==S_OK&&semantic_parent)
        v[69]=same_item(semantic_parent.Get(),known_bin.Get(),&v[68])?1:0;
    SFGAOF attrs=0;
    const HRESULT attrs_hr=item->GetAttributes(SFGAO_FILESYSTEM|SFGAO_STREAM,&attrs);
    v[70]=static_cast<uint32_t>(attrs_hr);
    if(attrs_hr==S_OK||attrs_hr==S_FALSE)v[71]=attrs&(SFGAO_FILESYSTEM|SFGAO_STREAM);
    // S_FALSE is a partial attribute match, not a generic failure. SIGDN
    // FILESYSPATH is documented only for filesystem items. Stream-only
    // candidates are not pulled, copied, or considered physical evidence.
    if((attrs_hr!=S_OK&&attrs_hr!=S_FALSE)||!(attrs&SFGAO_FILESYSTEM))return;
    PWSTR target=nullptr;
    const HRESULT hr=item->GetDisplayName(SIGDN_FILESYSPATH,&target);
    v[50]=static_cast<uint32_t>(hr);v[51]=target?1:0;
    if(hr!=S_OK||!target)return;
    TaskMem target_mem{target};Stamp held_after{};
    uint32_t ignored_error=UINT32_MAX,ignored_attrs=UINT32_MAX;
    const bool held_ok=stamp(original,held_after,&v[52],&ignored_error,&ignored_attrs);
    v[53]=held_ok&&same(before,held_after)?1:0;
    Handle backing{CreateFileW(target,FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
        nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr)};
    if(backing.value==INVALID_HANDLE_VALUE){v[54]=11;v[55]=GetLastError();return;}
    Stamp backing_stamp{};
    const bool backing_ok=stamp(backing.value,backing_stamp,&v[54],&v[55],&v[56]);
    v[57]=backing_ok&&same(before,backing_stamp)?1:0;
    v[58]=absent(old_path)?1:0;
    // Bounded same-handle final DOS normalized names. The numeric equality
    // evidence is not an independent proof of a protected Recycle Bin
    // backing location, which the virtual known-folder contract does not
    // expose. Do not return the names, infer a SID, or enumerate anything.
    constexpr DWORD cap=32768;
    auto a=std::unique_ptr<wchar_t[]>(new(std::nothrow) wchar_t[cap]);
    auto b=std::unique_ptr<wchar_t[]>(new(std::nothrow) wchar_t[cap]);
    if(!a||!b)return;
    SetLastError(ERROR_SUCCESS);
    DWORD an=GetFinalPathNameByHandleW(original,a.get(),cap,FILE_NAME_NORMALIZED|VOLUME_NAME_DOS);
    v[59]=an;v[60]=(an==0)?GetLastError():ERROR_SUCCESS;
    SetLastError(ERROR_SUCCESS);
    DWORD bn=GetFinalPathNameByHandleW(backing.value,b.get(),cap,FILE_NAME_NORMALIZED|VOLUME_NAME_DOS);
    v[61]=bn;v[62]=(bn==0)?GetLastError():ERROR_SUCCESS;
    v[63]=(an>0&&an<cap&&bn==an&&bn<cap&&std::memcmp(a.get(),b.get(),an*sizeof(wchar_t))==0)?1:0;
}
// Explicit v3 alternative: documented actual callback receipt plus exact
// live physical association. Virtual PIDL-parent representation is recorded
// independently; it does not identify the backing file or prove restoration.
// No acceptance from a path prefix, a generic success HRESULT, or content
// alone. The external owner must additionally verify held bytes and preserve
// the durable armed intent; PIDL durability/restore authority remain unknown.
constexpr bool qualified_v3_association(const uint32_t* v) noexcept{
    return v[0]==3&&v[13]==0&&v[14]==0&&v[15]==0&&v[16]==1&&v[17]!=UINT32_MAX&&(v[17]&TSF_DELETE_RECYCLE_IF_POSSIBLE)!=0&&
        v[18]==1&&v[19]==0&&v[20]==0&&v[23]==1&&v[24]==1&&v[25]==0&&
        recycle_leaf_status(static_cast<HRESULT>(v[26]),true,v[27]==1)&&
        v[40]==0&&v[41]==1&&v[42]>sizeof(USHORT)&&v[42]<=65536&&v[43]==0&&v[44]==1&&v[45]<=1&&
        v[46]==0&&v[47]==0&&v[48]==1&&v[49]==1&&v[50]==0&&v[51]==1&&v[52]==0&&v[53]==1&&
        v[54]==0&&v[56]!=UINT32_MAX&&!(v[56]&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DEVICE|
            FILE_ATTRIBUTE_OFFLINE|FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS|FILE_ATTRIBUTE_RECALL_ON_OPEN))&&v[57]==1&&v[58]==1&&
        v[59]>0&&v[59]<32768&&v[60]==0&&v[61]==v[59]&&v[62]==0&&v[63]==1&&
        v[64]==0&&v[65]==1&&v[66]==0&&v[67]==1&&((v[68]==0&&v[69]==1)||(v[68]==1&&v[69]==0))&&
        v[70]==0&&v[71]==(SFGAO_FILESYSTEM|SFGAO_STREAM);
}
constexpr std::array<uint32_t,DIAGNOSTIC_V3_COUNT> fake_v3_association() noexcept{
    std::array<uint32_t,DIAGNOSTIC_V3_COUNT> v{};
    for(auto& x:v)x=UINT32_MAX;
    v[0]=3;v[13]=0;v[14]=0;v[15]=0;v[16]=1;v[17]=0x280;v[18]=1;v[19]=0;v[20]=0;
    v[23]=1;v[24]=1;v[25]=0;v[26]=0x00270008;v[27]=1;
    v[40]=0;v[41]=1;v[42]=451;v[43]=0;v[44]=1;v[45]=0;v[46]=0;v[47]=0;v[48]=1;
    v[49]=1;v[50]=0;v[51]=1;v[52]=0;v[53]=1;v[54]=0;v[56]=32;v[57]=1;v[58]=1;
    v[59]=78;v[60]=0;v[61]=78;v[62]=0;v[63]=1;v[64]=0;v[65]=1;v[66]=0;v[67]=1;
    v[68]=1;v[69]=0;v[70]=0;v[71]=SFGAO_FILESYSTEM|SFGAO_STREAM;
    return v;
}
constexpr bool reject_each_missing_v3_field() noexcept{
    constexpr uint32_t required[]={0,13,14,15,16,17,18,19,20,23,24,25,26,27,40,41,42,43,44,45,46,47,48,
        49,50,51,52,53,54,56,57,58,59,60,61,62,63,64,65,66,67,68,69,70,71};
    // For callback flags UINT32_MAX would contain the required bit; test
    // missing flag separately without assuming other flag meanings.
    for(auto field:required){
        auto v=fake_v3_association();v[field]=field==17?0:UINT32_MAX;
        if(qualified_v3_association(v.data()))return false;
    }
    return true;
}
static_assert(qualified_v3_association(fake_v3_association().data()));
static_assert(reject_each_missing_v3_field());
constexpr bool reject_contradictory_v3_fields() noexcept{
    auto v=fake_v3_association();v[56]=FILE_ATTRIBUTE_REPARSE_POINT;
    if(qualified_v3_association(v.data()))return false;
    v=fake_v3_association();v[68]=S_FALSE;v[69]=1;
    if(qualified_v3_association(v.data()))return false;
    v=fake_v3_association();v[68]=S_OK;v[69]=0;
    if(qualified_v3_association(v.data()))return false;
    v=fake_v3_association();v[26]=COPYENGINE_S_ALREADY_DONE;
    if(qualified_v3_association(v.data()))return false;
    v=fake_v3_association();v[71]=SFGAO_STREAM;
    if(qualified_v3_association(v.data()))return false;
    v=fake_v3_association();v[61]=v[59]+1;
    return !qualified_v3_association(v.data());
}
static_assert(reject_contradictory_v3_fields());

uint32_t recycle_leaf_impl(const wchar_t* path,HANDLE original,const uint64_t volume,const uint8_t* file_id,
    uint64_t bytes,uint8_t* pidl,uint32_t pidl_capacity,uint32_t* pidl_size,uint32_t* diagnostic,uint32_t diagnostic_count) noexcept {
    FixedDiagnostic d(diagnostic,diagnostic_count);
    auto& v=d.values;
    if(!pidl_size)return d.stop(1,0);*pidl_size=0;
    if(!path||!*path||!original||original==INVALID_HANDLE_VALUE||!file_id||!pidl||
        pidl_capacity==0||pidl_capacity>65536||!volume)return d.stop(1,0);
    Stamp before{};
    if(!stamp(original,before,&v[3],&v[4],&v[5]))return d.stop(2,0);
    if(before.id.VolumeSerialNumber!=volume||std::memcmp(before.id.FileId.Identifier,file_id,16)!=0||
        static_cast<uint64_t>(before.standard.EndOfFile.QuadPart)!=bytes)return d.stop(3,0);
    if(!matches_path(path,before,&v[6],&v[7]))return d.stop(4,0);
    Apartment apartment;v[8]=static_cast<uint32_t>(apartment.hr);if(FAILED(apartment.hr))return d.stop(5,0);
    ComPtr<IShellItem> item;
    HRESULT hr=SHCreateItemFromParsingName(path,nullptr,IID_PPV_ARGS(&item));v[9]=static_cast<uint32_t>(hr);
    if(FAILED(hr))return d.stop(6,0);
    ComPtr<IFileOperation> operation;
    hr=CoCreateInstance(CLSID_FileOperation,nullptr,CLSCTX_INPROC_SERVER,IID_PPV_ARGS(&operation));v[10]=static_cast<uint32_t>(hr);
    if(FAILED(hr))return d.stop(7,0);
    hr=operation->SetOperationFlags(FOFX_RECYCLEONDELETE|FOF_SILENT|FOF_NOERRORUI|FOFX_EARLYFAILURE);v[11]=static_cast<uint32_t>(hr);
    if(FAILED(hr))return d.stop(8,0);
    auto raw=new(std::nothrow) Sink(item.Get(),path,before);if(!raw)return d.stop(9,0);
    ComPtr<IFileOperationProgressSink> sink;sink.Attach(raw);
    if(!matches_path(path,before,&v[6],&v[7]))return d.stop(10,0);
    hr=operation->DeleteItem(item.Get(),sink.Get());v[12]=static_cast<uint32_t>(hr);
    if(FAILED(hr))return d.stop(11,0);
    const HRESULT perform=operation->PerformOperations();BOOL aborted=TRUE;
    const HRESULT abort_hr=operation->GetAnyOperationsAborted(&aborted);
    v[13]=static_cast<uint32_t>(perform);v[14]=static_cast<uint32_t>(abort_hr);v[15]=aborted?1:0;
    v[16]=raw->pre;v[17]=raw->pre_flags;v[18]=raw->pre_ok?1:0;v[19]=raw->pre_compare;
    v[20]=raw->pre_path_why;v[21]=raw->pre_path_error;v[22]=raw->pre_path_attrs;
    v[23]=raw->post;v[24]=raw->post_matches?1:0;v[25]=raw->post_compare;
    v[26]=static_cast<uint32_t>(raw->deleted);v[27]=raw->recycled?1:0;
    // Exact independent observation of the actual per-item callback result,
    // BEFORE filesystem path qualification. A virtual Shell item may provide
    // a PIDL but no FILESYSPATH: that remains Unknown, not physical proof.
    // New exact diagnostic-only opt-in: old ABI keeps prior S_OK-only
    // gate and original final PIDL behavior. No extra query in legacy mode.
    const bool qualified_opt_in=d.destination!=nullptr;
    PIDLIST_ABSOLUTE direct=nullptr;TaskMem direct_mem{};uint32_t direct_size=0;bool direct_identity=false;
    if(qualified_opt_in&&raw->post==1&&raw->post_matches&&
        recycle_leaf_status(raw->deleted,true,raw->recycled.Get()!=nullptr)){
        const HRESULT direct_hr=SHGetIDListFromObject(raw->recycled.Get(),&direct);
        v[40]=static_cast<uint32_t>(direct_hr);v[41]=direct?1:0;
        if(direct_hr==S_OK&&direct){
            direct_mem.p=direct;direct_size=ILGetSize(direct);v[42]=direct_size;
            if(direct_size>sizeof(USHORT)&&direct_size<=65536){
                PIDLIST_ABSOLUTE bin=nullptr;
                const HRESULT bin_hr=SHGetKnownFolderIDList(FOLDERID_RecycleBinFolder,KF_FLAG_DEFAULT,nullptr,&bin);
                v[43]=static_cast<uint32_t>(bin_hr);v[44]=bin?1:0;
                if(bin_hr==S_OK&&bin){
                    TaskMem bin_mem{bin};const auto bin_size=ILGetSize(bin);
                    if(bin_size>sizeof(USHORT)&&bin_size<=65536){
                        const auto relative=ILFindChild(bin,direct);
                        v[45]=(relative&&ILGetSize(relative)>sizeof(USHORT))?1:0;
                    }
                }
                ComPtr<IShellItem> rebound;
                const HRESULT rebind_hr=SHCreateItemFromIDList(direct,IID_PPV_ARGS(&rebound));
                v[46]=static_cast<uint32_t>(rebind_hr);
                if(rebind_hr==S_OK&&rebound)v[48]=same_item(raw->recycled.Get(),rebound.Get(),&v[47])?1:0;
                direct_identity=v[45]==1&&v[48]==1;
            }
        }
    }
    if(raw->post==1&&raw->post_matches&&raw->deleted==S_OK&&!raw->recycled)return d.stop(12,3);
    if(perform!=S_OK)return d.stop(13,2);
    if(abort_hr!=S_OK)return d.stop(14,2);
    if(aborted)return d.stop(15,2);
    if(!raw->pre_ok||raw->pre!=1)return d.stop(16,2);
    if(raw->post!=1||!raw->post_matches)return d.stop(17,2);
    if(!qualified_opt_in){
        if(raw->deleted!=S_OK)return d.stop(18,2);
        if(!raw->recycled)return d.stop(19,2);
    }else{
        if(!raw->recycled)return d.stop(19,2);
        if(!recycle_leaf_status(raw->deleted,true,true))return d.stop(18,2);
        if(!direct||!direct_mem.p)return d.stop(25,2);
        if(!direct_size||direct_size>pidl_capacity)return d.stop(26,2);
        if(d.destination_count==DIAGNOSTIC_V3_COUNT){
            // Explicit v3 proof is separate from the virtual namespace
            // representation gate. It requires the documented callback and
            // exact direct rebind plus the actual retained-file association.
            probe_unqualified_backing(raw->recycled.Get(),original,before,path,d);
            v[72]=qualified_v3_association(v)?1:0;
            if(v[72]!=1)return d.stop(29,2);
        }else if(!direct_identity){
            // v2 diagnostic observation only, never a disposition upgrade.
            // v1 and old ABI retain exactly their earlier behavior.
            if(d.destination_count==DIAGNOSTIC_V2_COUNT)
                probe_unqualified_backing(raw->recycled.Get(),original,before,path,d);
            return d.stop(28,2);
        }
    }
    PWSTR target=nullptr;
    hr=raw->recycled->GetDisplayName(SIGDN_FILESYSPATH,&target);v[28]=static_cast<uint32_t>(hr);v[29]=target?1:0;
    if(hr!=S_OK||!target)return d.stop(20,2);
    TaskMem target_mem{target};Stamp held_after{};
    if(!stamp(original,held_after,&v[30],&v[31],&v[32]))return d.stop(21,2);
    if(!same(before,held_after))return d.stop(22,2);
    if(!matches_path(target,before,&v[33],&v[34],&v[35]))return d.stop(23,2);
    if(!absent(path,&v[36]))return d.stop(24,2);
    if(!qualified_opt_in){
        PIDLIST_ABSOLUTE actual=nullptr;
        hr=SHGetIDListFromObject(raw->recycled.Get(),&actual);v[37]=static_cast<uint32_t>(hr);v[38]=actual?1:0;
        if(hr!=S_OK||!actual)return d.stop(25,2);
        TaskMem pidl_mem{actual};
        auto n=ILGetSize(actual);v[39]=n;
        if(!n||n>pidl_capacity)return d.stop(26,2);
        std::memcpy(pidl,actual,n);*pidl_size=n;return d.stop(27,1);
    }
    // Publish only the very same direct PIDL already qualified above,
    // never a name-based newly enumerated or second guessed object.
    v[37]=v[40];v[38]=v[41];v[39]=v[42];
    std::memcpy(pidl,direct,direct_size);*pidl_size=direct_size;return d.stop(27,1);
}
}
extern "C" uint32_t cs_wps_shell_recycle_leaf_candidate(
    const wchar_t* path,HANDLE original,const uint64_t volume,const uint8_t* file_id,
    uint64_t bytes,uint8_t* pidl,uint32_t pidl_capacity,uint32_t* pidl_size) noexcept {
    return recycle_leaf_impl(path,original,volume,file_id,bytes,pidl,pidl_capacity,pidl_size,nullptr,0);
}
// Optional fixed numeric diagnostic; no paths, filenames, returned Shell PIDL,
// content, or identity bytes in diagnostic slots. Unobserved=UINT32_MAX.
extern "C" uint32_t cs_wps_shell_recycle_leaf_candidate_diagnostic_v1(
    const wchar_t* path,HANDLE original,const uint64_t volume,const uint8_t* file_id,
    uint64_t bytes,uint8_t* pidl,uint32_t pidl_capacity,uint32_t* pidl_size,
    uint32_t* diagnostic,uint32_t diagnostic_count) noexcept {
    // Refuse malformed opt-in before any Shell operation; do not silently
    // downgrade to the old ABI or execute with a truncated numeric receipt.
    if(!diagnostic||diagnostic_count!=DIAGNOSTIC_V1_COUNT){if(pidl_size)*pidl_size=0;return 0;}
    return recycle_leaf_impl(path,original,volume,file_id,bytes,pidl,pidl_capacity,pidl_size,diagnostic,diagnostic_count);
}

// Versioned exact72 numeric diagnostics. New backing observation only after
// original positive candidate gates and failed virtual namespace proof.
// A readable backing file never converts stage28 to disposition1.
extern "C" uint32_t cs_wps_shell_recycle_leaf_candidate_diagnostic_v2(
    const wchar_t* path,HANDLE original,const uint64_t volume,const uint8_t* file_id,
    uint64_t bytes,uint8_t* pidl,uint32_t pidl_capacity,uint32_t* pidl_size,
    uint32_t* diagnostic,uint32_t diagnostic_count) noexcept {
    if(!diagnostic||diagnostic_count!=DIAGNOSTIC_V2_COUNT){if(pidl_size)*pidl_size=0;return 0;}
    return recycle_leaf_impl(path,original,volume,file_id,bytes,pidl,pidl_capacity,pidl_size,diagnostic,diagnostic_count);
}

// New exact73 v3 opt-in only. Old ABI/v1/v2 behavior remains unchanged.
// Explicit physical association + documented Shell receipt, not durable
// recycle item identity or restore completion. No authorization to retry.
extern "C" uint32_t cs_wps_shell_recycle_leaf_candidate_diagnostic_v3(
    const wchar_t* path,HANDLE original,const uint64_t volume,const uint8_t* file_id,
    uint64_t bytes,uint8_t* pidl,uint32_t pidl_capacity,uint32_t* pidl_size,
    uint32_t* diagnostic,uint32_t diagnostic_count) noexcept {
    if(!diagnostic||diagnostic_count!=DIAGNOSTIC_V3_COUNT){if(pidl_size)*pidl_size=0;return 0;}
    return recycle_leaf_impl(path,original,volume,file_id,bytes,pidl,pidl_capacity,pidl_size,diagnostic,diagnostic_count);
}
#include "wps_shell_restore_owned_fixture.h"
