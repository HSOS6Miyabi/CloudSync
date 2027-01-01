#pragma once
// Included inside main.cpp's implementation namespace after storage_settings.h.
// All operations except the native picker run off the UI thread.
namespace processor_keys {
enum class State { Unsupported, Empty, Ready, Missing, Error, External };
using Bytes=std::vector<uint8_t>;
using Handle=process_runner::UniqueHandle;
using Text=std::wstring;
constexpr wchar_t primary[]=L"transform_crypt_password";
constexpr wchar_t secondary[]=L"transform_crypt_password2";
inline void require(bool ok){if(!ok)throw std::runtime_error("Key operation unavailable");}
template<class T> inline void erase_secret(T& data) noexcept {
    if(!data.empty())SecureZeroMemory(data.data(),data.size()*sizeof(typename T::value_type));
    data.clear();
}
template<class T> struct Wipe {T& data;~Wipe(){erase_secret(data);}};
struct Keys {
    Text password,salt;
    ~Keys(){erase_secret(password);erase_secret(salt);}
};
inline Text picker(HWND parent,bool save) noexcept try {
    com_ptr<IFileDialog> dialog;
    if(save){
        auto d=create_instance<IFileSaveDialog>(CLSID_FileSaveDialog);
        check_hresult(d->SetFileName(L"CloudSync.cskey"));
        dialog=d.as<IFileDialog>();
    }else dialog=create_instance<IFileOpenDialog>(CLSID_FileOpenDialog).as<IFileDialog>();
    COMDLG_FILTERSPEC filter{L"CloudSync (*.cskey)",L"*.cskey"};
    check_hresult(dialog->SetFileTypes(1,&filter));
    check_hresult(dialog->SetDefaultExtension(L"cskey"));
    DWORD flags=0;check_hresult(dialog->GetOptions(&flags));
    flags|=FOS_FORCEFILESYSTEM|FOS_PATHMUSTEXIST|FOS_DONTADDTORECENT|FOS_NOCHANGEDIR|FOS_NODEREFERENCELINKS;
    if(!save)flags|=FOS_FILEMUSTEXIST;
    check_hresult(dialog->SetOptions(flags));
    check_hresult(dialog->Show(parent));
    com_ptr<IShellItem> item;check_hresult(dialog->GetResult(item.put()));
    PWSTR raw=nullptr;check_hresult(item->GetDisplayName(SIGDN_FILESYSPATH,&raw));
    struct Free {PWSTR p;~Free(){CoTaskMemFree(p);}} release{raw};
    return Text(raw);
}catch(...){return {};}
inline void local_path(fs::path const& p){
    auto const& s=p.native();
    require(p.is_absolute()&&s.size()>3&&s.size()<32000&&s[1]==L':'&&s[2]==L'\\'&&s.find(L':',2)==Text::npos&&
        s.find(L'\0')==Text::npos&&p.lexically_normal()==p&&!p.filename().empty());
    auto drive=GetDriveTypeW(p.root_path().c_str());
    require(drive==DRIVE_FIXED||drive==DRIVE_REMOVABLE);
    for(auto folder=p.parent_path();folder!=p.root_path();folder=folder.parent_path()){
        DWORD attr=GetFileAttributesW(folder.c_str());
        require(attr!=INVALID_FILE_ATTRIBUTES&&(attr&FILE_ATTRIBUTE_DIRECTORY)&&!(attr&FILE_ATTRIBUTE_REPARSE_POINT));
    }
}
inline BY_HANDLE_FILE_INFORMATION inspect(HANDLE file){
    BY_HANDLE_FILE_INFORMATION info{};
    require(GetFileType(file)==FILE_TYPE_DISK&&GetFileInformationByHandle(file,&info)&&info.nNumberOfLinks==1&&
        !(info.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_OFFLINE|
          FILE_ATTRIBUTE_RECALL_ON_OPEN|FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS)));
    return info;
}
// A single outstanding request owns its storage until the completion packet,
// including cancellation. No blocking file-data fallback.
inline void transfer(HANDLE file,uint8_t* data,DWORD length,bool writing){
    Handle port(CreateIoCompletionPort(file,nullptr,1,1));require(bool(port));
    DWORD offset=0;
    while(offset<length){
        OVERLAPPED ov{};ov.Offset=offset;
        BOOL issued=writing?WriteFile(file,data+offset,length-offset,nullptr,&ov):
                            ReadFile(file,data+offset,length-offset,nullptr,&ov);
        require(issued||GetLastError()==ERROR_IO_PENDING);
        OVERLAPPED* done=nullptr;DWORD n=0;ULONG_PTR key=0;
        BOOL ok=GetQueuedCompletionStatus(port.get(),&n,&key,&done,15000);
        if(!done){
            CancelIoEx(file,&ov);
            GetQueuedCompletionStatus(port.get(),&n,&key,&done,INFINITE);
            require(false);
        }
        require(ok&&done==&ov&&key==1&&n&&n<=length-offset);
        offset+=n;
    }
}
inline void read_bytes(fs::path const& path,Bytes& out,DWORD cap){
    local_path(path);
    Handle file(CreateFileW(path.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,
        FILE_FLAG_OVERLAPPED|FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
    auto info=inspect(file.get());
    require(!info.nFileSizeHigh&&info.nFileSizeLow&&info.nFileSizeLow<=cap);
    out.resize(info.nFileSizeLow);
    transfer(file.get(),out.data(),info.nFileSizeLow,false);
}
inline void publish(fs::path const& path,void const* bytes,size_t size,Bytes const* prior=nullptr){
    local_path(path);
    require(size&&size<=(prior?1048576u:16384u));
    auto stage=path.parent_path()/(storage_id()+L".tmp");
    Handle file(CreateFileW(stage.c_str(),GENERIC_WRITE|FILE_READ_ATTRIBUTES|DELETE,0,nullptr,CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL|FILE_FLAG_WRITE_THROUGH|FILE_FLAG_OVERLAPPED|FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
    require(bool(file));
    try{
        inspect(file.get());
        transfer(file.get(),static_cast<uint8_t*>(const_cast<void*>(bytes)),static_cast<DWORD>(size),true);
        // Rename the open handle, never a path that could have been swapped.
        auto len=static_cast<DWORD>(path.native().size()*sizeof(wchar_t));
        Bytes rename(sizeof(FILE_RENAME_INFO)+len,0);
        auto info=reinterpret_cast<FILE_RENAME_INFO*>(rename.data());
        info->ReplaceIfExists=prior?TRUE:FALSE;
        info->FileNameLength=len;
        memcpy(info->FileName,path.c_str(),len);
        if(prior){
            Bytes observed;Wipe<Bytes> wipe{observed};
            read_bytes(path,observed,1048576);
            require(observed==*prior);
        }
        require(SetFileInformationByHandle(file.get(),FileRenameInfo,info,static_cast<DWORD>(rename.size()))!=FALSE);
    }catch(...){
        FILE_DISPOSITION_INFO discard{TRUE};
        SetFileInformationByHandle(file.get(),FileDispositionInfo,&discard,sizeof(discard));
        throw;
    }
}
inline StorageJson config(Text const& path,Bytes& bytes){
    read_bytes(path,bytes,1048576);
    std::string_view raw(reinterpret_cast<char const*>(bytes.data()),bytes.size());
    if(raw.starts_with("\xef\xbb\xbf"))raw.remove_prefix(3);
    return StorageJson::Parse(to_hstring(raw));
}
inline int byte_count(Text const& s,int limit=4096){
    if(s.empty())return 0;
    require(s.size()<=static_cast<size_t>(limit)&&s.find(L'\0')==Text::npos);
    auto n=WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,s.data(),static_cast<int>(s.size()),nullptr,0,nullptr,nullptr);
    require(n>0&&n<=limit);
    return n;
}
// The role marker keeps unrelated DPAPI references out of the reader.
// The protected description authenticates the exact pair, role and owner.
inline bool tagged(Text const& name){
    return managed_storage_secret(name)&&name.starts_with(L"CLOUDSYNC_UI_STORAGE_C5A1D0A1");
}
inline Text reference(){
    return Text(storage_secret_prefix)+L"C5A1D0A1"+storage_id().substr(8);
}
inline Text purpose(Text const& path,StorageMap const& refs,Text const& field){
    require(tagged(refs.at(primary))&&(!refs.contains(secondary)||tagged(refs.at(secondary))));
    return Text(keyPurposePrefix)+profileId+L"|"+fs::path(path).lexically_normal().wstring()+L"|"+
        refs.at(primary)+L"|"+(refs.contains(secondary)?refs.at(secondary):Text{})+L"|"+field;
}
inline bool value(Text const& path,StorageJson const& json,StorageMap const& refs,wchar_t const* key,Text& output){
    if(auto it=refs.find(key);it!=refs.end()){
        auto const& name=it->second;
        if(!name.empty()){
            require(storage_env_name(name));
            for(auto const& [k,v]:refs)require(k==key||_wcsicmp(v.c_str(),name.c_str())!=0);
            require(tagged(name));
            output=load_secret(name.c_str(),purpose(path,refs,key).c_str());
            return byte_count(output)>0;
        }
    }
    if(json.HasKey(L"options")){
        auto options=json.GetNamedObject(L"options");
        if(options.HasKey(key))output=Text(options.GetNamedString(key));
    }
    byte_count(output);
    return true;
}
inline bool supports_transform_backend(std::wstring_view backend) noexcept {
    return backend == L"local" || backend == L"wps" || backend == L"onedrive" || backend == L"google-drive" ||
           backend == L"s3" || backend == L"webdav" || backend == L"ftp" ||
           backend == L"ftps" || backend == L"sftp";
}
inline State inspect_config(Text const& path,StorageJson const& json,Keys& keys){
    if(!supports_transform_backend(json.GetNamedString(L"backend")))return State::Unsupported;
    if(json.HasKey(L"options")){
        auto options=json.GetNamedObject(L"options");
        if(options.GetNamedString(L"track_original_recovery",L"false")!=L"false"||
           options.GetNamedString(L"restore_returned_original",L"false")!=L"false")return State::Unsupported;
    }
    auto refs=storage_map(json,L"credentials");
    bool scoped=false,external=false;
    for(auto key:{primary,secondary})if(refs.contains(key)&&!refs.at(key).empty()){
        if(tagged(refs.at(key)))scoped=true;else external=true;
    }
    if(external)return scoped?State::Error:State::External;
    if(scoped&&json.HasKey(L"options")){
        auto options=json.GetNamedObject(L"options");
        require(!options.HasKey(primary)&&!options.HasKey(secondary));
    }
    auto first=value(path,json,refs,primary,keys.password);
    auto second=value(path,json,refs,secondary,keys.salt);
    if(!first||!second)return State::Missing;
    if(!keys.password.empty())return State::Ready;
    return keys.salt.empty()?State::Empty:State::Missing;
}
inline State query(Text const& storage) noexcept try {
    if(storage.empty())return State::Unsupported;
    Bytes bytes;Wipe<Bytes> wipe{bytes};Keys keys;
    return inspect_config(storage,config(storage,bytes),keys);
}catch(...){return State::Error;}
// TransformPolicyV2 delegates an empty rule list to TransformConfigV2.
// That binding includes the pair only if encryption is enabled. The agent
// independently checks the current database binding before publication.
inline bool neutral(StorageJson const& json){
    if(!supports_transform_backend(json.GetNamedString(L"backend")))return false;
    if(!json.HasKey(L"options"))return true;
    auto opts=json.GetNamedObject(L"options");
    if(opts.HasKey(L"transform_encrypt")){
        Text raw(opts.GetNamedString(L"transform_encrypt"));
        auto begin=raw.find_first_not_of(L" \r\n\t");
        if(begin==Text::npos||raw.find(L'\0')!=Text::npos)return false;
        auto v=raw.substr(begin,raw.find_last_not_of(L" \r\n\t")-begin+1);
        if(_wcsicmp(v.c_str(),L"off")&&_wcsicmp(v.c_str(),L"false")&&_wcsicmp(v.c_str(),L"no")&&v!=L"0")return false;
    }
    if(!opts.HasKey(L"transform_rules"))return true;
    auto raw=opts.GetNamedString(L"transform_rules");
    return Text(raw).find_first_not_of(L" \r\n\t")==Text::npos||
           Windows::Data::Json::JsonArray::Parse(raw).Size()==0;
}
inline bool preparable(Text const& storage) noexcept try {
    Bytes bytes;Wipe<Bytes> wipe{bytes};
    return neutral(config(storage,bytes));
}catch(...){return false;}
inline void field(Bytes& request,Text const& text,int limit=4096){
    auto n=byte_count(text,limit);
    require(request.size()+4+n<=desktop_ipc::MAX_REQUEST_PAYLOAD);
    for(int shift=0;shift<32;shift+=8)request.push_back(static_cast<uint8_t>(n>>shift));
    if(!n)return;
    auto start=request.size();request.resize(start+n);
    require(WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,text.data(),static_cast<int>(text.size()),
        reinterpret_cast<char*>(request.data()+start),n,nullptr,nullptr)==n);
}
inline void decode(Bytes const& b,size_t& pos,Text& out){
    require(pos<=b.size()&&b.size()-pos>=4);
    uint32_t n=0;
    for(int shift=0;shift<32;shift+=8)n|=uint32_t(b[pos++])<<shift;
    require(n<=4096&&n<=b.size()-pos);
    if(!n)return;
    out.resize(n);
    auto count=MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,reinterpret_cast<char const*>(b.data()+pos),
        static_cast<int>(n),out.data(),static_cast<int>(n));
    require(count>0);out.resize(count);pos+=n;
    require(byte_count(out)==static_cast<int>(n));
}
inline bool envelope(Bytes const& b){
    return b.size()>9&&b.size()<=16384&&memcmp(b.data(),"CSKEYBAK",8)==0&&b[8]==1;
}
inline void exchange_key(Text const& passphrase,Keys const& input,Bytes const& encrypted,Bytes& result){
    auto size=byte_count(passphrase);
    require(size>=1&&size<=1024);
    bool exporting=encrypted.empty();
    require(exporting?!input.password.empty():envelope(encrypted));
    Bytes request;Wipe<Bytes> wipe{request};
    request.reserve(1+16+1024+8192+16384);
    request.push_back(exporting?1:2);
    field(request,passphrase);field(request,input.password);field(request,input.salt);
    for(int shift=0;shift<32;shift+=8)request.push_back(static_cast<uint8_t>(encrypted.size()>>shift));
    request.insert(request.end(),encrypted.begin(),encrypted.end());
    Text error;
    require(desktop_ipc::detail::call_concurrent(desktop_ipc::OP_PROCESSOR_KEY_BACKUP,request,result,error,60000));
}
inline void backup_path(Text const& path,Text const& workspace){
    require(!workspace.empty()&&fs::path(workspace).is_absolute()&&!setup_ui::path_within(path,workspace));
    require(_wcsicmp(fs::path(path).extension().c_str(),L".cskey")==0);
    local_path(path);
    // Resolve existing directories as well as the displayed spelling, including
    // short directory names. Never open an existing destination for overwrite.
    auto directory=fs::canonical(fs::path(path).parent_path());
    require(!setup_ui::path_within(directory.wstring(),fs::weakly_canonical(workspace).wstring()));
}
inline bool backup(Text const& storage,Text const& passphrase,Text const& path,Text const& workspace) noexcept try {
    backup_path(path,workspace);
    Bytes original,result;Wipe<Bytes> wipe{original},clear{result};Keys keys;
    require(inspect_config(storage,config(storage,original),keys)==State::Ready);
    require(passphrase!=keys.password&&(keys.salt.empty()||passphrase!=keys.salt));
    exchange_key(passphrase,keys,{},result);
    require(envelope(result));
    Bytes verify;Wipe<Bytes> clearVerify{verify};
    read_bytes(storage,verify,1048576);require(verify==original);
    publish(path,result.data(),result.size());
    return true;
}catch(...){return false;}
inline bool bound(Text const& state){
    require(!state.empty()&&fs::path(state).is_absolute());
    if(GetFileAttributesW((fs::path(state)/L"wps-sync.db").c_str())!=INVALID_FILE_ATTRIBUTES)return true;
    auto err=GetLastError();
    require(err==ERROR_FILE_NOT_FOUND||err==ERROR_PATH_NOT_FOUND);
    return false;
}
inline void verify_binding(Text const& workspace,Text const& state,Text const& storage,
                           Text const& password,Text const& salt,bool inactive){
    Bytes request,response;Wipe<Bytes> wipe{request},clear{response};
    request.reserve(desktop_ipc::MAX_REQUEST_PAYLOAD);
    request.push_back(3);
    field(request,workspace,32768);field(request,state,32768);field(request,storage,32768);
    // An inactive binding contains neither secret. Keep both local when
    // checking that a prepared key would leave the existing format unchanged.
    if(inactive){field(request,{});field(request,{});}
    else{field(request,password);field(request,salt);}
    Text error;
    require(desktop_ipc::detail::call_concurrent(desktop_ipc::OP_PROCESSOR_KEY_BACKUP,request,response,error,60000));
    require(response.size()==1&&response[0]==(inactive?2:1));
}
inline void store(Text const& storage,Text const& password,Text const& salt,Text const& state,
                  Text const& workspace,Bytes const* recovery){
    require(byte_count(password)>=1);byte_count(salt);
    static std::mutex writes;
    std::lock_guard<std::mutex> guard(writes);
    Bytes bytes;Wipe<Bytes> wipe{bytes};Keys old;
    auto json=config(storage,bytes);
    require(!recovery||*recovery==bytes);
    auto status=inspect_config(storage,json,old);
    require(status==State::Empty||(status==State::Missing&&recovery));
    require((old.password.empty()||old.password==password)&&(old.salt.empty()||old.salt==salt));
    const bool isWps=json.GetNamedString(L"backend")==L"wps";
    const bool inactive=neutral(json);
    const bool linked=isWps&&bound(state);
    Handle index;
    if(isWps&&linked&&!inactive&&status==State::Missing&&recovery){
        // Hold the same index entry only when restoring a lost active key on a
        // bound encrypted WPS workspace. Setting a new key on an existing plain
        // workspace is now allowed anytime across all storage backends.
        index.reset(CreateFileW((fs::path(state)/L"wps-sync.db").c_str(),FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
        inspect(index.get());
        verify_binding(workspace,state,storage,password,salt,inactive);
    }else if(isWps&&!linked){
        // Never restore lost active WPS credentials without a trusted binding.
        require(inactive||status!=State::Missing);
    }else if(!isWps&&status==State::Missing&&recovery){
        // Non-WPS transform backends verify state path presence without wps-sync.db.
        require(!state.empty()&&fs::path(state).is_absolute());
    }
    auto references=storage_map(json,L"credentials");
    // Keep unrelated references, notably the sign-in cookie, byte-for-byte.
    auto first=reference();
    auto second=reference();
    references[primary]=first;
    if(salt.empty())references.erase(secondary);else references[secondary]=second;
    json.Insert(L"credentials",storage_object(references));
    if(json.HasKey(L"options")){
        auto options=json.GetNamedObject(L"options");
        if(options.HasKey(primary))options.Remove(primary);
        if(options.HasKey(secondary))options.Remove(secondary);
    }
    auto encoded=to_string(json.Stringify());Wipe<std::string> clear{encoded};
    auto profile=Text(settingsKey);
    bool savedFirst=false,savedSecond=false;
    try{
        save_secret(password,first.c_str(),purpose(storage,references,primary).c_str());savedFirst=true;
        if(!salt.empty()){save_secret(salt,second.c_str(),purpose(storage,references,secondary).c_str());savedSecond=true;}
        Keys check;
        require(profile==settingsKey&&inspect_config(storage,json,check)==State::Ready&&check.password==password&&check.salt==salt);
        require(!isWps||bound(state)==linked);
        publish(storage,encoded.data(),encoded.size(),&bytes);
    }catch(...){
        if(savedFirst)RegDeleteKeyValueW(HKEY_CURRENT_USER,profile.c_str(),first.c_str());
        if(savedSecond)RegDeleteKeyValueW(HKEY_CURRENT_USER,profile.c_str(),second.c_str());
        throw;
    }
}
inline bool set(Text const& storage,Text const& password,Text const& salt,Text const& state,Text const& workspace) noexcept try {
    store(storage,password,salt,state,workspace,nullptr);return true;
}catch(...){return false;}
inline bool restore(Text const& storage,Text const& passphrase,Text const& path,Text const& workspace,Text const& state) noexcept try {
    backup_path(path,workspace);
    Bytes original;Wipe<Bytes> clearOriginal{original};Keys existing;
    auto status=inspect_config(storage,config(storage,original),existing);
    require(status==State::Missing||status==State::Empty);
    Bytes encrypted,response;Wipe<Bytes> clear{response};Keys keys;
    read_bytes(path,encrypted,16384);require(envelope(encrypted));
    exchange_key(passphrase,keys,encrypted,response);
    size_t pos=0;decode(response,pos,keys.password);decode(response,pos,keys.salt);
    require(pos==response.size());
    store(storage,keys.password,keys.salt,state,workspace,&original);
    return true;
}catch(...){return false;}
#ifdef CLOUDSYNC_RECOVERY_UI_TEST
// Invoked only under SmokeIsolation. Requires the paired agent beside the test
// executable. Numeric results identify the failing step without logging data.
inline int fixture(fs::path const& temp) noexcept try {
    auto root=temp/L"workspace",state=temp/L"state";
    if(!fs::create_directory(root)||!fs::create_directory(state))return 10;
    auto first=(temp/L"a.json").wstring(),second=(temp/L"b.json").wstring();
    auto file=(temp/L"sample.cskey").wstring();
    Text password=L"synthetic-only-"+storage_id(),salt=L"第二-"+storage_id(),phrase=L"backup-only-"+storage_id();
    auto cookie=Text(storage_secret_prefix)+storage_id();
    save_secret(L"synthetic-cookie",cookie.c_str());
    StorageJson doc;
    doc.Insert(L"backend",StorageValue::CreateStringValue(L"wps"));doc.Insert(L"processor_family",StorageValue::CreateStringValue(L"cloudsync"));
    doc.Insert(L"options",storage_object({{L"scope",L"drive"}}));
    doc.Insert(L"credentials",storage_object({{L"cookie",cookie}}));
    auto raw=to_string(doc.Stringify());
    for(auto const& p:{first,second})publish(p,raw.data(),raw.size());
    if(!preparable(first))return 29;
    StorageJson probe;
    probe.Insert(L"backend",StorageValue::CreateStringValue(L"wps"));probe.Insert(L"processor_family",StorageValue::CreateStringValue(L"cloudsync"));
    probe.Insert(L"options",storage_object({{L"transform_encrypt",L"false"},{L"transform_compress",L"zstd"},{L"transform_rules",L" [ ] "}}));
    if(!neutral(probe))return 30;
    probe.Insert(L"options",storage_object({{L"transform_encrypt",L"true"}}));
    if(neutral(probe))return 31;
    probe.Insert(L"options",storage_object({{L"transform_rules",L"[{}]"}}));
    if(neutral(probe))return 32;
    if(query(first)!=State::Empty||!set(first,password,salt,state.wstring(),root.wstring())||query(first)!=State::Ready)return 11;
    if(set(first,phrase,L"",state.wstring(),root.wstring()))return 12;
    Bytes document;auto saved=config(first,document);
    if(Text(saved.Stringify()).find(password)!=Text::npos||Text(saved.Stringify()).find(salt)!=Text::npos||
       storage_map(saved,L"credentials").at(L"cookie")!=cookie)return 13;
    auto env=storage_environment(first);
    auto refs=storage_map(saved,L"credentials");
    StorageMap local(env.begin(),env.end());
    if(local[refs[primary]]!=password||local[refs[secondary]]!=salt||local[cookie]!=L"synthetic-cookie")return 14;
    // A copied config, reversed roles or unrelated credential reference must
    // never cause an export, even with a valid same-user DPAPI blob.
    Keys detached;
    if(inspect_config(second,saved,detached)==State::Ready||!detached.password.empty()||!detached.salt.empty())return 24;
    auto reverse=refs;
    std::swap(reverse[primary],reverse[secondary]);
    saved.Insert(L"credentials",storage_object(reverse));
    if(inspect_config(first,saved,detached)==State::Ready||!detached.password.empty()||!detached.salt.empty())return 25;
    for(auto const& external:{cookie,Text(L"SYNTHETIC_EXTERNAL_KEY")}){
        saved.Insert(L"credentials",storage_object({{primary,external}}));
        if(inspect_config(first,saved,detached)!=State::External||!detached.password.empty())return 26;
    }
    saved.Insert(L"credentials",storage_object({}));
    saved.Insert(L"options",storage_object({{primary,password},{secondary,salt}}));
    if(inspect_config(first,saved,detached)!=State::Ready||detached.password!=password||detached.salt!=salt)return 27;
    if(!backup(first,phrase,file,root.wstring()))return 15;
    if(backup(first,phrase,(root/L"forbidden.cskey").wstring(),root.wstring()))return 28;
    Bytes blob;read_bytes(file,blob,16384);
    if(!envelope(blob)||backup(first,phrase,file,root.wstring()))return 16;
    if(restore(second,phrase+L"!",file,root.wstring(),state.wstring())||query(second)!=State::Empty)return 17;
    if(!restore(second,phrase,file,root.wstring(),state.wstring()))return 18;
    Bytes after;Keys keys;
    if(inspect_config(second,config(second,after),keys)!=State::Ready||keys.password!=password||keys.salt!=salt)return 19;
    if(restore(second,phrase,file,root.wstring(),state.wstring()))return 20;
    auto lost=storage_map(config(second,after),L"credentials").at(primary);
    if(RegDeleteKeyValueW(HKEY_CURRENT_USER,settingsKey,lost.c_str())!=ERROR_SUCCESS||query(second)!=State::Missing)return 21;
    if(!restore(second,phrase,file,root.wstring(),state.wstring())||query(second)!=State::Ready)return 22;
    auto active=config(second,after);
    active.Insert(L"options",storage_object({{L"transform_encrypt",L"true"}}));
    auto encoded=to_string(active.Stringify());
    publish(second,encoded.data(),encoded.size(),&after);
    auto unavailable=storage_map(active,L"credentials").at(primary);
    if(RegDeleteKeyValueW(HKEY_CURRENT_USER,settingsKey,unavailable.c_str())!=ERROR_SUCCESS||
       query(second)!=State::Missing||preparable(second))return 33;
    // A valid backup is not evidence for a lost, active key without an index.
    if(restore(second,phrase,file,root.wstring(),state.wstring())||query(second)!=State::Missing)return 34;
    auto third=(temp/L"unbound.json").wstring();
    publish(third,raw.data(),raw.size());
    publish(state/L"wps-sync.db","corrupt",7);
    // Dynamic preprocessors allow setting a new key on an inactive/plaintext config anytime,
    // while restoring a lost active encryption key onto a corrupt index must still be refused (36).
    if(!set(third,password,salt,state.wstring(),root.wstring())||query(third)!=State::Ready)return 35;
    if(restore(second,phrase,file,root.wstring(),state.wstring())||query(second)!=State::Missing)return 36;
    return 0;
}catch(...){return 23;}
#endif
} // namespace processor_keys
