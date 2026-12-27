#include <windows.h>
#include <cfapi.h>
#include <sddl.h>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Storage.h>
#include <winrt/Windows.Storage.Provider.h>
#include "../native/joint_registration.h"
#include <array>
#include <filesystem>
#include <cstdio>
#include <string>
#include <vector>
#include <algorithm>
using namespace winrt;
using namespace Windows::Storage;
using namespace Windows::Storage::Provider;
namespace fs=std::filesystem;
struct Handle {HANDLE h=INVALID_HANDLE_VALUE;~Handle(){if(h&&h!=INVALID_HANDLE_VALUE)CloseHandle(h);} };
static bool same(std::wstring_view a,std::wstring_view b){
 return a.size()==b.size()&&CompareStringOrdinal(a.data(),(int)a.size(),b.data(),(int)b.size(),TRUE)==CSTR_EQUAL;
}
static std::wstring current_sid(){
 Handle t; t.h=nullptr;if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&t.h))throw_last_error();
 DWORD n=0;GetTokenInformation(t.h,TokenUser,nullptr,0,&n);if(!n)throw_last_error();
 std::vector<uint8_t> data(n);if(!GetTokenInformation(t.h,TokenUser,data.data(),n,&n))throw_last_error();
 LPWSTR sid=nullptr;if(!ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(data.data())->User.Sid,&sid))throw_last_error();
 std::wstring text(sid);LocalFree(sid);return text;
}
static bool fixture_name(std::wstring const& leaf){
 constexpr std::wstring_view prefix=L"cs-n1-";
 if(!leaf.starts_with(prefix)||leaf.size()!=prefix.size()+32)return false;
 return std::all_of(leaf.begin()+prefix.size(),leaf.end(),[](wchar_t c){return (c>=L'0'&&c<=L'9')||(c>=L'a'&&c<=L'f');});
}
struct Result {HRESULT hr=E_FAIL;bool found=false,matched=false;};
static Result query_id(std::wstring const&id,std::wstring const&root){
 Result r;try{auto value=StorageProviderSyncRootManager::GetSyncRootInformationForId(id);r.hr=S_OK;
 if(value){r.found=true;r.matched=same(value.Id().c_str(),id)&&value.Path()&&same(value.Path().Path().c_str(),root);}
 else r.hr=HRESULT_FROM_WIN32(ERROR_NOT_FOUND);}catch(...){r.hr=to_hresult();}return r;
}
static Result query_folder(std::wstring const&id,std::wstring const&root){
 Result r;try{auto folder=StorageFolder::GetFolderFromPathAsync(root).get();auto value=StorageProviderSyncRootManager::GetSyncRootInformationForFolder(folder);r.hr=S_OK;
 if(value){r.found=true;r.matched=same(value.Id().c_str(),id)&&value.Path()&&same(value.Path().Path().c_str(),root);}
 else r.hr=HRESULT_FROM_WIN32(ERROR_NOT_FOUND);}catch(...){r.hr=to_hresult();}return r;
}
static bool cf_owned(HRESULT hr,DWORD used,std::vector<uint8_t> const&bytes,BY_HANDLE_FILE_INFORMATION const&f){
 if(hr!=S_OK||used<offsetof(CF_SYNC_ROOT_STANDARD_INFO,SyncRootIdentity)||used>bytes.size())return false;
 auto const* info=reinterpret_cast<CF_SYNC_ROOT_STANDARD_INFO const*>(bytes.data());
 uint64_t physical=(uint64_t(f.nFileIndexHigh)<<32)|f.nFileIndexLow;
 if(uint64_t(info->SyncRootFileId.QuadPart)!=physical||info->SyncRootIdentityLength>used-offsetof(CF_SYNC_ROOT_STANDARD_INFO,SyncRootIdentity))return false;
 cs_registration::Identity joint{};
 return cs_registration::is_legacy(info->SyncRootIdentity,info->SyncRootIdentityLength)||cs_registration::decode(info->SyncRootIdentity,info->SyncRootIdentityLength,f,joint);
}
int wmain(int argc,wchar_t** argv){
 try{
  if(argc!=2)return 64;
  auto path=fs::path(argv[1]);if(!path.is_absolute()||path.filename()!=L"workspace"||!fixture_name(path.parent_path().filename().wstring()))return 65;
  // Read-only physical metadata. The fixture parent must be ordinary; hold
  // re-read the physical root identity around both independent queries.
  const auto parent=GetFileAttributesW(path.parent_path().c_str());
  if(parent==INVALID_FILE_ATTRIBUTES||(parent&FILE_ATTRIBUTE_REPARSE_POINT)||!(parent&FILE_ATTRIBUTE_DIRECTORY))return 65;
  Handle root;root.h=CreateFileW(path.c_str(),FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
  if(root.h==INVALID_HANDLE_VALUE)return 66;
  BY_HANDLE_FILE_INFORMATION f{};FILE_ATTRIBUTE_TAG_INFO tag{};
  if(!GetFileInformationByHandle(root.h,&f)||!(f.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)||!GetFileInformationByHandleEx(root.h,FileAttributeTagInfo,&tag,sizeof(tag)))return 67;
  auto absolute=path.wstring();wchar_t suffix[64]{};swprintf_s(suffix,L"!%08lx-%08lx%08lx",f.dwVolumeSerialNumber,f.nFileIndexHigh,f.nFileIndexLow);
  auto sid=current_sid();auto id=L"CloudSync!"+sid+suffix;
  auto key=L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\SyncRootManager\\"+id+L"\\UserSyncRoots";
  DWORD registryBytes=0;auto registryCode=RegGetValueW(HKEY_LOCAL_MACHINE,key.c_str(),sid.c_str(),RRF_RT_REG_SZ|RRF_RT_REG_EXPAND_SZ|RRF_SUBKEY_WOW6464KEY,nullptr,nullptr,&registryBytes);bool registryMatches=false;
  if(registryCode==ERROR_SUCCESS&&registryBytes>=sizeof(wchar_t)&&registryBytes<=65536&&registryBytes%sizeof(wchar_t)==0){std::vector<wchar_t> value(registryBytes/sizeof(wchar_t)+1);registryCode=RegGetValueW(HKEY_LOCAL_MACHINE,key.c_str(),sid.c_str(),RRF_RT_REG_SZ|RRF_RT_REG_EXPAND_SZ|RRF_SUBKEY_WOW6464KEY,nullptr,value.data(),&registryBytes);if(registryCode==ERROR_SUCCESS)registryMatches=same(value.data(),absolute);}
  init_apartment(apartment_type::multi_threaded);
  auto byid=query_id(id,absolute),byfolder=query_folder(id,absolute);
  std::vector<uint8_t> pathBytes(8192),handleBytes(8192);DWORD pathUsed=0,handleUsed=0;
  auto pathHr=CfGetSyncRootInfoByPath(path.c_str(),CF_SYNC_ROOT_INFO_STANDARD,pathBytes.data(),(DWORD)pathBytes.size(),&pathUsed);
  auto handleHr=CfGetSyncRootInfoByHandle(root.h,CF_SYNC_ROOT_INFO_STANDARD,handleBytes.data(),(DWORD)handleBytes.size(),&handleUsed);
  bool pathOwned=cf_owned(pathHr,pathUsed,pathBytes,f),handleOwned=cf_owned(handleHr,handleUsed,handleBytes,f);
  BY_HANDLE_FILE_INFORMATION after{};if(!GetFileInformationByHandle(root.h,&after)||after.dwVolumeSerialNumber!=f.dwVolumeSerialNumber||after.nFileIndexHigh!=f.nFileIndexHigh||after.nFileIndexLow!=f.nFileIndexLow)return 68;
  auto booltext=[](bool b){return b?"true":"false";};
  printf("{\"volume\":%lu,\"physicalHigh\":%lu,\"physicalLow\":%lu,\"tag\":%lu,\"attributes\":%lu,\"byIdHr\":%lu,\"byIdFound\":%s,\"byIdMatches\":%s,\"byFolderHr\":%lu,\"byFolderFound\":%s,\"byFolderMatches\":%s,\"cfPathHr\":%lu,\"cfHandleHr\":%lu,\"cfPathOwned\":%s,\"cfHandleOwned\":%s,\"registryCode\":%lu,\"registryMatches\":%s}\n",
    f.dwVolumeSerialNumber,f.nFileIndexHigh,f.nFileIndexLow,tag.ReparseTag,tag.FileAttributes,
    (unsigned long)byid.hr,booltext(byid.found),booltext(byid.matched),(unsigned long)byfolder.hr,booltext(byfolder.found),booltext(byfolder.matched),
    (unsigned long)pathHr,(unsigned long)handleHr,booltext(pathOwned),booltext(handleOwned),(unsigned long)registryCode,booltext(registryMatches));
  uninit_apartment();return 0;
 }catch(...){return 69;}
}
