#pragma once
#include <windows.h>
#include <string>
#include <string_view>

namespace cloudsync_shell_mount {
// The Shell supplies a local absolute filesystem path. Do not canonicalize
// through the filesystem or allow a second spelling to escape the owner.
inline bool local_path(std::wstring_view path) noexcept {
    if(path.starts_with(L"\\\\?\\"))path.remove_prefix(4);
    if(path.size()<3||path[1]!=L':'||path[2]!=L'\\'||
       !((path[0]>=L'A'&&path[0]<=L'Z')||(path[0]>=L'a'&&path[0]<=L'z')))return false;
    path.remove_prefix(3);
    while(!path.empty()){
        auto end=path.find(L'\\');
        auto part=path.substr(0,end);
        if(part.empty()||part.back()==L'.'||part.back()==L' '||part.find(L'\0')!=part.npos||
           part.find_first_of(L"/:\"<>|?*\r\n")!=part.npos)return false;
        if(end==path.npos)break;
        path.remove_prefix(end+1);
    }
    return true;
}

inline bool in_workspace(std::wstring_view path,std::wstring_view root) noexcept {
    if(!local_path(path)||!local_path(root))return false;
    if(path.starts_with(L"\\\\?\\"))path.remove_prefix(4);
    if(root.starts_with(L"\\\\?\\"))root.remove_prefix(4);
    if(root.size()>3&&root.back()==L'\\')root.remove_suffix(1);
    if(path.size()<root.size()||root.size()>32767)return false;
    const auto n=static_cast<int>(root.size());
    return CompareStringOrdinal(path.data(),n,root.data(),n,TRUE)==CSTR_EQUAL&&
        (root.back()==L'\\'||path.size()==root.size()||path[root.size()]==L'\\');
}

// Invocation only. Attribute lookup does not open a data stream, enumerate
// children, resolve a shortcut or hydrate an online-only file.
inline bool directory_now(std::wstring const& path) noexcept {
    if(!local_path(path))return false;
    auto attrs=GetFileAttributesW(path.c_str());
    return attrs!=INVALID_FILE_ATTRIBUTES&&(attrs&FILE_ATTRIBUTE_DIRECTORY)!=0;
}
}
