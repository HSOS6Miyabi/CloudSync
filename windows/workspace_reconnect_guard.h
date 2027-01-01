#pragma once
#include <filesystem>
#include <string_view>
#include <system_error>
#ifdef _WIN32
#include <Windows.h>
#endif
namespace workspace_reconnect_guard {
namespace fs=std::filesystem;
enum class reason { none,root,mode,on_demand,endpoint,index,label };

// Read-only comparison of existing objects for reconnect qualification.
// Treat a failed type or identity lookup as a mismatch, not evidence of
// absence or permission to repair/recreate the saved workspace.
inline bool same_existing_path(std::wstring_view a,std::wstring_view b,bool directory) noexcept {
    try{
        if(a.empty()||b.empty())return false;
        fs::path pa(a),pb(b);
        std::error_code ec;
        if(!(directory?fs::is_directory(pa,ec):fs::is_regular_file(pa,ec))||ec)return false;
        if(!(directory?fs::is_directory(pb,ec):fs::is_regular_file(pb,ec))||ec)return false;
        return fs::equivalent(pa,pb,ec)&&!ec;
    }catch(...){return false;}
}

// Writable config replacement must name the same directory entry, not merely
// the same existing inode. A distinct hard link would retain the old bytes when
// storage_settings atomically replaces the alias and retires old secret refs.
inline bool same_existing_file_entry(std::wstring_view a,std::wstring_view b) noexcept {
    try{
        if(!same_existing_path(a,b,false))return false;
        fs::path pa(a),pb(b);
        std::error_code ec;
        if(fs::is_symlink(fs::symlink_status(pa,ec))||ec)return false;
        if(fs::is_symlink(fs::symlink_status(pb,ec))||ec)return false;
#ifdef _WIN32
        // Windows reparse points include more than ordinary symlinks.
        // Reject either alias instead of authorizing a redirected write
        // just because equivalent() resolved both to the same object.
        const auto aa=GetFileAttributesW(pa.c_str()),ab=GetFileAttributesW(pb.c_str());
        if(aa==INVALID_FILE_ATTRIBUTES||ab==INVALID_FILE_ATTRIBUTES||
           (aa&FILE_ATTRIBUTE_REPARSE_POINT)||(ab&FILE_ATTRIBUTE_REPARSE_POINT))return false;
#endif
        auto ca=fs::canonical(pa,ec);
        if(ec)return false;
        auto cb=fs::canonical(pb,ec);
        if(ec)return false;
        // Exact normalized-entry equality is intentionally stricter than
        // case-folding, including on case-sensitive NTFS directories.
        return ca==cb;
    }catch(...){return false;}
}

struct binding {std::wstring_view root,index,mode,endpoint,label;};
inline reason compare(binding registered,binding requested,bool on_demand) noexcept {
    // The reason is user-facing guidance for the first mismatch. Keep
    // root/mode/admission ahead of endpoint and index checks, and do not
    // turn a reconnect comparison into a new registration or data action.
    if(!same_existing_path(registered.root,requested.root,true))return reason::root;
    if(registered.mode!=requested.mode)return reason::mode;
    if(!on_demand)return reason::on_demand;
    // Native endpoint identity remains exact text; a selected storage config
    // later becomes the saved editable entry, so require same directory entry.
    if(requested.mode==L"0"?registered.endpoint!=requested.endpoint:
                            !same_existing_file_entry(registered.endpoint,requested.endpoint))
        return reason::endpoint;
    if(requested.mode==L"2"&&registered.label!=requested.label)return reason::label;
    if(!same_existing_path(registered.index,requested.index,true))return reason::index;
    return reason::none;
}
}
