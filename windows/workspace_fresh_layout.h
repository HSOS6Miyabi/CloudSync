#pragma once
#include <windows.h>
#include <filesystem>
#include <optional>
#include <string>
namespace workspace_fresh_layout {
namespace fs=std::filesystem;
struct folders { std::wstring root,index; };

inline bool equal_component(std::wstring const& a,std::wstring const& b){
    return a.size()<=32767&&b.size()<=32767&&
        CompareStringOrdinal(a.c_str(),static_cast<int>(a.size()),
                             b.c_str(),static_cast<int>(b.size()),TRUE)==CSTR_EQUAL;
}

// Compare whole normalized path components, not textual prefixes
// (e.g. C:\sync and C:\sync-new are siblings). Windows component
// case-folding here is deliberately conservative for nested candidates.
inline bool contains(fs::path const& child,fs::path const& parent){
    auto c=child.lexically_normal(),p=parent.lexically_normal();
    auto i=c.begin();
    for(auto j=p.begin();j!=p.end();++j,++i)
        if(i==c.end()||!equal_component(i->wstring(),j->wstring()))return false;
    return true;
}

// A fresh-folder candidate must be an ordinary directory at every
// ancestor. Reject an unavailable attribute query as well as a reparse
// point: do not interpret an inaccessible or redirected path as empty.
inline bool ordinary_ancestry(fs::path path){
    for(;;){
        auto attrs=GetFileAttributesW(path.c_str());
        if(attrs==INVALID_FILE_ATTRIBUTES||!(attrs&FILE_ATTRIBUTE_DIRECTORY)||
           (attrs&FILE_ATTRIBUTE_REPARSE_POINT))return false;
        auto parent=path.parent_path();
        if(parent==path)return true;
        if(parent.empty())return false;
        path=std::move(parent);
    }
}

// UI qualification only: this is a point-in-time observation, not a
// retained directory handle or authorization to mutate a reserved path.
// The actual recovery operation must requalify its exact inputs.
// Check both the literal ancestry and the resolved ancestry; canonical()
// alone would follow links and discard the evidence of redirection.
inline std::optional<fs::path> fresh_directory(std::wstring const& value){
    if(value.empty()||value.size()>32760||value.find_first_of(L"\r\n")!=std::wstring::npos||
       value.find(L'\0')!=std::wstring::npos)return std::nullopt;
    fs::path raw(value);
    if(!raw.is_absolute()||raw==raw.root_path())return std::nullopt;
    for(auto const& part:raw.relative_path())
        if(part==L"."||part==L"..")return std::nullopt;
    if(!ordinary_ancestry(raw))return std::nullopt;

    std::error_code ec;
    auto exact=fs::canonical(raw,ec);
    if(ec||exact.empty()||!ordinary_ancestry(exact))return std::nullopt;
    wchar_t volume[32768]{};
    if(!GetVolumePathNameW(exact.c_str(),volume,32768)||
       GetDriveTypeW(volume)!=DRIVE_FIXED)return std::nullopt;
    if(!fs::is_empty(exact,ec)||ec)return std::nullopt;
    return exact;
}

inline std::optional<folders> qualify(std::wstring const& root,std::wstring const& index) noexcept{
    try{
        auto r=fresh_directory(root),s=fresh_directory(index);
        // Neither the synchronization root nor its external index may
        // contain the other. Also reject aliases of the same directory;
        // lexical comparison alone cannot establish physical separation.
        if(!r||!s||contains(*r,*s)||contains(*s,*r))return std::nullopt;
        std::error_code ec;
        if(fs::equivalent(*r,*s,ec)||ec)return std::nullopt;
        return folders{r->wstring(),s->wstring()};
    }catch(...){return std::nullopt;}
}
}
