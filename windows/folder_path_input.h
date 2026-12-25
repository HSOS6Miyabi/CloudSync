#pragma once
#include <filesystem>
#include <string>
#include <string_view>
namespace folder_path_input {
// Windows Explorer Copy as path returns a single double-quoted absolute path.
// Only discard exactly that wrapper. No filesystem I/O, normalization, expansion,
// creation, path guessing or permission changes. Invalid input stays invalid.
inline std::wstring unwrap_explorer_copy(std::wstring value){
    if(value.size()<3||value.front()!=L'"'||value.back()!=L'"')return value;
    auto inner=value.substr(1,value.size()-2);
    if(inner.find_first_of(L"\"\r\n")!=std::wstring::npos||inner.find(L'\0')!=std::wstring::npos)return value;
    if(inner.starts_with(L"\\\\?\\")||inner.starts_with(L"\\\\.\\"))return value;
    // Explorer exports ordinary Windows paths with backslashes only. Do not
    // unwrap slash or mixed-separator forms, including device namespace aliases.
    if(inner.find(L'/')!=std::wstring::npos)return value;
    try{if(!std::filesystem::path(inner).is_absolute())return value;}catch(...){return value;}
    return inner;
}
}