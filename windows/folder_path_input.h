#pragma once
#include <filesystem>
#include <optional>
#include <cwctype>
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
// The account and wizard controls accept one path (including Explorer Copy
// as path) but never a multiline list. Remove only trailing CR/LF, which a
// single copied path may carry. An empty edit remains valid while typing.
inline std::optional<std::wstring> normalize_single_folder_edit(std::wstring value){
    auto cleaned=value;
    while(!cleaned.empty()&&(cleaned.back()==L'\r'||cleaned.back()==L'\n'))cleaned.pop_back();
    if((!value.empty()&&cleaned.empty())||cleaned.find_first_of(L"\r\n")!=std::wstring::npos||cleaned.find(L'\0')!=std::wstring::npos)return {};
    // Keep the quote wrapper in the edit buffer: stripping it before the
    // legacy trim step would alter a quoted path with internal edge spaces.
    return cleaned;
}
// Same trim-then-unwrap ordering as the existing wizard capture and Browse.
// No text normalization, case-folding, path shortening, or filesystem access.
inline std::wstring wizard_folder_value(std::wstring value){
    size_t first=0,last=value.size();
    while(first<last&&std::iswspace(value[first]))++first;
    while(last>first&&std::iswspace(value[last-1]))--last;
    return unwrap_explorer_copy(value.substr(first,last-first));
}
}