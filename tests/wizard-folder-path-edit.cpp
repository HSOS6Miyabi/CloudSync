#include "../windows/folder_path_input.h"
#include <cstdlib>
#include <string>
static void require(bool value){if(!value)std::abort();}
int main(){
    using folder_path_input::normalize_single_folder_edit;
    require(normalize_single_folder_edit(L"")==std::optional<std::wstring>(L""));
    require(normalize_single_folder_edit(L"C:\\CloudSync folder")==std::optional<std::wstring>(L"C:\\CloudSync folder"));
    require(normalize_single_folder_edit(L"\"C:\\CloudSync folder\"\r\n")==std::optional<std::wstring>(L"\"C:\\CloudSync folder\""));
    require(normalize_single_folder_edit(L"C:\\CloudSync folder\n")==std::optional<std::wstring>(L"C:\\CloudSync folder"));
    require(!normalize_single_folder_edit(L"C:\\First\r\nD:\\Second"));
    require(!normalize_single_folder_edit(L"\"C:\\First\"\r\n\"D:\\Second\""));
    require(!normalize_single_folder_edit(L"\r\n"));
    require(!normalize_single_folder_edit(std::wstring(L"C:\\first\0D:\\other",18)));
    require(normalize_single_folder_edit(L"\"relative\"")==std::optional<std::wstring>(L"\"relative\""));
    using folder_path_input::wizard_folder_value;
    // Preserve the prior trim-before-unwrap behavior, including the edge
    // spaces within the quoted path (do not trim a second time).
    require(wizard_folder_value(L"  \"C:\\CloudSync folder\"  ")==L"C:\\CloudSync folder");
    require(wizard_folder_value(*normalize_single_folder_edit(L"\"C:\\folder \"\r\n"))==L"C:\\folder ");
    // Mixed-script/path composition and long paths must remain exact code units:
    // no locale case folding, NFC/NFD rewrite, bidi control insertion, or truncation.
    const std::wstring mixed=L"C:\\\u4e2d\u6587\\\u65e5\u672c\u8a9e\\\u05e9\u05dc\u05d5\u05dd\\e\u0301";
    require(normalize_single_folder_edit(mixed)==mixed&&wizard_folder_value(mixed)==mixed);
    std::wstring longPath=L"\\\\?\\D:\\";
    for(int i=0;i<90;++i)longPath+=L"segment\\";
    longPath+=L"tail";
    require(longPath.size()>260&&normalize_single_folder_edit(longPath)==longPath&&wizard_folder_value(longPath)==longPath);
}