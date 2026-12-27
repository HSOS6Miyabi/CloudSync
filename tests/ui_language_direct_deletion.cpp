#include <string>
#include <iostream>
#include <stdexcept>
// Pure presentation fixture; no WinUI, credentials, registry, provider or file access.
using hstring=std::wstring;
inline unsigned short GetUserDefaultUILanguage(){return 0x0409;}
#define PRIMARYLANGID(id) ((id)&0x3ff)
#define LANG_CHINESE 0x04
#include "../windows/ui_language.h"
int main(){
    struct Row { wchar_t const* english; wchar_t const* chinese; };
    Row rows[]={
        {direct_deletion_ui::settings,L"删除需要验证 Windows 本地目标的文件身份。目前不支持删除网络存储目标文件。开启后，下次同步也可能删除此前已缺失的已跟踪本地文件在目标端符合条件的副本。在同步范围不变时，将已跟踪文件移动或重命名到排除路径，可能删除符合条件的目标端原副本；排除后的新路径不会上传。仅改变同步范围不会传播删除。目标端删除不会移除本地文件。"},
        {direct_deletion_ui::wizard(true),L"开启 — 删除需要验证 Windows 本地目标的文件身份。目前不支持删除网络存储目标文件。开启后，下次同步也可能删除此前已缺失的已跟踪本地文件在目标端符合条件的副本。在同步范围不变时，删除已跟踪的本地文件或将其移到排除路径，可能删除符合条件的目标端原副本。排除后的新路径不会上传。仅改变同步范围不会传播删除。目标端删除不会移除本地文件。"},
        {direct_deletion_ui::wizard(false),L"关闭 — 本地删除会保留目标端副本。目标端删除不会移除本地文件。开启后，下次同步也可能删除此前已缺失的已跟踪本地文件在 Windows 本地目标中符合条件的副本。目前不支持删除网络存储目标文件。"},
    };
    for(auto const& row:rows){
        ui::set_language(L"en-US");
        std::wstring text=ui::tr(row.english);
        if(text!=row.english||text.find(L"Windows Local")==std::wstring::npos||
           (text.find(L"network storage file deletion is not supported")==std::wstring::npos&&
           text.find(L"Network storage file deletion is not supported")==std::wstring::npos)||
           text.find(L"Destination deletions never remove local files.")==std::wstring::npos||
           text.find(L"previously missing tracked local files on the next sync")==std::wstring::npos)
            throw std::runtime_error("English deletion capability changed");
        ui::set_language(L"zh-CN");
        if(ui::tr(row.english)!=row.chinese)throw std::runtime_error("Chinese deletion capability mismatch");
    }
    if(std::wstring(direct_deletion_ui::wizard(false)).find(L"Off —")!=0||
       std::wstring(direct_deletion_ui::wizard(true)).find(L"On —")!=0||
       std::wstring(direct_deletion_ui::settings).find(L"previously missing tracked local files on the next sync")==std::wstring::npos||
       std::wstring(direct_deletion_ui::wizard(true)).find(L"A scope change alone does not propagate deletion.")==std::wstring::npos)
        throw std::runtime_error("Decision or scope warning changed");
    std::cout<<"DIRECT_DELETION_LANGUAGE_PASS 3\n";
}
