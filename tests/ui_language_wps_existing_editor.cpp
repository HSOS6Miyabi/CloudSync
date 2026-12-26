#include <string>
#include <iostream>
#include <stdexcept>
// Pure presentation fixture: no WinUI, storage, credential or Windows API call.
using hstring=std::wstring;
inline unsigned short GetUserDefaultUILanguage(){return 0x0409;}
#define PRIMARYLANGID(id) ((id)&0x3ff)
#define LANG_CHINESE 0x04
#include "../windows/ui_language.h"
int main(){
 const wchar_t* labels[]={
 L"Workspace removal is active, uncertain or complete",
 L"Saved WPS configuration has unsupported top-level fields; original configuration retained",
 L"Saved WPS scope or credential reference changed after opening; reopen the configuration",
 L"Unsupported saved WPS on-demand setting; original configuration retained",
 L"Saved WPS on-demand or conflict setting changed after opening; reopen the configuration",
 L"The saved WPS sign-in changed or cannot be verified; reopen the original configuration",
 L"Saved WPS configuration changed before publication; reopen it",
 L"Unsupported saved WPS scope; original configuration retained",
 L"Unsupported saved WPS folder selection; original configuration retained",
 L"Saved WPS conflict policy is not represented in this editor; original configuration retained",
 L"Advanced WPS settings require the original sign-in and folder selection; create a separate configuration for another scope",
 L"WPS saved configuration requires a credential reference",
 L"Conflicting WPS advanced option; original configuration retained",
 L"Conflicting WPS advanced credential reference; original configuration retained"
 };
 size_t count=0;
 for(auto label:labels){
  ui::set_language(L"en-US"); if(ui::tr(label)!=label)throw std::runtime_error("English changed");
  ui::set_language(L"zh-CN"); auto result=ui::tr(label);
  if(result==label||result.empty()||result.find_first_of(L"原配登录凭据工作同步冲突文件保存高") == std::wstring::npos)throw std::runtime_error("Missing Chinese saved editor message");
  ++count;
 }
 if(ui::tr(L"synthetic unknown fallback")!=L"synthetic unknown fallback")throw std::runtime_error("Unknown fallback changed");
 std::cout<<"WPS_EXISTING_EDITOR_CHINESE_PASS "<<count<<"\n";
}
