#include "ordinary_sync_setup_preview.h"
// Standalone native UX test. No credentials, data access, or backend.
#include <windows.h>
#include <MddBootstrap.h>
#include <filesystem>
#include <fstream>
#include <chrono>
#include <winrt/Microsoft.UI.Xaml.Controls.Primitives.h>
#ifdef GetClassName
#undef GetClassName
#endif
#include <winrt/Microsoft.UI.Xaml.Automation.Peers.h>
#include <winrt/Microsoft.UI.Xaml.Automation.Provider.h>
#include <winrt/Microsoft.UI.Xaml.Markup.h>
#include <winrt/Microsoft.UI.Xaml.Media.h>
#include <winrt/Microsoft.UI.Xaml.XamlTypeInfo.h>
#include <winrt/Microsoft.Windows.ApplicationModel.Resources.h>

using namespace winrt;
using namespace winrt::Microsoft::UI::Xaml;
using namespace winrt::Microsoft::UI::Xaml::Controls;
using namespace winrt::Microsoft::UI::Xaml::Automation::Peers;
using namespace winrt::Microsoft::UI::Xaml::Automation::Provider;
namespace p=ordinary_setup_preview;
void check(bool value,char const* reason){if(!value)throw std::runtime_error(reason);}
void result(std::string const& message){
 wchar_t path[32768]{};auto n=GetEnvironmentVariableW(L"CLOUDSYNC_ORDINARY_PREVIEW_RESULT",path,32768);
 if(n&&n<32768){std::ofstream out(std::filesystem::path(path),std::ios::trunc);out<<message<<"\n";}
}
struct App:ApplicationT<App>{
 Window window{nullptr};Grid root;
 void select(RadioButton const& c){
  auto x=FrameworkElementAutomationPeer::CreatePeerForElement(c).GetPattern(PatternInterface::SelectionItem).try_as<ISelectionItemProvider>();
  check(bool(x)&&c.IsEnabled(),"native radio selection unavailable");x.Select();
 }
 void toggle(CheckBox const& c){
  auto x=FrameworkElementAutomationPeer::CreatePeerForElement(c).GetPattern(PatternInterface::Toggle).try_as<IToggleProvider>();
  check(bool(x)&&c.IsEnabled(),"native deletion toggle unavailable");x.Toggle();
 }
 void click(Button const& c){
  auto x=FrameworkElementAutomationPeer::CreatePeerForElement(c).GetPattern(PatternInterface::Invoke).try_as<IInvokeProvider>();
  check(bool(x)&&c.IsEnabled(),"native review unavailable");x.Invoke();
 }
 fire_and_forget run(){
  auto lifetime=get_strong();apartment_context ui;
  std::string step="window rendered";
  try{
   co_await resume_after(std::chrono::milliseconds(300));co_await ui;
   for(bool zh:{true,false}){
    step="construct page";p::Dialog form(zh);step="attach page";root.Children().Append(form.view);step="layout page";co_await resume_after(std::chrono::milliseconds(600));co_await ui;
    check(form.legacy.ActualWidth()>50&&form.draft.direction==p::Direction::LegacyOneWay&&form.twoWayOptions.Visibility()==Visibility::Collapsed,"legacy default or native layout incorrect");
    check(!form.connectDisabled.IsEnabled()&&!form.draft.can_connect(),"unverified engine exposed connection");
    step="select ordinary";select(form.twoWay);co_await resume_after(std::chrono::milliseconds(150));co_await ui;
    check(form.draft.direction==p::Direction::TwoWayPreview&&form.twoWayOptions.Visibility()==Visibility::Visible&&!form.draft.localDeletesRemote&&!form.draft.remoteDeletesLocal,"two-way safe defaults incorrect");
    for(int backend=0;backend<6;++backend){step="provider "+std::to_string(backend);
     form.backend.SelectedIndex(backend);form.scope.SelectedIndex(1);
     toggle(form.localDeletion);co_await resume_after(std::chrono::milliseconds(50));co_await ui;
     check(form.draft.localDeletesRemote&&!form.draft.remoteDeletesLocal,"local deletion not independent");
     toggle(form.localDeletion);toggle(form.remoteDeletion);co_await resume_after(std::chrono::milliseconds(80));co_await ui;
     check(!form.draft.localDeletesRemote&&form.draft.remoteDeletesLocal,"remote deletion not independent");
     click(form.reviewButton);co_await resume_after(std::chrono::milliseconds(80));co_await ui;
     auto text=std::wstring(form.review.Text());
     check(form.review.Visibility()==Visibility::Visible&&text==p::summary(form.draft,zh)&&form.draft.backend==backend&&form.draft.scope==p::Scope::SelectedFolders&&!form.connectDisabled.IsEnabled(),"complete provider/scope proposal review incorrect");
     check(text.find(zh?L"双方现有版本原位保留":L"retain both existing versions in place")!=std::wstring::npos,"unsupported conflict overwrite");
     toggle(form.remoteDeletion);co_await resume_after(std::chrono::milliseconds(50));co_await ui;
     check(form.review.Visibility()==Visibility::Collapsed&&!form.draft.remoteDeletesLocal,"stale review after changed decision");
    }
    toggle(form.localDeletion);toggle(form.remoteDeletion);co_await resume_after(std::chrono::milliseconds(80));co_await ui;
    select(form.legacy);co_await resume_after(std::chrono::milliseconds(100));co_await ui;
    check(!form.draft.localDeletesRemote&&!form.draft.remoteDeletesLocal&&form.twoWayOptions.Visibility()==Visibility::Collapsed,"legacy retained hidden delete choices");
    step="select ordinary";select(form.twoWay);co_await resume_after(std::chrono::milliseconds(100));co_await ui;
    check(!form.draft.localDeletesRemote&&!form.draft.remoteDeletesLocal&&form.reviews==6&&!form.connectDisabled.IsEnabled(),"new explicit mode failed safe defaults or exposed connection");
    step="select managed";select(form.managed);co_await resume_after(std::chrono::milliseconds(100));co_await ui;click(form.reviewButton);co_await resume_after(std::chrono::milliseconds(80));co_await ui;
    auto managed=std::wstring(form.review.Text());check(form.draft.direction==p::Direction::ManagedPreview&&managed.find(zh?L"不可变对象和认证清单":L"immutable objects and an authenticated manifest")!=std::wstring::npos&&
      managed.find(zh?L"须明确选择及迁移":L"Explicit selection and migration")!=std::wstring::npos&&!form.connectDisabled.IsEnabled(),"managed and ordinary representations not distinguished");
    click(form.cancelButton);co_await resume_after(std::chrono::milliseconds(80));co_await ui;
    check(form.cancelled&&form.draft.direction==p::Direction::LegacyOneWay&&!form.draft.localDeletesRemote&&!form.draft.remoteDeletesLocal&&form.review.Visibility()==Visibility::Collapsed,"cancel did not discard draft");
    root.Children().Clear();
   }
   result("PASS: native bilingual isolated ordinary/managed two-way proposals; six backend choices, distinct representations/explicit migration, scope review, independent deletion default off, legacy unchanged, cancel discards draft, unverified connect disabled, no data/configuration writes");
   }catch(hresult_error const& e){result("FAIL at "+step+": "+to_string(e.message()));}
  catch(std::exception const& e){result(std::string("FAIL at ")+step+": "+e.what());}
  window.Close();Exit();
 }
 void OnLaunched(LaunchActivatedEventArgs const&){
  try{Resources().MergedDictionaries().Append(XamlControlsResources());window=Window();window.Title(L"CloudSync isolated dual-direction proposal");window.Content(root);window.Activate();run();}
  catch(hresult_error const& e){result("FAIL launching window: "+to_string(e.message()));Exit();}
 }
};
int WINAPI wWinMain(HINSTANCE,HINSTANCE,LPWSTR,int){
 try{init_apartment(apartment_type::single_threaded);PACKAGE_VERSION minVersion{};
     check_hresult(MddBootstrapInitialize2(0x00010008,L"",minVersion,static_cast<MddBootstrapInitializeOptions>(0x0010)));
     Application::Start([](auto&&){make<App>();});MddBootstrapShutdown();return 0;
 }catch(hresult_error const& e){result("FAIL: "+to_string(e.message()));return 1;}
 catch(std::exception const& e){result(std::string("FAIL: ")+e.what());return 1;}
}