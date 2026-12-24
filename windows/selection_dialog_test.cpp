// Standalone test executable (not part of production): no network,
// credentials, registry, sync backend, or filesystem discovery.
#include "selection_dialog.h"
#include <windows.h>
#include <MddBootstrap.h>
#include <filesystem>
#include <fstream>
#include <chrono>
#include <atomic>
#include <thread>
#include <winrt/Microsoft.UI.Xaml.Controls.Primitives.h>
#ifdef GetClassName
#undef GetClassName
#endif
#include <winrt/Microsoft.UI.Xaml.Automation.Peers.h>
#include <winrt/Microsoft.UI.Xaml.Automation.Provider.h>
#include <winrt/Microsoft.UI.Xaml.Media.h>
#include <winrt/Microsoft.UI.Xaml.Markup.h>
#include <winrt/Microsoft.UI.Xaml.XamlTypeInfo.h>
#include <winrt/Microsoft.Windows.ApplicationModel.Resources.h>
#include "selection_tree_fixture_pipe.h"
using namespace winrt;
using namespace winrt::Microsoft::UI::Xaml;
using namespace winrt::Microsoft::UI::Xaml::Controls;
using namespace winrt::Microsoft::UI::Xaml::Automation;
using namespace winrt::Microsoft::UI::Xaml::Automation::Peers;
using namespace winrt::Microsoft::UI::Xaml::Automation::Provider;
namespace fs=std::filesystem;
namespace sel=selection_ui;

void check(bool ok,char const* message){if(!ok)throw std::runtime_error(message);}
void report(std::string const& text){
    wchar_t path[32768]{};
    auto n=GetEnvironmentVariableW(L"CLOUDSYNC_SELECTOR_RESULT",path,32768);
    if(n&&n<32768){std::ofstream out(fs::path(path),std::ios::trunc);out<<text<<"\n";}
}
void model_regression(){
    sel::Draft d;
    d.set_subtree(L"docs/private",false);
    check(d.check(L"")==sel::Check::Mixed&&d.check(L"docs")==sel::Check::Mixed,"root mixed");
    check(d.effective(L"docs/not-loaded")&&!d.effective(L"docs/private/file"),"unloaded sibling");
    d.set_subtree(L"docs/private/keep",true);
    check(d.check(L"docs/private")==sel::Check::Mixed&&d.effective(L"docs/private/keep/a"),"nested re-include");
    d.set_subtree(L"docs",true);
    check(d.overrides.empty(),"ancestor reset");
    d.set_subtree(L"",false);d.set_subtree(L"new/only",true);
    check(!d.effective(L"unknown")&&d.effective(L"new/only/child")&&d.check(L"new")==sel::Check::Mixed,"default none");
    bool invalid=false;try{d.set_subtree(L"../bad",true);}catch(...){invalid=true;}check(invalid,"relative validation");
    sel::Binding b{L"local",L"synthetic-instance",L"authorized-root"};
    sel::FolderCache c;c.add_root({L"root",L"",L"Scope",true});
    sel::Query q{L"root",L"",L""};
    sel::Page page{b,L"root",L"",{{L"a",L"a",L"A",true}},L"token-1"};
    c.append(b,q,page);
    auto n=c.nodes.size();
    bool rejected=false;try{c.append(b,q,{b,L"root",L"",{{L"bad",L"a/b",L"Unexpected",true}},L""});}catch(...){rejected=true;}
    check(rejected&&c.nodes.size()==n,"non-child page did not mutate");
    rejected=false;try{c.append(b,q,{{L"local",L"other",L"scope"},L"root",L"",{{L"x",L"x",L"X",false}},L""});}catch(...){rejected=true;}
    check(rejected&&c.nodes.size()==n,"different binding did not mutate");
    c.append(b,{L"root",L"token-1",L""},{b,L"root",L"",{{L"b",L"b",L"B",false}},L"token-2"});
    rejected=false;try{c.append(b,{L"root",L"token-2",L""},{b,L"root",L"",{{L"c",L"c",L"C",false}},L"token-1"});}catch(...){rejected=true;}
    check(rejected&&!c.nodes.contains(L"c")&&c.children.at(L"root").size()==2,"loop rejected");
}
FrameworkElement find_control(DependencyObject const& root,std::wstring const& id,std::wstring const& text=L""){
    if(auto el=root.try_as<FrameworkElement>()){
        if(!id.empty()&&std::wstring(AutomationProperties::GetAutomationId(el))==id)return el;
        if(!text.empty())if(auto b=el.try_as<Button>()){
            auto c=b.Content();if(c&&unbox_value_or<hstring>(c,hstring{})==hstring(text))return b;
        }
    }
    for(int i=0;i<Media::VisualTreeHelper::GetChildrenCount(root);++i){
        auto el=find_control(Media::VisualTreeHelper::GetChild(root,i),id,text);if(el)return el;
    }
    return nullptr;
}
void click(FrameworkElement const& element){
    check(bool(element),"expected accessible button missing");
    auto button=element.try_as<Button>();check(bool(button)&&button.IsEnabled(),"button is disabled");
    auto peer=FrameworkElementAutomationPeer::CreatePeerForElement(button);
    auto provider=peer.GetPattern(PatternInterface::Invoke).try_as<IInvokeProvider>();
    check(bool(provider),"button has no invoke provider");provider.Invoke();
}
CheckBox row_checkbox(ListView const& list,int32_t index){
    auto row=list.ContainerFromIndex(index);
    if(!row)return nullptr;
    return find_control(row,L"SelectiveRowCheck").try_as<CheckBox>();
}
void toggle(CheckBox const& box){
    check(bool(box)&&box.IsEnabled(),"native row checkbox unavailable");
    auto peer=FrameworkElementAutomationPeer::CreatePeerForElement(box);
    auto provider=peer.GetPattern(PatternInterface::Toggle).try_as<IToggleProvider>();
    check(bool(provider)&&box.IsThreeState(),"native three-state toggle automation missing");
    provider.Toggle();
}
struct Counters{std::atomic<int> loads{0},previews{0},commits{0};};
sel::Source source(std::shared_ptr<Counters> stats){
    sel::Source source;
    source.binding={L"local",L"synthetic-instance",L"authorized-root"};
    source.revision=7;source.root={L"root",L"",L"Workspace",true};
    auto bound=source.binding;
    source.load=[stats,bound](sel::Query const& q){
        ++stats->loads;
        check(q.parent_cursor==L"root","unexpected request cursor");
        if(q.search==L"bad")throw std::runtime_error("synthetic failure");
        sel::Page page{bound,q.parent_cursor,q.search,{},L""};
        if(!q.search.empty()){
            check(q.search==L"folder-511"&&q.continuation.empty(),"unexpected search");
            page.entries.push_back({L"id-511",L"folder-511",L"Folder 511",false});
        }else{
            unsigned start=q.continuation.empty()?0:256;
            check(q.continuation.empty()||q.continuation==L"next-256","unexpected continuation");
            for(unsigned i=start;i<start+256;++i){
                auto n=std::to_wstring(i);
                page.entries.push_back({L"id-"+n,L"folder-"+n,L"Folder "+n,false});
            }
            if(!start)page.continuation=L"next-256";
        }
        return page;
    };
    source.preview=[stats,bound](sel::Proposal const& p){
        ++stats->previews;check(p.binding==bound&&p.expected_revision==7,"preview revision/binding");
        check(p.selection.default_include&&!p.selection.effective(L"folder-1")&&p.selection.effective(L"folder-511"),"draft complete across paging");
        return sel::Preview{true,L"Synthetic preview: one excluded folder; no deletion"};
    };
    source.commit=[stats,bound](sel::Proposal const& p){
        ++stats->commits;check(p.binding==bound&&p.expected_revision==7,"commit revision/binding");
        check(p.selection.default_include&&!p.selection.effective(L"folder-1")&&p.selection.effective(L"folder-511"),"full commit draft");
        return sel::Commit{true,8,L"Saved"};
    };
    return source;
}
struct App:ApplicationT<App,Markup::IXamlMetadataProvider>{
    App(){
        ResourceManagerRequested([](auto&&,ResourceManagerRequestedEventArgs const& args){
            auto module=GetModuleHandleW(L"Microsoft.UI.Xaml.dll");if(!module)module=LoadLibraryW(L"Microsoft.UI.Xaml.dll");
            if(!module)throw_last_error();wchar_t path[32768]{};auto n=GetModuleFileNameW(module,path,32768);
            if(!n||n>=32768)throw std::runtime_error("WinUI runtime not found");
            auto pri=fs::path(std::wstring(path,n)).parent_path()/L"resources.pri";
            args.CustomResourceManager(Microsoft::Windows::ApplicationModel::Resources::ResourceManager(hstring(pri.wstring())));
        });
    }
    XamlTypeInfo::XamlControlsXamlMetaDataProvider metadata;
    Markup::IXamlType GetXamlType(Windows::UI::Xaml::Interop::TypeName const& type){return metadata.GetXamlType(type);}
    Markup::IXamlType GetXamlType(hstring const& name){return metadata.GetXamlType(name);}
    com_array<Markup::XmlnsDefinition> GetXmlnsDefinitions(){return metadata.GetXmlnsDefinitions();}
    Window window{nullptr};Grid root;
    fire_and_forget run(){
        auto self=get_strong();apartment_context ui;
        try{
            model_regression();
            for(int i=0;i<100&&!root.XamlRoot();++i){co_await resume_after(std::chrono::milliseconds(50));co_await ui;}
            check(bool(root.XamlRoot()),"window root failed");
            size_t max_realized=0;
            wchar_t servicePath[32768]{};auto pathLen=GetEnvironmentVariableW(L"CLOUDSYNC_SELECTOR_SERVICE",servicePath,32768);
            bool physical=pathLen>0&&pathLen<32768;
            std::wstring excludedPath=physical?L"folder-001":L"folder-1",lastPath=physical?L"folder-519":L"folder-511";
            size_t finalRows=physical?521:513;std::string evidence;
            for(bool save:{false,true}){
                auto stats=std::make_shared<Counters>();
                std::shared_ptr<physical_fixture::Pipe> pipe;
                if(physical)pipe=std::make_shared<physical_fixture::Pipe>(fs::path(std::wstring(servicePath,pathLen)));
                auto dialog=std::make_shared<sel::Dialog>(physical?physical_fixture::source(pipe,stats):source(stats));
                dialog->initialize(window);
                auto showing=dialog->show();
                HWND owner{};check_hresult(window.as<::IWindowNative>()->get_WindowHandle(&owner));
                auto picker=dialog->window_handle();
                check(picker&&picker!=owner&&GetWindow(picker,GW_OWNER)==owner&&!IsWindowEnabled(owner),"selector is not an owned top-level window");
                auto appWindow=dialog->window().AppWindow();
                auto presenter=appWindow.Presenter().as<winrt::Microsoft::UI::Windowing::OverlappedPresenter>();
                check(presenter.IsResizable(),"selector window is not resizable");
                auto wait=[&](){return std::chrono::milliseconds(75);};
                for(int i=0;i<100&&dialog->list.ActualHeight()<100;++i){co_await resume_after(wait());co_await ui;}
                check(dialog->list.ActualHeight()>=100,"bounded list not rendered");
                auto bounds=appWindow.Size();auto before=dialog->list.ActualHeight();
                // Alter the actual standalone host, not a simulated viewport.
                appWindow.Resize({bounds.Width,bounds.Height+180});
                for(int i=0;i<60&&dialog->list.ActualHeight()<=before+70;++i){co_await resume_after(wait());co_await ui;}
                check(dialog->list.ActualHeight()>before+70&&dialog->list.ActualHeight()>380,"growing the selector did not grow its virtualized list");
                appWindow.Resize(bounds);
                for(int i=0;i<100&&!dialog->list.ContainerFromIndex(0);++i){co_await resume_after(wait());co_await ui;}
                auto rootRow=dialog->list.ContainerFromIndex(0);
                check(bool(rootRow),"native root row not realized");
                auto nativeExpand=find_control(rootRow,L"SelectiveRowExpand");
                click(nativeExpand);
                for(int i=0;i<100&&dialog->visible_count()!=257;++i){co_await resume_after(wait());co_await ui;}
                check(dialog->visible_count()==257,"first lazy page");
                for(int i=0;i<8;++i){co_await resume_after(wait());co_await ui;}
                size_t realized=0;
                for(int i=0;i<257;++i)if(dialog->list.ContainerFromIndex(i))++realized;
                check(realized>0&&realized<100,"ListView is not virtualized");
                max_realized=std::max(max_realized,realized);
                auto child=row_checkbox(dialog->list,2),rootCheck=row_checkbox(dialog->list,0);
                check(child&&rootCheck&&child.IsChecked()&&child.IsChecked().Value()&&rootCheck.IsChecked()&&rootCheck.IsChecked().Value(),"initial native checked rows");
                auto sourceBefore=dialog->list.ItemsSource();auto containerBefore=dialog->list.ContainerFromIndex(2);
                check(child.Focus(FocusState::Programmatic),"checkbox could not take keyboard focus");
                toggle(child);
                for(int i=0;i<10&&dialog->draft().effective(excludedPath);++i){co_await resume_after(wait());co_await ui;}
                check(!dialog->draft().effective(excludedPath)&&dialog->draft().effective(lastPath),"unchecked node and unloaded sibling");
                check(dialog->list.ItemsSource()==sourceBefore&&dialog->list.ContainerFromIndex(2)==containerBefore,"native row edit replaced viewport");
                check(child.FocusState()!=FocusState::Unfocused,"native row edit lost keyboard focus");
                check(child.IsChecked()&&!child.IsChecked().Value()&&!rootCheck.IsChecked(),"unchecked child and mixed native parent");
                dialog->list.SelectedIndex(0);
                click(find_control(dialog->content(),L"SelectiveMore"));
                for(int i=0;i<100&&dialog->visible_count()!=513;++i){co_await resume_after(wait());co_await ui;}
                check(dialog->visible_count()==513&&!dialog->draft().effective(excludedPath),"page preserved override");
                if(physical){
                    dialog->list.SelectedIndex(0);
                    click(find_control(dialog->content(),L"SelectiveMore"));
                    for(int i=0;i<100&&dialog->visible_count()!=finalRows;++i){co_await resume_after(wait());co_await ui;}
                    check(dialog->visible_count()==finalRows&&!dialog->draft().effective(excludedPath),"third actual physical page");
                }
                auto lastIndex=static_cast<int32_t>(finalRows-1);
                dialog->list.ScrollIntoView(dialog->list.Items().GetAt(lastIndex));
                for(int i=0;i<50&&!row_checkbox(dialog->list,lastIndex);++i){co_await resume_after(wait());co_await ui;}
                auto last=row_checkbox(dialog->list,lastIndex);
                check(last&&last.IsChecked()&&last.IsChecked().Value(),"recycled far row inherited included");
                size_t realizedFar=0;for(size_t i=0;i<finalRows;++i)if(dialog->list.ContainerFromIndex(static_cast<int32_t>(i)))++realizedFar;
                check(realizedFar>0&&realizedFar<100,"far viewport is not virtualized");max_realized=std::max(max_realized,realizedFar);
                dialog->list.ScrollIntoView(dialog->list.Items().GetAt(2));
                for(int i=0;i<50&&!row_checkbox(dialog->list,2);++i){co_await resume_after(wait());co_await ui;}
                child=row_checkbox(dialog->list,2);
                check(child&&child.IsChecked()&&!child.IsChecked().Value(),"recycled excluded row retained unchecked");
                auto search=find_control(dialog->content(),L"SelectiveFolderSearch").as<TextBox>();
                search.Text(hstring(lastPath));click(find_control(dialog->content(),L"SelectiveSearch"));
                for(int i=0;i<100&&dialog->visible_count()!=1;++i){co_await resume_after(wait());co_await ui;}
                check(dialog->visible_count()==1&&!dialog->draft().effective(excludedPath),"search preserved hidden draft");
                auto draft=dialog->draft();
                if(physical){auto injected=pipe->call(physical_fixture::request(L"inject_stale_test_only"));check(injected.GetNamedBoolean(L"injected"),"actual stale identity fixture");}
                search.Text(L"bad");click(find_control(dialog->content(),L"SelectiveSearch"));
                for(int i=0;i<20;++i){co_await resume_after(wait());co_await ui;}
                check(dialog->draft()==draft&&dialog->visible_count()==1,"failed search preserved draft/page");
                click(find_control(dialog->content(),L"SelectiveClearSearch"));
                check(dialog->visible_count()==finalRows&&!dialog->draft().effective(excludedPath),"clear search preserved draft");
                if(save){
                    auto popup=dialog->content();
                    auto review=find_control(popup,L"SelectiveReviewSave");
                    check(bool(review),"review primary not found");click(review);
                    for(int i=0;i<100&&stats->previews.load()!=1;++i){co_await resume_after(wait());co_await ui;}
                    for(int i=0;i<6;++i){co_await resume_after(wait());co_await ui;}
                    check(stats->previews==1&&stats->commits==0,"preview wrote policy");
                    if(physical){auto proof=pipe->call(physical_fixture::request(L"verify"));check(physical_fixture::str(proof,L"revision")==L"0"&&proof.GetNamedNumber(L"policy_files")==0&&proof.GetNamedNumber(L"state_files")==1,"actual pre-save state changed");}
                    auto commit=find_control(popup,L"SelectiveReviewSave");check(bool(commit),"save primary not found");click(commit);
                    co_await showing;
                    check(dialog->saved&&stats->commits==1,"explicit save did not commit exactly once");
                }else{
                    // System close must cancel without reviewing or writing.
                    check(PostMessageW(picker,WM_CLOSE,0,0),"could not close selector from title bar");
                    co_await showing;
                    check(!dialog->saved&&stats->commits==0&&stats->previews==0,"title bar close performed a transaction");
                    if(physical){auto cancelled=pipe->call(physical_fixture::request(L"cancel"));check(physical_fixture::str(cancelled,L"result")==L"cancelled","actual service cancel");}
                }
                check(IsWindowEnabled(owner),"selector left the owner disabled after closing");
                if(physical){
                    auto proof=pipe->call(physical_fixture::request(L"verify"));
                    check(physical_fixture::str(proof,L"revision")==(save?L"1":L"0")&&proof.GetNamedNumber(L"policy_files")== (save?1:0)&&
                        proof.GetNamedNumber(L"state_files")== (save?2:1)&&proof.GetNamedBoolean(L"manual_unchanged")&&proof.GetNamedBoolean(L"data_unchanged")&&
                        proof.GetNamedBoolean(L"folder_001_excluded")==save&&proof.GetNamedBoolean(L"folder_519_included"),"actual state/selection/file verification failed");
                    evidence+=std::string(save?" saveFixture=":" cancelFixture=")+to_string(hstring(physical_fixture::str(proof,L"fixture")));
                }
            }
            report("PASS: model scope/override/revision; actual native tri-state WinUI "+std::to_string(finalRows)+" rows via "+(physical?"three physical pages":"two synthetic pages")+", max realized "+std::to_string(max_realized)+", owned and resizable standalone window, native expand/toggle and recycled state with stable viewport, search failure preserves draft, title bar cancellation zero writes, explicit review/save once"+evidence);
        }catch(hresult_error const& e){report("FAIL: "+to_string(e.message()));}
        catch(std::exception const& e){report(std::string("FAIL: ")+e.what());}
        // Post shutdown after this final UI coroutine (and its strong App
        // reference) has returned. Exiting inside a coroutine resumed by
        // a closed owned window can hang the WinUI dispatcher teardown.
        if(!window.DispatcherQueue().TryEnqueue([](){Application::Current().Exit();}))Exit();
    }
    void OnLaunched(LaunchActivatedEventArgs const&){
        try{Resources().MergedDictionaries().Append(XamlControlsResources());window=Window();window.Title(L"CloudSync isolated selective-sync test");window.Content(root);window.Activate();run();}
        catch(hresult_error const& e){report("FAIL: "+to_string(e.message()));Exit();}
        catch(std::exception const& e){report(std::string("FAIL: ")+e.what());Exit();}
    }
};
int WINAPI wWinMain(HINSTANCE,HINSTANCE,LPWSTR,int){
    try{
        init_apartment(apartment_type::single_threaded);PACKAGE_VERSION minVersion{};
        check_hresult(MddBootstrapInitialize2(0x00010008,L"",minVersion,static_cast<MddBootstrapInitializeOptions>(0x0010)));
        Application::Start([](auto&&){make<App>();});MddBootstrapShutdown();return 0;
    }catch(hresult_error const& e){report("FAIL: "+to_string(e.message()));return 1;}
    catch(std::exception const& e){report(std::string("FAIL: ")+e.what());return 1;}
}
