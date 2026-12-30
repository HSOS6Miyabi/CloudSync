// Included inside App. The selector operates only on a saved disconnected
// Direct profile. No save/connect/credential retrieval is part of opening it.
Button directSelectionButton{nullptr};TextBlock directSelectionHint{nullptr};
bool directSelectionKnown=false,directSelectionSupported=false,directSelectionProbing=false,directSelectionBusy=false,directSelectionOpening=false,directSelectionProbeFailed=false;
ULONGLONG directSelectionProbeRetryAt=0;
int directSelectionProbeFailures=0;
static constexpr int directSelectionMaxAutoProbeRetries=3;
#ifdef CLOUDSYNC_FIRST_USE_TESTS
std::shared_ptr<selection_ui::Dialog> directSelectionTestDialog;
#endif
bool direct_selection_saved_profile(){
    try{
        if(!root||!state||!storageConfig||!storageMode||mode()!=1||load_setting(L"Mode")!=L"1")return false;
        const auto savedRoot=load_setting(L"Root"),savedState=load_setting(L"State"),savedConfig=load_setting(L"StorageConfig");
        return !savedRoot.empty()&&!savedState.empty()&&!savedConfig.empty()&&
            std::wstring(root.Text())==savedRoot&&std::wstring(state.Text())==savedState&&std::wstring(storageConfig.Text())==savedConfig;
    }catch(...){return false;}
}
void refresh_direct_selection_controls(bool force=false){
    if(!directSelectionButton||!directSelectionHint||quitting)return;
    const int selectedMode=mode();
    const bool eligible=selectedMode==1&&direct_selection_saved_profile();
    if(force&&!directSelectionProbing){directSelectionKnown=false;directSelectionSupported=false;directSelectionProbeFailed=false;directSelectionProbeRetryAt=0;directSelectionProbeFailures=0;}
    bool canRetryTransient=directSelectionProbeFailed&&directSelectionProbeFailures<directSelectionMaxAutoProbeRetries&&GetTickCount64()>=directSelectionProbeRetryAt;
    if(eligible&&(!directSelectionKnown&&(force||!directSelectionProbeFailed||canRetryTransient))&&!directSelectionProbing&&!child&&!wizardActive&&!directSelectionBusy&&settingsVisible)probe_direct_selection();
    bool enabled=eligible&&!child&&!wizardActive&&!directSelectionBusy&&directSelectionKnown&&directSelectionSupported;
    directSelectionButton.IsEnabled(enabled);
    directSelectionButton.Visibility(selectedMode==1?Visibility::Visible:Visibility::Collapsed);
    std::wstring hint;
    if(selectedMode==3)hint=ui::chinese()?L"WPS 365 的云端文件夹和团队范围在工作区 → WPS 设置中选择。这里的手工排除规则仅进一步限制当前工作区同步，不会扩大云端范围。":L"Choose WPS 365 cloud folders and teams in Workspaces → WPS setup. Manual exclusions here further limit this workspace; they do not expand its cloud scope.";
    else if(selectedMode==2)hint=ui::chinese()?L"Restic 当前尚未接入独立文件夹选择器。存储库和工作区标签在工作区中选择；下方手工排除仅限制后续同步，不会清除历史快照，也不会自动下载仅在线文件。":L"The separate folder picker is not available for Restic yet. Choose the repository and workspace label in Workspaces; manual exclusions below only limit subsequent synchronization and do not erase historical snapshots or download online-only files.";
    else if(selectedMode==0)hint=ui::chinese()?L"CloudSync 服务器当前尚未接入独立文件夹选择器。工作区范围由服务器和工作区设置确定；下方手工排除仅跳过此设备工作区中的相对路径。":L"The separate folder picker is not available for CloudSync Server yet. Server and workspace settings define the workspace; manual exclusions below skip relative paths in this device workspace.";
    else if(selectedMode==oneDriveMode)hint=ui::chinese()?L"OneDrive 配置中的 root 指定同步文件夹。省略此项会同步整个云盘，可用手工排除规则缩小范围。":L"Set root in your OneDrive configuration to sync a folder. Omitting root selects the entire drive. Manual exclusions can narrow the scope.";
    else if(selectedMode==driveMode)hint=ui::chinese()?L"Google Drive 配置中的 root_id 指定同步文件夹。手工排除规则可以进一步限制同步范围。":L"The root_id in your Google Drive configuration selects the sync folder. Manual exclusions can narrow its scope.";
    else if(!eligible)hint=ui::chinese()?L"先在工作区中完成直接存储设置并运行首次正常同步，再断开同步；文件夹选择器需要原工作区和索引，未保存的路径更改不会生效。":L"Complete Direct storage setup in Workspaces and its first normal sync, then disconnect. The folder picker needs the existing workspace and index; unsaved path changes are not used.";
    else if(child||wizardActive)hint=ui::chinese()?L"请先断开同步，再调整文件夹选择。":L"Disconnect synchronization before changing folder selection.";
    else if(directSelectionOpening)hint=ui::chinese()?L"正在打开文件夹选择器…":L"Opening folder picker…";
    else if(directSelectionBusy)hint=ui::chinese()?L"正在编辑文件夹选择。":L"Editing folder selection.";
    else if(directSelectionProbing||(!directSelectionKnown&&!directSelectionProbeFailed))hint=ui::chinese()?L"正在检查配套程序支持…":L"Checking companion support…";
    else if(directSelectionProbeFailed&&directSelectionProbeFailures>=directSelectionMaxAutoProbeRetries)hint=ui::chinese()?L"多次未能确认配套程序支持，已暂停自动重试。请重新打开同步页面或检查配套程序。":L"Could not confirm companion support after several attempts; automatic retries paused. Reopen this page or verify the companion.";
    else if(directSelectionProbeFailed)hint=ui::chinese()?L"暂时未能确认配套程序支持，稍后将自动重试。":L"Could not confirm companion support right now; it will be retried automatically.";
    else if(!directSelectionSupported)hint=ui::chinese()?L"当前未能确认配套程序支持该文件夹选择器。":L"The installed companion did not confirm support for this folder picker.";
    else hint=ui::chinese()?L"保存后将在下次正常同步时生效。未选文件和手工排除规则不会被删除。":L"Saved changes take effect on the next normal sync. Unselected files and manual exclusions are not deleted.";
    if(std::wstring(directSelectionHint.Text())!=hint)directSelectionHint.Text(hstring(hint));
}
winrt::fire_and_forget probe_direct_selection(){
    auto lifetime=get_strong();winrt::apartment_context ui;if(directSelectionProbing)co_return;directSelectionProbing=true;directSelectionProbeFailed=false;auto button=directSelectionButton;
    co_await winrt::resume_background();bool confirmed=false,supported=false;
    try{
        auto raw=probe_transport_capabilities(true);
        if(!raw.empty()){
            auto result=Windows::Data::Json::JsonObject::Parse(to_hstring(raw));
            if(result.Size()==1&&result.HasKey(L"direct")){confirmed=true;supported=result.GetNamedBoolean(L"direct");}
        }
    }catch(...){}
    co_await ui;directSelectionProbing=false;if(button!=directSelectionButton||quitting)co_return;
    if(confirmed){directSelectionKnown=true;directSelectionSupported=supported;directSelectionProbeFailed=false;directSelectionProbeRetryAt=0;directSelectionProbeFailures=0;}
    else{
        directSelectionKnown=false;directSelectionSupported=false;directSelectionProbeFailed=true;
        ++directSelectionProbeFailures;
        const ULONGLONG backoffMs=5000ULL<<(std::min(directSelectionProbeFailures-1,3));
        directSelectionProbeRetryAt=GetTickCount64()+backoffMs;
    }
    refresh_direct_selection_controls();
}
winrt::fire_and_forget open_direct_selection(){
    auto lifetime=get_strong();winrt::apartment_context ui;if(directSelectionBusy||child||wizardActive||!direct_selection_saved_profile()||!directSelectionKnown||!directSelectionSupported)co_return;
    auto openingButton=directSelectionButton;directSelectionBusy=true;directSelectionOpening=true;refresh_direct_selection_controls();auto id=profileId;auto savedRoot=fs::path(load_setting(L"Root")),savedState=fs::path(load_setting(L"State"));bool chinese=ui::chinese();
    std::optional<direct_selection_ui::BoundSource> bound;std::shared_ptr<selection_ui::Dialog> dialog;bool saved=false,uncertain=false;
    co_await winrt::resume_background();try{bound=direct_selection_ui::open(executable_dir()/L"cloudsync.exe",id,savedRoot,savedState,chinese);}catch(...){}co_await ui;
    directSelectionOpening=false;
    try{if(!bound)throw std::runtime_error("Selector unavailable");
        if(quitting||child||wizardActive||id!=profileId||!direct_selection_saved_profile()||fs::path(load_setting(L"Root"))!=savedRoot||fs::path(load_setting(L"State"))!=savedState)throw std::runtime_error("Workspace configuration changed");
        dialog=std::make_shared<selection_ui::Dialog>(std::move(bound->source));dialog->initialize(settings);
        refresh_direct_selection_controls();
#ifdef CLOUDSYNC_FIRST_USE_TESTS
        directSelectionTestDialog=dialog;
#endif
        co_await dialog->show();saved=dialog->saved;
    }catch(...){if(!quitting&&id==profileId)settings_message(chinese?L"无法打开当前工作区的文件夹选择器。请确保已断开同步，并确认原工作区和索引仍可用；现有设置不会被自动修改。":L"Could not open the workspace folder picker. Disconnect synchronization and verify the existing workspace and index. Settings are not automatically changed.",2);}
#ifdef CLOUDSYNC_FIRST_USE_TESTS
    directSelectionTestDialog.reset();
#endif
    if(dialog)uncertain=dialog->commit_outcome_uncertain();
    dialog.reset();co_await winrt::resume_background();if(bound){
        // On uncertain commit, do not send another request to that session.
        // Close through the existing helper lifetime/EOF handling.
        if(!saved&&!uncertain)try{bound->pipe->call(direct_selection_ui::request(L"cancel"));}catch(...){}
        bound.reset();
    }
    co_await ui;directSelectionBusy=false;directSelectionOpening=false;if(!quitting){refresh_direct_selection_controls();
        if(settingsVisible&&navigation.SelectedIndex()==0&&id==profileId&&openingButton==directSelectionButton&&openingButton.IsEnabled())
            openingButton.Focus(FocusState::Programmatic);
        if(saved&&id==profileId)settings_message(chinese?L"已保存文件夹选择。下次正常同步时生效，不会自动连接。":L"Folder selection saved for the next normal synchronization. It will not connect automatically.",0);
        else if(uncertain&&id==profileId)settings_message(direct_selection_ui::tr(selection_ui::uncertain_commit_message,chinese),2);}
}
#ifdef CLOUDSYNC_FIRST_USE_TESTS
// Actual product Account wizard -> normal Sync settings folder picker ->
// normal disconnected helper -> persisted scope -> normal agent restart.
winrt::Windows::Foundation::IAsyncAction direct_selection_product_acceptance(fs::path local,fs::path index,fs::path remote){
    auto lifetime=get_strong();winrt::apartment_context ui;using namespace Automation;
    auto check=[](bool ok,char const* reason){if(!ok)throw std::runtime_error(reason);};
    check(profileId.starts_with(L"dot-first-use-test-direct-selection-")&&!child&&direct_selection_saved_profile(),"requires actual isolated disconnected Direct profile");
    auto read=[](fs::path const& file){std::ifstream in(file,std::ios::binary);return std::string(std::istreambuf_iterator<char>(in),{});};
    auto policyCount=[&]{size_t n=0;for(auto const& e:fs::directory_iterator(index))if(e.path().filename().wstring().starts_with(L".cloudsync-allowroots-"))++n;return n;};
    check(policyCount()==0&&read(remote/L"files/folder-000/original.txt")=="original protected"&&read(remote/L"files/folder-519/selected.txt")=="original selected","initial actual synced files missing");
    for(int i=1;i<519;++i){wchar_t folder[32]{};swprintf_s(folder,L"folder-%03d",i);fs::create_directory(local/folder);}
    auto find=[](auto&& recurse,DependencyObject const& root,std::wstring const& id,std::wstring const& title)->FrameworkElement{
        if(auto el=root.try_as<FrameworkElement>()){if(!id.empty()&&std::wstring(AutomationProperties::GetAutomationId(el))==id)return el;if(!title.empty())if(auto b=el.try_as<Button>()){auto c=b.Content();if(c&&unbox_value_or<hstring>(c,hstring{})==hstring(title))return b;}}
        for(int i=0;i<Media::VisualTreeHelper::GetChildrenCount(root);++i){auto el=recurse(recurse,Media::VisualTreeHelper::GetChild(root,i),id,title);if(el)return el;}return nullptr;};
    auto click=[&](FrameworkElement const& element){auto b=element.try_as<Button>();check(b&&b.IsEnabled(),"actual selector button unavailable");auto peer=Peers::FrameworkElementAutomationPeer::CreatePeerForElement(b);auto invoke=peer.GetPattern(Peers::PatternInterface::Invoke).try_as<Provider::IInvokeProvider>();check(static_cast<bool>(invoke),"selector accessibility Invoke unavailable");invoke.Invoke();};
    auto rowbox=[&](ListView const& list,int i)->CheckBox{auto row=list.ContainerFromIndex(i);return row?find(find,row,L"SelectiveRowCheck",L"").try_as<CheckBox>():nullptr;};
    show_settings(0);directSelectionButton.StartBringIntoView();
    for(int i=0;i<150&&(!directSelectionButton.IsEnabled()||directSelectionButton.ActualWidth()<15);++i){co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;}
    if(!directSelectionKnown||!directSelectionSupported||!directSelectionButton.IsEnabled())throw std::runtime_error("actual registered Direct folder picker not enabled: saved="+std::to_string(direct_selection_saved_profile())+" known="+std::to_string(directSelectionKnown)+" supported="+std::to_string(directSelectionSupported)+" wizard="+std::to_string(wizardActive)+" busy="+std::to_string(directSelectionBusy));
    for(bool save:{false,true}){
        directSelectionButton.StartBringIntoView();directSelectionButton.Focus(FocusState::Programmatic);co_await winrt::resume_after(std::chrono::milliseconds(150));co_await ui;click(directSelectionButton);
        for(int i=0;i<150&&(!directSelectionTestDialog||directSelectionTestDialog->list.ActualHeight()<100);++i){co_await winrt::resume_after(std::chrono::milliseconds(75));co_await ui;}
        auto dialog=directSelectionTestDialog;check(dialog&&dialog->list.ActualHeight()>=100&&directSelectionBusy&&!child,"normal product folder picker did not open");
        check(dialog->window_handle()!=hwnd(settings)&&GetWindow(dialog->window_handle(),GW_OWNER)==hwnd(settings)&&!IsWindowEnabled(hwnd(settings)),"picker must own a separate resizable window");
        for(int i=0;i<80&&!dialog->list.ContainerFromIndex(0);++i){co_await winrt::resume_after(std::chrono::milliseconds(75));co_await ui;}
        click(find(find,dialog->list.ContainerFromIndex(0),L"SelectiveRowExpand",L""));
        for(int i=0;i<120&&dialog->visible_count()!=257;++i){co_await winrt::resume_after(std::chrono::milliseconds(75));co_await ui;}
        check(dialog->visible_count()==257,"real first page not loaded");for(int i=0;i<10&&!rowbox(dialog->list,1);++i){co_await winrt::resume_after(std::chrono::milliseconds(75));co_await ui;}
        auto childBox=rowbox(dialog->list,1),rootBox=rowbox(dialog->list,0);check(childBox&&rootBox&&childBox.IsChecked()&&childBox.IsChecked().Value(),"native initial checked rows unavailable");
        check(childBox.Focus(FocusState::Programmatic),"folder checkbox cannot focus");auto sourceBefore=dialog->list.ItemsSource();auto containerBefore=dialog->list.ContainerFromIndex(1);auto peer=Peers::FrameworkElementAutomationPeer::CreatePeerForElement(childBox);auto toggle=peer.GetPattern(Peers::PatternInterface::Toggle).try_as<Provider::IToggleProvider>();check(static_cast<bool>(toggle)&&childBox.IsThreeState(),"native folder Toggle unavailable");toggle.Toggle();
        for(int i=0;i<15&&dialog->draft().effective(L"folder-000");++i){co_await winrt::resume_after(std::chrono::milliseconds(75));co_await ui;}
        check(!dialog->draft().effective(L"folder-000")&&dialog->draft().effective(L"folder-519")&&dialog->list.ItemsSource()==sourceBefore&&dialog->list.ContainerFromIndex(1)==containerBefore&&!rootBox.IsChecked(),"native exclusion/unknown sibling/tri-state or viewport changed");
        auto content=dialog->content();for(size_t expected:{513u,521u}){dialog->list.SelectedIndex(0);click(find(find,content,L"SelectiveMore",L""));for(int i=0;i<120&&dialog->visible_count()!=expected;++i){co_await winrt::resume_after(std::chrono::milliseconds(75));co_await ui;}check(dialog->visible_count()==expected&&!dialog->draft().effective(L"folder-000"),"physical paging lost selection");}
        auto search=find(find,content,L"SelectiveFolderSearch",L"").as<TextBox>();search.Text(L"folder-519");click(find(find,content,L"SelectiveSearch",L""));for(int i=0;i<100&&dialog->visible_count()!=1;++i){co_await winrt::resume_after(std::chrono::milliseconds(75));co_await ui;}check(dialog->visible_count()==1&&!dialog->draft().effective(L"folder-000"),"actual search lost independent selection");click(find(find,content,L"SelectiveClearSearch",L""));
        if(save){
            auto primary=find(find,content,L"SelectiveReviewSave",L"");auto before=dialog->primary_text();click(primary);
            for(int i=0;i<120&&dialog->primary_text()==before;++i){co_await winrt::resume_after(std::chrono::milliseconds(75));co_await ui;}
            check(policyCount()==0&&dialog->primary_text()!=before,"actual review wrote or did not complete");click(primary);
        }else click(find(find,content,L"SelectiveCancel",L""));
        for(int i=0;i<140&&directSelectionBusy;++i){co_await winrt::resume_after(std::chrono::milliseconds(75));co_await ui;}
        check(!directSelectionBusy&&!child&&dialog->saved==save&&policyCount()==(save?1u:0u),"actual close/save/cancel incorrect or connected automatically");
        check(IsWindowEnabled(hwnd(settings))&&directSelectionButton.FocusState()!=FocusState::Unfocused,"picker did not restore owning settings focus");
    }
    check(read(remote/L"files/folder-000/original.txt")=="original protected","selection transaction altered remote file");
    directSelectionButton.StartBringIntoView();click(directSelectionButton);for(int i=0;i<120&&(!directSelectionTestDialog||directSelectionTestDialog->list.ActualHeight()<100);++i){co_await winrt::resume_after(std::chrono::milliseconds(75));co_await ui;}
    auto reopened=directSelectionTestDialog;check(reopened&&!reopened->draft().effective(L"folder-000")&&reopened->draft().effective(L"folder-519"),"saved native scope not restored");click(find(find,reopened->content(),L"SelectiveCancel",L""));for(int i=0;i<140&&directSelectionBusy;++i){co_await winrt::resume_after(std::chrono::milliseconds(75));co_await ui;}check(!directSelectionBusy&&policyCount()==1,"reopen cancel altered policy");
    // The 518 empty paging-only directories were created only after the first
    // sync. Remove each exact empty synthetic directory before the next pass;
    // avoid timing out on unrelated bulk directory publication.
    for(int i=1;i<519;++i){wchar_t folder[32]{};swprintf_s(folder,L"folder-%03d",i);auto path=local/folder;check(path.parent_path()==local&&fs::is_directory(path)&&!fs::is_symlink(path)&&fs::is_empty(path)&&!fs::exists(remote/L"files"/folder),"paging fixture directory is not a disposable empty folder");check(fs::remove(path),"paging-only synthetic directory could not be removed");}
    check(fs::remove(local/L"folder-000/original.txt"),"synthetic excluded original could not be removed locally");{std::ofstream out(local/L"folder-000/excluded-new.txt");out<<"must stay local";}{std::ofstream out(local/L"folder-519/selected.txt",std::ios::trunc);out<<"new selected bytes";}
    launch();for(int i=0;i<600&&(read(remote/L"files/folder-519/selected.txt")!="new selected bytes"||!syncSummaryKnown||wasBusy||wasError);++i){co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;}
    check(child&&syncSummaryKnown&&!wasBusy&&!wasError&&read(remote/L"files/folder-519/selected.txt")=="new selected bytes"&&read(remote/L"files/folder-000/original.txt")=="original protected"&&!fs::exists(remote/L"files/folder-000/excluded-new.txt")&&read(local/L"folder-000/excluded-new.txt")=="must stay local","actual normal sync did not preserve excluded files or transfer selected data");
    stop_agent(false);for(int i=0;i<600&&child;++i){co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;}check(!child,"actual fixture agent did not stop");
}
#endif
