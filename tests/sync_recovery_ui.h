// Included only by the EXCLUDE_FROM_ALL CloudSyncRecoveryUiTest target.
// Exercise the same InfoBar, CSAE decoder, multi-select dialog and signal
// sender as the desktop. All names and kernel objects belong to this run.
winrt::fire_and_forget smoke_sync_recovery() {
    using namespace Microsoft::UI::Xaml::Automation;
    using binary_event_pipe::EventKind;
    auto lifetime=get_strong();
    winrt::apartment_context uiThread;
    auto check=[](bool ok,const char* reason){if(!ok)throw std::runtime_error(reason);};
    try{
        check(smoke&&!child&&profileId.starts_with(L"smoke-")&&!smokeDirectory.empty(),"isolation");
        wchar_t visualValue[8]{};const auto visualLength=GetEnvironmentVariableW(L"CLOUDSYNC_UI_TEST_VISUAL_REVIEW",visualValue,8);
        const bool visualReview=visualLength==1&&visualValue[0]==L'1';
        wchar_t panelProgressValue[8]{};const auto panelProgressLength=GetEnvironmentVariableW(L"CLOUDSYNC_UI_TEST_PANEL_PROGRESS",panelProgressValue,8);
        const bool panelProgressReview=panelProgressLength==1&&panelProgressValue[0]==L'1';
        check(!panelProgressReview||visualReview,"panel progress review requires test-owned visual evidence");
        fs::path visualDirectory;
        if(visualReview){
            wchar_t visualPath[32768]{};const auto pathLength=GetEnvironmentVariableW(L"CLOUDSYNC_UI_TEST_VISUAL_DIR",visualPath,32768);
            check(pathLength&&pathLength<32768,"visual evidence directory");
            visualDirectory=fs::path(visualPath);check(visualDirectory.is_absolute(),"visual evidence must be absolute");
            fs::create_directories(visualDirectory);
        }
        activeRoot=smokeDirectory/L"files";activeState=smokeDirectory/L"state";
        check(fs::create_directory(activeRoot)&&fs::create_directory(activeState),"temporary workspace");
        const auto signal=lower_copy(storage_id()),selection=lower_copy(storage_id());
        winrt::handle worker{CreateEventW(nullptr,TRUE,FALSE,nullptr)};
        winrt::handle restore{CreateEventW(nullptr,TRUE,FALSE,(L"Local\\CloudSync-Restore-"+signal).c_str())};
        check(restore&&GetLastError()!=ERROR_ALREADY_EXISTS,"restore event");
        winrt::handle ready{CreateEventW(nullptr,TRUE,FALSE,(L"Local\\CloudSync-Apply-"+selection).c_str())};
        check(ready&&GetLastError()!=ERROR_ALREADY_EXISTS,"selection event");
        winrt::handle mapping{CreateFileMappingW(INVALID_HANDLE_VALUE,nullptr,PAGE_READWRITE,0,3,
            (L"Local\\CloudSync-Selection-"+selection).c_str())};
        check(mapping&&GetLastError()!=ERROR_ALREADY_EXISTS&&worker,"private selection");
        settings=Window();settings.Title(L"CloudSync recovery fixture");fit_settings(settings,760,700);
        settings.Closed([](auto&&,auto&&){Application::Current().Exit();});
        status=TextBlock();detail=TextBlock();progress=ProgressRing();statusIcon=FontIcon();
        notifyError=ToggleSwitch();notifyComplete=ToggleSwitch();
        build_sync_status_bar();
        auto host=StackPanel();host.Children().Append(settingsStatusInfoBar);
        settings.Content(host);settings.Activate();
        auto capture=[&](wchar_t const* stage){if(visualReview)capture_visual(settings,visualDirectory,stage);};
        child=wpsDiagnosticChild=worker.get();connectedWorkspaceMode=3;
        capacityConnectionConfirmed=true;
        auto frame=[this](EventKind kind,std::string data){
            binary_event_pipe::EventFrame event{};
            event.kind=kind;event.payload_utf8=std::move(data);
            handle_event_frame(event);
        };
        auto emit=[&](unsigned uploads=0,std::wstring const& verifyId=std::wstring{}){
            frame(EventKind::SyncLifecycle,R"({"event":"sync_start"})");
            frame(EventKind::Activity,R"({"path":"Team/A","kind":"dir","action":"wps-retained-remote-dir","size":0,"time":1})");
            frame(EventKind::Activity,R"({"path":"Team/B.txt","kind":"file","action":"wps-retained-remote-file","size":1,"time":1})");
            frame(EventKind::Activity,R"({"path":"Team/C.txt","kind":"file","action":"wps-retained-remote-file","size":2,"time":1})");
            frame(EventKind::SyncSummary,R"({"files":2,"bytes":3,"retained_remote_directories":1,"retained_remote_files":2})");
            const auto id=to_string(hstring(signal));
            frame(EventKind::ProviderNotice,std::string(R"({"provider":"wps","code":"repair-items-v1","payload":{"signal":")")+id+
                R"(","offset":0,"items":[{"path":"Team/A","file":false,"children":2,"online":true,"blocked":"outside-scope"}]}})");
            check(!can_decide_missing(),"partial page exposed");
            frame(EventKind::ProviderNotice,std::string(R"({"provider":"wps","code":"repair-held-v1","payload":{"signal":")")+id+
                R"(","apply":")"+to_string(hstring(selection))+
                R"(","uploads":)"+std::to_string(uploads)+R"(,"verify":")"+to_string(hstring(verifyId))+
                R"(","offset":1,"count":3,"items":[{"path":"Team/B.txt","file":true,"children":0,"online":true,"blocked":""},{"path":"Team/C.txt","file":true,"children":0,"online":true,"blocked":""}]}})");
            check(!can_decide_missing(),"question before terminal status");
            if(uploads){
                frame(EventKind::SyncError,R"json({"event":"sync_status_error","state":"permanent-error","category":"upload-metadata-mismatch","message":"WPS watch stage synchronization (reconciliation-required)"})json");
                check(can_decide_missing()&&currentSyncIssue==sync_recovery::Issue::UploadMetadata&&
                    settingsStatusInfoBar.Severity()==InfoBarSeverity::Error,"mixed upload and missing status");
                return;
            }
            frame(EventKind::SyncLifecycle,R"({"event":"sync_ok"})");
            check(can_decide_missing()&&settingsStatusInfoBar.IsOpen()&&settingsStatusInfoBar.Severity()==InfoBarSeverity::Warning&&
                settingsStatusInfoBar.Title()==L"你删除了这 3 个文件或文件夹吗？","grouped warning");
        };
        auto emit_single=[&]{
            frame(EventKind::SyncLifecycle,R"({"event":"sync_start"})");
            frame(EventKind::Activity,R"({"path":"Team/solo.txt","kind":"file","action":"wps-retained-remote-file","size":1,"time":1})");
            frame(EventKind::SyncSummary,R"({"files":1,"bytes":1,"retained_remote_directories":0,"retained_remote_files":1})");
            const auto id=to_string(hstring(signal));
            frame(EventKind::ProviderNotice,std::string(R"({"provider":"wps","code":"repair-held-v1","payload":{"signal":")")+id+
                R"(","apply":")"+to_string(hstring(selection))+
                R"(","uploads":0,"offset":0,"count":1,"items":[{"path":"Team/solo.txt","file":true,"children":0,"online":true,"blocked":""}]}})");
            frame(EventKind::SyncLifecycle,R"({"event":"sync_ok"})");
            check(can_decide_missing()&&restoreOffer.count==1,"single missing offer unavailable");
        };
        auto invoke=[check](Button const& control){
            check(control&&control.IsEnabled()&&control.ActualWidth()>0&&control.ActualHeight()>0,"button visibility");
            auto peer=Peers::FrameworkElementAutomationPeer::CreatePeerForElement(control);
            check(bool(peer),"button peer");
            peer.GetPattern(Peers::PatternInterface::Invoke).as<Provider::IInvokeProvider>().Invoke();
        };
        auto lookup=[&](std::wstring_view name){
            auto find=[&](auto&& self,DependencyObject const& node)->FrameworkElement{
                if(!node)return nullptr;
                if(auto el=node.try_as<FrameworkElement>();el&&(el.Name()==name||AutomationProperties::GetAutomationId(el)==name))return el;
                for(int i=0;i<VisualTreeHelper::GetChildrenCount(node);++i){
                    if(auto item=self(self,VisualTreeHelper::GetChild(node,i)))return item;
                }
                return nullptr;
            };
            for(auto const& popup:VisualTreeHelper::GetOpenPopupsForXamlRoot(host.XamlRoot())){
                if(auto item=find(find,popup.Child()))return item;
            }
            return FrameworkElement{nullptr};
        };
        auto settle=[&]() -> Windows::Foundation::IAsyncAction {
            co_await winrt::resume_after(std::chrono::milliseconds(700));co_await uiThread;
            host.UpdateLayout();
        };
        // In a locked or isolated session BitBlt cannot read screen pixels.
        // Render only this synthetic XAML view and identify it as such.
        auto verify_contention=[&]{
            const std::wstring text{transferSupportText.Text()};
            check(text.find(L"已临时改为逐片上传")!=std::wstring::npos&&
                text.find(L"其他文件仍可并行")!=std::wstring::npos&&
                text.find(L"可并行读取同一版本的不同区段")!=std::wstring::npos&&
                parallelFilesBox.IsEnabled()&&fileThreadsBox.IsEnabled()&&
                thresholdBox.IsEnabled()&&threadGrowthBox.IsEnabled()&&
                transferSupportText.TextWrapping()==TextWrapping::Wrap&&
                transferSupportText.ActualHeight()>0&&!transferSupportText.IsTextTrimmed(),
                "temporary upload contention hid the reason or disabled parallel downloads");
        };
        wchar_t only[8]{};
        if(GetEnvironmentVariableW(L"CLOUDSYNC_UI_TEST_HISTORY_ONLY",only,8)==1&&only[0]==L'1'){
            // The test target uses a synthetic response, no SDK or real workspace.
            storageMode=ComboBox();storageConfig=TextBox();repositoryPassword=PasswordBox();repositoryLabel=TextBox();
            for(auto name:{L"CloudSync",L"Direct",L"Restic",L"WPS 365"})storageMode.Items().Append(box_value(hstring(name)));
            storageMode.SelectedIndex(3);
            auto findHistory=[&](std::wstring_view name){
                auto find=[&](auto&& self,DependencyObject const& node)->FrameworkElement{
                    if(!node)return nullptr;
                    if(auto el=node.try_as<FrameworkElement>();el&&AutomationProperties::GetAutomationId(el)==name)return el;
                    for(int i=0;i<VisualTreeHelper::GetChildrenCount(node);++i)
                        if(auto item=self(self,VisualTreeHelper::GetChild(node,i)))return item;
                    return nullptr;
                };
                check(historyOpen&&historyWindow&&IsWindowVisible(hwnd(historyWindow)),"history window missing");
                auto el=find(find,historyWindow.Content());
                check(bool(el),"history control missing");
                return el;
            };
            historyFixtureResponse="{";
            auto selected=(activeRoot/L"VisualStudioSetup.exe").wstring();
            // Keep the real production window procedure alive through delivery
            // and drain. No tray icon or registered profile is created.
            WNDCLASSW wc{};wc.lpfnWndProc=tray_proc;wc.hInstance=GetModuleHandleW(nullptr);
            wc.lpszClassName=activation::host_class;
            check(RegisterClassW(&wc)!=0,"history host class");
            auto receiver=CreateWindowExW(WS_EX_TOOLWINDOW,wc.lpszClassName,profile_title().c_str(),
                WS_OVERLAPPED,0,0,0,0,nullptr,nullptr,wc.hInstance,this);
            check(receiver&&receiver==activation::find(profile_title()),"history host discovery");
            struct OwnedReceiver {
                HWND window;
                ~OwnedReceiver(){if(IsWindow(window))DestroyWindow(window);}
            } ownedReceiver{receiver};
            auto receive=[&](std::wstring path){
                if(path.find(L'\0')!=std::wstring::npos){
                    COPYDATASTRUCT raw{activation::history,static_cast<DWORD>((path.size()+1)*sizeof(wchar_t)),path.data()};
                    return SendMessageW(receiver,WM_COPYDATA,0,reinterpret_cast<LPARAM>(&raw))==TRUE;
                }
                return activation::deliver(receiver,{activation::history,std::move(path)}).accepted();
            };
            check(receive(selected+std::wstring(1,L'\0')+L"x")==FALSE,"history accepted an embedded null");
            check(receive(selected)==TRUE&&!historyOpen,"history forwarding was not queued");
            co_await settle();
            auto notice=findHistory(L"HistoryNotice").as<InfoBar>();
            check(notice.IsOpen()&&notice.Severity()==InfoBarSeverity::Error,"malformed history lost retry");
            if(visualReview)capture_visual(historyWindow,visualDirectory,L"history-error");
            historyFixtureResponse=R"({"selection":"test","versions":[{"id":"0","version":3,"size":12,"time":1700000000,"current":true},{"id":"9007199254740993","version":2,"size":10,"time":1699000000,"current":false}]})";
            auto retry=findHistory(L"HistoryRetry").as<Button>();
            auto historyRoot=historyWindow.Content().as<FrameworkElement>();
            auto retryPos=retry.TransformToVisual(historyRoot).TransformPoint({0,0});
            check(retryPos.Y>=0&&retryPos.Y+retry.ActualHeight()<=historyRoot.ActualHeight()+1&&
                retryPos.X>=0&&retryPos.X+retry.ActualWidth()<=historyRoot.ActualWidth()+1,"history retry clipped");
            invoke(retry);co_await settle();
            auto versions=findHistory(L"HistoryVersions").as<ListView>();
            auto download=findHistory(L"HistoryDownload").as<Button>();
            trace("history retry: notice="+std::to_string(notice.IsOpen())+" rows="+std::to_string(versions.Items().Size())+
                " selected="+std::to_string(versions.SelectedIndex())+" height="+std::to_string(versions.ActualHeight())+
                " download="+std::to_string(download.IsEnabled()));
            if(visualReview)capture_visual(historyWindow,visualDirectory,L"history-wps");
            check(!notice.IsOpen(),"history retry returned an error");
            check(versions.Items().Size()==1&&versions.SelectedIndex()==0,"history retry version selection");
            check(versions.ActualHeight()>0&&download.IsEnabled(),"history retry rows clipped or download disabled");
            auto generation=historyRequestSeq;
            check(receive(selected)==TRUE,"second history activation failed");co_await settle();
            check(historyRequestSeq==generation&&historyBusyRequested&&versions.Items().Size()==1,"second request replaced history");
            historyWindow.Close();co_await settle();
            check(!historyOpen&&!historyWindow,"history still open after close");
            historyFixtureResponse="{";
            show_history(selected);check(historyOpen&&historyWindow,"cold history activation");
            historyWindow.Close();co_await settle();
            check(!historyOpen&&!historyWindow,"late response reopened history");
            storageMode.SelectedIndex(2);
            historyFixtureResponse=R"([{"kind":"file","snapshot":"0123456789abcdef","time":"2026-11-29","size":10}])";
            show_history(selected);co_await settle();
            check(findHistory(L"HistoryVersions").as<ListView>().Items().Size()==1,"Restic history");
            if(visualReview)capture_visual(historyWindow,visualDirectory,L"history-restic");
            historyWindow.Close();
            trace("recovery-ui: isolated history activation, retry, duplicate, close, WPS and Restic PASS");
            smokePassed=true;child=wpsDiagnosticChild=nullptr;Application::Current().Exit();co_return;
        }
        if(GetEnvironmentVariableW(L"CLOUDSYNC_UI_TEST_WIZARD_FLOW_ONLY",only,8)==1&&only[0]==L'1'){
            check(visualReview&&baseSettings.starts_with(L"Software\\CloudSyncDesktop-smoke-"),"wizard visual isolation");
            ui::set_language(L"zh-CN");
            fit_settings(settings,980,780,true);
            Grid wizardHost;
            settings.Content(wizardHost);
            setup_ui::Host wh;
            wh.theme=[&]{return wizardHost.ActualTheme();};
            auto wiz=std::make_shared<setup_ui::WizardUi>(std::move(wh));
            wiz->build(wizardHost);
            setup_ui::Initial init;
            init.configured=false;init.connected=false;
            wiz->open(init);
            co_await settle();
            // 1. Welcome step
            check(wiz->step()==setup_ui::Step::Welcome,"wizard step1 welcome");
            capture(L"wizard-step1-welcome");
            // 2. Select OneDrive -> Step 2 (CreateNew + CustomApp default, env card collapsed!)
            wiz->choose_mode(setup_ui::Mode::OneDrive);
            wiz->next();
            co_await settle();
            check(wiz->step()==setup_ui::Step::Configure,"wizard onedrive configure");
            check(wiz->config_intent()==setup_ui::ConfigIntent::CreateNew,"onedrive default CreateNew");
            check(wiz->cloud_app_choice()==setup_ui::CloudDriveAppChoice::CustomApp,"onedrive default CustomApp");
            check(wiz->create_section_card()&&wiz->create_section_card().Visibility()==Visibility::Visible,"onedrive create visible");
            check(wiz->import_section_card()&&wiz->import_section_card().Visibility()==Visibility::Collapsed,"onedrive import collapsed");
            check(wiz->cloud_drive_env_card()&&wiz->cloud_drive_env_card().Visibility()==Visibility::Collapsed,"no premature env warning");
            capture(L"wizard-step2-onedrive-create-custom");
            // 3. Switch to OfficialApp
            wiz->cloud_app_official_button().IsChecked(true);
            co_await settle();
            check(wiz->cloud_app_choice()==setup_ui::CloudDriveAppChoice::OfficialApp,"onedrive OfficialApp selected");
            check(wiz->cloud_drive_env_card()&&wiz->cloud_drive_env_card().Visibility()==Visibility::Collapsed,"no premature env warning on official");
            capture(L"wizard-step2-onedrive-create-official");
            // 4. Switch to ImportExisting
            wiz->intent_import_button().IsChecked(true);
            co_await settle();
            check(wiz->config_intent()==setup_ui::ConfigIntent::ImportExisting,"onedrive ImportExisting selected");
            check(wiz->create_section_card()&&wiz->create_section_card().Visibility()==Visibility::Collapsed,"onedrive create collapsed");
            check(wiz->import_section_card()&&wiz->import_section_card().Visibility()==Visibility::Visible,"onedrive import visible");
            check(wiz->choose_config_button()&&wiz->choose_config_button().ActualWidth()>0,"import button visible");
            check(wiz->cloud_drive_env_card()&&wiz->cloud_drive_env_card().Visibility()==Visibility::Collapsed,"env warning still hidden before file picked");
            capture(L"wizard-step2-onedrive-import");
            // 5. Direct storage CreateNew
            wiz->back();
            co_await settle();
            wiz->choose_mode(setup_ui::Mode::Direct);
            wiz->next();
            co_await settle();
            check(wiz->step()==setup_ui::Step::Configure&&wiz->mode()==setup_ui::Mode::Direct,"direct configure");
            check(wiz->config_intent()==setup_ui::ConfigIntent::CreateNew,"direct default CreateNew");
            check(wiz->create_section_card()&&wiz->create_section_card().Visibility()==Visibility::Visible,"direct create visible");
            check(wiz->import_section_card()&&wiz->import_section_card().Visibility()==Visibility::Collapsed,"direct import collapsed");
            capture(L"wizard-step2-direct-create");
            smokePassed=true;
            Application::Current().Exit();
            co_return;
        }
#include "content_key_ui.h"
        if(GetEnvironmentVariableW(L"CLOUDSYNC_UI_TEST_TRANSFER_LEVELS_ONLY",only,8)==1&&only[0]==L'1'){
            check(visualReview&&baseSettings.starts_with(L"Software\\CloudSyncDesktop-smoke-"),
                "transfer and compression review requires isolated visual test");
            if(GetEnvironmentVariableW(L"CLOUDSYNC_UI_TEST_TRANSFER_ENGLISH",only,8)==1&&only[0]==L'1')
                ui::set_language(L"en-US");
            settingsStatusInfoBar.IsOpen(false);
            settings.Title(ui::chinese()?L"CloudSync · 传输与压缩测试":L"CloudSync · Transfer and compression test");
            host.Padding({16,16,16,16});host.Spacing(12);
            host.Background(card_bg_brush(host.ActualTheme()));
            ScrollViewer viewport;
            settings.Content(nullptr);
            viewport.Content(host);settings.Content(viewport);
            fit_settings(settings,440,680,true);
            transferSupport={true,true,L"new-parts",L"verified-ranges"};
            host.Children().Append(build_transfer_settings());
            co_await settle();
            trace("transfer-levels: test-only visuals="+to_string(hstring(visualDirectory.wstring()))+
                " language="+to_string(hstring(ui::language_code()))+" dpi="+std::to_string(GetDpiForWindow(hwnd(settings)))+
                " fake=new-parts/verified-ranges collapsed files=4 requests=8");
            check(!parallelSettings.IsExpanded()&&parallelSummary.ActualWidth()>0&&
                !parallelSummary.IsTextTrimmed()&&parallelFilesBox.SelectedIndex()==3&&fileThreadsBox.SelectedIndex()==7&&
                std::wstring(parallelSummary.Text()).find(L"4")!=std::wstring::npos&&
                std::wstring(parallelSummary.Text()).find(L"8")!=std::wstring::npos,"collapsed transfer summary or defaults");
            capture(L"v13-transfer-collapsed");
            parallelSettings.IsExpanded(true);co_await settle();
            check(parallelFilesBox.ActualHeight()>0&&fileThreadsBox.ActualHeight()>0&&
                transferSupportText.ActualHeight()>0&&!transferSupportText.IsTextTrimmed(),"expanded transfer content");
            parallelFilesBox.SelectedIndex(5);fileThreadsBox.SelectedIndex(11);
            co_await settle();
            capture(L"v13-transfer-expanded");
            parallelSettings.IsExpanded(false);co_await settle();
            check(!parallelSettings.IsExpanded()&&!parallelSummary.IsTextTrimmed()&&
                std::wstring(parallelSummary.Text()).find(L"6")!=std::wstring::npos&&
                std::wstring(parallelSummary.Text()).find(L"12")!=std::wstring::npos,"changed limits missing after collapse");
            capture(L"v13-transfer-updated");
            trace("transfer-levels: collapsed -> expanded -> collapsed files=6 requests=12 PASS");

            // Populate real controls directly. Never call refresh(), execute_async()
            // or save: the only receipt belongs to this in-memory workspace.
            namespace policy=processor_policy_ui;
            host.Children().Clear();
            host.Padding({0,0,0,0});
            auto page=policy::build_embedded_page(settings);
            auto editor=page->state;
            editor->workspace=activeRoot;editor->stateDir=activeState;
            editor->modeLabel=L"WPS 365";editor->qualifiedSnapshot=true;
            editor->closed=true; // block user-triggered commands in the synthetic view
            editor->update_configured_visibility();
            host.Children().Append(page->root);
            policy::PolicySnapshot receipt;
            receipt.success=true;receipt.workspaceRoot=L"Test workspace";
            receipt.defaults=policy::parse_effective(policy::JsonObj::Parse(
                LR"({"compression":"gzip","compression_level":0})"));
            receipt.rules.push_back(policy::parse_rule(policy::JsonObj::Parse(
                LR"({"kind":"directory","path":"Team","compression":"zstd","compression_level":21})")));
            receipt.rules.push_back(policy::parse_rule(policy::JsonObj::Parse(
                LR"({"kind":"file","path":"Team/report.pdf","compression":"gzip","compression_level":-1})")));
            receipt.target.present=true;receipt.target.relativePath=L"Team";receipt.target.kind=L"directory";
            receipt.target.effective=policy::parse_effective(policy::JsonObj::Parse(
                LR"({"compression":"zstd","compression_level":21})"));
            editor->apply_snapshot(receipt,true);editor->set_busy(false);
            auto def=editor->defaultLevel,rule=editor->ruleLevel;
            auto reveal=[&](FrameworkElement const& control){
                host.UpdateLayout();
                auto y=control.TransformToVisual(host).TransformPoint({0,0}).Y;
                auto offset=(std::max)(0.0,static_cast<double>(y)-
                    (AutomationProperties::GetAutomationId(control)==L"DefaultCompression"?116.0:64.0));
                viewport.ChangeView(nullptr,box_value(offset).as<Windows::Foundation::IReference<double>>(),nullptr,true);
            };
            auto verifyLevel=[&](std::shared_ptr<policy::CompressionLevelEditor> const& level,int expected,int position,int maximum=9){
                auto& bar=level->slider;
                const auto caption=std::wstring(level->caption.Text());
                const auto memoryHint=ui::chinese()?std::wstring(L"占用更多内存"):std::wstring(L"Uses more memory");
                const bool memoryExpected=maximum==22&&position>=20;
                const bool memoryVisible=caption.find(memoryHint)!=std::wstring::npos;
                const bool valid=level->body.Visibility()==Visibility::Visible&&bar.IsEnabled()&&bar.IsTabStop()&&
                    bar.Minimum()==1&&bar.Maximum()==maximum&&bar.StepFrequency()==1&&bar.SmallChange()==1&&
                    bar.Value()==position&&level->level==expected&&bar.ActualWidth()>0&&
                    level->caption.ActualHeight()>0&&!level->caption.IsTextTrimmed()&&memoryVisible==memoryExpected;
                if(!valid)trace("compression-check failed id="+to_string(Automation::AutomationProperties::GetAutomationId(bar))+
                    " expected="+std::to_string(expected)+" position="+std::to_string(position)+
                    " actual="+std::to_string(bar.Value())+" maximum="+std::to_string(bar.Maximum())+
                    " model="+std::to_string(level->level)+" memory="+std::to_string(memoryVisible)+
                    " caption="+to_string(hstring(caption)));
                check(valid,"compression level, memory hint, or keyboard range");
            };
            trace("transfer-levels: fake defaults=gzip/0 directory=Team/zstd/21 file=Team/report.pdf/gzip/-1");
            co_await settle();reveal(editor->defaultCompression);co_await settle();
            verifyLevel(def,0,6);capture(L"v13-compression-default-gzip");
            editor->defaultCompression.SelectedIndex(2);
            co_await settle();verifyLevel(def,0,3,22);
            def->slider.Value(21);co_await settle();verifyLevel(def,21,21,22);
            def->slider.Value(22);co_await settle();verifyLevel(def,22,22,22);
            capture(L"v13-compression-default-zstd-custom");
            editor->defaultCompression.SelectedIndex(1);co_await settle();verifyLevel(def,0,6);
            def->slider.Value(9);co_await settle();verifyLevel(def,9,9);
            invoke(def->recommended);co_await settle();verifyLevel(def,0,6);
            editor->defaultCompression.SelectedIndex(0);co_await settle();
            check(def->body.Visibility()==Visibility::Collapsed,"off exposed default slider");
            capture(L"v13-compression-off");
            reveal(editor->ruleCompression);co_await settle();
            verifyLevel(rule,21,21,22);capture(L"v13-compression-folder-zstd");
            rule->slider.Value(22);co_await settle();verifyLevel(rule,22,22,22);
            editor->ruleCompression.SelectedIndex(2);co_await settle();verifyLevel(rule,0,6);
            editor->load_rule_into_form(receipt.rules.back());co_await settle();
            verifyLevel(rule,-1,6);
            rule->slider.Value(1);co_await settle();verifyLevel(rule,1,1);
            reveal(editor->ruleCompression);co_await settle();capture(L"v13-compression-file-gzip");
            invoke(rule->inherit);co_await settle();verifyLevel(rule,-1,6);
            capture(L"v13-compression-file-inherited-level");
            editor->ruleCompression.SelectedIndex(1);co_await settle();
            check(rule->body.Visibility()==Visibility::Collapsed,"off exposed rule slider");
            editor->ruleCompression.SelectedIndex(0);co_await settle();
            verifyLevel(rule,-1,21,22);
            rule->slider.Value(22);co_await settle();verifyLevel(rule,22,22,22);
            check(rule->algorithm==L"inherit","inherited algorithm was replaced by an explicit override");
            capture(L"v13-compression-file-inherited-zstd-22");
            editor->rulePath.Text(L"Teamwork/report.pdf");co_await settle();verifyLevel(rule,-1,6);
            editor->rulePath.Text(L"Team/report.pdf");co_await settle();verifyLevel(rule,-1,21,22);
            editor->ruleCompression.SelectedIndex(3);co_await settle();
            rule->slider.Value(21);co_await settle();verifyLevel(rule,21,21,22);
            editor->ruleCompression.SelectedIndex(2);co_await settle();verifyLevel(rule,0,6);
            trace("transfer-levels: recommended, manual, inherit, off, directory and file PASS");
            // Quick settings put Zstd before Gzip. Use the production quick
            // control with that ordering in a test card, without Shell activation.
            host.Children().Clear();
            host.Padding({16,16,16,16});
            StackPanel quickCard;
            quickCard.Spacing(12);
            quickCard.Children().Append(raw_text(L"Team/report.pdf",16,true));
            ComboBox quickAlgorithm;
            quickAlgorithm.HorizontalAlignment(HorizontalAlignment::Stretch);
            quickAlgorithm.Header(box_value(hstring(ui::chinese()?L"透明压缩":L"Compression")));
            for(auto label:{ui::chinese()?L"继承上级设置":L"Inherit parent",
                            ui::chinese()?L"关闭压缩":L"Off",L"Zstd",L"Gzip"})
                quickAlgorithm.Items().Append(box_value(hstring(label)));
            auto quickLevel=policy::CompressionLevelEditor::create(quickAlgorithm,L"QuickCompressionLevel",true,true);
            quickLevel->set_parent(policy::compression_parent(receipt,L"Team/report.pdf"));
            quickCard.Children().Append(quickAlgorithm);
            quickCard.Children().Append(quickLevel->body);
            host.Children().Append(policy::make_themed_card(quickCard,L"QuickCompressionReviewCard"));
            quickAlgorithm.SelectedIndex(1);co_await settle();
            check(quickLevel->body.Visibility()==Visibility::Collapsed&&
                AutomationProperties::GetAutomationId(quickLevel->slider)==L"QuickCompressionLevel","quick off or automation ID");
            quickAlgorithm.SelectedIndex(3);co_await settle();verifyLevel(quickLevel,0,6);
            quickLevel->slider.Value(8);co_await settle();verifyLevel(quickLevel,8,8);
            quickAlgorithm.SelectedIndex(2);co_await settle();verifyLevel(quickLevel,0,3,22);
            quickLevel->slider.Value(21);co_await settle();verifyLevel(quickLevel,21,21,22);
            quickLevel->slider.Value(22);co_await settle();verifyLevel(quickLevel,22,22,22);
            capture(L"v13-compression-quick-zstd");
            policy::CliRequest quickRequest;
            quickRequest.verb=policy::CliVerb::SetRule;
            quickRequest.kind=L"file";quickRequest.path=L"Team/report.pdf";
            auto verifyQuickWire=[&](wchar_t const* algorithm,int level){
                quickRequest.compression=quickLevel->algorithm;
                quickRequest.compressionLevel=quickLevel->level;
                auto wire=policy::JsonObj::Parse(to_hstring(policy::build_ipc_policy_request(quickRequest)));
                check(wire.GetNamedString(L"compression")==algorithm&&wire.GetNamedNumber(L"compression_level")==level,
                    "quick rule level lost in request");
            };
            verifyQuickWire(L"zstd",22);
            quickAlgorithm.SelectedIndex(3);co_await settle();verifyLevel(quickLevel,0,6);
            verifyQuickWire(L"gzip",0);
            quickAlgorithm.SelectedIndex(0);co_await settle();verifyLevel(quickLevel,-1,21,22);
            verifyQuickWire(L"inherit",-1);
            quickLevel->slider.Value(22);co_await settle();verifyLevel(quickLevel,22,22,22);
            verifyQuickWire(L"inherit",22);
            trace("transfer-levels: QuickCompressionLevel Zstd 21/22 -> Gzip 6 -> inherited 21/22, request only PASS");
            smokePassed=true;child=wpsDiagnosticChild=nullptr;Application::Current().Exit();co_return;
        }
        if(GetEnvironmentVariableW(L"CLOUDSYNC_UI_TEST_MEDIA_RETRY_ONLY",only,8)==1&&only[0]==L'1'){
            check(profileId.starts_with(L"smoke-")&&smokeDirectory.is_absolute(),"media retry isolation");
            storageMode=ComboBox();storageConfig=TextBox();
            for(auto name:{L"CloudSync",L"Direct",L"Restic",L"WPS 365"})storageMode.Items().Append(box_value(hstring(name)));
            storageMode.SelectedIndex(3);connectedWorkspaceMode=3;capacityConnectionConfirmed=true;
            activeRoot=smokeDirectory/L"media-root";activeState=smokeDirectory/L"media-state";
            check(fs::create_directory(activeRoot)&&fs::create_directory(activeState),"media retry private paths");
            activeConfig=(activeState/L"fixture.json").wstring();
            {std::ofstream config(fs::path(activeConfig),std::ios::binary|std::ios::trunc);
                config<<R"({"backend":"wps","processor_family":"cloudsync","credentials":{}})";check(bool(config),"synthetic WPS config");}
            // The sibling cloudsync.exe is a purpose-built fake. Its worker
            // mode only stays alive; its server mode records a private launch
            // count and exits with synthetic hold codes 81 then 82.
            auto fakeExe=executable_dir()/L"cloudsync.exe";
            check(fs::is_regular_file(fakeExe),"isolated fake cloudsync.exe missing");
            std::ifstream marker(executable_dir()/L"cloudsync-media-retry-fixture.marker",std::ios::binary);
            std::string markerText;std::getline(marker,markerText);
            if(!markerText.empty()&&markerText.back()=='\r')markerText.pop_back();
            check(markerText=="CLOUDSYNC_MEDIA_RETRY_FIXTURE_V1","refusing an unmarked cloudsync sidecar");
            STARTUPINFOW startup{};startup.cb=sizeof(startup);startup.dwFlags=STARTF_USESHOWWINDOW;startup.wShowWindow=SW_HIDE;
            PROCESS_INFORMATION workerProcess{};
            auto workerCommand=quote(fakeExe.wstring())+L" --worker";
            check(CreateProcessW(fakeExe.c_str(),workerCommand.data(),nullptr,nullptr,FALSE,CREATE_NO_WINDOW,nullptr,
                smokeDirectory.c_str(),&startup,&workerProcess)!=FALSE,"synthetic worker launch");
            winrt::handle workerHandle{workerProcess.hProcess},workerThread{workerProcess.hThread};
            check(WaitForSingleObject(workerHandle.get(),150)==WAIT_TIMEOUT,"sidecar does not identify as the synthetic worker");
            auto cleanup=[this,worker=workerHandle.get()](int* token) noexcept {
                if(cloudServer){
                    auto media=cloudServer->process.get();
                    if(WaitForSingleObject(media,0)==WAIT_TIMEOUT)TerminateProcess(media,0);
                    const auto until=GetTickCount64()+4000;
                    while(cloudServer&&GetTickCount64()<until){poll_cloud_server();if(cloudServer)Sleep(20);}
                }
                if(WaitForSingleObject(worker,0)==WAIT_TIMEOUT)TerminateProcess(worker,0);
                WaitForSingleObject(worker,2000);
                if(child==worker)child=wpsDiagnosticChild=nullptr;
                delete token;
            };
            std::unique_ptr<int,decltype(cleanup)> testCleanup(new int(0),cleanup);
            child=wpsDiagnosticChild=workerHandle.get();cloudMediaAutoAttempted=true;cloudMediaRecoveryUsed=false;
            cloudMediaRetryAfter=0;cloudMediaLastHold=0;cloudMediaToken=L"test-only-token";
            auto launches=[&]{std::ifstream in(activeState/L"fake-launch-count.txt");unsigned n=0;in>>n;return n;};
            auto wait_server=[&]() -> Windows::Foundation::IAsyncAction {
                const auto until=GetTickCount64()+5000;
                while(cloudServer&&GetTickCount64()<until){poll_cloud_server();if(cloudServer){co_await winrt::resume_after(std::chrono::milliseconds(20));co_await uiThread;}}
                check(!cloudServer,"synthetic media server did not drain and exit");
            };
            auto wait_deadline=[&]() -> Windows::Foundation::IAsyncAction {
                const auto until=GetTickCount64()+10500;
                while(GetTickCount64()<until){co_await winrt::resume_after(std::chrono::milliseconds(50));co_await uiThread;}
            };
            auto zh=media_hold_message(81),en=std::wstring{};
            ui::set_language(L"en-US");en=media_hold_message(81);ui::set_language(L"zh-CN");
            check(!zh.empty()&&!en.empty()&&zh!=en&&media_hold_message(84)!=std::wstring{}&&
                !media_hold_retryable(84,false)&&media_hold_retryable(83,false)&&!media_hold_retryable(83,true),
                "media retry localized hold classification");
            start_cloud_media_server();check(cloudServer!=nullptr,"first synthetic server launch missing");
            co_await wait_server();
            check(launches()==1,"first synthetic server launch count");
            const auto firstDeadline=cloudMediaRetryAfter,now=GetTickCount64();
            check(firstDeadline>=now+9000&&firstDeadline<=now+10500&&cloudMediaLastHold==81&&cloudServerError==zh&&
                !cloudMediaRecoveryUsed,"first hold did not arm one ten-second retry");
            handle_line("SYNC OK");
            check(launches()==1&&!cloudServer&&!cloudMediaRecoveryUsed,"retry launched before cooldown");
            co_await wait_deadline();
            handle_line("SYNC OK");
            check(cloudServer&&cloudMediaRecoveryUsed&&cloudMediaRetryAfter==0,
                "successful sync did not launch the single delayed retry");
            ui::set_language(L"en-US");
            const auto en82=media_hold_message(82);
            co_await wait_server();
            check(launches()==2,"single delayed retry launch count");
            check(cloudMediaLastHold==82&&cloudMediaRetryAfter==0&&cloudMediaRecoveryUsed&&cloudServerError==en82,
                "second synthetic hold armed another retry");
            ui::set_language(L"zh-CN");
            handle_line("SYNC OK");
            check(launches()==2&&!cloudServer,"media retry exceeded one launch");
            testCleanup.reset();
            trace("media-retry: isolated fake sidecar codes 81/82, bilingual holds, 10s cooldown and max-one retry PASS");
            smokePassed=true;Application::Current().Exit();co_return;
        }
        if(visualReview&&GetEnvironmentVariableW(L"CLOUDSYNC_UI_TEST_CONTENTION_ONLY",only,8)==1&&only[0]==L'1'){
            settingsStatusInfoBar.IsOpen(false);
            host.Background(card_bg_brush(host.ActualTheme()));
            host.Children().Append(build_transfer_settings());
            parallelSettings.IsExpanded(true);
            fit_settings(settings,440,640,true);
            transferSupport={true,true,L"part-contention",L"verified-ranges"};
            render_transfer_support();co_await settle();
            verify_contention();
            check(IsWindowVisible(hwnd(settings))&&host.ActualWidth()>0&&
                parallelFilesBox.ActualWidth()>0&&fileThreadsBox.ActualWidth()>0,
                "transfer settings card was not laid out");
            Microsoft::UI::Xaml::Media::Imaging::RenderTargetBitmap shot;
            co_await shot.RenderAsync(host);
            auto pixels=co_await shot.GetPixelsAsync();
            const auto width=shot.PixelWidth(),height=shot.PixelHeight();
            check(width>0&&height>0&&width<=8192&&height<=8192&&
                pixels.Length()==static_cast<uint32_t>(width*height*4),"invalid XAML bitmap");
            std::vector<uint8_t> bytes(pixels.Length());
            Windows::Storage::Streams::DataReader::FromBuffer(pixels).ReadBytes(bytes);
            std::set<uint32_t> colors;
            for(size_t i=0;i<bytes.size()&&colors.size()<16;i+=4)
                colors.insert((uint32_t(bytes[i])<<16)|(uint32_t(bytes[i+1])<<8)|bytes[i+2]);
            check(colors.size()>=16,"blank transfer settings bitmap");
            BITMAPINFOHEADER info{};info.biSize=sizeof(info);info.biWidth=width;info.biHeight=-height;
            info.biPlanes=1;info.biBitCount=32;info.biCompression=BI_RGB;
            info.biSizeImage=static_cast<DWORD>(bytes.size());
            BITMAPFILEHEADER header{};header.bfType=0x4d42;
            header.bfOffBits=sizeof(header)+sizeof(info);header.bfSize=header.bfOffBits+info.biSizeImage;
            std::ofstream out(visualDirectory/L"transfer-settings-narrow-part-contention-xaml.bmp",std::ios::binary|std::ios::trunc);
            out.write(reinterpret_cast<char const*>(&header),sizeof(header));
            out.write(reinterpret_cast<char const*>(&info),sizeof(info));
            out.write(reinterpret_cast<char const*>(bytes.data()),bytes.size());out.close();
            check(bool(out),"cannot save transfer settings bitmap");
            trace("recovery-ui: part-contention XAML "+std::to_string(width)+"x"+std::to_string(height)+
                " dpi="+std::to_string(GetDpiForWindow(hwnd(settings)))+" PASS");
            smokePassed=true;
            child=wpsDiagnosticChild=nullptr;
            Application::Current().Exit();
            co_return;
        }
        auto signalled=[](HANDLE object){return WaitForSingleObject(object,0)==WAIT_OBJECT_0;};
        auto verify=[&](std::vector<uint8_t> const& expected){
            check(signalled(ready.get())&&!signalled(restore.get())&&!modalDialogOpen,"wrong event or second prompt");
            auto bytes=static_cast<uint8_t*>(MapViewOfFile(mapping.get(),FILE_MAP_READ,0,0,3));
            check(bytes!=nullptr,"missing shared selection");
            const bool exact=std::equal(expected.begin(),expected.end(),bytes);
            UnmapViewOfFile(bytes);
            check(exact&&ResetEvent(ready.get()),"wrong protected-item mask or action");
        };
        auto find_choices=[&]{return lookup(L"MissingItemChoice").try_as<ListView>();};
        auto find_primary=[&]{return lookup(L"PrimaryButton").try_as<Button>();};
        auto find_secondary=[&]{return lookup(L"SecondaryButton").try_as<Button>();};
        auto find_visible_text=[](DependencyObject const& root,std::wstring_view text){
            auto find=[&](auto&& self,DependencyObject const& node)->TextBlock{
                if(!node)return nullptr;
                if(auto line=node.try_as<TextBlock>();line&&line.Visibility()==Visibility::Visible&&
                   line.ActualWidth()>0&&line.ActualHeight()>0&&std::wstring(line.Text()).find(text)!=std::wstring::npos)return line;
                for(int i=0;i<VisualTreeHelper::GetChildrenCount(node);++i)
                    if(auto line=self(self,VisualTreeHelper::GetChild(node,i)))return line;
                return nullptr;
            };
            return find(find,root);
        };
        emit();co_await settle();
        check(AutomationProperties::GetName(settingsMissingButton)==L"查看并处理（3 项）","missing CTA accessibility name");
        check(get_button_label(settingsMissingButton)==L"查看并处理（3 项）","missing CTA wording");
        check(settingsMissingButton.Visibility()==Visibility::Visible&&
            settingsRepairButton.Visibility()==Visibility::Collapsed&&
            settingsDetailsButton.Visibility()==Visibility::Collapsed,"pure missing status exposed duplicate actions");
        invoke(settingsMissingButton);co_await settle();
        auto choices=find_choices();auto primary=find_primary();auto secondary=find_secondary();
        check(modalDialogOpen&&choices&&choices.Items().Size()==3&&primary&&secondary,"unified review controls");
        check(choices.SelectedItems().Size()==3&&primary.IsEnabled()&&secondary.IsEnabled(),"default all-selected actions");
        auto primaryPeer=Peers::FrameworkElementAutomationPeer::CreatePeerForElement(primary);
        auto secondaryPeer=Peers::FrameworkElementAutomationPeer::CreatePeerForElement(secondary);
        check(primaryPeer&&secondaryPeer&&primaryPeer.GetName()==L"同步删除 2 项"&&
            secondaryPeer.GetName()==L"恢复 3 项","protected item counts");
        invoke(primary);co_await settle();
        verify(std::vector<uint8_t>{0,2,2});
        trace("recovery-ui: mixed selection deletes eligible rows immediately");

        emit();co_await settle();invoke(settingsMissingButton);co_await settle();
        choices=find_choices();primary=find_primary();secondary=find_secondary();
        check(choices&&choices.SelectedItems().Size()==3&&primary.IsEnabled()&&secondary.IsEnabled(),"restore selection defaults");
        invoke(secondary);co_await settle();
        verify(std::vector<uint8_t>{1,1,1});
        trace("recovery-ui: mixed selection restores all rows immediately");

        emit();co_await settle();
        show_sync_diagnostics_dialog();co_await settle();
        choices=find_choices();primary=find_primary();secondary=find_secondary();
        check(modalDialogOpen&&choices&&choices.Items().Size()==3&&choices.SelectedItems().Size()==3&&
            primary&&secondary,"diagnostics did not route to unified missing review");
        invoke(secondary);co_await settle();verify(std::vector<uint8_t>{1,1,1});
        trace("recovery-ui: diagnostics shares unified missing review");

        emit();co_await settle();
        missingPrompt.shown=signal;
        handle_missing_notification(cs_notice::Action::remove);co_await settle();
        verify(std::vector<uint8_t>{0,2,2});
        emit();co_await settle();missingPrompt.shown=signal;
        handle_missing_notification(cs_notice::Action::restore);co_await settle();
        verify(std::vector<uint8_t>{1,1,1});
        trace("recovery-ui: notification remove and restore route directly without UI");

        emit();co_await settle();missingPrompt.shown=lower_copy(storage_id());
        handle_missing_notification(cs_notice::Action::remove);co_await settle();
        check(!signalled(ready.get())&&!signalled(restore.get())&&!modalDialogOpen&&
            restoreOffer.token==signal,"stale notification choice was applied");
        trace("recovery-ui: stale missing notification cannot apply an old selection");

        emit_single();co_await settle();invoke(settingsMissingButton);co_await settle();
        choices=find_choices();primary=find_primary();secondary=find_secondary();
        check(modalDialogOpen&&choices&&choices.Items().Size()==1&&choices.SelectionMode()==ListViewSelectionMode::None&&
            choices.SelectedItems().Size()==0&&
            primary&&primary.IsEnabled()&&secondary&&secondary.IsEnabled(),"single-item choice defaults");
        invoke(primary);co_await settle();verify(std::vector<uint8_t>{2});
        emit_single();co_await settle();missingPrompt.shown=signal;
        handle_missing_notification(cs_notice::Action::restore);co_await settle();verify(std::vector<uint8_t>{1});
        trace("recovery-ui: single-item UI and notification use shared masks");

        const auto verifyId=lower_copy(storage_id());
        winrt::handle verifyEvent{CreateEventW(nullptr,TRUE,FALSE,(L"Local\\CloudSync-Verify-"+verifyId).c_str())};
        check(verifyEvent&&GetLastError()!=ERROR_ALREADY_EXISTS,"isolated upload verification event");
        emit(1,verifyId);co_await settle();
        check(restoreOffer.verify==verifyId,"verified upload route missing");
        check(restoreOffer.uploads==1&&restoreOffer.count==3&&current_recovery_fix()==sync_recovery::Fix::Verify&&
            settingsRepairButton.Visibility()==Visibility::Visible,"mixed upload recovery must route to verify");
        recoveryNoticeSignal=signal;recoveryNoticeFix=sync_recovery::Fix::Verify;
        handle_recovery_notification(cs_notice::Action::verify);co_await settle();
        check(signalled(verifyEvent.get())&&!signalled(restore.get())&&!signalled(ready.get())&&restoreOffer.token.empty(),
            "mixed upload verification restored missing items or used the restore event");
        trace("recovery-ui: mixed upload fix signals verify-only event");

        emit();co_await settle();missingPrompt.shown=signal;
        handle_missing_notification(cs_notice::Action::restore);co_await settle();
        verify(std::vector<uint8_t>{1,1,1});
        check(restoreOffer.token.empty(),"restore action did not clear offer");
        frame(EventKind::SyncLifecycle,R"({"event":"sync_start"})");
        frame(EventKind::SyncSummary,R"({"files":2,"bytes":3,"retained_remote_directories":0,"retained_remote_files":0})");
        frame(EventKind::SyncLifecycle,R"({"event":"sync_ok"})");
        check(!settingsStatusInfoBar.IsOpen()&&!can_decide_missing(),"question survived resolution");
        trace("recovery-ui: restore all, warning cleared");
        const auto bothId=lower_copy(storage_id()),latestId=lower_copy(storage_id());
        const auto remoteId=lower_copy(storage_id()),localId=lower_copy(storage_id());
        auto make_event=[&](std::wstring const& action,std::wstring const& id){
            winrt::handle result{CreateEventW(nullptr,TRUE,FALSE,(L"Local\\CloudSync-"+action+L"-"+id).c_str())};
            check(result&&GetLastError()!=ERROR_ALREADY_EXISTS,"conflict event");
            return result;
        };
        auto both=make_event(L"KeepBoth",bothId),latest=make_event(L"KeepLatest",latestId);
        auto remote=make_event(L"KeepRemote",remoteId),local=make_event(L"KeepLocal",localId);
        auto none_sent=[&]{return !signalled(both.get())&&!signalled(latest.get())&&
            !signalled(remote.get())&&!signalled(local.get());};
        auto conflicts=[&](bool mixed,bool restricted){
            frame(EventKind::SyncLifecycle,R"({"event":"sync_start"})");
            if(mixed)frame(EventKind::Activity,R"({"path":"Team/photo","kind":"file","action":"wps-retained-remote-file","size":12,"time":1})");
            auto count=mixed?"1":"0";
            frame(EventKind::SyncSummary,std::string(R"({"files":5,"bytes":44,"file_conflicts":2,"retained_remote_directories":0,"retained_remote_files":)")+count+"}");
            auto id=to_string(hstring(bothId));
            frame(EventKind::ProviderNotice,std::string(R"({"provider":"cloudsync","code":"conflict-items-v1","payload":{"signal":")")+id+
                R"(","offset":0,"items":[{"path":"Team/first.jpg","local_time":10,"remote_time":10,"local_size":1024,"remote_size":2048,"can_local":true}]}})");
            check(!can_review_files()&&none_sent(),"early conflict page");
            frame(EventKind::ProviderNotice,std::string(R"({"provider":"cloudsync","code":"conflict-held-v1","payload":{"signal":")")+id+
                R"(","latest":")"+to_string(hstring(latestId))+R"(","remote":")"+to_string(hstring(remoteId))+
                R"(","local":")"+to_string(hstring(localId))+
                R"(","offset":1,"count":2,"items":[{"path":"Team/second.jpg","local_time":1700000001,"remote_time":1700000010,"local_size":3,"remote_size":4,"can_local":)"+
                (restricted?"false":"true")+"}]}}");
            if(mixed)frame(EventKind::ProviderNotice,std::string(R"({"provider":"wps","code":"repair-held-v1","payload":{"signal":")")+
                to_string(hstring(signal))+R"(","apply":")"+to_string(hstring(selection))+
                R"(","uploads":0,"offset":0,"count":1,"items":[{"path":"Team/photo","file":true,"children":0,"online":true,"blocked":"changed"}]}})");
            check(!can_review_files()&&none_sent(),"conflict admission before completed scan");
            frame(EventKind::SyncLifecycle,R"({"event":"sync_ok"})");
            check(can_review_files()&&can_decide_missing()==mixed&&settingsStatusInfoBar.IsOpen()&&
                settingsStatusInfoBar.Severity()==InfoBarSeverity::Warning,"conflict review was hidden");
            check(settingsFileConflictButton.Visibility()==Visibility::Visible&&
                (mixed||settingsRepairButton.Visibility()==Visibility::Collapsed),"wrong conflict actions");
        };
        conflicts(true,false);co_await settle();
        check(ResetEvent(restore.get())!=FALSE&&SetEvent(worker.get())!=FALSE,"simulate stopped worker");
        check(!can_decide_missing()&&!can_review_files()&&
            !signal_recovery_event(signal)&&none_sent()&&!signalled(restore.get()),"stopped worker admitted a choice");
        check(ResetEvent(worker.get())!=FALSE&&can_decide_missing()&&can_review_files(),"restore active worker");
        trace("recovery-ui: stopped worker cannot receive choices");
        invoke(settingsFileConflictButton);co_await settle();
        auto files=lookup(L"FileConflictList").try_as<ListView>();
        auto choice=lookup(L"FileConflictAction").try_as<ComboBox>();
        auto comparison=lookup(L"FileConflictComparison").try_as<TextBlock>();
        check(files&&files.Items().Size()==2&&choice&&choice.Items().Size()==4&&comparison&&none_sent(),"conflict comparison controls");
        check(std::wstring(comparison.Text()).find(L"first.jpg")!=std::wstring::npos&&
            std::wstring(comparison.Text()).find(L"Team/")==std::wstring::npos,"first comparison shows filename only");
        files.SelectedIndex(1);choice.SelectedIndex(1);co_await settle();
        check(std::wstring(comparison.Text()).find(L"second.jpg")!=std::wstring::npos&&
            std::wstring(comparison.Text()).find(L"Team/")==std::wstring::npos&&none_sent(),"selection executed before confirmation");
        auto effect=lookup(L"FileConflictEffect").try_as<TextBlock>();
        check(effect&&std::wstring(effect.Text()).find(L"本地版本 0 个，远端版本 1 个，都保留 1 个")!=std::wstring::npos,
            "newest preview must preserve ties");
        trace("recovery-ui: newest preview counts remote and ties");
        invoke(lookup(L"PrimaryButton").try_as<Button>());co_await settle();
        check(signalled(latest.get())&&!signalled(both.get())&&!signalled(remote.get())&&!signalled(local.get())&&
            !modalDialogOpen&&!can_review_files(),"wrong conflict event or repeat authorization");
        check(ResetEvent(latest.get())!=FALSE,"clear latest");
        trace("recovery-ui: mixed missing and file conflict, details, latest confirmed");
        conflicts(false,true);co_await settle();
        check(!apply_file_choice(cs_notice::Action::keep_local,bothId)&&
            !apply_file_choice(cs_notice::Action::keep_latest,bothId)&&
            !apply_file_choice(cs_notice::Action::keep_remote,localId)&&none_sent(),"unsupported or stale conflict request");
        trace("recovery-ui: checking shell target boundary");
        check(live_review_contains(activeRoot/L"team",fileOffer.items)&&
            !live_review_contains(activeRoot/L"Tea",fileOffer.items)&&
            !live_review_contains(activeRoot.parent_path(),fileOffer.items)&&
            !live_review_contains(activeRoot/L"Team"/L"unrelated",fileOffer.items),"shell target boundary");
        trace("recovery-ui: requesting shell review");
        open_quick_conflict_decision_window((activeRoot/L"TEAM"/L"second.jpg").wstring());co_await settle();
        check(!quickConflictWindow&&modalDialogOpen&&none_sent(),"shell did not open live review");
        trace("recovery-ui: Explorer opens current review without applying a choice");
        choice=lookup(L"FileConflictAction").try_as<ComboBox>();
        check(choice&&choice.Items().Size()==2&&none_sent(),"limited conflict commands");
        invoke(lookup(L"CloseButton").try_as<Button>());co_await settle();
        check(!modalDialogOpen&&none_sent()&&can_review_files(),"dismissal changed data");
        filePrompt.shown=bothId;
        handle_conflict_notification(cs_notice::Action::keep_remote);
        check(signalled(remote.get())&&!signalled(both.get())&&!signalled(local.get())&&!signalled(latest.get()),"notification choice did not reach worker");
        check(ResetEvent(remote.get())!=FALSE,"clear remote");
        frame(EventKind::SyncLifecycle,R"({"event":"sync_start"})");
        frame(EventKind::SyncSummary,R"({"files":5,"bytes":44,"file_conflicts":0,"resolved_file_conflicts":2,"retained_remote_directories":0,"retained_remote_files":0})");
        frame(EventKind::SyncLifecycle,R"({"event":"sync_ok"})");
        handle_conflict_notification(cs_notice::Action::keep_both);
        check(none_sent()&&!settingsStatusInfoBar.IsOpen()&&!can_review_files()&&filePrompt.shown.empty(),"stale conflict after resolution");
        if(visualReview){
            // Test-owned names only: four missing rows, one protected row and
            // three long acceptance paths, with no user workspace involved.
            frame(EventKind::SyncLifecycle,R"({"event":"sync_start"})");
            const std::wstring protectedPath=L"MoeTeam/CloudSync-Acceptance-2026-December/Protected Archive";
            const std::wstring longPathA=L"MoeTeam/CloudSync-Acceptance-2026-December/Quarterly Research/Report Final Version 2026.docx";
            const std::wstring longPathB=L"MoeTeam/CloudSync-Acceptance-2026-December/Reports/2026/Q4/Revenue with annotations.xlsx";
            const std::wstring longPathC=L"MoeTeam/CloudSync-Acceptance-2026-December/Photos/field trip very long name with additional camera notes.jpg";
            auto emitActivity=[&](std::wstring const& path,std::wstring_view action,std::wstring_view kind,unsigned size){
                frame(EventKind::Activity,std::string(R"({"path":")")+to_string(hstring(path))+R"(","kind":")"+
                    to_string(hstring(kind))+R"(","action":")"+to_string(hstring(action))+R"(","size":)"+
                    std::to_string(size)+R"(,"time":1})");
            };
            emitActivity(protectedPath,L"wps-retained-remote-dir",L"dir",0);
            emitActivity(longPathA,L"wps-retained-remote-file",L"file",1);
            emitActivity(longPathB,L"wps-retained-remote-file",L"file",2);
            emitActivity(longPathC,L"wps-retained-remote-file",L"file",6);
            frame(EventKind::SyncSummary,R"({"files":3,"bytes":9,"retained_remote_directories":1,"retained_remote_files":3})");
            const auto id=to_string(hstring(signal));
            frame(EventKind::ProviderNotice,std::string(R"({"provider":"wps","code":"repair-items-v1","payload":{"signal":")")+id+
                R"(","offset":0,"items":[{"path":")"+to_string(hstring(protectedPath))+
                R"(","file":false,"children":4,"online":true,"blocked":"outside-scope"}]}})");
            frame(EventKind::ProviderNotice,std::string(R"({"provider":"wps","code":"repair-held-v1","payload":{"signal":")")+id+
                R"(","apply":")"+to_string(hstring(selection))+
                R"(","uploads":0,"offset":1,"count":4,"items":[{"path":")"+to_string(hstring(longPathA))+
                R"(","file":true,"children":0,"online":true,"blocked":""},{"path":")"+to_string(hstring(longPathB))+
                R"(","file":true,"children":0,"online":true,"blocked":""},{"path":")"+to_string(hstring(longPathC))+
                R"(","file":true,"children":0,"online":true,"blocked":""}]}})");
            frame(EventKind::SyncLifecycle,R"({"event":"sync_ok"})");co_await settle();
            check(can_decide_missing()&&restoreOffer.count==4,"visual four-row missing fixture");
            invoke(settingsMissingButton);co_await settle();
            capture(L"missing-four-protected-long-name");
            choices=find_choices();primary=find_primary();secondary=find_secondary();
            check(modalDialogOpen&&choices&&choices.Items().Size()==4&&choices.SelectedItems().Size()==4&&
                primary&&primary.IsEnabled()&&secondary&&secondary.IsEnabled(),"visual four-row protected review");
            auto visibleProtected=find_visible_text(choices,L"Protected Archive");
            auto visibleReason=find_visible_text(choices,L"已保护");
            auto visibleLongName=find_visible_text(choices,L"field trip very long name with additional camera notes.jpg");
            check(visibleProtected&&visibleProtected.ActualWidth()>0&&visibleProtected.ActualHeight()>0&&
                visibleReason&&visibleReason.ActualWidth()>0&&visibleReason.ActualHeight()>0&&
                std::wstring(visibleReason.Text()).starts_with(L"已保护")&&
                visibleLongName&&visibleLongName.ActualWidth()>0&&visibleLongName.ActualHeight()>0,
                "visible missing rows must render filenames and protected reason");
            invoke(lookup(L"CloseButton").try_as<Button>());co_await settle();
            check(!modalDialogOpen,"visual missing review did not close");

            emit_single();co_await settle();invoke(settingsMissingButton);co_await settle();
            capture(L"missing-single-item");
            choices=find_choices();primary=find_primary();secondary=find_secondary();
            check(modalDialogOpen&&choices&&choices.Items().Size()==1&&
                choices.SelectionMode()==ListViewSelectionMode::None&&choices.SelectedItems().Size()==0&&
                primary&&secondary,"visual single-row review");
            invoke(lookup(L"CloseButton").try_as<Button>());co_await settle();

            emit(1,verifyId);co_await settle();
            capture(L"upload-check-with-missing");
            fit_settings(settings,460,700,true);co_await settle();
            capture(L"upload-check-with-missing-narrow");
            fit_settings(settings,760,700);co_await settle();
            check(can_decide_missing()&&settingsRepairButton.Visibility()==Visibility::Visible&&
                settingsMissingButton.Visibility()==Visibility::Visible,"visual upload verification and missing actions");

            frame(EventKind::SyncLifecycle,R"({"event":"sync_start"})");
            const std::wstring conflictA=L"MoeTeam/CloudSync-Acceptance-2026-December/Conflicts/Quarterly Research Report (final signed version).pdf";
            const std::wstring conflictB=L"MoeTeam/CloudSync-Acceptance-2026-December/Conflicts/Research Budget and Review Notes 2026.xlsx";
            emitActivity(conflictA,L"conflict",L"file",12);
            emitActivity(conflictB,L"conflict",L"file",24);
            frame(EventKind::SyncSummary,R"({"files":5,"bytes":44,"file_conflicts":2,"retained_remote_directories":0,"retained_remote_files":0})");
            frame(EventKind::ProviderNotice,std::string(R"({"provider":"cloudsync","code":"conflict-items-v1","payload":{"signal":")")+
                to_string(hstring(bothId))+R"(","offset":0,"items":[{"path":")"+to_string(hstring(conflictA))+
                R"(","local_time":10,"remote_time":10,"local_size":1024,"remote_size":2048,"can_local":true}]}})");
            frame(EventKind::ProviderNotice,std::string(R"({"provider":"cloudsync","code":"conflict-held-v1","payload":{"signal":")")+
                to_string(hstring(bothId))+R"(","latest":")"+to_string(hstring(latestId))+R"(","remote":")"+
                to_string(hstring(remoteId))+R"(","local":")"+to_string(hstring(localId))+
                R"(","offset":1,"count":2,"items":[{"path":")"+to_string(hstring(conflictB))+
                R"(","local_time":1700000001,"remote_time":1700000010,"local_size":3,"remote_size":4,"can_local":true}]}})");
            frame(EventKind::SyncLifecycle,R"({"event":"sync_ok"})");co_await settle();
            check(can_review_files(),"visual conflict fixture unavailable");
            invoke(settingsFileConflictButton);co_await settle();
            files=lookup(L"FileConflictList").try_as<ListView>();choice=lookup(L"FileConflictAction").try_as<ComboBox>();
            comparison=lookup(L"FileConflictComparison").try_as<TextBlock>();
            check(modalDialogOpen&&files&&files.Items().Size()==2&&choice&&choice.Items().Size()==4&&comparison,
                "visual conflict choice controls");
            files.SelectedIndex(1);choice.SelectedIndex(1);co_await settle();
            capture(L"conflict-selection-long-name");
            check(std::wstring(comparison.Text()).find(L"Research Budget and Review Notes 2026.xlsx")!=std::wstring::npos&&
                std::wstring(comparison.Text()).find(L"MoeTeam/")==std::wstring::npos,
                "visual conflict long-name selection");
            auto visibleConflict=find_visible_text(files,L"Research Budget and Review Notes 2026.xlsx");
            check(visibleConflict&&visibleConflict.ActualWidth()>0&&visibleConflict.ActualHeight()>0,
                "selected conflict row is not visible in the list");
            invoke(lookup(L"CloseButton").try_as<Button>());co_await settle();
            check(!modalDialogOpen,"visual conflict review did not close");
            trace("recovery-ui: isolated visual review screenshots saved");
        }
        if(panelProgressReview){
            check(!modalDialogOpen&&!panel,"panel operation fixture starts without another test window");
            clear_current_transfers();events.clear();recentDirty=false;
            settingsStatusInfoBar.IsOpen(false);
            build_panel();
            update_status(L"Not connected",L"Connect to start syncing your files.",false,3);
            show_panel();co_await settle();
            const auto panelDpi=GetDpiForWindow(hwnd(panel));
            trace("panel-operation: dpi="+std::to_string(panelDpi));
            check(panelVisible&&IsWindowVisible(hwnd(panel))&&panelDpi==168,"isolated tray panel must be visible at 175% DPI");
            check(panelTransferBar&&panelTransferDetail&&panelTransferDetail.Visibility()==Visibility::Collapsed,
                "tray transfer controls unavailable before operation");
            auto capturePanel=[&](wchar_t const* stage){capture_visual(panel,visualDirectory,stage);};
            auto settlePanel=[&]() -> Windows::Foundation::IAsyncAction {
                co_await winrt::resume_after(std::chrono::milliseconds(700));co_await uiThread;
                if(auto content=panel.Content().try_as<FrameworkElement>())content.UpdateLayout();
            };
            auto panelRoot=panel.Content().try_as<DependencyObject>();
            check(bool(panelRoot),"isolated tray panel content unavailable");
            auto emitOperation=[&](std::wstring const& path,wchar_t const* phase,wchar_t const* direction,
                                   uint64_t operationId,uint64_t completed,std::optional<uint64_t> total){
                check(operationId>0,"operation identity must be positive");
                std::string data=R"({"path":")"+to_string(hstring(path))+R"(","phase":")"+
                    to_string(hstring(phase))+R"(","direction":")"+to_string(hstring(direction))+R"(","operation_id":)"+
                    std::to_string(operationId)+R"(,"completed_bytes":)"+std::to_string(completed)+R"(,"total_bytes":)"+
                    (total?std::to_string(*total):std::string("null"))+"}";
                frame(EventKind::Transfer,std::move(data));
            };
            auto detail_contains=[&](std::wstring_view value){return std::wstring(panelTransferDetail.Text()).find(value)!=std::wstring::npos;};

            // Keep the ordinary upload/download pipe visible alongside the
            // new Explorer operation cases.
            emitOperation(L"Team/sync-upload.bin",L"start",L"upload",1,0,100);
            emitOperation(L"Team/sync-download.bin",L"start",L"download",2,0,300);
            emitOperation(L"Team/sync-upload.bin",L"progress",L"upload",1,25,100);
            emitOperation(L"Team/sync-download.bin",L"progress",L"download",2,150,300);
            co_await settlePanel();
            check(panelTransferBar.Visibility()==Visibility::Visible&&!panelTransferBar.IsIndeterminate()&&
                std::abs(panelTransferBar.Value()-43.75)<0.001&&detail_contains(L"上传")&&detail_contains(L"下载"),
                "ordinary upload/download transfer display regressed");
            emitOperation(L"Team/sync-upload.bin",L"complete",L"upload",1,100,100);
            emitOperation(L"Team/sync-download.bin",L"complete",L"download",2,300,300);
            co_await settlePanel();
            check(panelTransferBar.Visibility()==Visibility::Collapsed,"ordinary transfer finish did not clear the tray bar");

            // Explorer's Free up space path has no byte total. It must remain
            // visible as an indeterminate operation and report concurrent files.
            emitOperation(L"Team/free-a.bin",L"start",L"dehydrate",11,0,std::nullopt);
            emitOperation(L"Team/free-b.bin",L"start",L"dehydrate",12,0,std::nullopt);
            emitOperation(L"Team/free-c.bin",L"start",L"dehydrate",13,0,std::nullopt);
            co_await settlePanel();
            check(panelTransferBar.Visibility()==Visibility::Visible&&panelTransferBar.IsIndeterminate()&&
                panelTransferDetail.Visibility()==Visibility::Visible&&detail_contains(L"释放空间")&&detail_contains(L"3")&&
                panelTransferDetail.ActualWidth()>0&&panelTransferDetail.ActualHeight()>0,
                "parallel Free up space activity was not visible in the tray panel");
            capturePanel(L"panel-operation-free-space-parallel");
            emitOperation(L"Team/free-a.bin",L"progress",L"dehydrate",11,0,std::nullopt);
            emitOperation(L"Team/free-b.bin",L"error",L"dehydrate",12,0,std::nullopt);
            co_await settlePanel();
            check(panelTransferBar.Visibility()==Visibility::Visible&&detail_contains(L"释放空间")&&detail_contains(L"2"),
                "free-space progress did not retain the two active items");
            capturePanel(L"panel-operation-free-space-progress");
            emitOperation(L"Team/free-a.bin",L"complete",L"dehydrate",11,0,std::nullopt);
            emitOperation(L"Team/free-c.bin",L"complete",L"dehydrate",13,0,std::nullopt);
            frame(EventKind::Activity,R"({"path":"Team/free-a.bin","kind":"file","action":"dehydrated","size":4096,"time":1700000001})");
            render_recent();
            co_await settlePanel();
            check(panelTransferBar.Visibility()==Visibility::Collapsed,"finished free-space operation left a stale progress bar");
            check(bool(find_visible_text(panelRoot,L"已释放空间")),"released-space activity did not reach the recent-activity list");
            capturePanel(L"panel-operation-free-space-finished");

            emitOperation(L"Team/open-a.bin",L"start",L"hydrate",21,0,10485760);
            emitOperation(L"Team/open-b.bin",L"start",L"hydrate",22,0,20971520);
            emitOperation(L"Team/open-c.bin",L"start",L"hydrate",23,0,10485760);
            co_await settlePanel();
            check(panelTransferBar.Visibility()==Visibility::Visible&&!panelTransferBar.IsIndeterminate()&&
                std::abs(panelTransferBar.Value())<0.001&&detail_contains(L"按需下载")&&detail_contains(L"3"),
                "parallel on-demand downloads were not visible with an aggregate total");
            capturePanel(L"panel-operation-on-demand-start");
            handle_line("SYNC OK");
            update_status(L"Not connected",L"Connect to start syncing your files.",false,3);
            emitOperation(L"Team/open-a.bin",L"progress",L"hydrate",21,5242880,10485760);
            emitOperation(L"Team/open-b.bin",L"progress",L"hydrate",22,10485760,20971520);
            emitOperation(L"Team/open-c.bin",L"progress",L"hydrate",23,1048576,10485760);
            co_await settlePanel();
            check(panelTransferBar.Visibility()==Visibility::Visible&&!panelTransferBar.IsIndeterminate()&&
                std::abs(panelTransferBar.Value()-40.0)<0.001&&detail_contains(L"按需下载")&&detail_contains(L"3"),
                "Sync OK interrupted the parallel on-demand download display");
            capturePanel(L"panel-operation-on-demand-progress");
            emitOperation(L"Team/open-a.bin",L"complete",L"hydrate",21,10485760,10485760);
            emitOperation(L"Team/open-b.bin",L"error",L"hydrate",22,10485760,20971520);
            frame(EventKind::Activity,R"({"path":"Team/open-a.bin","kind":"file","action":"hydrated","size":10485760,"time":1700000002})");
            render_recent();
            co_await settlePanel();
            check(panelTransferBar.Visibility()==Visibility::Visible&&detail_contains(L"按需下载")&&detail_contains(L"1")&&
                bool(find_visible_text(panelRoot,L"已下载（按需）")),"remaining on-demand operation or completed activity was not shown");
            capturePanel(L"panel-operation-on-demand-one-active");
            emitOperation(L"Team/open-c.bin",L"complete",L"hydrate",23,10485760,10485760);
            co_await settlePanel();
            check(panelTransferBar.Visibility()==Visibility::Collapsed&&panelTransferDetail.Visibility()==Visibility::Collapsed,
                "completed on-demand operations left stale panel progress");
            capturePanel(L"panel-operation-on-demand-finished");

            // Cache operations can outlive the sync lifecycle. While the
            // ordinary sync status is already synced, show an operation title
            // and restore the completed title when the last file ends.
            update_status(L"Synchronization complete",L"All files are synchronized.",false,state_synced);
            render_cache_heading();
            check(cacheTransfers.empty()&&panelStatusState==state_synced&&status.Text()==ui::tr(L"Synchronization complete"),
                "synced baseline not established for cache heading review");
            emitOperation(L"Team/cache-active.jpg",L"start",L"hydrate",31,0,10485760);
            co_await settlePanel();
            check(panelStatusState==state_synced&&status.Text()==L"正在按需下载"&&
                detail.Text()==L"cache-active.jpg"&&statusIcon.Glyph()==L"\uE895"&&
                panelTransferBar.Visibility()==Visibility::Visible,
                "active cache transfer did not replace the completed heading while retaining synced state");
            capturePanel(L"panel-cache-heading-active");
            emitOperation(L"Team/cache-active.jpg",L"progress",L"hydrate",31,1048576,10485760);
            check(panelStatusState==state_synced&&status.Text()==L"正在按需下载"&&
                panelTransferBar.Visibility()==Visibility::Visible,
                "progress update cleared an active cache heading");
            emitOperation(L"Team/cache-active.jpg",L"complete",L"hydrate",31,10485760,10485760);
            co_await settlePanel();
            check(cacheTransfers.empty()&&panelStatusState==state_synced&&
                status.Text()==ui::tr(L"Synchronization complete")&&statusIcon.Glyph()==L"\uE73E"&&
                panelTransferBar.Visibility()==Visibility::Collapsed,
                "cache completion did not restore the synced heading");
            capturePanel(L"panel-cache-heading-restored");

            // Shell-associated icons are exercised only with synthetic paths
            // under this smoke run's temporary root; no file is opened or
            // created. Include registered and unregistered extensions, a
            // deleted folder, and a cloud-hydrated file, then reopen the same
            // panel twice to catch stale/rebuilt icon rows.
            events.clear();recentDirty=false;render_recent();
            auto emitIconActivity=[&](std::wstring const& path,wchar_t const* kind,wchar_t const* action,unsigned size,unsigned time){
                std::string data=R"({"path":")"+to_string(hstring(path))+R"(","kind":")"+
                    to_string(hstring(kind))+R"(","action":")"+to_string(hstring(action))+R"(","size":)"+
                    std::to_string(size)+R"(,"time":)"+std::to_string(time)+"}";
                frame(EventKind::Activity,std::move(data));
            };
            const std::wstring iconRoot=(smokeDirectory/L"files"/L"shell-icon-fixture").generic_wstring();
            emitIconActivity(iconRoot+L"/Presentation.pptx",L"file",L"uploaded",8192,1700000101);
            emitIconActivity(iconRoot+L"/Report.pdf",L"file",L"downloaded",4096,1700000102);
            emitIconActivity(iconRoot+L"/Installer.exe",L"file",L"uploaded",2048,1700000103);
            emitIconActivity(iconRoot+L"/Unknown.zzzz-cloudsync-icon",L"file",L"downloaded",1024,1700000104);
            emitIconActivity(iconRoot+L"/Deleted Folder",L"dir",L"removed",0,1700000105);
            emitIconActivity(iconRoot+L"/Cloud document.docx",L"file",L"hydrated",10485760,1700000106);
            if(recentDirty){recentDirty=false;render_recent();}
            co_await settlePanel();
            auto iconPresentation=[&](wchar_t const* filename){
                for(uint32_t i=0;i<recent.Children().Size();i+=2){
                    auto row=recent.Children().GetAt(i).try_as<Grid>();if(!row||row.Children().Size()<2)continue;
                    auto labels=row.Children().GetAt(1).try_as<StackPanel>();if(!labels||labels.Children().Size()==0)continue;
                    auto toggle=labels.Children().GetAt(0).try_as<Primitives::ToggleButton>();if(!toggle)continue;
                    auto name=toggle.Content().try_as<TextBlock>();if(!name||std::wstring(name.Text())!=filename)continue;
                    auto tile=row.Children().GetAt(0).try_as<Border>();if(!tile||!tile.Child())return 0;
                    if(tile.Child().try_as<Image>())return 2; // asynchronously filled Shell icon
                    if(tile.Child().try_as<FontIcon>())return 1; // non-empty UI fallback glyph
                    return 0;
                }
                return -1;
            };
            // Wait for the guaranteed EXE and directory associations to arrive
            // from the background Shell/WIC worker before capturing. Later
            // rows can still legitimately remain fallback glyphs on systems
            // without a file association.
            for(int attempt=0;attempt<50;++attempt){
                if(iconPresentation(L"Installer.exe")==2&&iconPresentation(L"Deleted Folder")==2)break;
                co_await winrt::resume_after(std::chrono::milliseconds(100));co_await uiThread;recent.UpdateLayout();
            }
            co_await settlePanel();
            auto iconName=[](int state){return state==2?"shell-image":state==1?"fallback-glyph":"missing";};
            std::string rowTrace="recent icon fixture rows="+std::to_string(events.size())+" controls="+
                std::to_string(recent.Children().Size())+" rendered="+std::to_string(renderedRecent.size());
            for(uint32_t i=0;i<recent.Children().Size();i+=2){
                auto row=recent.Children().GetAt(i).try_as<Grid>();
                if(!row){rowTrace+=" [child-not-grid]";continue;}
                auto tile=row.Children().GetAt(0).try_as<Border>();
                auto labels=row.Children().GetAt(1).try_as<StackPanel>();
                auto toggle=labels&&labels.Children().Size()?labels.Children().GetAt(0).try_as<Primitives::ToggleButton>():Primitives::ToggleButton{nullptr};
                auto name=toggle?toggle.Content().try_as<TextBlock>():TextBlock{nullptr};
                rowTrace+=" ["+(name?to_string(name.Text()):"no-name")+":"+
                    iconName(tile&&tile.Child().try_as<Image>()?2:tile&&tile.Child().try_as<FontIcon>()?1:0)+"]";
            }
            trace(rowTrace);
            capturePanel(L"panel-recent-shell-icons");
            check(events.size()==6&&renderedRecent.size()==6&&recent.Children().Size()==12&&
                iconPresentation(L"Presentation.pptx")>0&&iconPresentation(L"Report.pdf")>0&&
                iconPresentation(L"Installer.exe")>0&&iconPresentation(L"Unknown.zzzz-cloudsync-icon")>0&&
                iconPresentation(L"Deleted Folder")>0&&iconPresentation(L"Cloud document.docx")>0,
                "recent activity shell-icon fixture did not render all synthetic rows");
            check(iconPresentation(L"Installer.exe")==2&&iconPresentation(L"Deleted Folder")==2,
                "Shell file or folder association icons did not asynchronously populate");
            trace(std::string("recent Shell icon states: pptx=")+iconName(iconPresentation(L"Presentation.pptx"))+
                " pdf="+iconName(iconPresentation(L"Report.pdf"))+" exe="+iconName(iconPresentation(L"Installer.exe"))+
                " unknown="+iconName(iconPresentation(L"Unknown.zzzz-cloudsync-icon"))+
                " folder="+iconName(iconPresentation(L"Deleted Folder"))+
                " cloud="+iconName(iconPresentation(L"Cloud document.docx")));
            auto recentScroll=panelBodyScroll.ScrollableHeight();
            check(recentScroll>0,"recent icon fixture did not create a scrollable second view");
            panelBodyScroll.ChangeView(nullptr,box_value(recentScroll).as<Windows::Foundation::IReference<double>>(),nullptr,true);
            co_await settlePanel();
            capturePanel(L"panel-recent-shell-icons-bottom");
            hide_panel();co_await settlePanel();
            check(!panelVisible,"tray panel did not hide between recent icon reopen passes");
            show_panel();co_await settlePanel();
            hide_panel();co_await settlePanel();
            show_panel();co_await settlePanel();
            panelBodyScroll.ChangeView(nullptr,box_value(panelBodyScroll.ScrollableHeight()).as<Windows::Foundation::IReference<double>>(),nullptr,true);
            co_await settlePanel();
            check(panelVisible&&recent.Children().Size()==12&&iconPresentation(L"Presentation.pptx")>0&&
                iconPresentation(L"Unknown.zzzz-cloudsync-icon")>0&&iconPresentation(L"Deleted Folder")>0&&
                iconPresentation(L"Cloud document.docx")>0,
                "recent activity icon rows did not survive repeated tray panel reopen");
            capturePanel(L"panel-recent-shell-icons-reopen-bottom");
            hide_panel();
            settingsStatusInfoBar.IsOpen(false);

            // Exercise the production transfer settings card against only the
            // smoke profile. No setting is persisted by this fixture.
            transferSupport={};
            auto transferSettings=build_transfer_settings();
            host.Children().Append(transferSettings);
            parallelSettings.IsExpanded(true);
            fit_settings(settings,760,700);co_await settle();
            check(parallelFilesBox&&fileThreadsBox&&thresholdBox&&threadGrowthBox&&threadExample&&transferSupportText&&
                parallelFilesBox.Items().Size()==8&&fileThreadsBox.Items().Size()==16&&
                thresholdBox.Items().Size()==13&&threadGrowthBox.Items().Size()==9,
                "parallel transfer settings ranges are incomplete");
            transferSupport={};render_transfer_support();
            check(parallelFilesBox.IsEnabled()&&fileThreadsBox.IsEnabled()&&thresholdBox.IsEnabled()&&
                threadGrowthBox.IsEnabled()&&std::wstring(transferSupportText.Text()).find(L"连接后会显示")!=std::wstring::npos,
                "unknown transfer capabilities should keep editable choices and explain pending detection");
            for(unsigned value=1;value<=8;++value){
                parallelFilesBox.SelectedIndex(static_cast<int>(value-1));
                check(parallelFilesBox.SelectedIndex()==static_cast<int>(value-1)&&
                    unbox_value<hstring>(parallelFilesBox.Items().GetAt(value-1))==hstring(std::to_wstring(value)),
                    "file parallel limit did not expose every value from one through eight");
            }
            for(unsigned value=1;value<=16;++value){
                fileThreadsBox.SelectedIndex(static_cast<int>(value-1));
                check(fileThreadsBox.SelectedIndex()==static_cast<int>(value-1)&&
                    unbox_value<hstring>(fileThreadsBox.Items().GetAt(value-1))==hstring(std::to_wstring(value)),
                    "thread parallel limit did not expose every value from one through sixteen");
            }
            parallelFilesBox.SelectedIndex(7);fileThreadsBox.SelectedIndex(15);
            thresholdBox.SelectedIndex(5);threadGrowthBox.SelectedIndex(2);
            fileThreadsBox.SelectedIndex(7);render_thread_example();
            auto exampleText=std::wstring(threadExample.Text());
            check(exampleText.find(L"1 MiB → 1")!=std::wstring::npos&&
                exampleText.find(L"100 MiB → 2")!=std::wstring::npos&&
                exampleText.find(L"1000 MiB → 4")!=std::wstring::npos&&
                exampleText.find(L"10000 MiB → 6")!=std::wstring::npos&&
                exampleText.find(L"100 MiB → 2\n1000 MiB → 4")!=std::wstring::npos&&
                threadExample.TextWrapping()==TextWrapping::Wrap&&threadExample.LineHeight()==21.0,
                "default thread estimate did not render 1/2/4/6");
            fileThreadsBox.SelectedIndex(0);render_thread_example();
            exampleText=std::wstring(threadExample.Text());
            check(exampleText.find(L"1 MiB → 1")!=std::wstring::npos&&
                exampleText.find(L"100 MiB → 1")!=std::wstring::npos&&
                exampleText.find(L"1000 MiB → 1")!=std::wstring::npos&&
                exampleText.find(L"10000 MiB → 1")!=std::wstring::npos&&
                !thresholdBox.IsEnabled()&&!threadGrowthBox.IsEnabled(),
                "one-thread selection did not disable threshold and growth controls");
            fileThreadsBox.SelectedIndex(7);render_thread_example();
            transferSupport={true,true,L"new-parts",L"verified-ranges"};render_transfer_support();
            auto transferText=std::wstring(transferSupportText.Text());
            check(parallelFilesBox.IsEnabled()&&fileThreadsBox.IsEnabled()&&thresholdBox.IsEnabled()&&
                threadGrowthBox.IsEnabled()&&transferText.find(L"新建大文件可并行上传分片")!=std::wstring::npos&&
                transferText.find(L"可并行读取同一版本的不同区段")!=std::wstring::npos,
                "supported new-parts and verified-ranges settings were disabled or unexplained");
            fit_settings(settings,440,640,true);co_await settle();
            check(parallelFilesBox.ActualWidth()>0&&fileThreadsBox.ActualWidth()>0&&
                threadExample.ActualWidth()>0&&threadExample.ActualHeight()>0&&
                transferSupportText.ActualWidth()>0&&transferSupportText.ActualHeight()>0&&IsWindowVisible(hwnd(settings)),
                "narrow supported transfer settings clipped controls or capability explanation");
            capture_visual(settings,visualDirectory,L"transfer-settings-narrow-supported");

            // A storage-side refusal only limits concurrent parts of one upload.
            // Keep the file window and independent download settings available.
            transferSupport={true,true,L"part-contention",L"verified-ranges"};
            render_transfer_support();co_await settle();
            verify_contention();
            capture_visual(settings,visualDirectory,L"transfer-settings-narrow-part-contention");
            fit_settings(settings,760,700);co_await settle();

            transferSupport={true,true,L"ordered-session",L"verified-ranges"};render_transfer_support();
            transferText=std::wstring(transferSupportText.Text());
            check(transferText.find(L"此服务要求分片按顺序上传")!=std::wstring::npos&&
                transferText.find(L"可并行读取同一版本的不同区段")!=std::wstring::npos&&
                parallelFilesBox.ActualWidth()>0&&parallelFilesBox.ActualHeight()>0&&
                fileThreadsBox.ActualWidth()>0&&fileThreadsBox.ActualHeight()>0&&
                transferSupportText.ActualWidth()>0&&transferSupportText.ActualHeight()>0,
                "ordered upload or verified range support explanation did not render");
            capture_visual(settings,visualDirectory,L"transfer-settings-ordered-normal");

            transferSupport={true,true,L"new-parts",L"verified-ranges"};render_transfer_support();co_await settle();
            transferText=std::wstring(transferSupportText.Text());
            check(transferText.find(L"新建大文件可并行上传分片")!=std::wstring::npos&&
                transferText.find(L"覆盖已有版本需顺序上传")!=std::wstring::npos,
                "new-parts support did not explain ordered replacement uploads");
            transferSupport={true,false,L"ordered-session",L"whole-object"};render_transfer_support();co_await settle();
            transferText=std::wstring(transferSupportText.Text());
            trace("transfer-support unsupported text: "+to_string(hstring(transferText)));
            check(transferText.find(L"此工作区按顺序处理文件")!=std::wstring::npos,
                "unsupported file parallelism reason was not explained");
            check(transferText.find(L"此连接只支持整文件传输")!=std::wstring::npos,
                "unsupported per-file parallelism reason was not explained");
            check(!parallelFilesBox.IsEnabled()&&!fileThreadsBox.IsEnabled()&&
                !thresholdBox.IsEnabled()&&!threadGrowthBox.IsEnabled(),
                "unsupported file and per-file parallelism left disabled controls active");
            fit_settings(settings,440,640,true);co_await settle();
            check(parallelFilesBox.ActualWidth()>0&&fileThreadsBox.ActualWidth()>0&&
                threadExample.ActualWidth()>0&&threadExample.ActualHeight()>0&&
                transferSupportText.ActualWidth()>0&&transferSupportText.ActualHeight()>0&&IsWindowVisible(hwnd(settings)),
                "narrow transfer settings clipped controls or support explanation");
            capture_visual(settings,visualDirectory,L"transfer-settings-narrow-unsupported");
            fit_settings(settings,760,700);co_await settle();

            const auto locked=processor_policy_ui::friendly_error(L"wps-format-bound");
            const auto scopeError=processor_policy_ui::friendly_error(L"outside-sync-scope");
            check(processor_policy_ui::safe_cli_error("WPS workspace format already bound",1)==L"wps-format-bound"&&
                locked.find(ui::chinese()?L"格式已固定":L"fixed storage format")!=std::wstring::npos&&
                scopeError.find(ui::chinese()?L"加入同步范围":L"sync selection")!=std::wstring::npos,
                "WPS format lock or out-of-scope errors lost their safe user explanation");
            check(processor_policy_ui::safe_cli_error("chunk size must be a positive integer multiple of 4 MiB",1)==L"invalid-split-part-size"&&
                processor_policy_ui::safe_cli_error("split threshold must be greater than or equal to the chunk size",1)==L"invalid-split-threshold"&&
                processor_policy_ui::friendly_error(L"invalid-split-part-size").find(L"4 MiB")!=std::wstring::npos&&
                processor_policy_ui::friendly_error(L"invalid-split-threshold").find(ui::chinese()?L"大于或等于":L"greater than or equal")!=std::wstring::npos,
                "split range errors did not map to actionable validation messages");

            // The Explorer publisher/query loop uses this run's smoke profile
            // and temporary root only. Suppress its optional IPC policy read;
            // this case verifies the published decision snapshot itself.
            const auto wasQuitting=quitting;quitting=true;
            frame(EventKind::ProviderNotice,R"({"provider":"cloudsync","code":"shell-scope-v1","payload":{"valid":true,"default_include":true,"skip_dot":false,"roots":[],"manual":["Team/Manual.txt"],"blocked":[],"patterns":[]}})");
            quitting=wasQuitting;
            auto defaultState=shell_target_state((activeRoot/L"Team"/L"default.txt").wstring());
            auto manualState=shell_target_state((activeRoot/L"Team"/L"Manual.txt").wstring());
            auto rootState=shell_target_state(activeRoot.wstring());
            auto outsideState=shell_target_state((smokeDirectory/L"outside"/L"outside.txt").wstring());
            check(shellScopeKnown&&defaultState.present&&defaultState.included&&
                rootState.present&&rootState.rootSelected,"default selected scope did not reach Desktop publisher query");
            check(manualState.present&&manualState.manual&&!manualState.included,
                "manually excluded target was not retained as a manual decision");
            check(!outsideState.present,"out-of-scope target was published as selected");
            clear_shell_scope();
            const std::wstring setupKey=L"0123456789abcdef";
            auto setupToast=cs_notice::payload(cs_notice::Kind::processors,true,L"需要配置前处理器",
                L"配置透明预处理规则后可重新尝试。",setupKey);
            auto setupAction=cs_notice::action_for(setupKey+L".setup");
            check(setupToast.find(L"launch=\"0123456789abcdef.setup\"")!=std::wstring::npos&&
                setupToast.find(L"arguments=\"0123456789abcdef.setup\"")!=std::wstring::npos&&
                setupToast.find(L"配置前处理器")!=std::wstring::npos&&setupAction&&
                *setupAction==cs_notice::Action::processors,
                "incomplete-configuration toast did not route .setup to preprocessors");

            // V12 extension rules and pressure advice stay inside this run's
            // volatile smoke profile. They never save the real default profile.
            check(baseSettings.starts_with(L"Software\\CloudSyncDesktop-smoke-")&&profileId.starts_with(L"smoke-"),
                "V12 settings checks require the volatile smoke registry namespace");
            storageMode=ComboBox();
            for(auto label:{L"CloudSync server",L"Direct",L"Restic",L"WPS 365",L"Google Drive",L"OneDrive"})
                storageMode.Items().Append(box_value(hstring(label)));
            storageMode.SelectedIndex(3); // WPS 365, an extension-map-capable provider.
            StackPanel extensionRoot;
            extensionRoot.Children().Append(build_extension_settings());
            settings.Content(extensionRoot);
            settings.Activate();fit_settings(settings,440,640,true);co_await winrt::resume_after(std::chrono::milliseconds(120));co_await uiThread;
            extensionEditor.Text(L"exe\r\n.MSI; doc=dat");
            extensionEnabled.IsOn(true);refresh_extension_settings();extensionRoot.UpdateLayout();
            co_await winrt::resume_after(std::chrono::milliseconds(120));co_await uiThread;extensionRoot.UpdateLayout();
            auto normalized=extension_argument(mode());
            trace("v12 extension layout: mode="+std::to_string(mode())+" enabled="+
                std::to_string(extensionEnabled.IsOn())+" editor_vis="+
                std::to_string(static_cast<unsigned>(extensionEditor.Visibility()))+" preview_vis="+
                std::to_string(static_cast<unsigned>(extensionPreview.Visibility()))+" editor="+
                std::to_string(extensionEditor.ActualWidth())+"x"+std::to_string(extensionEditor.ActualHeight())+
                " help="+std::to_string(extensionHelp.ActualWidth())+"x"+std::to_string(extensionHelp.ActualHeight())+
                " preview="+std::to_string(extensionPreview.ActualWidth())+"x"+std::to_string(extensionPreview.ActualHeight())+
                " normalized="+to_string(hstring(normalized))+" text="+to_string(extensionPreview.Text())+
                " trimmed="+std::to_string(extensionHelp.IsTextTrimmed())+"/"+
                std::to_string(extensionPreview.IsTextTrimmed()));
            capture_visual(settings,visualDirectory,L"extension-rules-narrow-valid-v12");
            check(normalized==L"exe=clsy,msi=clsy,doc=dat"&&
                extensionEnabled.Visibility()==Visibility::Visible&&extensionEditor.Visibility()==Visibility::Visible&&
                extensionPreview.Visibility()==Visibility::Visible&&std::wstring(extensionPreview.Text()).find(L".clsy")!=std::wstring::npos&&
                extensionHelp.ActualWidth()>0&&extensionHelp.ActualHeight()>0&&!extensionHelp.IsTextTrimmed()&&
                extensionEditor.ActualWidth()>0&&extensionEditor.ActualHeight()>0&&
                extensionPreview.ActualWidth()>0&&extensionPreview.ActualHeight()>0&&!extensionPreview.IsTextTrimmed(),
                "extension input normalization, toggle, preview, or narrow layout failed");
            extensionEditor.Text(L"exe=*");refresh_extension_settings();
            bool invalidRejected=false;
            try{(void)extension_argument(mode());}catch(hresult_error const& e){invalidRejected=e.code()==E_INVALIDARG;}
            check(invalidRejected&&std::wstring(extensionPreview.Text()).find(L"每行写一条规则")!=std::wstring::npos,
                "invalid extension token did not show a safe inline error and reject command mapping");
            extensionEditor.Text(L"exe=clsy\n.EXE=bin");refresh_extension_settings();
            check(std::wstring(extensionPreview.Text()).find(L"同一扩展名只能设置一次")!=std::wstring::npos,
                "duplicate extension was not rejected in the preview");
            extensionEditor.Text(L"exe=clsy\nclsy=bin");refresh_extension_settings();
            check(std::wstring(extensionPreview.Text()).find(L"追加的后缀不能同时")!=std::wstring::npos,
                "extension suffix collision was not explained");
            extensionDefaultSuffix.Text(L"dat");extensionRewriteAll.IsOn(false);
            extensionEditor.Text(L"exe");refresh_extension_settings();
            check(extension_argument(mode())==L"exe=dat",
                "custom default extension suffix did not apply to bare extension rules");
            extensionRewriteAll.IsOn(true);extensionEditor.Text(L"");refresh_extension_settings();
            check(extension_argument(mode())==L"*=dat"&&
                std::wstring(extensionPreview.Text()).find(L"所有文件")!=std::wstring::npos&&
                std::wstring(extensionPreview.Text()).find(L".dat")!=std::wstring::npos,
                "unconditional rewrite-all toggle did not emit *=dat with empty editor");
            extensionEditor.Text(L"bat=bak");refresh_extension_settings();
            check(extension_argument(mode())==L"*=dat,bat=bak",
                "unconditional rewrite-all toggle did not preserve explicit overrides");
            extensionEditor.Text(L"dat=bin");refresh_extension_settings();
            bool ambiguousRewriteAllRejected=false;
            try{(void)extension_argument(mode());}catch(hresult_error const& e){ambiguousRewriteAllRejected=e.code()==E_INVALIDARG;}
            check(ambiguousRewriteAllRejected&&std::wstring(extensionPreview.Text()).find(L"追加的后缀不能同时")!=std::wstring::npos,
                "ambiguous explicit rule colliding with rewrite-all default suffix was not rejected");
            extensionDefaultSuffix.Text(L"*bad");extensionEditor.Text(L"");refresh_extension_settings();
            bool invalidDefaultRejected=false;
            try{(void)extension_argument(mode());}catch(hresult_error const& e){invalidDefaultRejected=e.code()==E_INVALIDARG;}
            check(invalidDefaultRejected&&std::wstring(extensionPreview.Text()).find(L"默认追加后缀")!=std::wstring::npos,
                "invalid default extension suffix was not rejected");
            extensionDefaultSuffix.Text(L"");extensionRewriteAll.IsOn(false);extensionEditor.Text(L"exe");
            extensionEnabled.IsOn(false);refresh_extension_settings();
            check(extension_argument(mode()).empty()&&extensionDefaultSuffix.Visibility()==Visibility::Collapsed&&
                extensionRewriteAll.Visibility()==Visibility::Collapsed&&extensionEditor.Visibility()==Visibility::Collapsed&&
                extensionPreview.Visibility()==Visibility::Collapsed,
                "disabled extension mapping remained in the upload command");
            storageMode.SelectedIndex(0);extensionEnabled.IsOn(true);refresh_extension_settings();extensionRoot.UpdateLayout();
            co_await winrt::resume_after(std::chrono::milliseconds(120));co_await uiThread;extensionRoot.UpdateLayout();
            check(!accepts_extension_rules(mode())&&extensionEnabled.Visibility()==Visibility::Collapsed&&
                extensionEditor.Visibility()==Visibility::Collapsed&&extension_argument(mode()).empty()&&
                std::wstring(extensionHelp.Text()).find(L"无法单独更改扩展名")!=std::wstring::npos,
                "unsupported provider did not hide extension controls and explain fallback");
            capture_visual(settings,visualDirectory,L"extension-rules-unsupported-v12");
            trace("v12 extension rules: normalize, validate, disable, unsupported-provider fallback PASS");

            storageMode.SelectedIndex(3);connectedWorkspaceMode=mode();
            StackPanel pressureRoot;
            pressureRoot.Children().Append(build_transfer_settings());
            settings.Content(pressureRoot);fit_settings(settings,440,640,true);
            transferSupport={true,true,L"new-parts",L"verified-ranges"};render_transfer_support();
            auto offer=Windows::Data::Json::JsonObject::Parse(
                LR"({"active":true,"advise":true,"files":4,"parts":8,"serial_upload":false})");
            save_setting(L"ParallelFiles",L"6");save_setting(L"ThreadsPerFile",L"12");
            parallelFilesBox.SelectedIndex(5);fileThreadsBox.SelectedIndex(11);
            receive_pressure(offer);pressureRoot.UpdateLayout();
            co_await winrt::resume_after(std::chrono::milliseconds(120));co_await uiThread;pressureRoot.UpdateLayout();
            check(pressureOffer.active&&pressureOffer.advised&&pressureText.Visibility()==Visibility::Visible&&
                savePressureButton.Visibility()==Visibility::Visible&&std::wstring(pressureText.Text()).find(L"近期多次失败")!=std::wstring::npos&&
                std::wstring(pressureText.Text()).find(L"4 个文件")!=std::wstring::npos&&
                pressureText.ActualWidth()>0&&pressureText.ActualHeight()>0&&!pressureText.IsTextTrimmed()&&
                savePressureButton.ActualWidth()>0&&savePressureButton.ActualHeight()>0,
                "pressure advice or its narrow visible layout is incomplete");
            capture_visual(settings,visualDirectory,L"transfer-pressure-narrow-v12");
            accept_lower_limits();
            check(pressureOffer.saved&&load_setting(L"ParallelFiles")==L"4"&&load_setting(L"ThreadsPerFile")==L"8"&&
                parallelFilesBox.SelectedIndex()==3&&fileThreadsBox.SelectedIndex()==7,
                "accepted pressure advice did not reduce both stored and visible limits");
            clear_pressure();
            save_setting(L"ParallelFiles",L"6");save_setting(L"ThreadsPerFile",L"12");
            parallelFilesBox.SelectedIndex(1);fileThreadsBox.SelectedIndex(2);
            check(load_setting(L"ParallelFiles")==L"6"&&load_setting(L"ThreadsPerFile")==L"12"&&
                parallelFilesBox.SelectedIndex()==1&&fileThreadsBox.SelectedIndex()==2,
                "unsaved lower form values changed persistent limits before advice acceptance");
            receive_pressure(offer);
            check(pressureOffer.active&&pressureOffer.advised&&pressureOffer.savedFiles==L"6"&&
                pressureOffer.savedParts==L"12"&&parallelFilesBox.SelectedIndex()==1&&fileThreadsBox.SelectedIndex()==2,
                "pressure advice did not retain the persisted limits separately from lower unsaved form values");
            invoke(savePressureButton);
            check(pressureOffer.saved&&load_setting(L"ParallelFiles")==L"4"&&load_setting(L"ThreadsPerFile")==L"8"&&
                parallelFilesBox.SelectedIndex()==1&&fileThreadsBox.SelectedIndex()==2,
                "pressure action saved or raised lower unsaved form values instead of the advised persistent limits");
            clear_pressure();
            save_setting(L"ParallelFiles",L"1");save_setting(L"ThreadsPerFile",L"2");
            parallelFilesBox.SelectedIndex(0);fileThreadsBox.SelectedIndex(1);
            receive_pressure(offer);accept_lower_limits();
            check(pressureOffer.saved&&load_setting(L"ParallelFiles")==L"1"&&load_setting(L"ThreadsPerFile")==L"2"&&
                parallelFilesBox.SelectedIndex()==0&&fileThreadsBox.SelectedIndex()==1,
                "pressure advice raised a limit that was already below the suggested cap");
            trace("v12 pressure advice: action preserves lower unsaved selections and only saves the advised persisted reduction PASS");
            trace("panel-operation: parallel free-space and on-demand scenarios passed; screenshots saved");
        }
        trace("recovery-ui: restricted choices, dismissal, live notification action, stale denial, PASS");
        smokePassed=true;
    }catch(hresult_error const& e){trace("recovery-ui XAML: "+to_string(e.message()));}
    catch(std::exception const& e){trace(std::string("recovery-ui failed: ")+e.what());}
    catch(...){trace("recovery-ui failed");}
    child=wpsDiagnosticChild=nullptr;
    Application::Current().Exit();
}
