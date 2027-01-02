// Developer-only UI review gate. Detached host has no real account, persistence,
// browse, Test access, or Connect operation. Only navigate up to Review.
winrt::Windows::Foundation::IAsyncAction first_use_safety_review_only(){
    if(!profileId.starts_with(L"dot-first-use-test-review-only-")||child||workspace_configured()||
       profile_autostart(profileId)||!load_setting(L"SetupWizardCompleted").empty()||!load_setting(L"SetupWizardPendingWps").empty())
        throw std::runtime_error("review-only gate requires an unused isolated test profile");
    auto temp=fs::temp_directory_path(),fixture=temp/(L"cloudsync-first-use-review-only-"+profileId+L"-"+std::to_wstring(GetCurrentProcessId()));
    if(!setup_ui::path_within(fixture.wstring(),temp.wstring())||!fs::create_directory(fixture))
        throw std::runtime_error("review-only fixture directory must be freshly created");
    auto local=fixture/L"local",remote=fixture/L"remote",config=fixture/L"local.json",wpsConfig=fixture/L"wps.json",resticConfig=fixture/L"restic.json";
    if(!fs::create_directory(local)||!fs::create_directory(remote))throw std::runtime_error("review-only fixture roots unavailable");
    {std::ofstream out(config,std::ios::binary);out<<R"({"backend":"local","processor_family":"cloudsync","options":{}})";if(!out)throw std::runtime_error("synthetic config failed");}
    {std::ofstream out(wpsConfig,std::ios::binary);out<<R"({"backend":"wps","processor_family":"cloudsync","options":{}})";if(!out)throw std::runtime_error("synthetic WPS config failed");}
    {std::ofstream out(resticConfig,std::ios::binary);out<<R"({"backend":"local","processor_family":"restic","options":{}})";if(!out)throw std::runtime_error("synthetic Restic config failed");}
    auto parent=settings.Content().try_as<Grid>();if(!parent)throw std::runtime_error("review-only host unavailable");
    Grid isolated;parent.Children().Append(isolated);
    auto counter=std::make_shared<unsigned>(0);
    auto originalLanguage=ui::language_code();
    winrt::apartment_context uiThread;
    std::shared_ptr<setup_ui::WizardUi> wizard;
    auto cleanup=[&]{
        if(wizard)wizard->abandon();isolated.Children().Clear();
        uint32_t at=0;if(parent.Children().IndexOf(isolated,at))parent.Children().RemoveAt(at);
        ui::set_language(originalLanguage);
    };
    try{
        for(auto language:{std::wstring(L"en-US"),std::wstring(L"zh-CN")}){
            ui::set_language(language);
            for(int width:{940,640}){
                fit_settings(settings,width,width==940?740:540);
                for(int modeIndex:{0,1,2,3}){
                    setup_ui::Initial initial;initial.configured=true;initial.mode_index=modeIndex==2?1:modeIndex;
                    initial.processor_family=modeIndex==2?processor_family_ui::Family::Restic:processor_family_ui::Family::CloudSync;
                    initial.root=local.wstring();initial.state=setup_ui::default_index_directory(initial.root);
                    initial.server_url=L"http://127.0.0.1:1";initial.token=L"synthetic-review-only-token";
                    initial.storage_config=(modeIndex==3?wpsConfig:modeIndex==2?resticConfig:config).wstring();
                    initial.restic_label=L"synthetic review";initial.restic_password=L"synthetic-review-only-password";
                    setup_ui::Host detached;
                    detached.theme=[this]{return settings_theme();};
                    detached.remember_wps_selection=[](auto const&,auto const&,auto const&){return true;};
                    detached.connect=[counter](auto const&,auto&)->setup_ui::ConnectResult{++*counter;return setup_ui::ConnectResult::Failed;};
                    detached.mount=[counter]{++*counter;};detached.connected=[counter](bool){++*counter;};
                    wizard=std::make_shared<setup_ui::WizardUi>(std::move(detached));
                    wizard->build(isolated);wizard->open(initial);
                    for(auto expected:{setup_ui::Step::Family,setup_ui::Step::Configure,setup_ui::Step::Encryption,setup_ui::Step::Folder,setup_ui::Step::Safety}){
                        wizard->next();if(wizard->step()!=expected)throw std::runtime_error("review-only unexpected wizard stage");
                        co_await winrt::resume_after(std::chrono::milliseconds(100));co_await uiThread;
                    }
                    auto focus=Microsoft::UI::Xaml::Input::FocusManager::GetFocusedElement(wizard->root().XamlRoot()).try_as<FrameworkElement>();
                    auto focusId=focus?std::wstring(Automation::AutomationProperties::GetAutomationId(focus)):std::wstring{};
                    if(focusId!=L"WizardSafetyContent"&&focusId!=L"WizardOnDemand"&&focusId!=L"WizardMountAfter"&&focusId!=L"WizardBack")
                        throw std::runtime_error("review-only Safety failed to focus a neutral non-deletion control");
                    if(wizard->delete_toggle().IsOn()!=(modeIndex==0)||wizard->on_demand_toggle().IsOn()!=(modeIndex==2)||
                       wizard->mount_toggle().IsOn()||!wizard->conflict_keep_both())
                        throw std::runtime_error("review-only safety defaults changed");
                    if(modeIndex==1){
                        auto existing=wizard->direct_existing_button();
                        if(!existing)throw std::runtime_error("review-only direct start choice missing");
                        existing.IsChecked(true);
                    }
                    wizard->next();if(wizard->step()!=setup_ui::Step::Review)throw std::runtime_error("review-only did not reach Review");
                    co_await winrt::resume_after(std::chrono::milliseconds(120));co_await uiThread;
                    std::function<FrameworkElement(DependencyObject const&,wchar_t const*)> find;
                    find=[&](DependencyObject const& node,wchar_t const* id)->FrameworkElement{
                        if(auto element=node.try_as<FrameworkElement>();element&&Automation::AutomationProperties::GetAutomationId(element)==hstring(id))return element;
                        for(int i=0;i<VisualTreeHelper::GetChildrenCount(node);++i)
                            if(auto result=find(VisualTreeHelper::GetChild(node,i),id))return result;
                        return nullptr;
                    };
                    auto intro=find(wizard->root(),L"WizardReviewIntro").try_as<TextBlock>();
                    auto note=find(wizard->root(),L"WizardReviewTestExplanation").try_as<TextBlock>();
                    auto expectedIntro=ui::chinese()?L"下方的连接或恢复操作才会开始正式操作。可选访问测试单独说明。":L"The connection or restore action below starts the requested operation. Optional access testing is separate.";
                    wchar_t const* esper[]={L"Optional. Checks the server connection and sign-in; does not start synchronization.",L"Optional. Creates one temporary test object, reads it back and attempts to remove it. A cleanup failure may leave the test object.",L"Optional. Opens the repository and reads its snapshot list; does not start synchronization.",L"Optional. Checks WPS 365 sign-in and lists spaces without writing any files."};
                    wchar_t const* zh[]={L"可选：检查服务器连接和登录，不开始同步。",L"可选：创建一个临时测试对象、读取校验并尝试删除；清理失败时它可能保留。",L"可选：打开仓库并读取快照列表，不开始同步。",L"可选。仅验证 WPS 365 登录和空间列表，不写入任何文件。"};
                    if(!intro||!note||std::wstring(intro.Text())!=expectedIntro||std::wstring(note.Text())!=(ui::chinese()?zh[modeIndex]:esper[modeIndex]))
                        throw std::runtime_error("review-only mode-specific copy missing or incorrect");
                    auto button=wizard->test_button();if(!button||!button.IsEnabled()||note.TextWrapping()!=TextWrapping::Wrap)
                        throw std::runtime_error("review-only optional test explanation unavailable");
                    auto root=wizard->root().as<FrameworkElement>();
                    auto n=note.TransformToVisual(root).TransformPoint({0,0}),b=button.TransformToVisual(root).TransformPoint({0,0});
                    if(note.ActualWidth()<=0||n.X<0||n.X+note.ActualWidth()>root.ActualWidth()+1||n.Y<b.Y+button.ActualHeight()-1)
                        throw std::runtime_error("review-only explanation not laid out below button within width");
                    if(wizard->review_contains(initial.token)||wizard->review_contains(initial.restic_password)||wizard->testing()||
                       wizard->connecting()||wizard->connected()||*counter||child||fs::exists(fs::path(initial.state)))
                        throw std::runtime_error("review-only leaked a secret or started an operation");
                    wizard->abandon();wizard.reset();isolated.Children().Clear();
                }
            }
        }
        if(!fs::is_empty(local)||!fs::is_empty(remote)||*counter||child||workspace_configured()||
           !load_setting(L"SetupWizardCompleted").empty()||!load_setting(L"SetupWizardPendingWps").empty())
            throw std::runtime_error("review-only touched files, profile or agent");
    }catch(...){cleanup();throw;}
    cleanup();
}

// Developer-only isolated first-use lifecycle test. Never included in an
// ordinary product build. Exercises the real WinUI wizard and local agent,
// not a simulated synchronization; accepts no user paths or credentials.
winrt::fire_and_forget first_use_local_test(bool expectFailure,bool resumeOnly,bool wpsLoopback,bool wpsDiagnostic=false,bool pauseTest=false,bool webdavTest=false,bool retainedTest=false,bool capabilityTest=false,bool ftpsTest=false,bool sftpTest=false,bool directSelectionTest=false){
    auto lifetime=get_strong();winrt::apartment_context ui;
    auto report=[](std::string const& value){
#ifdef CLOUDSYNC_ISOLATED_FIRST_USE_RUNNER
        isolated_first_use::report(value);
#else
        wchar_t file[32768]{};auto n=GetEnvironmentVariableW(L"CLOUDSYNC_UI_TEST_RESULT",file,32768);
        if(n&&n<32768){std::ofstream out(fs::path(file),std::ios::trunc);out<<value<<"\n";}
#endif
    };
    bool verifiedH3=false;
    try{
        if(!profileId.starts_with(L"dot-first-use-test-")||child)
            throw std::runtime_error("first-use test requires an isolated test profile");
        if(parse_pause_hydration_capability(R"({"pause_hydration":true})")!=std::optional<bool>(true)||parse_pause_hydration_capability(R"({"pause_hydration":false})")!=std::optional<bool>(false)||parse_pause_hydration_capability(R"({"other":true})")||parse_pause_hydration_capability(R"({"pause_hydration":"true"})"))throw std::runtime_error("pause hydration capability parser accepted unknown/malformed state");
        auto reject=parse_pause_hydration_actual(R"({"policy":"reject","paused":true,"reject_new_fetch":true})"),allow=parse_pause_hydration_actual(R"({"policy":"allow","paused":true,"reject_new_fetch":false})");
        if(!reject||!reject->rejectNewFetch||!allow||allow->rejectNewFetch||parse_pause_hydration_actual(R"({"policy":"reject","paused":false,"reject_new_fetch":true})")||parse_pause_hydration_actual(R"({"policy":"allow","paused":true,"reject_new_fetch":true})")||parse_pause_hydration_actual(R"({"policy":"unsupported","paused":true,"reject_new_fetch":false})"))throw std::runtime_error("pause hydration runtime parser accepted contradictory policy");
        if(profileId.starts_with(L"dot-first-use-test-review-only-")){
            if(!expectFailure&&!resumeOnly&&!wpsLoopback&&!wpsDiagnostic&&!pauseTest&&!webdavTest&&!retainedTest&&!capabilityTest&&!ftpsTest&&!sftpTest&&!directSelectionTest){
                co_await first_use_safety_review_only();
                report("PASS: isolated Safety/Review 4 modes x 2 languages x 2 widths; neutral focus, honest optional test copy, no sync or access test");
                quit();co_return;
            }
            throw std::runtime_error("review-only fixture must use only the ordinary local developer entry");
        }
        if(!wizard_should_auto_open())throw std::runtime_error("first-use wizard did not open");
        open_setup_wizard();
        for(int i=0;i<100&&(!setupWizard||!setupWizard->active()||setupWizard->title_block().ActualWidth()<=0);++i){
            co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;
        }
        if(!setupWizard||!setupWizard->active()||setupWizard->title_block().ActualWidth()<=0)
            throw std::runtime_error("first-use wizard did not render");
        auto isHiddenDirectory=[](fs::path const& p){auto value=GetFileAttributesW(p.c_str());return value!=INVALID_FILE_ATTRIBUTES&&(value&FILE_ATTRIBUTE_DIRECTORY)!=0&&(value&FILE_ATTRIBUTE_HIDDEN)!=0;};
        if(wpsLoopback||wpsDiagnostic){
            // The only WPS configuration accepted by this developer test is
            // a single synthetic profile whose three API bases are the SAME
            // loopback endpoint. No third-party session or user path is used.
            if(!profileId.starts_with(L"dot-first-use-test-wps-")||
                setupWizard->step()!=setup_ui::Step::Configure||setupWizard->mode()!=setup_ui::Mode::Wps)
                throw std::runtime_error("WPS loopback test requires an isolated pending setup");
            const bool onDemand=profileId.starts_with(L"dot-first-use-test-wps-ondemand-");
            // A loopback service never receives an upload from this program.
            const auto prepared=fs::path(setupWizard->local_folder())/L"Root"/L"first-wps-upload.bin",
                received=prepared.parent_path()/L"first-wps-download.bin";
            auto path=fs::path(setupWizard->storage_config());
            auto local=fs::path(setupWizard->local_folder()),index=fs::path(setupWizard->state_folder());
            auto temporary=fs::temp_directory_path().wstring();
            if(!fs::equivalent(path.parent_path(),managed_storage_directory())||
                !setup_ui::path_within(local.wstring(),temporary)||!setup_ui::exact_internal_index_path(local.wstring(),index.wstring())||
                fs::exists(index)||fs::is_regular_file(prepared)!=wpsDiagnostic||fs::exists(received))
                throw std::runtime_error("WPS loopback fixture paths are not isolated");
            auto json=read_storage_json(path);auto options=storage_map(json,L"options");
            auto drive=options.at(L"drive_base");
            if(!drive.starts_with(L"http://127.0.0.1:")||drive.size()<=17||
                drive.substr(17).find_first_not_of(L"0123456789")!=std::wstring::npos||
                options.at(L"account_base")!=drive||options.at(L"plus_base")!=drive||
                options.at(L"scope")!=L"folders"||wps_ui::split_folders(options.at(L"folders")).size()!=1||
                options.at(L"delete_remote")!=L"false"||options.at(L"delete_local")!=L"false"||options.at(L"cloud_files")!=(onDemand?L"true":L"false"))
                throw std::runtime_error("WPS loopback test config is not the restricted local fixture");
            std::wstring expectedDiagnostic;
            if(wpsDiagnostic){wchar_t value[96]{};auto n=GetEnvironmentVariableW(L"CLOUDSYNC_WPS_DIAGNOSTIC_EXPECT",value,96);if(n&&n<96)expectedDiagnostic.assign(value,n);
                if(expectedDiagnostic!=L"selection-not-folder"&&expectedDiagnostic!=L"selection-group-mismatch")throw std::runtime_error("diagnostic test code must be a fixed synthetic scope error");}
            const auto preparedBytes=wpsDiagnostic?fs::file_size(prepared):0;
            // Control the unknown-length presentation independently; actual
            // known-length behavior below comes from the real CLI transfer.
            if(!wpsDiagnostic)read_transfer_event(Windows::Data::Json::JsonObject::Parse(LR"({"path":"synthetic-unknown","phase":"start","completed_bytes":0,"total_bytes":null})"));
            if(!wpsDiagnostic&&(!current_transfer_progress().active||current_transfer_progress().known||!testTaskbarUnknownApplied))
                throw std::runtime_error("unknown-length taskbar indeterminate control failed");
            clear_current_transfers();
            setupWizard->next();if(setupWizard->step()!=setup_ui::Step::Encryption)throw std::runtime_error("WPS encryption step unavailable");
            setupWizard->next();if(setupWizard->step()!=setup_ui::Step::Folder)throw std::runtime_error("WPS folder step unavailable");
            setupWizard->next();if(setupWizard->step()!=setup_ui::Step::Safety||setupWizard->delete_toggle().IsOn()||setupWizard->on_demand_toggle().IsOn()!=onDemand)throw std::runtime_error("unsafe WPS synthetic fixture options");
            setupWizard->next();if(setupWizard->step()!=setup_ui::Step::Review)throw std::runtime_error("WPS Review unavailable");
            setupWizard->next();if(setupWizard->connected()||!load_setting(L"SetupWizardCompleted").empty())throw std::runtime_error("WPS completed before real first sync");
            for(int i=0;i<600&&(setupWizard->connecting()&&!setupWizard->connected()||(wpsDiagnostic&&child));++i){
                co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;
            }
            if(wpsDiagnostic){
                if(setupWizard->connected()||child||setupWizard->connecting()||!load_setting(L"SetupWizardCompleted").empty()||
                    load_setting(L"SetupWizardPendingWps").empty()||!wpsStartup.terminal||wpsStartup.stage!=L"scope"||
                    wpsStartup.code!=expectedDiagnostic||setupWizard->error().find(expectedDiagnostic)==std::wstring::npos||
                    fs::exists(index/L"wps-sync.db")||fs::file_size(prepared)!=preparedBytes)
                    throw std::runtime_error("WPS diagnostic did not preserve a failed recoverable first setup");
                report("PASS: normal WPS first setup rejected synthetic scope; exact safe UI code "+to_string(hstring(expectedDiagnostic))+"; no completion, pending preserved, agent stopped");
                quit();co_return;
            }
            if(!setupWizard->connected()||load_setting(L"SetupWizardCompleted")!=L"1"||!child)
                throw std::runtime_error("WPS loopback first real sync did not complete");
            if(!fs::is_regular_file(index/L".cloudsync-index-v1")||!isHiddenDirectory(index)||!isHiddenDirectory(index.parent_path()))
                throw std::runtime_error("WPS default internal index was not created and hidden by the real agent");
            if(onDemand){
                if(!activeCloud||registered_root().empty())throw std::runtime_error("WPS first use did not turn on Files On-Demand");
                for(bool again:{true,false}){
                    start_detach();
                    for(int i=0;i<600&&child;++i){co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;}
                    if(child||!registered_root().empty()||load_setting(L"ManualDisconnectV1")!=L"1")
                        throw std::runtime_error("keeping the WPS files locally did not finish: "+to_string(panelStatusTitle));
                    if(!again)break;
                    launch(); // the Connect button
                    for(int i=0;i<600&&child&&panelStatusState!=state_synced;++i){co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;}
                    if(!child||panelStatusState!=state_synced||!activeCloud||registered_root().empty())
                        throw std::runtime_error("WPS did not connect again after keeping files locally: "+to_string(panelStatusTitle)+"; "+to_string(panelStatusDetail));
                }
                report("PASS: WPS Files On-Demand kept locally, connected again with unchanged settings, kept locally again");
                quit();co_return;
            }
            const auto expectedBytes=fs::is_regular_file(received)?fs::file_size(received):0;
            if(!testTransferStartZero||testTransferIncreases==0||testTransferMaxDone==0||testTransferMaxDone>expectedBytes||expectedBytes<1024*1024||
                !testTaskbarIntermediateApplied||!testTaskbarCleared||current_transfer_progress().active)
                throw std::runtime_error("WPS real transfer did not deliver increasing bytes/taskbar progress/clear");
            stop_agent(false);
            for(int i=0;i<150&&child;++i){co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;}
            if(child)throw std::runtime_error("WPS test agent did not stop");
            report("PASS: local WPS real first download; observed start zero and "+std::to_string(testTransferIncreases)+" increasing byte updates, max "+std::to_string(testTransferMaxDone)+"; actual taskbar HWND intermediate known progress/clear; separate synthetic unknown control passed");
            quit();co_return;
        }
        if(resumeOnly){
            if(setupWizard->state_folder()!=load_setting(L"State")||setupWizard->storage_config()!=load_setting(L"StorageConfig"))
                throw std::runtime_error("unfinished explicit external index/config changed during resume");
            if(setupWizard->step()!=setup_ui::Step::Configure||setupWizard->mode()!=setup_ui::Mode::Wps||
                !setupWizard->mode_chosen()||setupWizard->storage_config().empty()||setupWizard->local_folder().empty()||
                !fs::equivalent(fs::path(setupWizard->storage_config()).parent_path(),managed_storage_directory())||
                !load_setting(L"SetupWizardCompleted").empty()||child)
                throw std::runtime_error("unfinished WPS resume did not restore Configure without connecting");
            report("PASS: fresh process restored unfinished WPS Configure; no agent or completion flag");
            quit();co_return;
        }
        if(retainedDirectoryNotice||retainedRemoteDirectories)throw std::runtime_error("fresh profile inherited stale retained remote state");
        if(workspace_configured()||setupWizard->step()!=setup_ui::Step::Welcome||setupWizard->mode_chosen()||
            !load_setting(L"SetupWizardCompleted").empty()||profile_autostart(profileId))
            throw std::runtime_error("test profile is not blank");
        auto fixture=fs::temp_directory_path()/(L"cloudsync-first-use-local-"+profileId+L"-"+std::to_wstring(GetCurrentProcessId()));
        if(fs::exists(fixture))throw std::runtime_error("fixture directory already exists");
        auto local=fixture/L"local",index=expectFailure?fixture/L"index":local/L".cloudsync-work"/L"index",remote=fixture/L"remote";
        fs::create_directories(local);if(expectFailure)fs::create_directories(index);fs::create_directories(remote);
        auto configuration=fixture/L"storage.json";
        StorageJson object,options;
        if(webdavTest){
            if(!profileId.starts_with(L"dot-first-use-test-webdav-")||expectFailure||pauseTest)throw std::runtime_error("WebDAV UI fixture requires a fresh dedicated profile");
            wchar_t endpoint[256]{};auto n=GetEnvironmentVariableW(L"CLOUDSYNC_WEBDAV_UI_ENDPOINT",endpoint,256);
            std::wstring address(endpoint,n<256?n:0);std::wstring const start=L"http://127.0.0.1:",ending=L"/dav/native-ui";
            if(!address.starts_with(start)||!address.ends_with(ending)||address.size()<=start.size()+ending.size())
                throw std::runtime_error("WebDAV GUI fixture must use the isolated loopback endpoint");
            auto port=address.substr(start.size(),address.size()-start.size()-ending.size());
            if(port.find_first_not_of(L"0123456789")!=std::wstring::npos||port.size()>5||std::stoul(port)==0||std::stoul(port)>65535)
                throw std::runtime_error("invalid loopback WebDAV fixture port");
            co_await winrt::resume_background();auto rawCaps=probe_transport_capabilities();co_await ui;
            auto caps=parse_transport_capabilities(rawCaps);bool canH3=caps.confirmed&&caps.http3;verifiedH3=canH3;
            if(capabilityTest){
                wchar_t expected[16]{};auto length=GetEnvironmentVariableW(L"CLOUDSYNC_WEBDAV_EXPECT_H3",expected,16);
                std::wstring actualExpected(expected,length<16?length:0);
                if(!caps.confirmed||!caps.http2||(actualExpected!=L"true"&&actualExpected!=L"false")||canH3!=(actualExpected==L"true"))
                    throw std::runtime_error("actual companion capability query disagreed with expected verified build");
            }
            StorageEditor editor(settings,L"",caps);editor.backend.SelectedIndex(2);editor.select_category(2);
            auto modal=editor.dialog.ShowAsync();
            auto& fields=editor.panes[2].fields;
            auto f=[&](wchar_t const* key)->StorageField&{
                for(auto& item:fields)if(item.key==key)return item;
                throw std::runtime_error("WebDAV protocol field unavailable");
            };
            for(int i=0;i<80&&f(L"http2_enabled").check.ActualWidth()<30;++i){co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;}
            auto& h2=f(L"http2_enabled");auto& h3=f(L"http3_enabled");auto& strict=f(L"http_strict");
            if(storage_bounded_decimal(L"005",5,512,"numeric fixture")!=5||storage_bounded_decimal(L"512",5,512,"numeric fixture")!=512||storage_bounded_decimal(L"16",1,16,"numeric fixture")!=16)throw std::runtime_error("valid S3 decimal rejected");
            for(auto const* bad:{L"",L" 16",L"16 ",L"-4294967280",L"+16",L"16.0",L"１６",L"513",L"9999999999999999999999999999999999"}){bool rejected=false;try{(void)storage_bounded_decimal(bad,5,512,"numeric fixture");}catch(std::runtime_error const&){rejected=true;}if(!rejected)throw std::runtime_error("invalid S3 decimal accepted");}
            if(h2.check.ActualWidth()<30||h2.value()!=L"true"||h3.value()!=L"false"||h3.check.IsEnabled()!=canH3||strict.value()!=L"false")
                throw std::runtime_error("WebDAV independent native checkbox defaults or unsupported HTTP/3 state incorrect");
            f(L"endpoint").set(address);f(L"root").set(L"/");
            auto& caOption=f(L"tls_ca_file");bool canCa=caps.confirmed&&caps.webdavCa;
            if(!caOption.value().empty()||caOption.input.IsEnabled()!=canCa)
                throw std::runtime_error("WebDAV CA picker availability did not follow actual companion capability");
            auto candidate=fixture/L"synthetic-ca-option.pem";
            {std::ofstream out(candidate,std::ios::binary);out<<"synthetic test marker, never used as trust";}
            caOption.set(candidate.wstring());
            if(canCa){
                bool rejected=false;try{(void)editor.configuration();}catch(std::runtime_error const& e){rejected=std::string(e.what())=="Custom WebDAV CA is only supported with HTTPS";}
                if(!rejected)throw std::runtime_error("WebDAV CA was accepted on plaintext HTTP");
                caOption.set(L"");
            }else{
                if(caOption.value()!=candidate.wstring())throw std::runtime_error("unsupported saved CA was silently erased");
                bool rejected=false;try{(void)editor.configuration();}catch(std::runtime_error const& e){rejected=std::string(e.what())=="Custom WebDAV CA is not supported by this agent; remove the setting explicitly or use a compatible agent";}
                if(!rejected)throw std::runtime_error("unsupported saved CA was not rejected");
                editor.select_category(0);
                co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;
                if(!editor.removeUnsupportedWebdavCa||!editor.removeUnsupportedWebdavCa.IsEnabled()||editor.removeUnsupportedWebdavCa.Visibility()!=Visibility::Visible)
                    throw std::runtime_error("explicit unsupported CA removal control unavailable");
                editor.removeUnsupportedWebdavCa.StartBringIntoView();
                co_await winrt::resume_after(std::chrono::milliseconds(150));co_await ui;
                if(editor.removeUnsupportedWebdavCa.ActualWidth()<20||!editor.removeUnsupportedWebdavCa.Focus(FocusState::Programmatic))
                    throw std::runtime_error("explicit CA removal must target actual visible native button");
                using namespace Automation;
                auto peer=Peers::FrameworkElementAutomationPeer::CreatePeerForElement(editor.removeUnsupportedWebdavCa);
                auto click=peer.GetPattern(Peers::PatternInterface::Invoke).try_as<Provider::IInvokeProvider>();
                if(!click)throw std::runtime_error("unsupported CA clear action is not native");
                click.Invoke();for(int i=0;i<40&&(!caOption.value().empty()||editor.removeUnsupportedWebdavCa.IsEnabled());++i){co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;}
                if(!caOption.value().empty())throw std::runtime_error("explicit visible CA remove did not clear the stored draft value");
                if(editor.removeUnsupportedWebdavCa.IsEnabled()||editor.removeUnsupportedWebdavCa.Visibility()!=Visibility::Collapsed)throw std::runtime_error("clear CA action remained exposed after explicit removal");
            }
            editor.select_category(2);
            auto toggle=[](CheckBox const& button){
                using namespace Automation;
                auto peer=Peers::FrameworkElementAutomationPeer::CreatePeerForElement(button);
                auto provider=peer.GetPattern(Peers::PatternInterface::Toggle).try_as<Provider::IToggleProvider>();
                if(!provider||!button.IsEnabled())throw std::runtime_error("native HTTP protocol Toggle provider unavailable");
                provider.Toggle();
            };
            if(canH3){
                toggle(h3.check);for(int i=0;i<30&&h3.value()!=L"true";++i){co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;}
                bool rejectedPlain=false;try{(void)editor.configuration();}catch(std::runtime_error const& e){rejectedPlain=std::string(e.what())=="WebDAV HTTP/3 requires an HTTPS endpoint";}if(!rejectedPlain)throw std::runtime_error("HTTP/3 accepted on plaintext HTTP");
                f(L"endpoint").set(L"https://127.0.0.1:1/dav/"); // serialize only; no request
                auto [selectedH3,secretsH3]=editor.configuration();auto h3Options=storage_map(selectedH3,L"options");
                if(h3Options.at(L"http3_enabled")!=L"true"||h3Options.at(L"http2_enabled")!=L"true"||!secretsH3.empty())
                    throw std::runtime_error("real capable agent did not expose independent HTTP/3 option");
                toggle(h3.check);for(int i=0;i<30&&h3.value()!=L"false";++i){co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;}
                f(L"endpoint").set(address);
            }else{
                // A previously stored true value is not silently erased: the
                // new, unsupported agent allows a deliberate turn-off only.
                h3.set(L"true");if(h3.value()!=L"true"||!h3.check.IsEnabled())throw std::runtime_error("unsupported saved HTTP/3 value was silently changed");
                bool rejected=false;try{(void)editor.configuration();}catch(std::runtime_error const& e){rejected=std::string(e.what())=="HTTP/3 is not available in this build; disable HTTP/3 before connecting";}
                if(!rejected)throw std::runtime_error("unavailable stored HTTP/3 choice was accepted");
                toggle(h3.check);for(int i=0;i<30&&(h3.value()!=L"false"||h3.check.IsEnabled());++i){co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;}
                if(h3.value()!=L"false"||h3.check.IsEnabled())throw std::runtime_error("explicitly disabled unavailable HTTP/3 could be re-enabled");
            }
            toggle(h2.check);for(int i=0;i<30&&h2.value()!=L"false";++i){co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;}
            auto [h1,unused]=editor.configuration();auto h1Options=storage_map(h1,L"options");
            if(h1Options.at(L"http2_enabled")!=L"false"||h1Options.at(L"http3_enabled")!=L"false"||!unused.empty())
                throw std::runtime_error("independent HTTP/2 selection did not serialize");
            toggle(h2.check);for(int i=0;i<30&&h2.value()!=L"true";++i){co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;}
            editor.select_category(2);strict.check.StartBringIntoView();for(int i=0;i<30&&strict.check.ActualWidth()<30;++i){co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;}
            toggle(strict.check);for(int i=0;i<30&&strict.value()!=L"true";++i){co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;}
            auto [advanced,unusedAdvanced]=editor.configuration();
            if(storage_map(advanced,L"options").at(L"http_strict")!=L"true"||!unusedAdvanced.empty())throw std::runtime_error("strict protocol option not serialized");
            toggle(strict.check);for(int i=0;i<30&&strict.value()!=L"false";++i){co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;}
            auto [selected,unusedSelected]=editor.configuration();options=selected.GetNamedObject(L"options");
            auto chosen=storage_map(selected,L"options");
            if(chosen.at(L"http2_enabled")!=L"true"||chosen.at(L"http3_enabled")!=L"false"||chosen.at(L"http_strict")!=L"false"||!unusedSelected.empty())
                throw std::runtime_error("default HTTP negotiation choices not serialized");
            editor.dialog.Hide();co_await modal;
            object=selected; // only synthetic loopback fixture, not persisted real credentials
            options.Insert(L"username",StorageValue::CreateStringValue(L"cloudsync"));
            options.Insert(L"password",StorageValue::CreateStringValue(L"cloudsync-ui-fixture-token"));
            object.Insert(L"options",options);
        }else if(sftpTest){
            if(!profileId.starts_with(L"dot-first-use-test-sftp-")||expectFailure||pauseTest||webdavTest||ftpsTest)throw std::runtime_error("SFTP UI fixture requires fresh isolated profile");
            wchar_t address[256]{},known[32768]{};
            auto n=GetEnvironmentVariableW(L"CLOUDSYNC_SFTP_UI_ENDPOINT",address,256),m=GetEnvironmentVariableW(L"CLOUDSYNC_SFTP_UI_KNOWN",known,32768);
            std::wstring endpoint(address,n<256?n:0),hostFile(known,m<32768?m:0);std::wstring prefix=L"sftp://127.0.0.1:";
            if(!endpoint.starts_with(prefix)||endpoint.size()<=prefix.size()||!setup_ui::path_within(hostFile,fs::temp_directory_path().wstring())||!fs::is_regular_file(hostFile))
                throw std::runtime_error("SFTP UI fixture requires loopback and isolated host key file");
            auto port=endpoint.substr(prefix.size());if(port.size()>5||port.find_first_not_of(L"0123456789")!=std::wstring::npos||std::stoul(port)==0||std::stoul(port)>65535)throw std::runtime_error("invalid SFTP fixture port");
            object.Insert(L"backend",StorageValue::CreateStringValue(L"sftp"));object.Insert(L"processor_family",StorageValue::CreateStringValue(L"cloudsync"));
            options.Insert(L"endpoint",StorageValue::CreateStringValue(hstring(endpoint)));options.Insert(L"root",StorageValue::CreateStringValue(L"/direct"));
            options.Insert(L"known_hosts",StorageValue::CreateStringValue(hstring(hostFile)));
            options.Insert(L"user",StorageValue::CreateStringValue(L"cloudsync-ui-sftp-fixture"));options.Insert(L"password",StorageValue::CreateStringValue(L"cloudsync-ui-sftp-loopback-only"));
            object.Insert(L"options",options);
        }else if(ftpsTest){
            if(!profileId.starts_with(L"dot-first-use-test-ftps-")||pauseTest||webdavTest)throw std::runtime_error("FTPS CA fixture requires a dedicated blank profile");
            wchar_t endpoint[256]{},caPath[32768]{};
            auto n=GetEnvironmentVariableW(L"CLOUDSYNC_FTPS_UI_ENDPOINT",endpoint,256),m=GetEnvironmentVariableW(L"CLOUDSYNC_FTPS_UI_CA",caPath,32768);
            std::wstring address(endpoint,n<256?n:0),ca(caPath,m<32768?m:0);auto prefix=std::wstring(L"ftps://127.0.0.1:");
            if(!address.starts_with(prefix)||address.size()<=prefix.size()||!setup_ui::path_within(ca,fs::temp_directory_path().wstring()))
                throw std::runtime_error("FTPS fixture must use isolated loopback and synthetic temporary CA file");
            auto port=address.substr(prefix.size());if(port.find_first_not_of(L"0123456789")!=std::wstring::npos||port.size()>5||std::stoul(port)==0||std::stoul(port)>65535)
                throw std::runtime_error("invalid loopback FTPS fixture port");
            validate_ftps_ca_file(ca);
            StorageEditor editor(settings,L"");editor.backend.SelectedIndex(5);editor.select_category(0);auto modal=editor.dialog.ShowAsync();
            auto& pane=editor.panes[5];
            auto f=[&](wchar_t const* key)->StorageField&{for(auto& item:pane.fields)if(item.key==key)return item;throw std::runtime_error("FTPS CA field unavailable");};
            for(int i=0;i<80&&f(L"tls_ca_file").input.ActualWidth()<30;++i){co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;}
            if(f(L"tls_ca_file").input.ActualWidth()<30||!f(L"tls_ca_file").value().empty())throw std::runtime_error("FTPS optional CA picker not rendered or default not empty");
            f(L"endpoint").set(address);f(L"root").set(expectFailure?L"/negative":L"/positive");f(L"user").set(L"cloudsync");
            f(L"tls_ca_file").set(ca);
            for(auto& credential:pane.credentials)if(credential.key==L"password")credential.secret.Password(L"cloudsync-ui-ftps-token");
            auto [selected,secrets]=editor.configuration();auto chosen=storage_map(selected,L"options");
            if(chosen.at(L"tls_ca_file")!=ca||chosen.at(L"endpoint")!=address||secrets.size()!=1)
                throw std::runtime_error("native FTPS CA configuration did not serialize the chosen file");
            for(auto& [key,value]:secrets){if(value!=L"cloudsync-ui-ftps-token")throw std::runtime_error("unexpected test-only secret");SecureZeroMemory(value.data(),value.size()*sizeof(wchar_t));}
            editor.dialog.Hide();co_await modal;object=selected;options=selected.GetNamedObject(L"options");
            options.Insert(L"password",StorageValue::CreateStringValue(L"cloudsync-ui-ftps-token"));
            object.Insert(L"options",options);object.Insert(L"credentials",StorageJson{}); // explicit synthetic file only, no user secret storage
        }else{
            object.Insert(L"backend",StorageValue::CreateStringValue(L"local"));object.Insert(L"processor_family",StorageValue::CreateStringValue(L"cloudsync"));
            options.Insert(L"root",StorageValue::CreateStringValue(hstring(remote.wstring())));object.Insert(L"options",options);
        }
        {std::ofstream out(configuration,std::ios::binary);auto data=to_string(object.Stringify());out.write(data.data(),static_cast<std::streamsize>(data.size()));if(!out)throw std::runtime_error("cannot write synthetic local config");}
        if(ftpsTest){
            auto read_env=[](std::vector<wchar_t> const& env,wchar_t const* prefix)->std::optional<std::wstring>{
                for(auto p=env.data();*p;p+=wcslen(p)+1)if(_wcsnicmp(p,prefix,wcslen(prefix))==0)return std::wstring(p+wcslen(prefix));
                return {};
            };
            auto before=child_environment(L"");auto dedicated=child_environment(L"",L"",configuration.wstring());auto after=child_environment(L"");
            auto expected=storage_map(object,L"options").at(L"tls_ca_file");
            bool scope=read_env(dedicated,L"SSL_CERT_FILE=")==std::optional<std::wstring>(expected)&&read_env(dedicated,L"SSL_CERT_DIR=")==std::optional<std::wstring>(L"")&&
                read_env(before,L"SSL_CERT_FILE=")==read_env(after,L"SSL_CERT_FILE=")&&read_env(before,L"SSL_CERT_DIR=")==read_env(after,L"SSL_CERT_DIR=");
            for(auto block:{&before,&dedicated,&after})SecureZeroMemory(block->data(),block->size()*sizeof(wchar_t));
            if(!scope)throw std::runtime_error("FTPS certificate trust was not scoped to the dedicated child");
        }
        auto card0=setupWizard->mode_card(0),card2=setupWizard->mode_card(1);
        auto upper=card0.TransformToVisual(setupWizard->root()).TransformPoint({0,0}),lower=card2.TransformToVisual(setupWizard->root()).TransformPoint({0,0});
        if(lower.Y<upper.Y+card0.ActualHeight())throw std::runtime_error("Welcome mode cards overlap");
        setupWizard->mode_button(1).IsChecked(true);
        if(!setupWizard->mode_chosen()||setupWizard->mode()!=setup_ui::Mode::Direct)throw std::runtime_error("direct choice not applied");
        setupWizard->next();
        if(setupWizard->step()!=setup_ui::Step::Family||setupWizard->family()!=processor_family_ui::Family::CloudSync)throw std::runtime_error("first-use default family step not reached");
        setupWizard->next();
        if(setupWizard->step()!=setup_ui::Step::Configure)throw std::runtime_error("configuration step not reached");
        // Use the same post-picker callback as the real normal file chooser,
        // with our one known synthetic file (no shell dialog automation).
        setupWizard->on_external_storage_config(configuration.wstring());setupWizard->next();
        if(setupWizard->step()!=setup_ui::Step::Encryption)throw std::runtime_error("first-use encryption step not reached");
        setupWizard->next();
        if(setupWizard->step()!=setup_ui::Step::Folder)throw std::runtime_error("folder step not reached");
        setupWizard->root_box().Text(hstring(local.wstring()));
        if(std::wstring(setupWizard->state_box().Text())!=setup_ui::default_index_directory(local.wstring()))
            throw std::runtime_error("new wizard did not automatically recommend the internal index");
        auto alternate=fixture/L"alternate";
        fs::create_directories(alternate);
        setupWizard->root_box().Text(hstring(alternate.wstring()));
        if(std::wstring(setupWizard->state_box().Text())!=setup_ui::default_index_directory(alternate.wstring()))
            throw std::runtime_error("recommended internal index did not follow changed workspace");
        auto custom=fixture/L"custom";
        setupWizard->state_box().Text(hstring(custom.wstring()));
        setupWizard->root_box().Text(hstring(local.wstring()));
        if(std::wstring(setupWizard->state_box().Text())!=custom.wstring())
            throw std::runtime_error("explicit external index was changed by workspace edit");
        setupWizard->state_box().Text(L"");
        setupWizard->root_box().Text(hstring(alternate.wstring()));
        setupWizard->root_box().Text(hstring(local.wstring()));
        if(std::wstring(setupWizard->state_box().Text())!=setup_ui::default_index_directory(local.wstring()))
            throw std::runtime_error("clearing custom index did not return to recommended mode");
        if(expectFailure)setupWizard->state_box().Text(hstring(index.wstring())); // advanced external compatibility
        else if(fs::exists(index))throw std::runtime_error("GUI created reserved index before agent");
        setupWizard->next();
        if(setupWizard->step()!=setup_ui::Step::Safety||setupWizard->delete_toggle().IsOn())throw std::runtime_error("safety defaults incorrect");
        if(!setupWizard->conflict_keep_button()||setupWizard->conflict_keep_button().IsEnabled()||setupWizard->conflict_keep_button().Visibility()!=Visibility::Collapsed||
            !setupWizard->conflict_latest_button()||setupWizard->conflict_latest_button().IsEnabled()||setupWizard->conflict_latest_button().Visibility()!=Visibility::Collapsed||
            setup_ui::conflict_effect(setup_ui::Mode::Direct,true).find(L"One-way mirror")==std::wstring::npos||
            setup_ui::deletion_effect(setup_ui::Mode::Direct,true)!=direct_deletion_ui::requested||
            setup_ui::deletion_effect(setup_ui::Mode::Direct,false)!=direct_deletion_ui::retained||
            ui::tr(direct_deletion_ui::settings)!=(ui::chinese()?direct_deletion_ui::settings_zh:direct_deletion_ui::settings))
            throw std::runtime_error("one-way Direct exposed unavailable bidirectional safeguards");
        if(retainedTest){
            if(!webdavTest||!profileId.starts_with(L"dot-first-use-test-webdav-retained-"))throw std::runtime_error("retained folder test requires a dedicated synthesized WebDAV profile");
            setupWizard->delete_toggle().IsOn(true);
            if(!setupWizard->delete_propagation())throw std::runtime_error("normal deletion opt-in did not apply to the isolated fixture");
        }
        setupWizard->next();
        if(setupWizard->step()!=setup_ui::Step::Safety||setupWizard->direct_start_choice()!=setup_ui::DirectStartChoice::Unchosen)throw std::runtime_error("Direct wizard must not assume initialization");
        auto choice=ftpsTest||!expectFailure?setup_ui::DirectStartChoice::InitializeEmpty:setup_ui::DirectStartChoice::Existing;
        auto radio=choice==setup_ui::DirectStartChoice::InitializeEmpty?setupWizard->direct_initialize_button():setupWizard->direct_existing_button();
        if(!radio||!radio.IsEnabled())throw std::runtime_error("Direct explicit destination choice unavailable");
        radio.IsChecked(true);if(setupWizard->direct_start_choice()!=choice)throw std::runtime_error("Direct destination choice not captured");
        setupWizard->next();
        if(setupWizard->step()!=setup_ui::Step::Review)throw std::runtime_error("review step not reached");
        if(pauseTest||retainedTest||directSelectionTest)interval.Text(L"1"); // isolated real agent polls at one second
        std::string const contents="cloudsync-first-use-real-file\n";
        {std::ofstream out(local/L"first.txt",std::ios::binary);out<<contents;}
        if(directSelectionTest){if(!profileId.starts_with(L"dot-first-use-test-direct-selection-")||expectFailure)throw std::runtime_error("Dedicated Direct selector test profile required");deleteRemote.IsOn(true);fs::create_directory(local/L"folder-000");fs::create_directory(local/L"folder-519");{std::ofstream out(local/L"folder-000/original.txt");out<<"original protected";}{std::ofstream out(local/L"folder-519/selected.txt");out<<"original selected";}}
        if(retainedTest){
            fs::create_directory(local/L"retained-empty");
            std::ofstream note(local/L"retained-empty"/L"payload.txt",std::ios::binary);note<<"actual temporary remote child";
        }
        setupWizard->next();
        if(setupWizard->connected()||!load_setting(L"SetupWizardCompleted").empty())
            throw std::runtime_error("wizard was completed before first SYNC OK");
        for(int i=0;i<300&&setupWizard->connecting()&&!setupWizard->connected();++i){
            if(expectFailure&&!setupWizard->error().empty())break;
            co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;
        }
        if(expectFailure){
            if(setupWizard->connected()||!load_setting(L"SetupWizardCompleted").empty()||setupWizard->error().empty())
                throw std::runtime_error("uninitialized destination did not retain honest failure");
            if(setupWizard->connecting())setupWizard->cancel();
            else if(child)stop_agent(false);
            for(int i=0;i<150&&child;++i){co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;}
            if(child||!load_setting(L"SetupWizardCompleted").empty())throw std::runtime_error("failed setup did not stop or marked completion");
            if(ftpsTest){
                wchar_t expectation[64]{};auto n=GetEnvironmentVariableW(L"CLOUDSYNC_FTPS_UI_EXPECT_CERT_ERROR",expectation,64);
                std::wstring expected(expectation,n<64?n:0);auto error=tlsStartupFailure;
                auto expectedCode=expected==L"untrusted-root"?L"-2146762487":expected==L"host-mismatch"?L"-2146762481":L"";
                if(!*expectedCode||(expected==L"untrusted-root"&&error!=TlsStartupFailure::UntrustedRoot)||(expected==L"host-mismatch"&&error!=TlsStartupFailure::HostMismatch)||
                   log.find(expectedCode)==std::wstring::npos||setupWizard->error().find(expectedCode)==std::wstring::npos)
                    throw std::runtime_error("FTPS negative setup lacked the exact actual Schannel certificate diagnostic in activity and wizard");
                report("PASS: real FTPS TLS trust/hostname failure retained honest first-use failure; dedicated child CA only; no completion or reconnect");
            }else report("PASS: real agent refused uninitialized empty destination; no completion; agent stopped");
        }else{
            if(!setupWizard->connected()||load_setting(L"SetupWizardCompleted")!=L"1"||!child)
                throw std::runtime_error("first real sync did not complete without reconnect");
            if(webdavTest){
                if(webdavActual!=L"http/1.1"||!webdavFallback||!settingsWebdavProtocol||!panelWebdavProtocol||
                    settingsWebdavProtocol.Visibility()!=Visibility::Visible||panelWebdavProtocol.Visibility()!=Visibility::Visible||
                    std::wstring(settingsWebdavProtocol.Text())!=webdav_protocol_text()||std::wstring(panelWebdavProtocol.Text())!=webdav_protocol_text())
                    throw std::runtime_error("actual WebDAV HTTP/1.1 compatibility response did not reach both UI status controls");
                // An unknown/malformed event must not replace the actual response.
                handle_line(R"(WEBDAV HTTP {"http2_enabled":true,"http3_enabled":false,"actual":"invalid","fallback":false})");
                if(webdavActual!=L"http/1.1"||!webdavFallback)throw std::runtime_error("malformed WebDAV event overwrote actual protocol");
                if(!fs::is_regular_file(index/L".cloudsync-index-v1")||!isHiddenDirectory(index)||current_transfer_progress().active)
                    throw std::runtime_error("normal WebDAV setup did not leave a hidden index and clear transfer status");
                if(retainedTest){
                    if(retainedDirectoryNotice||!retainedRemoteDirectories||*retainedRemoteDirectories!=0)
                        throw std::runtime_error("initial complete WebDAV scan did not confirm zero retained folders");
                    // Explicitly remove the two known synthetic objects; no recursive deletion.
                    if(!fs::remove(local/L"retained-empty"/L"payload.txt")||!fs::remove(local/L"retained-empty"))
                        throw std::runtime_error("could not remove owned local fixture directory");
                    for(int i=0;i<200&&(!retainedDirectoryNotice||!retainedRemoteDirectories||*retainedRemoteDirectories!=1||panelStatusTitle!=L"Synchronization complete with retained folders");++i){
                        co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;
                    }
                    if(!retainedDirectoryNotice||!retainedRemoteDirectories||*retainedRemoteDirectories!=1||panelStatusTitle!=L"Synchronization complete with retained folders"||panelStatusState!=state_conflict)
                        throw std::runtime_error("actual remote folder safety retention did not surface with exact count");
                    auto observed=testRetainedSummaryUpdates;
                    for(int i=0;i<150&&(testRetainedSummaryUpdates<observed+2||panelStatusTitle!=L"Synchronization complete with retained folders");++i){
                        co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;
                    }
                    if(testRetainedSummaryUpdates<observed+2||!retainedRemoteDirectories||*retainedRemoteDirectories!=1||!retainedDirectoryNotice)
                        throw std::runtime_error("actual authoritative retained count did not persist across additional sync rounds");
                    read_retained_remote_summary(Windows::Data::Json::JsonObject::Parse(LR"({"retained_remote_directories":-1})"));
                    read_retained_remote_summary(Windows::Data::Json::JsonObject::Parse(LR"({"files":1})"));
                    read_retained_remote_event(R"(SYNC RETAINED {"reason":"unknown-private-field"})");
                    if(!retainedRemoteDirectories||*retainedRemoteDirectories!=1||!retainedDirectoryNotice)
                        throw std::runtime_error("malformed or missing retention metadata falsely cleared actual warning");
                }
                stop_agent(false);
                for(int i=0;i<150&&child;++i){co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;}
                if(child||!webdavActual.empty()||settingsWebdavProtocol.Visibility()!=Visibility::Collapsed||retainedDirectoryNotice||retainedRemoteDirectories)
                    throw std::runtime_error("actual protocol state was not reset at disconnect");
                if(retainedTest)report("PASS: real non-atomic WebDAV remote folder retention; authoritative count 1 across repeated scans, malformed ignored, cleared at normal disconnect; verify folder and removed child separately");
                else if(capabilityTest)report(std::string("PASS: actual companion capabilities, independent HTTP/3 ")+(verifiedH3?"available":"unavailable")+", native option preservation, real H1 response, normal disconnect");
                else report("PASS: native independent HTTP checkboxes, strict option, real loopback H1 compatibility protocol in both UI controls, malformed ignored, cleared on normal disconnect; verify exact remote file separately");
                quit();co_return;
            }
            if(sftpTest){
                // A synthetic inherited managed-mode master must not pass into
                // any ordinary agent or storage child environment. Never read
                // a real profile master or log an environment value.
                wchar_t synthetic[64]{};auto syntheticLength=GetEnvironmentVariableW(L"CLOUDSYNC_MANAGED_MASTER",synthetic,64);
                bool validFixture=syntheticLength&&syntheticLength<64&&std::wstring_view(synthetic,syntheticLength)==L"synthetic-fixture-only";
                SecureZeroMemory(synthetic,sizeof(synthetic));if(!validFixture)throw std::runtime_error("requires synthetic managed-master isolation fixture");
                auto ordinaryEnvironment=child_environment(L"");bool isolated=true;
                for(auto entry=ordinaryEnvironment.data();*entry;entry+=wcslen(entry)+1)
                    if(_wcsnicmp(entry,L"CLOUDSYNC_MANAGED_MASTER=",wcslen(L"CLOUDSYNC_MANAGED_MASTER="))==0)isolated=false;
                SecureZeroMemory(ordinaryEnvironment.data(),ordinaryEnvironment.size()*sizeof(wchar_t));
                if(!isolated)throw std::runtime_error("ordinary agent inherited managed-only master");
                if(storage_env_name(L"CLOUDSYNC_MANAGED_MASTER")||storage_env_name(L"cloudsync_managed_master")||!storage_env_name(L"allowed_fixture_env"))throw std::runtime_error("ordinary storage editor accepted reserved managed-only environment name");
                wchar_t expectation[8]{};auto expectedLength=GetEnvironmentVariableW(L"CLOUDSYNC_SFTP_UI_EXPECT_FALLBACK",expectation,8);
                bool expectFallback=expectedLength==1&&expectation[0]==L'1';
                if(!sftpActual||sftpActual->nativeSession!=!expectFallback||sftpActual->copyData==expectFallback||sftpActual->fsync==expectFallback||
                   sftpActual->posixRename==expectFallback||sftpActual->statvfs||panelSftpCapabilities.Visibility()!=Visibility::Visible||
                   settingsSftpCapabilities.Visibility()!=Visibility::Visible||panelSftpCapabilities.Text()!=settingsSftpCapabilities.Text()||
                   (expectFallback?(std::wstring(panelSftpCapabilities.Text()).find(ui::chinese()?L"未确认":L"not confirmed")==std::wstring::npos):
                   (std::wstring(panelSftpCapabilities.Text()).find(L"copy-data")==std::wstring::npos)))
                    throw std::runtime_error("normal authenticated SFTP capability event did not populate both native controls");
                auto confirmed=panelSftpCapabilities.Text();
                handle_line(R"(SYNC SFTP CAPABILITIES {"native_session":false,"copy_data":true,"fsync":false,"statvfs":false,"posix_rename":false})");
                if(panelSftpCapabilities.Text()!=confirmed||sftpActual->nativeSession!=!expectFallback)throw std::runtime_error("contradictory SFTP fallback overrode actual capability state");
                stop_agent(false);for(int i=0;i<150&&child;++i){co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;}
                if(child||sftpActual||panelSftpCapabilities.Visibility()!=Visibility::Collapsed||settingsSftpCapabilities.Visibility()!=Visibility::Collapsed)
                    throw std::runtime_error("SFTP capability state leaked after normal disconnect");
                report(expectFallback?"PASS: real SFTP standard fallback first sync; extensions not confirmed in both native status controls; contradictory event ignored; disconnect clears": "PASS: real authenticated loopback SFTP first sync; negotiated capabilities in both native status controls; malformed/contradictory ignored; normal disconnect clears; verify physical remote bytes separately");quit();co_return;
            }
            if(ftpsTest){
                // The actual newly bound synthetic workspace retains its old
                // configuration and index; an explicit different CA path is
                // rejected by the ordinary editor guard before any save.
                auto saved=load_setting(L"StorageConfig");
                auto beforeCa=read_storage_json(fs::path(saved));auto changedCa=StorageJson::Parse(beforeCa.Stringify());
                auto changedOpts=changedCa.GetNamedObject(L"options");changedOpts.Insert(L"tls_ca_file",StorageValue::CreateStringValue(hstring((fixture/L"different-synthetic-ca.pem").wstring())));
                changedCa.Insert(L"options",changedOpts);
                if(storage_ca_change_requires_reverification(saved,beforeCa)||!storage_ca_change_requires_reverification(saved,changedCa)||
                    read_storage_json(fs::path(saved)).Stringify()!=beforeCa.Stringify())
                    throw std::runtime_error("bound synthetic workspace CA change guard did not retain existing configuration");
                if(!fs::is_regular_file(index/L".cloudsync-index-v1")||!isHiddenDirectory(index)||current_transfer_progress().active)
                    throw std::runtime_error("real FTPS setup did not leave hidden index and clear transfer");
                stop_agent(false);for(int i=0;i<150&&child;++i){co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;}
                if(child)throw std::runtime_error("FTPS setup agent did not normally stop");
                report("PASS: native optional FTPS CA picker, exact profile-only child trust, real verified FTPS first-use success without reconnect; verify remote byte file separately");
                quit();co_return;
            }
            std::ifstream uploaded(remote/L"files"/L"first.txt",std::ios::binary);
            auto bytes=std::string(std::istreambuf_iterator<char>(uploaded),{});
            if(bytes!=contents)throw std::runtime_error("first actual local file did not reach destination");
            if(!fs::is_regular_file(index/L".cloudsync-index-v1")||!isHiddenDirectory(index)||!isHiddenDirectory(index.parent_path())||fs::exists(remote/L"files"/L".cloudsync-work"))
                throw std::runtime_error("default internal index was not hidden or escaped into remote files");
            auto summary=current_transfer_progress();
            if(summary.active)throw std::runtime_error("taskbar transfer did not clear after real SYNC OK");
            if(directSelectionTest){
                using namespace Automation;auto done=setupWizard->done_button();if(!done||!done.IsEnabled())throw std::runtime_error("normal wizard Done unavailable");auto peer=Peers::FrameworkElementAutomationPeer::CreatePeerForElement(done);auto invoke=peer.GetPattern(Peers::PatternInterface::Invoke).try_as<Provider::IInvokeProvider>();if(!invoke)throw std::runtime_error("normal wizard Done has no accessible Invoke");invoke.Invoke();
                for(int i=0;i<75&&wizardActive;++i){co_await winrt::resume_after(std::chrono::milliseconds(75));co_await ui;}
                if(wizardActive||setupWizard->active())throw std::runtime_error("normal wizard Done did not close");
            }
            if(pauseTest){
                if(!profileId.starts_with(L"dot-first-use-test-pause-")||expectFailure)throw std::runtime_error("pause test must use a fresh isolated profile");
                if(scan_interval()!=1||load_setting(L"Interval")!=L"1")throw std::runtime_error("real pause fixture did not persist one-second interval");
                auto click=[](Button const& b){
                    if(!b||!b.IsEnabled())throw std::runtime_error("normal pause button unavailable");
                    using namespace Automation;
                    auto peer=Peers::FrameworkElementAutomationPeer::CreatePeerForElement(b);
                    auto invoke=peer.GetPattern(Peers::PatternInterface::Invoke).try_as<Provider::IInvokeProvider>();
                    if(!invoke)throw std::runtime_error("normal pause button has no Invoke provider");
                    invoke.Invoke();
                };
                click(setupWizard->done_button());show_settings(0);
                for(int i=0;i<50&&(setupWizard->active()||!settingsPauseButton.IsEnabled());++i){co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;}
                if(setupWizard->active()||!settingsPauseButton.IsEnabled()||std::wstring(pause_action_key())!=L"Pause syncing")
                    throw std::runtime_error("connected settings pause action unavailable");
                click(settingsPauseButton);
                for(int i=0;i<100&&(!paused||pauseTransition!=PauseTransition::Idle);++i){co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;}
                if(!paused||pauseTransition!=PauseTransition::Idle||!fs::is_regular_file(index/L"pause.request")||
                    std::wstring(pause_action_key())!=L"Resume syncing"||!settingsPauseButton.IsEnabled()||!panelPauseButton.IsEnabled()||
                    std::wstring(panelPauseLabel.Text())!=ui::tr(L"Resume syncing")||std::wstring(unbox_value<hstring>(settingsPauseButton.Content()))!=ui::tr(L"Resume syncing")||
                    panelSyncButton.IsEnabled()||!resumeItem.IsEnabled()||pauseCommand.IsEnabled())
                    throw std::runtime_error("actual paused acknowledgement not reflected consistently");
                std::string value;{std::ifstream marker(index/L"pause.request");std::getline(marker,value);}
                if(value!="0")throw std::runtime_error("primary pause is not persisted until resumed");
                {std::ofstream out(local/L"paused-file.txt",std::ios::binary);out<<"real paused file";}
                for(int i=0;i<30;++i){co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;}
                if(fs::exists(remote/L"files"/L"paused-file.txt"))throw std::runtime_error("agent transferred while acknowledged paused");
                show_panel();
                // The tray panel normally hides on deactivation. A test
                // invocation must target a visible, active control, not its
                // retained off-screen accessibility peer.
                for(int i=0;i<50&&(!panelVisible||!panel.AppWindow().IsVisible()||panelPauseButton.ActualWidth()<40);++i){
                    co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;
                    if(!panelVisible)show_panel();
                }
                if(!panelVisible||!panel.AppWindow().IsVisible()||panelPauseButton.ActualWidth()<40)throw std::runtime_error("panel pause button is not visibly rendered");
                if(!panelPauseButton.Focus(FocusState::Programmatic))throw std::runtime_error("visible panel pause button could not focus");
                click(panelPauseButton);
                for(int i=0;i<30&&fs::exists(index/L"pause.request");++i){co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;}
                if(fs::exists(index/L"pause.request"))throw std::runtime_error("visible panel Resume invocation did not remove actual pause request");
                for(int i=0;i<150&&(paused||pauseTransition!=PauseTransition::Idle||!fs::is_regular_file(remote/L"files"/L"paused-file.txt"));++i){
                    co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;
                }
                std::ifstream received(remote/L"files"/L"paused-file.txt",std::ios::binary);
                auto actual=std::string(std::istreambuf_iterator<char>(received),{});
                if(paused||pauseTransition!=PauseTransition::Idle||fs::exists(index/L"pause.request")||actual!="real paused file"||
                    std::wstring(pause_action_key())!=L"Pause syncing"||!panelSyncButton.IsEnabled())
                    throw std::runtime_error("normal panel resume did not transfer the real file");
                click(panelPauseButton);
                for(int i=0;i<100&&(!paused||pauseTransition!=PauseTransition::Idle);++i){co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;}
                if(!paused||!fs::is_regular_file(index/L"pause.request"))throw std::runtime_error("second pause was not acknowledged");
                {std::ofstream out(local/L"after-restart.txt",std::ios::binary);out<<"real restart file";}
                for(int i=0;i<20;++i){co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;}
                if(fs::exists(remote/L"files"/L"after-restart.txt"))throw std::runtime_error("paused agent transferred restart fixture");
                report("PASS: actual settings pause, panel resume and second pause; files prevented/resumed; saved request persists for fresh process");
                quit();co_return;
            }
            stop_agent(false);
            for(int i=0;i<150&&child;++i){co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;}
            if(child)throw std::runtime_error("local test agent did not stop");
            if(directSelectionTest){co_await direct_selection_product_acceptance(local,index,remote);report("PASS: real ordinary Direct first-use then settings folder picker; 520 physical rows, Cancel zero writes, review/commit/reopen actual policy, next normal sync preserved excluded bytes and transferred selected file");}else
            report("PASS: real first sync copied exact file, created hidden default owned index without uploading it, no reconnect; taskbar clear and process stopped");
        }
    }catch(hresult_error const& e){report(std::string("FAIL: ")+to_string(e.message()));}
    catch(std::exception const& e){report(std::string("FAIL: ")+e.what());}
    quit();
}


bool pause_restart_fixture(fs::path& local,fs::path& index,fs::path& remote){
    try{
        if(!profileId.starts_with(L"dot-first-use-test-pause-")||mode()!=1||
            load_setting(L"SetupWizardCompleted")!=L"1"||profile_autostart(profileId))return false;
        local=fs::path(std::wstring(root.Text()));index=fs::path(std::wstring(state.Text()));
        auto config=fs::path(std::wstring(storageConfig.Text()));
        auto fixture=local.parent_path();auto expectedPrefix=L"cloudsync-first-use-local-"+profileId+L"-";
        if(!fixture.filename().wstring().starts_with(expectedPrefix)||local.filename()!=L"local"||
            !setup_ui::path_within(fixture.wstring(),fs::temp_directory_path().wstring())||
            !setup_ui::exact_internal_index_path(local.wstring(),index.wstring())||
            config!=fixture/L"storage.json"||!fs::is_regular_file(config)||!fs::is_regular_file(local/L"after-restart.txt"))return false;
        auto json=read_storage_json(config);if(std::wstring(json.GetNamedString(L"backend"))!=L"local")return false;
        auto options=storage_map(json,L"options");remote=fixture/L"remote";
        if(!options.contains(L"root")||fs::path(options.at(L"root"))!=remote||!fs::is_directory(remote)||!storage_map(json,L"credentials").empty())return false;
        return true;
    }catch(...){return false;}
}
winrt::fire_and_forget first_use_pause_restart_test(){
    auto lifetime=get_strong();winrt::apartment_context ui;
    auto report=[](std::string const& value){
        wchar_t file[32768]{};auto n=GetEnvironmentVariableW(L"CLOUDSYNC_UI_TEST_RESULT",file,32768);
        if(n&&n<32768){std::ofstream out(fs::path(file),std::ios::trunc);out<<value<<"\n";}
    };
    try{
        fs::path local,index,remote;
        if(!pause_restart_fixture(local,index,remote)||!child)throw std::runtime_error("normal startup did not launch the isolated configured profile");
        std::string value;{std::ifstream marker(index/L"pause.request");std::getline(marker,value);}
        if(value!="0")throw std::runtime_error("saved indefinite pause did not survive process exit");
        for(int i=0;i<150&&(!paused||pauseTransition!=PauseTransition::Idle);++i){co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;}
        if(!paused||pauseTransition!=PauseTransition::Idle||std::wstring(pause_action_key())!=L"Resume syncing")
            throw std::runtime_error("new process did not receive real paused acknowledgement");
        for(int i=0;i<30;++i){co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;}
        if(fs::exists(remote/L"files"/L"after-restart.txt"))throw std::runtime_error("saved pause did not prevent actual transfer on restart");
        show_settings(0);
        if(!settingsPauseButton.IsEnabled()||std::wstring(unbox_value<hstring>(settingsPauseButton.Content()))!=ui::tr(L"Resume syncing"))
            throw std::runtime_error("settings did not expose actual persisted pause");
        using namespace Automation;
        auto peer=Peers::FrameworkElementAutomationPeer::CreatePeerForElement(settingsPauseButton);
        auto invoke=peer.GetPattern(Peers::PatternInterface::Invoke).try_as<Provider::IInvokeProvider>();
        if(!invoke)throw std::runtime_error("restart resume button no native invoke");
        invoke.Invoke();
        for(int i=0;i<150&&(paused||pauseTransition!=PauseTransition::Idle||!fs::is_regular_file(remote/L"files"/L"after-restart.txt"));++i){
            co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;
        }
        std::ifstream received(remote/L"files"/L"after-restart.txt",std::ios::binary);
        auto bytes=std::string(std::istreambuf_iterator<char>(received),{});
        if(paused||pauseTransition!=PauseTransition::Idle||fs::exists(index/L"pause.request")||bytes!="real restart file"||
            std::wstring(pause_action_key())!=L"Pause syncing")throw std::runtime_error("fresh process normal resume did not transfer exact bytes");
        stop_agent(false);
        for(int i=0;i<150&&child;++i){co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;}
        if(child)throw std::runtime_error("restart fixture agent did not stop normally");
        report("PASS: fresh normal configured process acknowledged saved pause, actual upload stayed blocked; settings resume removed persisted pause and transferred exact file, agent stopped");
    }catch(hresult_error const& e){report("FAIL: "+to_string(e.message()));}
    catch(std::exception const& e){report(std::string("FAIL: ")+e.what());}
    quit();
}

// Host the same standalone proposal in the already initialized WinUI runtime
// for developer-only UI verification; no production entry point is compiled.
winrt::fire_and_forget first_use_ordinary_preview_test(){
    auto lifetime=get_strong();winrt::apartment_context ui;
    auto report=[](std::string const& value){
        wchar_t file[32768]{};auto n=GetEnvironmentVariableW(L"CLOUDSYNC_UI_TEST_RESULT",file,32768);
        if(n&&n<32768){std::ofstream out(fs::path(file),std::ios::trunc);out<<value<<"\n";}
    };
    auto check=[](bool value,char const* reason){if(!value)throw std::runtime_error(reason);};
    std::string step="isolated host";
    try{
        using namespace Automation;
        using namespace ordinary_setup_preview;
        if(!profileId.starts_with(L"dot-first-use-test-ordinary-")||workspace_configured()||child||!load_setting(L"SetupWizardCompleted").empty())
            throw std::runtime_error("ordinary preview requires an unused dedicated test profile");
        auto prior=settings.Content();Grid frame;settings.Content(frame);settings.Activate();
        auto select=[&](RadioButton const& c){
            auto provider=Peers::FrameworkElementAutomationPeer::CreatePeerForElement(c).GetPattern(Peers::PatternInterface::SelectionItem).try_as<Provider::ISelectionItemProvider>();
            check(bool(provider)&&c.IsEnabled(),"native radio selection unavailable");provider.Select();
        };
        auto toggle=[&](CheckBox const& c){
            auto provider=Peers::FrameworkElementAutomationPeer::CreatePeerForElement(c).GetPattern(Peers::PatternInterface::Toggle).try_as<Provider::IToggleProvider>();
            check(bool(provider)&&c.IsEnabled(),"native deletion toggle unavailable");provider.Toggle();
        };
        auto click=[&](Button const& c){
            auto provider=Peers::FrameworkElementAutomationPeer::CreatePeerForElement(c).GetPattern(Peers::PatternInterface::Invoke).try_as<Provider::IInvokeProvider>();
            check(bool(provider)&&c.IsEnabled(),"native review invoke unavailable");provider.Invoke();
        };
        for(bool zh:{true,false}){
            step="construct proposal";ordinary_setup_preview::Dialog form(zh);frame.Children().Append(form.view);
            co_await winrt::resume_after(std::chrono::milliseconds(600));co_await ui;
            check(form.legacy.ActualWidth()>50&&form.draft.direction==Direction::LegacyOneWay&&form.twoWayOptions.Visibility()==Visibility::Collapsed&&!form.connectDisabled.IsEnabled(),"legacy default or layout incorrect");
            step="ordinary mode";select(form.twoWay);co_await winrt::resume_after(std::chrono::milliseconds(150));co_await ui;
            check(form.draft.direction==Direction::TwoWayPreview&&form.twoWayOptions.Visibility()==Visibility::Visible&&!form.draft.localDeletesRemote&&!form.draft.remoteDeletesLocal,"ordinary two-way safe defaults incorrect");
            for(int backend=0;backend<6;++backend){
                step="ordinary backend "+std::to_string(backend);
                form.backend.SelectedIndex(backend);form.scope.SelectedIndex(1);
                toggle(form.localDeletion);co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;
                check(form.draft.localDeletesRemote&&!form.draft.remoteDeletesLocal,"local deletion not independent");
                toggle(form.localDeletion);toggle(form.remoteDeletion);co_await winrt::resume_after(std::chrono::milliseconds(80));co_await ui;
                check(!form.draft.localDeletesRemote&&form.draft.remoteDeletesLocal,"remote deletion not independent");
                click(form.reviewButton);co_await winrt::resume_after(std::chrono::milliseconds(80));co_await ui;
                auto text=std::wstring(form.review.Text());
                check(form.review.Visibility()==Visibility::Visible&&text==ordinary_setup_preview::summary(form.draft,zh)&&form.draft.backend==backend&&form.draft.scope==Scope::SelectedFolders&&!form.connectDisabled.IsEnabled(),"provider/scope proposed review incorrect");
                check(text.find(zh?L"双方现有版本原位保留":L"retain both existing versions in place")!=std::wstring::npos,"unsupported conflict overwrite claimed");
                toggle(form.remoteDeletion);co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;
                check(form.review.Visibility()==Visibility::Collapsed&&!form.draft.remoteDeletesLocal,"stale preview after change");
            }
            toggle(form.localDeletion);toggle(form.remoteDeletion);co_await winrt::resume_after(std::chrono::milliseconds(80));co_await ui;
            select(form.legacy);co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;
            check(!form.draft.localDeletesRemote&&!form.draft.remoteDeletesLocal&&form.twoWayOptions.Visibility()==Visibility::Collapsed,"legacy retained hidden delete choices");
            select(form.twoWay);co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;
            check(!form.draft.localDeletesRemote&&!form.draft.remoteDeletesLocal&&form.reviews==6&&!form.connectDisabled.IsEnabled(),"ordinary re-selection lost safe defaults");
            step="managed mode";select(form.managed);co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;
            click(form.reviewButton);co_await winrt::resume_after(std::chrono::milliseconds(80));co_await ui;
            auto managed=std::wstring(form.review.Text());
            check(form.draft.direction==Direction::ManagedPreview&&managed.find(zh?L"不可变对象和认证清单":L"immutable objects and an authenticated manifest")!=std::wstring::npos&&
                managed.find(zh?L"已有数据迁移须单独确认":L"migration of existing data requires separate confirmation")!=std::wstring::npos&&managed.find(zh?L"共享密钥":L"shared master key")!=std::wstring::npos&&!form.connectDisabled.IsEnabled(),"managed representation not distinguished from ordinary");
            step="cancel";click(form.cancelButton);co_await winrt::resume_after(std::chrono::milliseconds(80));co_await ui;
            check(form.cancelled&&form.draft.direction==Direction::LegacyOneWay&&!form.draft.localDeletesRemote&&!form.draft.remoteDeletesLocal&&form.review.Visibility()==Visibility::Collapsed&&!form.draft.can_connect(),"cancel failed to discard the draft");
            frame.Children().Clear();
        }
        settings.Content(prior);
        check(!child&&!workspace_configured()&&load_setting(L"SetupWizardCompleted").empty(),"proposal unexpectedly connected or persisted configuration");
        report("PASS: native bilingual independent preview, 6 ordinary visible-file backend choices, distinct managed immutable/manifest representation with explicit migration, scope review, independent protected deletions, legacy unchanged, cancel no configuration, connect unavailable");
    }catch(hresult_error const& e){report("FAIL at "+step+": "+to_string(e.message()));}
    catch(std::exception const& e){report("FAIL at "+step+": "+e.what());}
    quit();
}
// Developer-only normal storage editor + the same ordinary storage-test
// command as the product. The external mature HTTPS fixture is generated
// separately, loopback-only and synthetic; this does not claim Direct sync.
winrt::fire_and_forget first_use_webdav_ca_storage_test(){
    auto lifetime=get_strong();winrt::apartment_context ui;
    auto report=[](std::string const& value){wchar_t file[32768]{};auto n=GetEnvironmentVariableW(L"CLOUDSYNC_UI_TEST_RESULT",file,32768);
        if(n&&n<32768){std::ofstream out(fs::path(file),std::ios::trunc);out<<value<<"\n";}};
    std::string step="validate isolated fixture";
    try{
        if(!profileId.starts_with(L"dot-first-use-test-webdav-ca-")||workspace_configured()||child||!load_setting(L"SetupWizardCompleted").empty())
            throw std::runtime_error("CA storage test requires a dedicated blank profile");
        auto get=[](wchar_t const* name){wchar_t value[32768]{};auto n=GetEnvironmentVariableW(name,value,32768);return std::wstring(value,n<32768?n:0);};
        auto endpoint=get(L"CLOUDSYNC_WEBDAV_CA_ENDPOINT"),ca=get(L"CLOUDSYNC_WEBDAV_CA_FILE");
        auto expected=get(L"CLOUDSYNC_WEBDAV_CA_EXPECT_PROTOCOL"),negativeValue=get(L"CLOUDSYNC_WEBDAV_CA_NEGATIVE");
        bool negative=negativeValue==L"true";
        auto prefix=endpoint.starts_with(L"https://127.0.0.1:")?std::wstring(L"https://127.0.0.1:"):std::wstring(L"https://localhost:");
        if(!endpoint.starts_with(prefix)||!setup_ui::path_within(ca,fs::temp_directory_path().wstring())||
            (expected!=L"h3"&&expected!=L"h2"&&expected!=L"http/1.1")||(negativeValue!=L"true"&&negativeValue!=L"false"))
            throw std::runtime_error("CA test must use an isolated HTTPS loopback fixture and synthetic CA");
        auto slash=endpoint.find(L'/',prefix.size());auto port=endpoint.substr(prefix.size(),slash==std::wstring::npos?slash:slash-prefix.size());
        auto path=slash==std::wstring::npos?L"/":endpoint.substr(slash);
        if(port.empty()||port.size()>5||port.find_first_not_of(L"0123456789")!=std::wstring::npos||!std::stoul(port)||std::stoul(port)>65535||
            (path!=L"/"&&path!=L"/dav"&&path!=L"/dav/native-ui"))
            throw std::runtime_error("invalid local fixture address");
        validate_webdav_ca_file(ca);
        step="read real companion capabilities";co_await winrt::resume_background();auto probe=probe_transport_capabilities();co_await ui;
        auto caps=parse_transport_capabilities(probe);
        if(!caps.confirmed||!caps.webdavCa||(expected==L"h3"&&!caps.http3)||(expected==L"h2"&&!caps.http2))
            throw std::runtime_error("actual companion lacks requested CA/protocol capability");
        step="wait for actual native settings root";
        for(int i=0;i<100;++i){
            auto element=settings.Content().try_as<FrameworkElement>();
            if(element&&element.XamlRoot()&&element.ActualWidth()>50)break;
            co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;
        }
        auto settingsElement=settings.Content().try_as<FrameworkElement>();
        if(!settingsElement||!settingsElement.XamlRoot()||settingsElement.ActualWidth()<=50)
            throw std::runtime_error("normal settings window did not finish rendering");
        step="native WebDAV editor";
        StorageEditor editor(settings,L"",caps);editor.backend.SelectedIndex(2);editor.select_category(0);
        auto modal=editor.dialog.ShowAsync();auto& pane=editor.panes[2];
        auto field=[&](wchar_t const* key)->StorageField&{for(auto& item:pane.fields)if(item.key==key)return item;throw std::runtime_error("WebDAV CA field unavailable");};
        for(int i=0;i<100&&field(L"tls_ca_file").input.ActualWidth()<30;++i){co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;}
        if(!field(L"tls_ca_file").input.IsEnabled()||field(L"tls_ca_file").input.ActualWidth()<30||!field(L"tls_ca_file").value().empty())
            throw std::runtime_error("real supported optional WebDAV CA picker did not render/default empty");
        field(L"endpoint").set(endpoint);field(L"root").set(L"/dav/");field(L"tls_ca_file").set(ca);field(L"username").set(L"fixture");for(auto& credential:pane.credentials)if(credential.key==L"password")credential.secret.Password(L"fixture");
        auto toggle=[](CheckBox const& c){
            using namespace Automation;
            auto provider=Peers::FrameworkElementAutomationPeer::CreatePeerForElement(c).GetPattern(Peers::PatternInterface::Toggle).try_as<Provider::IToggleProvider>();
            if(!provider||!c.IsEnabled())throw std::runtime_error("native protocol choice unavailable");
            provider.Toggle();
        };
        editor.select_category(2);co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;
        if(expected!=L"h2")toggle(field(L"http2_enabled").check);
        if(expected==L"h3")toggle(field(L"http3_enabled").check);
        co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;
        editor.select_category(2);field(L"http_strict").check.StartBringIntoView();co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;
        toggle(field(L"http_strict").check);co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;
        auto [json,secrets]=editor.configuration();auto options=storage_map(json,L"options");
        if(options.at(L"tls_ca_file")!=ca||options.at(L"http_strict")!=L"true"||
            options.at(L"http2_enabled")!=(expected==L"h2"?L"true":L"false")||
            options.at(L"http3_enabled")!=(expected==L"h3"?L"true":L"false")||options.at(L"root")!=L"/dav/"||options.at(L"username")!=L"fixture"||secrets.size()!=1)
            throw std::runtime_error("native exact CA/protocol options were not serialized");
        for(auto& [key,value]:secrets){if(value!=L"fixture")throw std::runtime_error("unexpected synthetic CA fixture secret");SecureZeroMemory(value.data(),value.size()*sizeof(wchar_t));}
        editor.dialog.Hide();co_await modal;
        auto syntheticOptions=json.GetNamedObject(L"options");syntheticOptions.Insert(L"password",StorageValue::CreateStringValue(L"fixture"));
        json.Insert(L"options",syntheticOptions);json.Insert(L"credentials",StorageJson{});
        auto fixture=fs::temp_directory_path()/(L"cloudsync-webdav-ca-test-"+profileId+L"-"+std::to_wstring(GetCurrentProcessId()));
        if(fs::exists(fixture))throw std::runtime_error("isolated fixture already exists");fs::create_directory(fixture);
        auto config=fixture/L"storage.json";
        {std::ofstream out(config,std::ios::binary);auto raw=to_string(json.Stringify());out.write(raw.data(),static_cast<std::streamsize>(raw.size()));if(!out)throw std::runtime_error("cannot write synthetic config");}
        auto dedicated=storage_environment(config.wstring());
        if(std::any_of(dedicated.begin(),dedicated.end(),[](auto const& e){return e.first==L"SSL_CERT_FILE"||e.first==L"SSL_CERT_DIR";}))
            throw std::runtime_error("WebDAV profile incorrectly changed child-global TLS trust environment");
        step="ordinary native Test storage access button";
        auto oldMode=storageMode.SelectedIndex();auto oldConfig=storageConfig.Text();
        storageMode.SelectedIndex(1);storageConfig.Text(hstring(config.wstring()));show_settings(1);if(!workspaceDetailsExpander)throw std::runtime_error("workspace details entry unavailable");workspaceDetailsExpander.IsExpanded(true);
        for(int i=0;i<100&&(!testStorage||!testStorage.IsEnabled()||testStorage.ActualWidth()<20);++i){co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;}
        if(!testStorage||!testStorage.IsEnabled()||testStorage.ActualWidth()<20)throw std::runtime_error("normal Test storage access button did not render");
        testStorage.StartBringIntoView();co_await winrt::resume_after(std::chrono::milliseconds(150));co_await ui;
        if(!testStorage.Focus(FocusState::Programmatic))throw std::runtime_error("normal Test storage access button did not focus");
        {
            using namespace Automation;
            auto provider=Peers::FrameworkElementAutomationPeer::CreatePeerForElement(testStorage).GetPattern(Peers::PatternInterface::Invoke).try_as<Provider::IInvokeProvider>();
            if(!provider)throw std::runtime_error("normal Test storage access button has no native Invoke provider");
            settings_message(L"Testing storage access",0);provider.Invoke();
        }
        for(int i=0;i<600&&(storageTestBusy||(settingsStatusKind!=1&&settingsStatusKind!=2));++i){co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;}
        if(storageTestBusy||(settingsStatusKind!=1&&settingsStatusKind!=2)||(settingsStatusKind==1)==negative)
            throw std::runtime_error("real native connection-test TLS outcome disagreed with expected result");
        auto shown=std::wstring(settingsStatus.Text());
        if(!negative){
            auto expectedText=ui::tr(L"Storage test passed: connection, listing, write, read-back and deletion verified.")+L"\n"+webdav_protocol_text(expected,false);
            if(shown!=expectedText)throw std::runtime_error("real native connection test did not display exact confirmed response protocol");
        }else if(shown.find(ui::tr(L"WebDAV protocol: "))!=std::wstring::npos)
            throw std::runtime_error("rejected TLS path falsely displayed successful protocol");
        if(!webdavActual.empty()||settingsWebdavProtocol.Visibility()!=Visibility::Collapsed)
            throw std::runtime_error("connection test incorrectly changed activity-agent protocol state");
        storageMode.SelectedIndex(oldMode);storageConfig.Text(oldConfig);
        if(child||workspace_configured()||!load_setting(L"SetupWizardCompleted").empty())throw std::runtime_error("storage test unexpectedly changed profile or launched sync");
        report(negative?"PASS: native WebDAV CA and strict protocol, real HTTPS storage-test rejected synthetic invalid trust/host, no successful protocol or configuration":"PASS: native WebDAV CA and strict protocol, real HTTPS storage-test write/read/delete confirmed selected actual protocol, no global trust or saved configuration");
    }catch(hresult_error const& e){report("FAIL at "+step+": "+to_string(e.message()));}
    catch(std::exception const& e){report("FAIL at "+step+": "+e.what());}
    quit();
}