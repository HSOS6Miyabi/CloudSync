// Developer-only isolated first-use lifecycle test. Never included in an
// ordinary product build. Exercises the real WinUI wizard and local agent,
// not a simulated synchronization; accepts no user paths or credentials.
winrt::fire_and_forget first_use_local_test(bool expectFailure,bool resumeOnly,bool wpsLoopback){
    auto lifetime=get_strong();winrt::apartment_context ui;
    auto report=[](std::string const& value){
        wchar_t file[32768]{};auto n=GetEnvironmentVariableW(L"CLOUDSYNC_UI_TEST_RESULT",file,32768);
        if(n&&n<32768){std::ofstream out(fs::path(file),std::ios::trunc);out<<value<<"\n";}
    };
    try{
        if(!profileId.starts_with(L"dot-first-use-test-")||child)
            throw std::runtime_error("first-use test requires an isolated test profile");
        if(!wizard_should_auto_open())throw std::runtime_error("first-use wizard did not open");
        open_setup_wizard();
        for(int i=0;i<100&&(!setupWizard||!setupWizard->active()||setupWizard->title_block().ActualWidth()<=0);++i){
            co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;
        }
        if(!setupWizard||!setupWizard->active()||setupWizard->title_block().ActualWidth()<=0)
            throw std::runtime_error("first-use wizard did not render");
        auto isHiddenDirectory=[](fs::path const& p){auto value=GetFileAttributesW(p.c_str());return value!=INVALID_FILE_ATTRIBUTES&&(value&FILE_ATTRIBUTE_DIRECTORY)!=0&&(value&FILE_ATTRIBUTE_HIDDEN)!=0;};
        if(wpsLoopback){
            // The only WPS configuration accepted by this developer test is
            // a single synthetic profile whose three API bases are the SAME
            // loopback endpoint. No third-party session or user path is used.
            if(!profileId.starts_with(L"dot-first-use-test-wps-")||
                setupWizard->step()!=setup_ui::Step::Configure||setupWizard->mode()!=setup_ui::Mode::Wps)
                throw std::runtime_error("WPS loopback test requires an isolated pending setup");
            auto path=fs::path(setupWizard->storage_config());
            auto local=fs::path(setupWizard->local_folder()),index=fs::path(setupWizard->state_folder());
            auto temporary=fs::temp_directory_path().wstring();
            if(!fs::equivalent(path.parent_path(),managed_storage_directory())||
                !setup_ui::path_within(local.wstring(),temporary)||!setup_ui::exact_internal_index_path(local.wstring(),index.wstring())||
                fs::exists(index)||!fs::is_regular_file(local/L"Root"/L"first-wps-upload.bin"))
                throw std::runtime_error("WPS loopback fixture paths are not isolated");
            auto json=read_storage_json(path);auto options=storage_map(json,L"options");
            auto drive=options.at(L"drive_base");
            if(!drive.starts_with(L"http://127.0.0.1:")||drive.size()<=17||
                drive.substr(17).find_first_not_of(L"0123456789")!=std::wstring::npos||
                options.at(L"account_base")!=drive||options.at(L"plus_base")!=drive||
                options.at(L"scope")!=L"folders"||wps_ui::split_folders(options.at(L"folders")).size()!=1||
                options.at(L"delete_remote")!=L"false"||options.at(L"delete_local")!=L"false"||options.at(L"cloud_files")!=L"false")
                throw std::runtime_error("WPS loopback test config is not the restricted local fixture");
            auto expectedBytes=fs::file_size(local/L"Root"/L"first-wps-upload.bin");
            if(expectedBytes<1024*1024)throw std::runtime_error("WPS fixture must transfer real bytes");
            // Control the unknown-length presentation independently; actual
            // known-length behavior below comes from the real CLI transfer.
            read_transfer_event(Windows::Data::Json::JsonObject::Parse(LR"({"path":"synthetic-unknown","phase":"start","completed_bytes":0,"total_bytes":null})"));
            if(!current_transfer_progress().active||current_transfer_progress().known||!testTaskbarUnknownApplied)
                throw std::runtime_error("unknown-length taskbar indeterminate control failed");
            clear_current_transfers();
            setupWizard->next();if(setupWizard->step()!=setup_ui::Step::Folder)throw std::runtime_error("WPS folder step unavailable");
            setupWizard->next();if(setupWizard->step()!=setup_ui::Step::Safety||setupWizard->delete_toggle().IsOn()||setupWizard->on_demand_toggle().IsOn())throw std::runtime_error("unsafe WPS synthetic fixture options");
            setupWizard->next();if(setupWizard->step()!=setup_ui::Step::Review)throw std::runtime_error("WPS Review unavailable");
            setupWizard->next();if(setupWizard->connected()||!load_setting(L"SetupWizardCompleted").empty())throw std::runtime_error("WPS completed before real first sync");
            for(int i=0;i<600&&setupWizard->connecting()&&!setupWizard->connected();++i){
                co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;
            }
            if(!setupWizard->connected()||load_setting(L"SetupWizardCompleted")!=L"1"||!child)
                throw std::runtime_error("WPS loopback first real sync did not complete");
            if(!fs::is_regular_file(index/L".cloudsync-index-v1")||!isHiddenDirectory(index)||!isHiddenDirectory(index.parent_path()))
                throw std::runtime_error("WPS default internal index was not created and hidden by the real agent");
            if(!testTransferStartZero||testTransferIncreases==0||testTransferMaxDone==0||testTransferMaxDone>expectedBytes||
                !testTaskbarKnownApplied||!testTaskbarCleared||current_transfer_progress().active)
                throw std::runtime_error("WPS real transfer did not deliver increasing bytes/taskbar progress/clear");
            stop_agent(false);
            for(int i=0;i<150&&child;++i){co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;}
            if(child)throw std::runtime_error("WPS test agent did not stop");
            report("PASS: local WPS real first upload; observed start zero and "+std::to_string(testTransferIncreases)+" increasing byte updates, max "+std::to_string(testTransferMaxDone)+"; actual taskbar HWND known progress/clear; separate synthetic unknown control passed");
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
        if(workspace_configured()||setupWizard->step()!=setup_ui::Step::Welcome||setupWizard->mode_chosen()||
            !load_setting(L"SetupWizardCompleted").empty()||profile_autostart(profileId))
            throw std::runtime_error("test profile is not blank");
        auto fixture=fs::temp_directory_path()/(L"cloudsync-first-use-local-"+profileId+L"-"+std::to_wstring(GetCurrentProcessId()));
        if(fs::exists(fixture))throw std::runtime_error("fixture directory already exists");
        auto local=fixture/L"local",index=expectFailure?fixture/L"index":local/L".cloudsync-work"/L"index",remote=fixture/L"remote";
        fs::create_directories(local);if(expectFailure)fs::create_directories(index);fs::create_directories(remote);
        auto configuration=fixture/L"storage.json";
        StorageJson object,options;object.Insert(L"backend",StorageValue::CreateStringValue(L"local"));
        options.Insert(L"root",StorageValue::CreateStringValue(hstring(remote.wstring())));object.Insert(L"options",options);
        {std::ofstream out(configuration,std::ios::binary);auto data=to_string(object.Stringify());out.write(data.data(),static_cast<std::streamsize>(data.size()));if(!out)throw std::runtime_error("cannot write synthetic local config");}
        auto card0=setupWizard->mode_card(0),card2=setupWizard->mode_card(2);
        auto upper=card0.TransformToVisual(setupWizard->root()).TransformPoint({0,0}),lower=card2.TransformToVisual(setupWizard->root()).TransformPoint({0,0});
        if(lower.Y<upper.Y+card0.ActualHeight())throw std::runtime_error("Welcome mode cards overlap");
        setupWizard->mode_button(1).IsChecked(true);
        if(!setupWizard->mode_chosen()||setupWizard->mode()!=setup_ui::Mode::Direct)throw std::runtime_error("direct choice not applied");
        setupWizard->next();
        if(setupWizard->step()!=setup_ui::Step::Configure)throw std::runtime_error("configuration step not reached");
        // Use the same post-picker callback as the real normal file chooser,
        // with our one known synthetic file (no shell dialog automation).
        setupWizard->on_external_storage_config(configuration.wstring());setupWizard->next();
        if(setupWizard->step()!=setup_ui::Step::Folder)throw std::runtime_error("folder step not reached");
        setupWizard->root_box().Text(hstring(local.wstring()));
        if(std::wstring(setupWizard->state_box().Text())!=setup_ui::default_index_directory(local.wstring()))
            throw std::runtime_error("new wizard did not automatically recommend the internal index");
        if(expectFailure)setupWizard->state_box().Text(hstring(index.wstring())); // advanced external compatibility
        else if(fs::exists(index))throw std::runtime_error("GUI created reserved index before agent");
        setupWizard->next();
        if(setupWizard->step()!=setup_ui::Step::Safety||setupWizard->delete_toggle().IsOn())throw std::runtime_error("safety defaults incorrect");
        setupWizard->next();
        if(setupWizard->step()!=setup_ui::Step::Review)throw std::runtime_error("review step not reached");
        // This is the existing normal Account opt-in for an empty Direct
        // destination, enabled ONLY on our deliberately empty test destination.
        initializeDirect.IsOn(!expectFailure);
        std::string const contents="cloudsync-first-use-real-file\n";
        {std::ofstream out(local/L"first.txt",std::ios::binary);out<<contents;}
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
            report("PASS: real agent refused uninitialized empty destination; no completion; agent stopped");
        }else{
            if(!setupWizard->connected()||load_setting(L"SetupWizardCompleted")!=L"1"||!child)
                throw std::runtime_error("first real sync did not complete without reconnect");
            std::ifstream uploaded(remote/L"files"/L"first.txt",std::ios::binary);
            auto bytes=std::string(std::istreambuf_iterator<char>(uploaded),{});
            if(bytes!=contents)throw std::runtime_error("first actual local file did not reach destination");
            if(!fs::is_regular_file(index/L".cloudsync-index-v1")||!isHiddenDirectory(index)||!isHiddenDirectory(index.parent_path())||fs::exists(remote/L"files"/L".cloudsync-work"))
                throw std::runtime_error("default internal index was not hidden or escaped into remote files");
            auto summary=current_transfer_progress();
            if(summary.active)throw std::runtime_error("taskbar transfer did not clear after real SYNC OK");
            stop_agent(false);
            for(int i=0;i<150&&child;++i){co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;}
            if(child)throw std::runtime_error("local test agent did not stop");
            report("PASS: real first sync copied exact file, created hidden default owned index without uploading it, no reconnect; taskbar clear and process stopped");
        }
    }catch(hresult_error const& e){report(std::string("FAIL: ")+to_string(e.message()));}
    catch(std::exception const& e){report(std::string("FAIL: ")+e.what());}
    quit();
}
