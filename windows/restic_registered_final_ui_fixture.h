// Developer-only, verified disposable SID and SmokeIsolation required. The
// external Rust test creates an authentic typed prior owner and official Go
// repository while this UI waits; the GUI never manufactures repository IDs.
winrt::fire_and_forget smoke_restic_registered_final(){
    auto lifetime=get_strong();winrt::apartment_context uiThread;
    auto write_new=[](fs::path const& p,std::string const& text){
        HANDLE h=CreateFileW(p.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL|FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
        if(h==INVALID_HANDLE_VALUE)throw std::runtime_error("fixture exchange already exists");
        DWORD written=0;bool ok=WriteFile(h,text.data(),static_cast<DWORD>(text.size()),&written,nullptr)&&written==text.size()&&FlushFileBuffers(h);
        CloseHandle(h);if(!ok)throw std::runtime_error("fixture exchange write failed");
    };
    auto require=[](bool value){if(!value)throw std::runtime_error("Restic GUI fixture assertion failed");};
    unsigned stage=0;bool passed=false;HANDLE observed=nullptr;
    try{
        require(smoke&&smokeResticLegacyFinalOnly&&profileId.starts_with(L"smoke-")&&!child&&fs::equivalent(fs::path(local_app_data()),smokeDirectory));
        auto scratch=fs::temp_directory_path();require(fs::equivalent(smokeDirectory.parent_path(),scratch));
        wchar_t selected[32]{};auto count=GetEnvironmentVariableW(L"CLOUDSYNC_OWNED_RESTIC_GUI_CASE",selected,32);
        require(count>0&&count<32);std::wstring which(selected);
        require(which==L"wrong-password"||which==L"wrong-id"||which==L"original");
        const bool positive=which==L"original";
        auto request=StorageJson{};request.Insert(L"profile",StorageValue::CreateStringValue(hstring(profileId)));
        request.Insert(L"directory",StorageValue::CreateStringValue(hstring(smokeDirectory.wstring())));
        write_new(scratch/L"restic-ui-request.json",to_string(request.Stringify()));stage=1;
        for(int i=0;i<1200&&!fs::exists(scratch/L"restic-ui-seeded");++i){co_await winrt::resume_after(std::chrono::milliseconds(100));co_await uiThread;}
        require(fs::is_regular_file(scratch/L"restic-ui-seeded"));
        auto config=smokeDirectory/L"legacy-storage.json",local=smokeDirectory/L"legacy-root",index=smokeDirectory/L"legacy-index";
        require(fs::is_regular_file(config)&&fs::is_directory(local)&&fs::is_directory(index));
        require(required_storage_family(read_storage_json(config))==processor_family_ui::Family::Restic&&!storage_format_field(read_storage_json(config),L"restic_repository_format"));
        // Existing GUI profile, not fresh enrollment. Durable registry/family/
        // repository identity was independently prepared by the Rust test.
        save_setting(L"Mode",L"1");save_setting(L"ProcessorFamily",L"restic");save_setting(L"SetupWizardCompleted",L"1");
        save_setting(L"Root",local.wstring());save_setting(L"State",index.wstring());save_setting(L"StorageConfig",config.wstring());
        save_setting(L"Cloud",L"1");save_setting(L"RepositoryLabel",L"owned-legacy-gui");
        save_setting(L"RegisteredRoot",local.wstring());save_setting(L"RegisteredState",index.wstring());
        save_setting(L"RegisteredEndpoint",config.wstring());save_setting(L"RegisteredMode",L"2");save_setting(L"RegisteredLabel",L"owned-legacy-gui");
        save_setting(L"Autostart",L"0");save_setting(L"ManualDisconnectV1",L"1");
        save_secret(which==L"wrong-password"?L"owned-wrong-password":L"owned-restic-legacy-gui-password",L"RepositoryPassword");
        capacity.state=L"disconnected";build_panel();build_settings();create_tray();update_status(L"Not connected",L"",false,3);
        timer=settings.DispatcherQueue().CreateTimer();timer.Interval(std::chrono::milliseconds(100));
        timer.Tick([weak=get_weak()](auto&&,auto&&){if(auto self=weak.get();self&&self->needs_agent_poll())self->poll();});timer.Start();
        // Suppress only periodic update checks in this test, not any wizard or
        // worker qualification/dispatch. No external account is configured.
        nextUpdateCheck=unix_time()+3600;
        show_settings(0);require(workspace_configured()&&!child);open_setup_wizard();stage=2;
        require(setupWizard&&setupWizard->active()&&wizardOriginal.configured&&!wizardOriginal.connected);
        auto wizard=setupWizard;
        for(int i=0;i<6;++i){auto before=wizard->step();wizard->next();require(wizard->step()!=before);}
        require(wizard->step()==setup_ui::Step::Review&&!child);stage=3;
        wizard->next(); // Actual Review -> Final -> real App::wizard_connect -> launch.
        require(child&&wizard->connecting()&&connectedWorkspaceMode==2);
        require(DuplicateHandle(GetCurrentProcess(),child,GetCurrentProcess(),&observed,0,FALSE,DUPLICATE_SAME_ACCESS)!=FALSE);stage=4;
        if(!positive){
            for(int i=0;i<1200&&child;++i){co_await winrt::resume_after(std::chrono::milliseconds(100));co_await uiThread;}
            DWORD code=STILL_ACTIVE;require(!child&&GetExitCodeProcess(observed,&code)&&code!=STILL_ACTIVE&&code!=0);
            const auto expected=which==L"wrong-id"?L"legacy mounted repository ID changed":L"No suitable key found";
            require(log.find(expected)!=std::wstring::npos);
            passed=true;stage=5;
        }else{
            for(int i=0;i<1200&&child&&!wizard->connected();++i){co_await winrt::resume_after(std::chrono::milliseconds(100));co_await uiThread;}
            require(child&&wizard->connected());stage=5;
            write_new(scratch/L"restic-ui-mounted","mounted\n");
            // Parent verifies immutable registry and config, migrated state.db and
            // actual repository ID before allowing the owned real detach.
            for(int i=0;i<600&&!fs::exists(scratch/L"restic-ui-detach");++i){co_await winrt::resume_after(std::chrono::milliseconds(100));co_await uiThread;}
            require(fs::is_regular_file(scratch/L"restic-ui-detach")&&child);
            start_detach();stage=6;
            for(int i=0;i<1200&&child;++i){co_await winrt::resume_after(std::chrono::milliseconds(100));co_await uiThread;}
            DWORD code=STILL_ACTIVE;require(!child&&GetExitCodeProcess(observed,&code)&&code==0&&registered_root().empty());stage=7;passed=true;
        }
    }catch(...){/* retain all owned evidence; never unregister an unknown root */}
    if(observed)CloseHandle(observed);
    isolated_first_use::report(std::string(passed?"PASS: ":"FAIL: ")+"Restic registered final stage="+std::to_string(stage));
    smokePassed=passed;
    // Graceful quit for any still-running owned worker; retain the directory
    // when detach is unconfirmed so the disposable owner can recover it.
    try{if(settings)quit();else Application::Current().Exit();}catch(...){smokePassed=false;Application::Current().Exit();}
}
