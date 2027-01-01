// Included only in CloudSyncRecoveryUiTest, inside App. No live workspace,
// provider connection, notification action, credential or installer route.
winrt::fire_and_forget smoke_status_cloud_icons(){
    auto lifetime=get_strong();winrt::apartment_context ui;
    auto report=[](std::string const& value){
        wchar_t file[32768]{};auto n=GetEnvironmentVariableW(L"CLOUDSYNC_UI_TEST_RESULT",file,32768);
        if(n&&n<32768){std::ofstream out(fs::path(file),std::ios::trunc);out<<value<<"\n";}
    };
    try{
        if(!smoke||!profileId.starts_with(L"smoke-")||child)throw std::runtime_error("Status icon fixture admission failed");
        build_panel();build_settings();create_tray();
        settings.Title(L"CloudSync Status Icon Fixture");settings.Activate();settingsVisible=true;
        for(int stateIndex:{state_synced,state_syncing,state_error,state_permanent_error,state_paused,state_offline,state_conflict}){
            update_status(L"Isolated status icon fixture",L"No connection or file changes",stateIndex==state_syncing,stateIndex);
            co_await winrt::resume_after(std::chrono::milliseconds(350));co_await ui;
            if(child||panelStatusState!=stateIndex||taskbarIconState!=stateIndex||!trayAdded||!lastTrayUpdateSucceeded||iconState!=stateIndex)
                throw std::runtime_error("Window icon or Shell_NotifyIcon status not applied");
            NOTIFYICONIDENTIFIER identifier{};identifier.cbSize=sizeof(identifier);identifier.hWnd=trayWindow;identifier.uID=1;
            RECT bounds{};auto position=Shell_NotifyIconGetRect(&identifier,&bounds);
            // Windows may place a newly added notification icon in the overflow.
            // Log the actual Shell rectangle (if provided) for the independent
            // screenshot harness; absence is not visual success.
            trace("status_icon_fixture state="+std::to_string(stateIndex)+" window="+std::to_string(taskbarIconState)+
                  " shell_modify=1 dpi="+std::to_string(GetDpiForWindow(hwnd(settings)))+
                  " tray_rect_hr="+std::to_string(position)+" left="+std::to_string(bounds.left)+" top="+std::to_string(bounds.top)+
                  " right="+std::to_string(bounds.right)+" bottom="+std::to_string(bounds.bottom));
            co_await winrt::resume_after(std::chrono::milliseconds(2200));co_await ui;
        }
        // Exercise the actual text and framed lifecycle paths, including an
        // active transfer which must disappear without claiming completion.
        if(!is_csae_protocol_line("SYNC DEFERRED")||is_csae_protocol_line("SYNC DEFERRED unexpected"))
            throw std::runtime_error("Deferred protocol line admission mismatch");
        handle_line("SYNC START");
        handle_line(R"(TRANSFER {"path":"synthetic.bin","direction":"upload","phase":"progress","completed_bytes":25,"total_bytes":100})");
        if(!current_transfer_progress().active)throw std::runtime_error("Fixture transfer missing");
        handle_event_frame({binary_event_pipe::kProtocolVersion,binary_event_pipe::EventKind::SyncLifecycle,0,R"({"event":"sync_deferred"})"});
        if(panelStatusState!=state_waiting||panelStatusTitle!=L"Waiting for files"||
           taskbarIconState!=state_waiting||iconState!=state_waiting||!lastTrayUpdateSucceeded||
           current_transfer_progress().active||taskbarProgressFlag!=TBPF_NOPROGRESS||
           has_sync_attention()||wasError||wasBusy)
            throw std::runtime_error("Deferred binary lifecycle incorrectly completed/errored or retained progress");
        handle_line("SYNC START");handle_line("SYNC DEFERRED");
        if(panelStatusState!=state_waiting||has_sync_attention())throw std::runtime_error("Deferred text lifecycle mismatch");
        handle_line("SYNC PAUSED");handle_line("SYNC DEFERRED");
        if(panelStatusState!=state_paused)throw std::runtime_error("Deferred event overrode pause");
        handle_line("SYNC RESUMED");detaching=true;
        const auto beforeDetach=panelStatusState;
        handle_line("SYNC DEFERRED");detaching=false;
        if(panelStatusState!=beforeDetach)throw std::runtime_error("Deferred event overrode detachment");
        trace("status_icon_fixture deferred text/binary, real taskbar progress cleared, pause/detach preserved");
        report("PASS: isolated seven-state window icon and Shell_NotifyIcon update; additive deferred lifecycle");smokePassed=true;
    }catch(hresult_error const& e){report("FAIL: "+to_string(e.message()));}
    catch(std::exception const& e){report(std::string("FAIL: ")+e.what());}
    quit();
}
