// Included in App. Backoff is already active in the worker. A permanent
// change requires an explicit click on the matching live workspace's offer.
    TextBlock pressureText{nullptr};
    Button savePressureButton{nullptr};
    struct TransferPressure {
        bool active=false,advised=false,saved=false,serialUpload=false;
        unsigned files=0,parts=0;
        ULONGLONG expires=0;
        std::wstring savedFiles,savedParts;
    } pressureOffer;

    void render_pressure(){
        if(!pressureText||!savePressureButton)return;
        auto& p=pressureOffer;
        pressureText.Visibility(p.active?Visibility::Visible:Visibility::Collapsed);
        savePressureButton.Visibility(p.active&&p.advised&&!p.saved?Visibility::Visible:Visibility::Collapsed);
        if(!p.active)return;
        const bool zh=ui::chinese();
        std::wstring label=p.serialUpload?
            (zh?L"服务器拒绝了并行上传，已临时改为逐片上传。":L"The server rejected parallel parts. Uploads are temporarily sequential within each file."):
            (zh?L"连接不稳定，已临时降低并发。":L"Connection problems temporarily reduced parallel transfers.");
        if(p.saved){
            label+=zh?L"已保存较低的上限，下次连接生效。":L" Lower limits saved for the next connection.";
        }else if(p.advised){
            label+=zh?L"近期多次失败，建议降低并发上限。":L" Repeated failures suggest lower limits.";
            label+=L"\n"+std::to_wstring(p.files)+(zh?L" 个文件同时传输，每个文件最多 ":L" simultaneous files, up to ")+std::to_wstring(p.parts)+(zh?L" 个并行请求。":L" requests per file.");
        }else{
            label+=zh?L"连接稳定 15 分钟后自动恢复。":L" Normal limits resume after 15 stable minutes.";
        }
        pressureText.Text(hstring(label));
    }
    void clear_pressure(){
        notices.forget_pressure();
        pressureOffer={};
        render_pressure();
    }
    void open_parallel_settings(){
        show_settings(0);
        if(parallelSettings)parallelSettings.IsExpanded(true);
        if(!parallelFilesBox)return;
        auto target=make_weak(parallelFilesBox);
        settings.DispatcherQueue().TryEnqueue([target]{if(auto item=target.get())item.StartBringIntoView();});
    }
    void accept_lower_limits(){
        auto& p=pressureOffer;
        if(!p.active||!p.advised||p.saved||!child||GetTickCount64()>=p.expires){
            clear_pressure();return;
        }
        if(load_setting(L"ParallelFiles")!=p.savedFiles||load_setting(L"ThreadsPerFile")!=p.savedParts||
           connectedWorkspaceMode!=mode()||!parallelFilesBox||!fileThreadsBox){
            clear_pressure();open_parallel_settings();return;
        }
        // The notice only authorizes its displayed reductions. Keep other
        // edits in the form and never persist them from a toast click.
        auto lower=[](ComboBox const& box,unsigned proposed,unsigned maxValue,unsigned fallback,
                      wchar_t const* key,std::wstring const& stored){
            unsigned saved=fallback;
            if(!stored.empty()){
                auto v=std::wcstoul(stored.c_str(),nullptr,10);
                if(v>=1&&v<=maxValue)saved=static_cast<unsigned>(v);
            }
            if(proposed>=saved)return;
            save_setting(key,std::to_wstring(proposed));
            if(transfer_limit(box,maxValue)>proposed)box.SelectedIndex(static_cast<int>(proposed)-1);
        };
        lower(parallelFilesBox,p.files,8,4,L"ParallelFiles",p.savedFiles);
        const auto previous=p.savedParts.empty()?load_setting(L"Parallelism",L"8"):p.savedParts;
        lower(fileThreadsBox,p.parts,16,8,L"ThreadsPerFile",previous);
        notices.forget_pressure();
        p.saved=true;
        render_pressure();
        add_log(ui::chinese()?L"已保存较低的传输并发上限，下次连接生效。":L"Lower parallel transfer limits saved for the next connection.");
    }

    void receive_pressure(Windows::Data::Json::JsonObject const& payload){
        if(!child||!payload.GetNamedBoolean(L"active",false)){clear_pressure();return;}
        const auto files=payload.GetNamedNumber(L"files",0),parts=payload.GetNamedNumber(L"parts",0);
        if(!(files>=1&&files<=8&&parts>=1&&parts<=16)||files!=static_cast<unsigned>(files)||parts!=static_cast<unsigned>(parts))return;
        auto& p=pressureOffer;
        p.active=true;
        p.expires=GetTickCount64()+900000ULL;
        if(!p.advised){
            p.files=static_cast<unsigned>(files);
            p.serialUpload=payload.GetNamedBoolean(L"serial_upload",false);
            p.parts=p.serialUpload?1u:static_cast<unsigned>(parts);
            if(payload.GetNamedBoolean(L"advise",false)){
                p.advised=true;
                p.savedFiles=load_setting(L"ParallelFiles");
                p.savedParts=load_setting(L"ThreadsPerFile");
                const bool zh=ui::chinese();
                std::wstring body=zh?L"已临时降低并发。建议保存较低的上限，同时传输 ":L"Parallel transfers temporarily reduced. Suggested limits are ";
                body+=std::to_wstring(p.files)+(zh?L" 个文件，每个文件最多 ":L" simultaneous files and ")+std::to_wstring(p.parts)+(zh?L" 个并行请求。":L" requests per file.");
                show_app_notification(zh?L"并行传输多次失败":L"Repeated parallel transfer failures",body,cs_notice::Kind::pressure);
            }
        }
        render_pressure();
    }
    void build_pressure_controls(StackPanel const& content){
        pressureText=raw_text(L"",14);
        pressureText.TextWrapping(TextWrapping::Wrap);pressureText.LineHeight(22);
        Automation::AutomationProperties::SetAutomationId(pressureText,L"TransferPressure");
        savePressureButton=Button();
        savePressureButton.Content(box_value(hstring(ui::chinese()?L"降低并发并保存":L"Save lower limits")));
        Automation::AutomationProperties::SetAutomationId(savePressureButton,L"SaveLowerLimits");
        savePressureButton.Click([weak=get_weak()](auto&&,auto&&){
            if(auto self=weak.get();self&&!self->quitting&&!self->rebuilding)
                self->safe([self]{self->accept_lower_limits();});
        });
        content.Children().Append(pressureText);
        content.Children().Append(savePressureButton);
        render_pressure();
    }
