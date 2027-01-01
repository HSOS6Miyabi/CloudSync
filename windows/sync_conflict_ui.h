// Shared by interactive two-way sync workers. The desktop only forwards a
// choice to an existing event for the exact offer that it has displayed.
sync_recovery::ConflictPages conflictPages;
sync_recovery::ConflictOffer fileOffer;
sync_recovery::MissingPrompt filePrompt;
std::optional<unsigned> reportedConflicts;
unsigned resolvedConflicts=0;
bool fileReady=false;

void begin_file_review(){
    conflictPages.clear();fileOffer.clear();filePrompt.begin_pass();
    fileReady=false;reportedConflicts.reset();resolvedConflicts=0;
}
void clear_file_review(){
    begin_file_review();
    notices.forget_conflict();
    filePrompt.resolved();
}
void read_file_summary(Windows::Data::Json::JsonObject const& value){
    if(!value.HasKey(L"file_conflicts"))return;
    auto count=value.GetNamedNumber(L"file_conflicts");
    auto done=value.GetNamedNumber(L"resolved_file_conflicts",0);
    auto valid=[](double v){return v>=0&&v<=500000&&std::floor(v)==v;};
    if(!valid(count)||!valid(done))return;
    reportedConflicts=static_cast<unsigned>(count);
    resolvedConflicts=static_cast<unsigned>(done);
}
void read_file_offer(Windows::Data::Json::JsonObject const& obj,bool final){
    fileReady=false;fileOffer.clear();
    if(!child||!reportedConflicts||!*reportedConflicts)return;
    auto p=obj.GetNamedObject(L"payload");
    auto items=p.GetNamedArray(L"items");
    std::wstring signal(p.GetNamedString(L"signal"));
    if(!conflictPages.start(signal,p.GetNamedNumber(L"offset"),items.Size()))return;
    for(auto const& entry:items){
        auto o=entry.GetObject();
        if(!conflictPages.add(std::wstring(o.GetNamedString(L"path")),o.GetNamedNumber(L"local_time"),
            o.GetNamedNumber(L"remote_time"),o.GetNamedNumber(L"local_size"),o.GetNamedNumber(L"remote_size"),
            o.GetNamedBoolean(L"can_local")))return;
    }
    if(final){
        auto count=p.GetNamedNumber(L"count");
        if(count!=*reportedConflicts){conflictPages.clear();return;}
        conflictPages.finish(fileOffer,count,std::wstring(p.GetNamedString(L"latest")),
            std::wstring(p.GetNamedString(L"remote")),std::wstring(p.GetNamedString(L"local")));
    }
}
bool can_review_files() const {
    return fileReady&&has_live_review_worker()&&reportedConflicts&&*reportedConflicts==fileOffer.items.size()&&
        fileOffer.complete()&&panelStatusState==state_conflict&&!paused&&pauseTransition==PauseTransition::Idle&&
        !connection_transition()&&!sync_protectively_held()&&!directMoveStartupHold&&!workspaceRetirementUncertain&&
        !workspaceRetiredConfirmed&&!wizardActive&&!conflictDecisionBusy&&!freshRecoveryBusy&&!recoveryLoginBusy&&
        !quitting&&!restart&&!detaching&&panelStatusTitle!=L"Disconnecting";
}
bool finish_file_review(){
    if(!reportedConflicts||!*reportedConflicts){
        fileReady=false;notices.forget_conflict();filePrompt.resolved();
        return false;
    }
    fileReady=fileOffer.complete()&&fileOffer.items.size()==*reportedConflicts;
    if(!fileReady||filePrompt.shown!=fileOffer.token)notices.forget_conflict();
    return fileReady;
}
void notify_file_conflicts(bool together){
    if(!can_review_files()||!notifyError.IsOn()||!notifyErrorSaved||smoke)return;
    filePrompt.arm(fileOffer.token,GetTickCount64()+(together?2000:0));
}
void poll_file_conflicts(){
    if(filePrompt.pending.empty()||quitting||rebuilding||smoke||modalDialogOpen||!can_review_files()||
        !notifyError.IsOn()||!notifyErrorSaved||!filePrompt.take(fileOffer.token,GetTickCount64()))return;
    const bool silent=!filePrompt.new_items(fileOffer.items);
    auto kind=fileOffer.canKeepLocal?cs_notice::Kind::conflict_choice:cs_notice::Kind::conflict_restricted;
    show_app_notification(fileOffer.question(ui::chinese()),
        sync_recovery::notice_items(fileOffer.items,ui::chinese())+fileOffer.explanation(ui::chinese()),kind,{},0,0,silent);
}
bool apply_file_choice(cs_notice::Action action,std::wstring_view token){
    using cs_notice::Action;
    if(!can_review_files()||token!=fileOffer.token||persisted_pause_requested())
        return false;
    if(!fileOffer.canKeepLocal&&(action==Action::keep_local||action==Action::keep_latest))return false;
    std::wstring name=L"Local\\CloudSync-";
    switch(action){
        case Action::keep_both:name+=L"KeepBoth-"+fileOffer.token;break;
        case Action::keep_latest:name+=L"KeepLatest-"+fileOffer.latest;break;
        case Action::keep_remote:name+=L"KeepRemote-"+fileOffer.remote;break;
        case Action::keep_local:name+=L"KeepLocal-"+fileOffer.local;break;
        default:return false;
    }
    winrt::handle event{OpenEventW(EVENT_MODIFY_STATE,FALSE,name.c_str())};
    if(!event||!SetEvent(event.get()))return false;
    fileReady=false;
    notices.forget_conflict();
    filePrompt.begin_pass();
    update_status(ui::chinese()?L"正在处理冲突":L"Resolving conflicts",
        ui::chinese()?L"正在重新核对文件。已变化的文件会保留，等待你重新选择。":
        L"Rechecking versions. Changed files will wait for a new choice.",true,state_syncing);
    return true;
}
void file_offer_expired(){
    if(!quitting&&!rebuilding)settings_message(ui::chinese()?L"清单或工作区已变化。请查看最新的冲突清单。":
        L"The list or workspace changed. Review the latest conflicts.",1);
}

winrt::fire_and_forget review_file_conflicts(){
    using cs_notice::Action;
    if(modalDialogOpen||!settings||!can_review_files())co_return;
    ModalDialogGuard modal{modalDialogOpen};
    if(!modal)co_return;
    auto lifetime=get_strong();
    try{
        const auto profile=profileId;
        const auto agent=child;
        const auto offer=fileOffer;
        const bool zh=ui::chinese();
        auto owner=settings.Content().try_as<FrameworkElement>();
        if(!owner||!owner.XamlRoot())co_return;
        auto dialog=ContentDialog();
        dialog.XamlRoot(owner.XamlRoot());
        dialog.RequestedTheme(owner.ActualTheme());
        dialog.Title(box_value(hstring(zh?L"要保留哪些版本？":L"Which versions should be kept?")));
        auto count=std::to_wstring(offer.items.size());
        dialog.PrimaryButtonText(hstring(zh?L"应用到 "+count+L" 个文件":L"Apply to "+count+(offer.items.size()==1?L" file":L" files")));
        dialog.CloseButtonText(hstring(zh?L"稍后决定":L"Decide later"));
        dialog.DefaultButton(ContentDialogButton::None);
        auto body=StackPanel();body.Spacing(12);
        auto help=raw_text(zh?L"选择文件可比较版本。下方的处理方式会应用到整个清单。":
            L"Select a file to compare versions. Your choice applies to every file in this list.",14);
        help.LineHeight(21);body.Children().Append(help);
        auto list=ListView();
        list.SelectionMode(ListViewSelectionMode::Single);
        list.MaxHeight(164);
        list.HorizontalAlignment(HorizontalAlignment::Stretch);
        Automation::AutomationProperties::SetAutomationId(list,L"FileConflictList");
        Automation::AutomationProperties::SetName(list,hstring(zh?L"冲突文件，选择可查看版本":L"Conflicts. Select to compare versions."));
        prepare_review_list(list);
        for(auto const& item:offer.items)list.Items().Append(box_value(hstring(item.path)));
        auto rowChanged=list.ContainerContentChanging(winrt::auto_revoke,[this](auto&&,auto const& args){
            if(args.InRecycleQueue()||!args.ItemContainer())return;
            fill_review_row(args,std::wstring(unbox_value<hstring>(args.Item())),{},{});
        });
        body.Children().Append(list);
        auto details=raw_text(L"",14);
        details.LineHeight(22);
        details.IsTextSelectionEnabled(true);
        Automation::AutomationProperties::SetAutomationId(details,L"FileConflictComparison");
        body.Children().Append(details);
        auto compare=[&]{
            auto index=list.SelectedIndex();
            if(index<0||static_cast<size_t>(index)>=offer.items.size()){details.Text(L"");return;}
            auto const& item=offer.items[static_cast<size_t>(index)];
            auto version=[zh](uint64_t stamp,uint64_t bytes){
                std::time_t seconds=static_cast<std::time_t>(stamp);
                std::tm local{};
                wchar_t formatted[48]{};
                if(stamp&&stamp<=32503679999ull&&localtime_s(&local,&seconds)==0)
                    wcsftime(formatted,48,L"%Y-%m-%d %H:%M:%S",&local);
                std::wstring text=formatted[0]?formatted:zh?L"时间未知":L"Unknown time";
                return text+L"  ·  "+size_text(bytes);
            };
            auto text=item.path.substr(item.path.find_last_of(L'/')+1)+(zh?L"\n本地  ":L"\nLocal    ")+version(item.localTime,item.localSize)+
                (zh?L"\n远端  ":L"\nRemote  ")+version(item.remoteTime,item.remoteSize);
            details.Text(hstring(text));
        };
        auto selection=list.SelectionChanged(winrt::auto_revoke,[&](auto&&,auto&&){compare();});
        list.SelectedIndex(0);compare();
        auto combo=ComboBox();
        combo.HorizontalAlignment(HorizontalAlignment::Stretch);
        combo.Header(box_value(hstring(zh?L"对清单中的所有文件执行":L"Apply to every file in this list")));
        Automation::AutomationProperties::SetAutomationId(combo,L"FileConflictAction");
        std::vector<Action> choices{Action::keep_both};
        if(offer.canKeepLocal)choices.push_back(Action::keep_latest);
        choices.push_back(Action::keep_remote);
        if(offer.canKeepLocal)choices.push_back(Action::keep_local);
        for(auto action:choices)combo.Items().Append(box_value(hstring(cs_notice::choice_label(action,zh))));
        combo.SelectedIndex(0);
        body.Children().Append(combo);
        // Make the impact of a batch choice visible before applying it.
        // The worker independently recomputes the decision from fresh facts.
        size_t newerLocal=0,newerRemote=0;
        for(auto const& item:offer.items){
            if(!item.localTime||!item.remoteTime)continue;
            if(item.localTime>item.remoteTime)++newerLocal;
            if(item.remoteTime>item.localTime)++newerRemote;
        }
        const auto both=offer.items.size()-newerLocal-newerRemote;
        auto effect=raw_text(L"",14);
        effect.LineHeight(20);
        Automation::AutomationProperties::SetAutomationId(effect,L"FileConflictEffect");
        body.Children().Append(effect);
        auto preview=[&]{
            const auto index=combo.SelectedIndex();
            if(index<0||static_cast<size_t>(index)>=choices.size()){effect.Text(L"");return;}
            std::wstring text;
            switch(choices[static_cast<size_t>(index)]){
            case Action::keep_latest:
                text=zh?L"预计保留本地版本 "+std::to_wstring(newerLocal)+L" 个，远端版本 "+
                    std::to_wstring(newerRemote)+L" 个，都保留 "+std::to_wstring(both)+L" 个。":
                    L"Expected results — local "+std::to_wstring(newerLocal)+L", remote "+
                    std::to_wstring(newerRemote)+L", both "+std::to_wstring(both)+L".";
                break;
            case Action::keep_local:
                text=zh?L"将用本地版本替换清单中的远端文件。":L"Local versions will replace the listed remote files.";
                break;
            case Action::keep_remote:
                text=zh?L"将用远端版本替换这台电脑上的对应文件。":L"Remote versions will replace the listed files on this PC.";
                break;
            default:
                text=zh?L"每个冲突文件都将保留两份。":L"Both versions of each file will be kept.";
                break;
            }
            effect.Text(hstring(text));
        };
        auto changed=combo.SelectionChanged(winrt::auto_revoke,[&](auto&&,auto&&){preview();});
        preview();
        dialog.Content(dialog_scroll(body,owner,490.0));
        if(co_await dialog.ShowAsync()!=ContentDialogResult::Primary)co_return;
        if(quitting||rebuilding||profile!=profileId||agent!=child)co_return;
        int index=combo.SelectedIndex();
        if(index<0||static_cast<size_t>(index)>=choices.size())co_return;
        if(!apply_file_choice(choices[static_cast<size_t>(index)],offer.token))file_offer_expired();
    }catch(...){
        if(!quitting&&!rebuilding)settings_message(ui::chinese()?L"无法显示冲突清单，请重新打开详情。":
            L"Could not display the conflicts. Reopen details.",2);
    }
}
void handle_conflict_notification(cs_notice::Action action){
    if(quitting||rebuilding)return;
    if(modalDialogOpen){show_settings(0);return;}
    auto token=filePrompt.shown;
    if(token.empty()||token!=fileOffer.token||!can_review_files()){
        open_notification_review_surface(action,true);
        return;
    }
    if(action==cs_notice::Action::conflict_details){
        show_settings(0);
        if(token==fileOffer.token&&can_review_files())review_file_conflicts();
    }else if(!apply_file_choice(action,token)){
        file_offer_expired();
    }
}
