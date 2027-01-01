// Included in App. Only the paired worker owns target identities. Display
// paths never enter a mutation command or notification activation argument.
sync_recovery::MissingPages missingPages;
sync_recovery::MissingPrompt missingPrompt;
sync_recovery::LocalRetainedPages localRetainedPages;
sync_recovery::LocalRetainedOffer localRetainedOffer;
sync_recovery::MissingPrompt localRetainedPrompt;
std::optional<uint64_t> reportedLocalRetained;
Button settingsLocalRetainedButton{nullptr};
bool recoveryLoginBusy=false;

static bool is_retained_activity(std::wstring_view action) noexcept {
    return action==L"wps-retained-remote-dir"||action==L"wps-retained-remote-file"||
        action==L"retained-remote-dir"||action==L"retained-remote-file";
}

static bool is_local_retained_activity(std::wstring_view action) noexcept {
    return action==L"retained-local-dir"||action==L"wps-retained-local-dir";
}

void clear_local_retained() {
    localRetainedPages.clear();
    localRetainedOffer.clear();
    localRetainedPrompt.resolved();
    reportedLocalRetained.reset();
    affectedItems.localRetained.clear();
}

void read_local_retained_summary(Windows::Data::Json::JsonObject const& value) {
    if(!value.HasKey(L"retained_local_directories"))return;
    try{
        auto count=value.GetNamedNumber(L"retained_local_directories");
        if(!std::isfinite(count)||count<0||count>9007199254740991.0||std::floor(count)!=count)return;
        reportedLocalRetained=static_cast<uint64_t>(count);
    }catch(...){}
}

void read_local_retained_offer(Windows::Data::Json::JsonObject const& obj,bool final) {
    localRetainedOffer.clear();
    if(!child)return;
    const auto p=obj.GetNamedObject(L"payload");
    auto items=p.GetNamedArray(L"items");
    const auto signal=std::wstring(p.GetNamedString(L"signal"));
    if(!localRetainedPages.start(signal,p.GetNamedNumber(L"offset"),items.Size()))return;
    for(auto const& entry:items){
        auto o=entry.GetObject();
        sync_recovery::LocalRetainedItem item;
        item.path=o.GetNamedString(L"path");
        item.blocked=o.GetNamedString(L"blocked",L"");
        item.hasExcluded=o.GetNamedBoolean(L"has_excluded",false);
        if(!localRetainedPages.add(std::move(item),o.GetNamedNumber(L"children",0)))return;
    }
    if(final){
        localRetainedPages.finish(localRetainedOffer,signal,p.GetNamedNumber(L"count"),
            std::wstring(p.GetNamedString(L"apply",L"")));
    }
}

bool can_decide_local_retained() const {
    return has_live_review_worker()&&localRetainedOffer.complete()&&
        !connection_transition()&&!paused&&pauseTransition==PauseTransition::Idle&&
        !freshRecoveryBusy&&!workspaceRetirementUncertain&&!workspaceRetiredConfirmed&&!wizardActive&&
        !conflictDecisionBusy&&!recoveryLoginBusy&&!sync_protectively_held()&&!directMoveStartupHold&&
        panelStatusTitle!=L"Disconnecting";
}

bool send_local_retained_decision(sync_recovery::LocalRetainedOffer const& offer,std::vector<uint8_t> const& mask) {
    if(!can_decide_local_retained()||offer.token!=localRetainedOffer.token||offer.apply!=localRetainedOffer.apply||
       offer.items!=localRetainedOffer.items||!sync_recovery::valid_signal(offer.apply)||
       mask.empty()||mask.size()!=offer.count||persisted_pause_requested())return false;
    auto name=L"Local\\CloudSync-LocalRetained-Selection-"+offer.apply;
    auto eventName=L"Local\\CloudSync-LocalRetained-Apply-"+offer.apply;
    HANDLE eventHandle=OpenEventW(EVENT_MODIFY_STATE,FALSE,eventName.c_str());
    if(!eventHandle)return false;
    HANDLE mapping=OpenFileMappingW(FILE_MAP_WRITE,FALSE,name.c_str());
    bool sent=false;
    if(mapping){
        if(auto view=MapViewOfFile(mapping,FILE_MAP_WRITE,0,0,mask.size())){
            std::memcpy(view,mask.data(),mask.size());
            sent=UnmapViewOfFile(view)&&SetEvent(eventHandle);
        }
        CloseHandle(mapping);
    }
    CloseHandle(eventHandle);
    if(sent){
        localRetainedPrompt.resolved();
        localRetainedOffer.clear();
        reportedLocalRetained.reset();
    }
    return sent;
}

void invalidate_missing_decision() {
    notices.forget_decision();
    missingPrompt.resolved();
    missingPages.clear();
}

void read_recovery_offer(Windows::Data::Json::JsonObject const& obj,bool final) {
    restoreOffer.clear();
    if(!child)return;
    const auto p=obj.GetNamedObject(L"payload");
    if(!current_wps_diagnostic_child()&&final&&p.GetNamedNumber(L"uploads")!=0)return;
    auto items=p.GetNamedArray(L"items");
    const auto signal=std::wstring(p.GetNamedString(L"signal"));
    if(!missingPages.start(signal,p.GetNamedNumber(L"offset"),items.Size()))return;
    for(auto const& entry:items){
        auto o=entry.GetObject();
        sync_recovery::MissingItem item;
        item.path=o.GetNamedString(L"path");
        item.blocked=o.GetNamedString(L"blocked");
        item.file=o.GetNamedBoolean(L"file");
        item.online=o.GetNamedBoolean(L"online");
        if(!missingPages.add(std::move(item),o.GetNamedNumber(L"children")))return;
    }
    if(final&&missingPages.finish(restoreOffer,signal,p.GetNamedNumber(L"count"),p.GetNamedNumber(L"uploads"),
        std::wstring(p.GetNamedString(L"apply")),affectedItems.missing)){
        auto verify=std::wstring(p.GetNamedString(L"verify",L""));
        if(!verify.empty()){
            if(!restoreOffer.uploads||!sync_recovery::valid_signal(verify)||verify==signal||verify==restoreOffer.apply)
                restoreOffer.clear();
            else restoreOffer.verify=std::move(verify);
        }
    }
}

bool has_live_review_worker() const noexcept {
    return child&&!quitting&&!restart&&!detaching&&WaitForSingleObject(child,0)==WAIT_TIMEOUT;
}

sync_recovery::Fix current_recovery_fix() const {
    if(!has_sync_attention()||(child&&!has_live_review_worker())||
       (currentSyncIssue==sync_recovery::Issue::Conflict&&can_review_files()))
        return sync_recovery::Fix::None;
    const auto selected=child?connectedWorkspaceMode:mode();
    sync_recovery::Context c;
    c.connected=child!=nullptr;
    c.canConnect=!child&&!workspaceRetirementUncertain&&!workspaceRetiredConfirmed&&savedWorkspaceConfigured;
    c.wps=current_wps_diagnostic_child();
    c.interactive=!connection_transition()&&!paused&&pauseTransition==PauseTransition::Idle&&
        !freshRecoveryBusy&&!workspaceRetirementUncertain&&!workspaceRetiredConfirmed&&!wizardActive&&
        !conflictDecisionBusy&&!recoveryLoginBusy&&panelStatusTitle!=L"Disconnecting";
    c.permanent=panelStatusState==state_permanent_error;
    c.protectedHold=sync_protectively_held()||directMoveStartupHold;
    c.hasMissing=restoreOffer.matches(affectedItems.missing)&&
        ((retainedRemoteDirectories&&restoreOffer.count==*retainedRemoteDirectories)||
        currentSyncIssue==sync_recovery::Issue::LocalRetained||
        (c.wps&&(currentSyncIssue==sync_recovery::Issue::Upload||currentSyncIssue==sync_recovery::Issue::UploadMetadata)));
    c.hasLocalRetained=can_decide_local_retained();
    c.hasPendingUploads=!affectedItems.uploads.empty();
    c.hasCopies=!affectedItems.conflicts.empty()&&panelStatusState==state_conflict;
    c.pendingVisible=conflictDecisionCard&&conflictDecisionCard.Visibility()==Visibility::Visible;
    c.loginSupported=(selected==3||is_drive_mode(selected))&&selected==mode()&&!storageTestBusy&&!storageEditorOpen&&!wpsSetup;
    c.canCheckAccess=c.loginSupported&&storageConfig&&!storageConfig.Text().empty()&&(c.connected||c.canConnect);
    return sync_recovery::fix(currentSyncIssue,c);
}

bool can_decide_missing() const {
    auto fix=current_recovery_fix();
    return fix==sync_recovery::Fix::Restore||
        ((fix==sync_recovery::Fix::Verify||fix==sync_recovery::Fix::LocalRetained)&&restoreOffer.matches(affectedItems.missing));
}

void notify_missing_decision() {
    if(!can_decide_missing()||!notifyError.IsOn()||!notifyErrorSaved||smoke)return;
    if(missingPrompt.shown!=restoreOffer.token)notices.forget_decision();
    missingPrompt.arm(restoreOffer.token,GetTickCount64());
}

void poll_missing_decision(){
    if(missingPrompt.pending.empty()||quitting||rebuilding||smoke||modalDialogOpen||
       !can_decide_missing()||!notifyError.IsOn()||!notifyErrorSaved||
       !missingPrompt.take(restoreOffer.token,GetTickCount64()))return;
    // A new ephemeral capability after a worker retry is not a new question.
    const bool silent=!missingPrompt.new_items(restoreOffer.items);
    const auto eligible=restoreOffer.removable_count();
    auto kind=!eligible?cs_notice::Kind::missing_protected:
        restoreOffer.count>1?cs_notice::Kind::missing_many:cs_notice::Kind::missing;
    show_app_notification(restoreOffer.question(ui::chinese()),
        sync_recovery::notice_items(restoreOffer.items,ui::chinese())+restoreOffer.description(ui::chinese()),
        kind,{},eligible,restoreOffer.count,silent);
}

// One group for all recovery actions. Use the available width of the InfoBar,
// not the current width of a previously stacked row, to avoid layout loops.
Grid recoveryActions{nullptr};
bool recoveryBarHasAccent=false;
void refresh_sync_page_now_accent(){
    if(!syncPageNow)return;
    const bool hasCardAccent=conflictDecisionCard&&conflictDecisionCard.Visibility()==Visibility::Visible;
    if(recoveryBarHasAccent||hasCardAccent){
        syncPageNow.ClearValue(FrameworkElement::StyleProperty());
        syncPageNow.ClearValue(Control::BackgroundProperty());
        syncPageNow.ClearValue(Control::ForegroundProperty());
    }else{
        apply_accent_button(syncPageNow);
    }
}
void layout_recovery_actions(){
    if(!recoveryActions||!settingsStatusInfoBar||!settingsDetailsButton)return;
    const auto activeFix=current_recovery_fix();
    const bool repairIsGeneric=sync_recovery::is_generic_fallback(activeFix);
    std::vector<Button> buttons;
    auto push=[&](Button const& b){
        if(b&&b.Visibility()==Visibility::Visible)buttons.push_back(b);
    };
    // Concrete disposal actions always precede generic fallback actions so
    // the accented primary button highlights the real decision, not Retry.
    if(!repairIsGeneric)push(settingsRepairButton);
    push(settingsLocalRetainedButton);
    push(settingsMissingButton);
    push(settingsFileConflictButton);
    if(repairIsGeneric)push(settingsRepairButton);
    push(settingsDetailsButton);
    if(buttons.empty()){
        recoveryActions.Visibility(Visibility::Collapsed);
        recoveryBarHasAccent=false;
        refresh_sync_page_now_accent();
        return;
    }
    recoveryActions.Visibility(Visibility::Visible);
    const double available=(std::max)(0.0,settingsStatusInfoBar.ActualWidth()-88.0);
    unsigned columns=1;
    if(available>=340.0)columns=2;
    if(available>=560.0)columns=3;
    columns=(std::min)(columns,static_cast<unsigned>(buttons.size()));
    recoveryActions.ClearValue(FrameworkElement::MaxWidthProperty());
    const auto rows=(buttons.size()+columns-1)/columns;
    if(recoveryActions.ColumnDefinitions().Size()!=columns||recoveryActions.RowDefinitions().Size()!=rows){
        recoveryActions.ColumnDefinitions().Clear();
        recoveryActions.RowDefinitions().Clear();
        for(unsigned c=0;c<columns;++c)col_def(recoveryActions,GridUnitType::Auto);
        for(size_t r=0;r<rows;++r)row_def(recoveryActions,GridUnitType::Auto);
    }
    const bool hasAccentedRecovery=buttons[0]!=settingsDetailsButton;
    for(unsigned i=0;i<buttons.size();++i){
        buttons[i].HorizontalAlignment(HorizontalAlignment::Left);
        if(!i&&hasAccentedRecovery)apply_accent_button(buttons[i]);
        else if(buttons[i]!=settingsDetailsButton){
            buttons[i].ClearValue(FrameworkElement::StyleProperty());
            buttons[i].ClearValue(Control::BackgroundProperty());
            buttons[i].ClearValue(Control::ForegroundProperty());
        }
        Grid::SetRow(buttons[i],i/columns);
        Grid::SetColumn(buttons[i],i%columns);
    }
    recoveryBarHasAccent=hasAccentedRecovery;
    refresh_sync_page_now_accent();
}

void refresh_recovery_button() {
    publish_shell_scope();
    if(!settingsRepairButton)return;
    if(conflictDecisionCard&&child&&(can_decide_missing()||can_review_files()||
        currentSyncIssue==sync_recovery::Issue::Upload||currentSyncIssue==sync_recovery::Issue::UploadMetadata))
        conflictDecisionCard.Visibility(Visibility::Collapsed);
    if(settingsFileConflictButton){
        bool ready=can_review_files();
        if(ready){
            auto n=std::to_wstring(fileOffer.items.size());
            set_button_label(settingsFileConflictButton,hstring(ui::chinese()?L"处理冲突（"+n+L"）…":L"Resolve conflicts ("+n+L")…"));
        }
        settingsFileConflictButton.Visibility(ready?Visibility::Visible:Visibility::Collapsed);
    }
    const bool localRetainedReady=can_decide_local_retained();
    if(settingsLocalRetainedButton){
        if(localRetainedReady){
            auto n=std::to_wstring(localRetainedOffer.count);
            set_button_label(settingsLocalRetainedButton,hstring(localRetainedOffer.count>1?
                (ui::chinese()?L"处理保留目录（"+n+L"）…":L"Retained folders ("+n+L")…"):
                (ui::chinese()?L"处理保留目录…":L"Resolve retained folder…")));
        }
        settingsLocalRetainedButton.Visibility(localRetainedReady?Visibility::Visible:Visibility::Collapsed);
    }
    const auto fix=current_recovery_fix();
    const bool decision=can_decide_missing();
    if(settingsMissingButton){
        if(decision){
            auto count=std::to_wstring(restoreOffer.count);
            auto label=(fix==sync_recovery::Fix::Verify||fix==sync_recovery::Fix::LocalRetained||can_review_files())?
                (ui::chinese()?L"处理缺失项（"+count+L"）":L"Missing items ("+count+L")"):
                restoreOffer.decision_label(ui::chinese());
            set_button_label(settingsMissingButton,hstring(label));
        }
        settingsMissingButton.Visibility(decision?Visibility::Visible:Visibility::Collapsed);
    }
    if(settingsDetailsButton)settingsDetailsButton.Visibility((decision||can_review_files()||localRetainedReady)&&fix!=sync_recovery::Fix::Verify?
        Visibility::Collapsed:Visibility::Visible);
    if(fix==sync_recovery::Fix::None||fix==sync_recovery::Fix::Restore||fix==sync_recovery::Fix::LocalRetained){
        settingsRepairButton.Visibility(Visibility::Collapsed);
        layout_recovery_actions();
        return;
    }
    auto label=sync_recovery::fix_label(fix,ui::chinese(),restoreOffer.count);
    auto hint=sync_recovery::fix_hint(fix,ui::chinese());
    set_button_label(settingsRepairButton,hstring(label));
    Automation::AutomationProperties::SetHelpText(settingsRepairButton,hstring(hint));
    ToolTipService::SetToolTip(settingsRepairButton,box_value(hstring(hint.empty()?std::wstring_view(label):hint)));
    settingsRepairButton.Visibility(Visibility::Visible);
    layout_recovery_actions();
}

bool signal_recovery_event(std::wstring_view signal,bool verifyOnly=false) {
    if(!has_live_review_worker()||(!current_wps_diagnostic_child()&&!can_decide_missing())||
       signal!=restoreOffer.token||!sync_recovery::valid_signal(signal)||persisted_pause_requested())return false;
    if(verifyOnly&&(!restoreOffer.uploads||!current_wps_diagnostic_child()))return false;
    const auto name=verifyOnly&&!restoreOffer.verify.empty()?L"Local\\CloudSync-Verify-"+restoreOffer.verify:
        L"Local\\CloudSync-Restore-"+std::wstring(signal);
    if(verifyOnly&&restoreOffer.count&&restoreOffer.verify.empty())return false;
    HANDLE h=OpenEventW(EVENT_MODIFY_STATE,FALSE,name.c_str());
    const bool sent=h&&SetEvent(h);
    if(h)CloseHandle(h);
    if(!sent){
        settings_message(ui::chinese()?L"项目已变化，正在重新检查。":L"The selection changed. Rechecking.",1);
        sync_now();
        return false;
    }
    notices.forget_decision();
    forget_recovery_notice();
    restoreOffer.clear();
    return true;
}

bool send_selected_decision(sync_recovery::RestoreOffer const& offer,std::vector<uint8_t> const& mask) {
    if(!can_decide_missing()||offer.token!=restoreOffer.token||offer.apply!=restoreOffer.apply||
       offer.items!=restoreOffer.items||!sync_recovery::valid_signal(offer.apply)||
       mask.empty()||mask.size()!=offer.count||persisted_pause_requested())return false;
    auto name=L"Local\\CloudSync-Selection-"+offer.apply;
    auto eventName=L"Local\\CloudSync-Apply-"+offer.apply;
    HANDLE eventHandle=OpenEventW(EVENT_MODIFY_STATE,FALSE,eventName.c_str());
    if(!eventHandle)return false;
    HANDLE mapping=OpenFileMappingW(FILE_MAP_WRITE,FALSE,name.c_str());
    bool sent=false;
    if(mapping){
        if(auto view=MapViewOfFile(mapping,FILE_MAP_WRITE,0,0,mask.size())){
            std::memcpy(view,mask.data(),mask.size());
            sent=UnmapViewOfFile(view)&&SetEvent(eventHandle);
        }
        CloseHandle(mapping);
    }
    CloseHandle(eventHandle);
    if(sent){notices.forget_decision();forget_recovery_notice();restoreOffer.clear();}
    return sent;
}

// One choice, one mask and one execution path for the app and notification.
void apply_missing_choice(sync_recovery::RestoreOffer const& offer,std::vector<uint8_t> selected,bool remove){
    const bool zh=ui::chinese();
    auto mask=offer.decision_mask(selected,remove);
    const bool legacyRestore=!remove&&offer.apply.empty()&&!offer.uploads&&!selected.empty()&&
        std::all_of(selected.begin(),selected.end(),[](auto value){return value==1;});
    bool sent=legacyRestore?can_decide_missing()&&offer.token==restoreOffer.token&&signal_recovery_event(offer.token):
        !mask.empty()&&send_selected_decision(offer,mask);
    if(!sent){
        settings_message(zh?L"清单已更新，未执行刚才的选择。请查看最新清单。":
            L"The list changed. Review the updated items before choosing again.",1);
        return;
    }
    update_status(zh?L"正在处理你的选择":L"Applying your choice",
        remove?(zh?L"正在核对所选项目并同步删除。":L"Checking the selected items and syncing deletions."):
            (zh?L"正在恢复缺少的项目。":L"Restoring missing items."),true,state_syncing);
}

// The list owns the item (a stable path). Fill its realized template instead
// of overwriting ListViewItem.Content, which WinUI resets during selection.
void prepare_review_list(ListView const& list){
    list.ItemTemplate(Markup::XamlReader::Load(LR"xaml(
        <DataTemplate xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation">
          <StackPanel Margin="0,6" Spacing="2" HorizontalAlignment="Stretch">
            <TextBlock FontSize="14" FontWeight="SemiBold" LineHeight="21" TextWrapping="Wrap"/>
            <TextBlock FontSize="12" LineHeight="18" Opacity="0.76" TextWrapping="Wrap" Visibility="Collapsed"/>
            <TextBlock FontSize="13" LineHeight="19" TextWrapping="Wrap" Visibility="Collapsed"/>
          </StackPanel>
        </DataTemplate>)xaml").as<DataTemplate>());
}

void fill_review_row(ContainerContentChangingEventArgs const& args,std::wstring const& path,
                     std::wstring const& extra,std::wstring const& warning){
    if(args.InRecycleQueue()||!args.ItemContainer()||unbox_value<hstring>(args.Item())!=hstring(path))return;
    auto container=args.ItemContainer();
    container.HorizontalContentAlignment(HorizontalAlignment::Stretch);
    auto row=container.ContentTemplateRoot().try_as<StackPanel>();
    if(!row){
        if(args.Phase()==0)args.RegisterUpdateCallback(1,[weak=get_weak(),path,extra,warning](auto&&,auto const& next){
            if(auto self=weak.get())self->fill_review_row(next,path,extra,warning);
        });
        return;
    }
    auto children=row.Children();
    auto name=children.GetAt(0).as<TextBlock>();
    auto parent=children.GetAt(1).as<TextBlock>();
    auto note=children.GetAt(2).as<TextBlock>();
    auto split=path.find_last_of(L'/');
    name.Text(hstring(path.substr(split+1)));
    auto location=split==std::wstring::npos?std::wstring{}:path.substr(0,split);
    if(!extra.empty()){
        if(!location.empty())location+=L"  ·  ";
        location+=extra;
    }
    parent.Text(hstring(location));
    parent.Visibility(location.empty()?Visibility::Collapsed:Visibility::Visible);
    note.Text(hstring(warning));
    note.Visibility(warning.empty()?Visibility::Collapsed:Visibility::Visible);
    if(!warning.empty())note.Foreground(warning_brush(settings_theme()));
    Automation::AutomationProperties::SetName(container,hstring(path+L" "+extra+L" "+warning));
    args.Handled(true);
}

winrt::fire_and_forget review_missing_decision(){
    if(quitting||rebuilding||modalDialogOpen||!settings||!can_decide_missing())co_return;
    ModalDialogGuard modal{modalDialogOpen};
    if(!modal)co_return;
    auto lifetime=get_strong();
    try{
        const auto profile=profileId;
        const auto agent=child;
        const auto offer=restoreOffer;
        const bool zh=ui::chinese(),many=offer.count>1;
        auto owner=settings.Content().try_as<FrameworkElement>();
        if(!owner||!owner.XamlRoot()||offer.items.empty())co_return;
        auto dialog=ContentDialog();
        dialog.XamlRoot(owner.XamlRoot());
        dialog.RequestedTheme(owner.ActualTheme());
        dialog.Title(box_value(hstring(many?offer.question(zh):std::wstring(zh?L"你删除了这项吗？":L"Did you delete this item?"))));
        dialog.CloseButtonText(hstring(zh?L"稍后决定":L"Decide later"));
        dialog.DefaultButton(ContentDialogButton::None);
        auto body=StackPanel();body.Spacing(12);
        auto help=raw_text(hstring(offer.description(zh)),14);
        help.LineHeight(21);body.Children().Append(help);
        auto choices=ListView();
        choices.SelectionMode(many?ListViewSelectionMode::Multiple:ListViewSelectionMode::None);
        choices.IsMultiSelectCheckBoxEnabled(many);
        choices.MaxHeight((std::clamp)(owner.ActualHeight()-360.0,136.0,304.0));
        Automation::AutomationProperties::SetAutomationId(choices,L"MissingItemChoice");
        Automation::AutomationProperties::SetName(choices,hstring(zh?L"本机缺少的项目":L"Missing on this PC"));
        if(many){
            auto actions=StackPanel();actions.Orientation(Orientation::Horizontal);actions.Spacing(8);
            auto all=button(hstring(zh?L"全选":L"Select all"));
            auto none=button(hstring(zh?L"取消全选":L"Clear selection"));
            all.Click([choices](auto&&,auto&&){choices.SelectAll();});
            none.Click([choices](auto&&,auto&&){choices.SelectedItems().Clear();});
            for(auto const& action:{all,none}){
                action.Padding(Thickness{12,4,12,4});
                action.MinHeight(32);
                actions.Children().Append(action);
            }
            body.Children().Append(actions);
        }
        prepare_review_list(choices);
        for(auto const& item:offer.items)choices.Items().Append(box_value(hstring(item.path)));
        auto contentChanged=choices.ContainerContentChanging(winrt::auto_revoke,[this,&offer,zh,many](auto&&,auto const& args){
            if(args.InRecycleQueue())return;
            const auto i=static_cast<size_t>(args.ItemIndex());
            auto container=args.ItemContainer();
            if(!container||i>=offer.items.size())return;
            auto const& item=offer.items[i];
            if(item.path!=std::wstring(unbox_value<hstring>(args.Item())))return;
            std::wstring extra,warning;
            if(!item.file)extra=zh?L"文件夹，含 "+std::to_wstring(item.children)+L" 项":
                L"Folder, "+std::to_wstring(item.children)+(item.children==1?L" item":L" items");
            if(!item.can_remove())warning=std::wstring(zh?L"已保护 · ":L"Protected · ")+item.reason(zh);
            else if(offer.apply.empty())warning=zh?L"正在更新清单":L"Refreshing the list";
            fill_review_row(args,item.path,extra,warning);
        });
        body.Children().Append(choices);
        auto description=raw_text(L"",14);description.TextWrapping(TextWrapping::Wrap);
        Automation::AutomationProperties::SetAutomationId(description,L"MissingItemReview");
        description.LineHeight(20);
        if(many)body.Children().Append(description);
        std::vector<uint8_t> mask(offer.count);
        unsigned selected=0;
        const bool allowDelete=offer.removable_count()!=0;
        auto refresh=[&]{
            std::fill(mask.begin(),mask.end(),uint8_t{0});
            for(auto const& range:choices.SelectedRanges()){
                const auto first=static_cast<size_t>(range.FirstIndex()),length=static_cast<size_t>(range.Length());
                if(first<mask.size()&&length<=mask.size()-first)std::fill_n(mask.begin()+first,length,uint8_t{1});
            }
            if(!many)mask.front()=1;
            selected=0;
            unsigned eligible=0;
            for(size_t i=0;i<mask.size();++i)if(mask[i]){
                ++selected;
                if(!offer.apply.empty()&&offer.items[i].can_remove())++eligible;
            }
            if(allowDelete){
                if(many)dialog.PrimaryButtonText(hstring(zh?L"删除 "+std::to_wstring(eligible)+L" 项":L"Delete "+std::to_wstring(eligible)));
                else dialog.PrimaryButtonText(hstring(zh?L"确认删除":L"Yes, delete"));
                dialog.IsPrimaryButtonEnabled(eligible>0);
            }
            if(many)dialog.SecondaryButtonText(hstring(zh?L"恢复 "+std::to_wstring(selected)+L" 项":L"Restore "+std::to_wstring(selected)));
            else dialog.SecondaryButtonText(hstring(zh?L"恢复此项":L"No, restore"));
            dialog.IsSecondaryButtonEnabled(selected&&(!offer.apply.empty()||(!offer.uploads&&selected==offer.count)));
            auto summary=zh?L"已选 "+std::to_wstring(selected)+L" / "+std::to_wstring(offer.count)+L" 项":
                std::to_wstring(selected)+L" of "+std::to_wstring(offer.count)+L" selected";
            if(eligible<selected)summary+=zh?L"，同步删除时保留 "+std::to_wstring(selected-eligible)+L" 项":
                L" · "+std::to_wstring(selected-eligible)+L" protected from deletion";
            description.Text(hstring(summary));
        };
        auto selection=choices.SelectionChanged(winrt::auto_revoke,[&](auto&&,auto&&){refresh();});
        if(many)choices.SelectAll();
        refresh();
        dialog.Content(body);
        auto result=co_await dialog.ShowAsync();
        selection.revoke();
        if(result==ContentDialogResult::None||!selected||quitting||rebuilding||profile!=profileId||agent!=child)co_return;
        apply_missing_choice(offer,std::move(mask),result==ContentDialogResult::Primary);
    }catch(...){
        if(!quitting&&!rebuilding)settings_message(ui::chinese()?L"无法显示清单，请重新打开详情。":
            L"Could not display the list. Reopen details.",2);
    }
}

void handle_missing_notification(cs_notice::Action action) {
    if(quitting||rebuilding)return;
    if(modalDialogOpen){show_settings(0);return;}
    const auto signal=missingPrompt.shown;
    if(signal.empty()||signal!=restoreOffer.token||!can_decide_missing()){
        open_notification_review_surface(action,true);
        return;
    }
    if(action==cs_notice::Action::review){
        show_settings(0);
        if(signal==restoreOffer.token)review_missing_decision();
    }else if(action==cs_notice::Action::restore||action==cs_notice::Action::remove){
        const auto offer=restoreOffer;
        apply_missing_choice(offer,std::vector<uint8_t>(offer.count,1),action==cs_notice::Action::remove);
    }
}

winrt::fire_and_forget start_recovery_sign_in() {
    if(recoveryLoginBusy||quitting||rebuilding||modalDialogOpen||storageTestBusy||wpsSetup)co_return;
    auto lifetime=get_strong();
    winrt::apartment_context uiThread;
    recoveryLoginBusy=true;
    try {
        const auto profile=profileId;
        const auto config=load_setting(L"StorageConfig");
        const auto selected=mode();
        const auto oldChild=child;
        if(child)stop_agent(false);
        for(unsigned i=0;i<400&&child&&child==oldChild&&agentStopPending&&!quitting&&!rebuilding;++i){
            co_await winrt::resume_after(std::chrono::milliseconds(150));
            co_await uiThread;
        }
        recoveryLoginBusy=false;
        if(child&&agentStopPending&&!quitting&&!rebuilding){
            settings_message(ui::chinese()?L"正在等待当前工作区断开。断开后可重新登录。":
                L"Waiting for the current workspace to disconnect before sign-in.",1);
            co_return;
        }
        if(quitting||rebuilding||child||connection_transition()||modalDialogOpen||profile!=profileId||
           selected!=mode()||config!=load_setting(L"StorageConfig"))co_return;
        open_current_connection_settings();
        if(selected==3)edit_wps_setup();
        else if(is_drive_mode(selected))open_drive_config_editor();
    }catch(...){
        recoveryLoginBusy=false;
        if(!quitting&&!rebuilding)settings_message(ui::chinese()?L"登录窗口未打开。请在工作区设置中重新登录。":
            L"Could not open sign-in. Sign in again in Workspace settings.",2);
    }
}

void show_verifying_uploads(){
    verifyingUploads=true;
    update_status(ui::chinese()?L"正在核对上传":L"Verifying uploads",
        ui::chinese()?L"正在核对云端版本，必要时会下载文件进行比对。":
            L"Checking the cloud version and downloading a copy for comparison if needed.",true,state_syncing);
}
winrt::fire_and_forget review_local_retained_decision(){
    if(quitting||rebuilding||modalDialogOpen||!settings||!can_decide_local_retained())co_return;
    ModalDialogGuard modal{modalDialogOpen};
    if(!modal)co_return;
    auto lifetime=get_strong();
    try{
        const auto profile=profileId;
        const auto agent=child;
        const auto offer=localRetainedOffer;
        const bool zh=ui::chinese(),many=offer.count>1;
        auto owner=settings.Content().try_as<FrameworkElement>();
        if(!owner||!owner.XamlRoot()||offer.items.empty())co_return;
        auto dialog=ContentDialog();
        dialog.XamlRoot(owner.XamlRoot());
        dialog.RequestedTheme(owner.ActualTheme());
        dialog.Title(box_value(hstring(offer.question(zh))));
        dialog.PrimaryButtonText(hstring(zh?L"应用所选处理":L"Apply choice"));
        dialog.CloseButtonText(hstring(zh?L"稍后决定":L"Decide later"));
        dialog.DefaultButton(ContentDialogButton::Primary);
        auto body=StackPanel();body.Spacing(12);
        auto help=raw_text(hstring(offer.description(zh)),14);
        help.LineHeight(21);body.Children().Append(help);
        auto actionBox=ComboBox();
        actionBox.HorizontalAlignment(HorizontalAlignment::Stretch);
        actionBox.Header(box_value(hstring(zh?L"处理方式":L"Action")));
        Automation::AutomationProperties::SetAutomationId(actionBox,L"LocalRetainedAction");
        actionBox.Items().Append(box_value(hstring(zh?L"保留本地并重新上传":L"Keep locally and re-upload")));
        actionBox.Items().Append(box_value(hstring(zh?L"仅保留本地（加入排除）":L"Keep locally and exclude from sync")));
        actionBox.Items().Append(box_value(hstring(zh?L"移至系统回收站":L"Move to Recycle Bin")));
        actionBox.SelectedIndex(0);
        body.Children().Append(actionBox);
        auto choices=ListView();
        choices.SelectionMode(many?ListViewSelectionMode::Multiple:ListViewSelectionMode::None);
        choices.IsMultiSelectCheckBoxEnabled(many);
        choices.MaxHeight((std::clamp)(owner.ActualHeight()-390.0,136.0,304.0));
        Automation::AutomationProperties::SetAutomationId(choices,L"LocalRetainedItemChoice");
        Automation::AutomationProperties::SetName(choices,hstring(zh?L"本地保留的目录":L"Retained local folders"));
        if(many){
            auto actions=StackPanel();actions.Orientation(Orientation::Horizontal);actions.Spacing(8);
            auto all=button(hstring(zh?L"全选":L"Select all"));
            auto none=button(hstring(zh?L"取消全选":L"Clear selection"));
            all.Click([choices](auto&&,auto&&){choices.SelectAll();});
            none.Click([choices](auto&&,auto&&){choices.SelectedItems().Clear();});
            for(auto const& action:{all,none}){
                action.Padding(Thickness{12,4,12,4});
                action.MinHeight(32);
                actions.Children().Append(action);
            }
            body.Children().Append(actions);
        }
        prepare_review_list(choices);
        for(auto const& item:offer.items)choices.Items().Append(box_value(hstring(item.path)));
        auto contentChanged=choices.ContainerContentChanging(winrt::auto_revoke,[this,&offer,zh](auto&&,auto const& args){
            if(args.InRecycleQueue())return;
            const auto i=static_cast<size_t>(args.ItemIndex());
            if(!args.ItemContainer()||i>=offer.items.size())return;
            auto const& item=offer.items[i];
            if(item.path!=std::wstring(unbox_value<hstring>(args.Item())))return;
            std::wstring extra=zh?L"含 "+std::to_wstring(item.children)+L" 项":
                std::to_wstring(item.children)+(item.children==1?L" item":L" items");
            if(item.hasExcluded)extra+=zh?L" · 含已排除项":L" · includes excluded items";
            std::wstring warning=item.can_recycle()?std::wstring{}:(std::wstring(zh?L"已保护 · ":L"Protected · ")+item.reason(zh));
            fill_review_row(args,item.path,extra,warning);
        });
        body.Children().Append(choices);
        auto summary=raw_text(L"",13);summary.TextWrapping(TextWrapping::Wrap);summary.LineHeight(19);
        body.Children().Append(summary);
        std::vector<uint8_t> selectedMask(offer.count);
        auto selectedChoice=[&]() -> uint8_t {
            switch(actionBox.SelectedIndex()){
            case 1:return 3;
            case 2:return 2;
            default:return 1;
            }
        };
        auto refresh=[&]{
            std::fill(selectedMask.begin(),selectedMask.end(),uint8_t{0});
            for(auto const& range:choices.SelectedRanges()){
                const auto first=static_cast<size_t>(range.FirstIndex()),length=static_cast<size_t>(range.Length());
                if(first<selectedMask.size()&&length<=selectedMask.size()-first)
                    std::fill_n(selectedMask.begin()+first,length,uint8_t{1});
            }
            if(!many)selectedMask.front()=1;
            const uint8_t choice=selectedChoice();
            auto mask=offer.decision_mask(selectedMask,choice);
            unsigned countSelected=0,applicable=0;
            for(size_t i=0;i<selectedMask.size();++i){
                if(selectedMask[i]){
                    ++countSelected;
                    if(choice!=2||offer.items[i].can_recycle())++applicable;
                }
            }
            dialog.IsPrimaryButtonEnabled(!mask.empty());
            std::wstring text=zh?L"已选 "+std::to_wstring(countSelected)+L" / "+std::to_wstring(offer.count)+L" 个目录":
                std::to_wstring(countSelected)+L" of "+std::to_wstring(offer.count)+L" folders selected";
            if(choice==2&&applicable<countSelected)
                text+=zh?L" · "+std::to_wstring(countSelected-applicable)+L" 个受保护目录将被保留":
                    L" · "+std::to_wstring(countSelected-applicable)+L" protected folder(s) will stay held";
            summary.Text(hstring(text));
        };
        auto selRev=choices.SelectionChanged(winrt::auto_revoke,[&](auto&&,auto&&){refresh();});
        auto actRev=actionBox.SelectionChanged(winrt::auto_revoke,[&](auto&&,auto&&){refresh();});
        if(many)choices.SelectAll();
        refresh();
        dialog.Content(body);
        auto result=co_await dialog.ShowAsync();
        selRev.revoke();actRev.revoke();
        if(result!=ContentDialogResult::Primary||quitting||rebuilding||profile!=profileId||agent!=child)co_return;
        auto mask=offer.decision_mask(selectedMask,selectedChoice());
        if(mask.empty()||!send_local_retained_decision(offer,mask)){
            settings_message(zh?L"清单已更新，未执行刚才的选择。请查看最新清单。":
                L"The list changed. Review the updated folders before choosing again.",1);
            co_return;
        }
        update_status(zh?L"正在处理保留目录":L"Applying retained folder choice",
            zh?L"正在按你的选择更新本地目录和同步状态。":L"Updating the retained local folders.",true,state_syncing);
    }catch(...){
        if(!quitting&&!rebuilding)settings_message(ui::chinese()?L"无法显示保留目录清单，请重新打开详情。":
            L"Could not display retained folders. Reopen details.",2);
    }
}

void run_recovery_fix(sync_recovery::Fix expected,std::wstring const& signal) {
    using Fix=sync_recovery::Fix;
    if(quitting||rebuilding||modalDialogOpen||expected==Fix::None)return;
    if(expected!=current_recovery_fix()||signal!=restoreOffer.token){
        settings_message(ui::chinese()?L"同步状态已更新，请查看最新结果。":L"Sync status changed. Review the latest result.",1);
        return;
    }
    if(child&&persisted_pause_requested())return;
    switch(expected) {
    case Fix::Restore:review_missing_decision();return;
    case Fix::LocalRetained:review_local_retained_decision();return;
    case Fix::Verify:
        if(!current_wps_diagnostic_child())return;
        // A verification-only command must never approve a missing-item decision.
        if(signal.empty()||(restoreOffer.count&&restoreOffer.verify.empty())||!restoreOffer.uploads){
            request(L"sync.request");
            return;
        }
        if(signal_recovery_event(signal,true))show_verifying_uploads();
        return;
    case Fix::Inspect:
        open_recovery_destination(sync_recovery::Destination::Pending);
        if(child)conflict_decision_refresh_wps_pending_async();
        else conflict_decision_run_wps_inspect_async();
        return;
    case Fix::Capacity:
        refresh_dual_capacity(true,true,true);
        if(auto expander=dualCapacitySettings.detailsExpander){
            expander.IsExpanded(true);
            expander.StartBringIntoView();
        }
        return;
    case Fix::CheckAccess:test_storage(true);return;
    case Fix::Configure:open_current_connection_settings();return;
    case Fix::Processors:open_preprocessors_tab();return;
    case Fix::Folder:open_folder();return;
    case Fix::Activity:open_activity();return;
    case Fix::Review:open_recovery_destination(sync_recovery::Destination::Pending);return;
    case Fix::Retry:case Fix::KeepBoth:sync_now();return;
    case Fix::Reconnect:if(child)stop_agent(true);else launch();return;
    case Fix::SignIn:start_recovery_sign_in();return;
    case Fix::None:return;
    }
}
