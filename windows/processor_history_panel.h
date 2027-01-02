// Include from processor_policy_ui.h after make_toggle_tile(). The panel
// does not infer capabilities or write configuration; only the actual owner
// snapshot/controller may bind callbacks. Prepared separately for bridge.
struct HistoryProcessorPanel:std::enable_shared_from_this<HistoryProcessorPanel>{
    using State=processor_history_ui::State;
    using Capability=processor_history_ui::Capability;
    StackPanel root{nullptr};ToggleSwitch enable{nullptr};ComboBox strategy{nullptr};
    TextBox maximum{nullptr};TextBlock capabilities{nullptr};Button manage{nullptr},observe{nullptr},qualify{nullptr},seedPolicy{nullptr},saveRetention{nullptr};TextBox recentWindow{nullptr},qualificationMaximum{nullptr};TextBlock recentHint{nullptr},inventoryStatus{nullptr},referenceInventory{nullptr};
    reference_inventory_ui::Summary referenceSummary;
    std::shared_ptr<reference_page_ui::View> referencePage;
    std::shared_ptr<ordinary_history_page_ui::View> ordinaryPage;
    State committed{};Capability facts{};bool ownerQualified=false,busy=false,loading=false;
    bool editorBusy=false,closed=false,pendingObserveRefresh=false;
    uint64_t generation=0,highestSnapshotEpoch=0;
    ordinary_history_page_ui::CancelToken activeCancel;
    // Separate identity for the read-only browse that owns panel busy.
    // A cancelled predecessor may complete after its successor; it must
    // never release the successor's busy state or touch its scope.
    std::optional<ordinary_history_page_ui::RequestTicket> ordinaryRequest;
    std::function<void()> requestPurgePreview,requestObserve,requestQualification,requestSeed,requestRetention;
    bool observationAvailable=false,qualificationAvailable=false,seedAvailable=false,retentionAvailable=false;
    static std::shared_ptr<HistoryProcessorPanel> create(){
        auto self=std::make_shared<HistoryProcessorPanel>();
        self->root=make_toggle_tile(self->enable,tr_text(L"Version history",L"历史版本"),
            tr_text(L"Archive old file versions. Off stops new history without deleting existing archives.",
                L"归档文件旧版本。关闭后不再记录新历史，已有归档保留。"),L"DefaultHistoryEnabled");
        self->strategy=ComboBox();self->strategy.Header(box_value(hstring(tr_text(L"Version management strategy",L"版本管理策略"))));
        self->strategy.Items().Append(box_value(hstring(tr_text(L"Move and archive the previous file version",L"直接移动并归档旧版本文件"))));
        self->strategy.SelectedIndex(0);self->strategy.HorizontalAlignment(HorizontalAlignment::Stretch);
        Automation::AutomationProperties::SetAutomationId(self->strategy,L"HistoryStrategy");
        self->root.Children().Append(self->strategy);
        auto note=raw_text(hstring(tr_text(L"Even small edits retain the entire previous file, increasing redundancy and remote storage costs.",
                                          L"即使只做小幅编辑，也会保留完整的旧文件，可能产生大量冗余并占用远端存储。")),12);
        Automation::AutomationProperties::SetAutomationId(note,L"HistoryStorageCostNotice");note.TextWrapping(TextWrapping::Wrap);apply_secondary_foreground(note);self->root.Children().Append(note);
        auto scopeNote=raw_text(hstring(tr_text(L"History archives previous versions; recycle handles deleted current files. Permanently removing history never sends it to recycle. With provider-native recycle, packed files have neither history nor recycle; only member references are unlisted and garbage collected. With CloudSync-owned recycle, qualified packed history and trash use logical references, and physical reclamation waits for garbage collection.",
            L"历史归档旧版本，回收站处理已删除的当前文件。永久清理历史不会进入回收站。使用原生回收路径时，已打包文件不享有历史或回收站，仅移除成员引用并由垃圾回收释放空间。使用 CloudSync 自有回收路径时，已打包文件可按合资格逻辑引用记录历史和回收，物理空间等待垃圾回收才释放。")),12);
        Automation::AutomationProperties::SetAutomationId(scopeNote,L"HistoryPackingScopeNotice");scopeNote.TextWrapping(TextWrapping::Wrap);apply_secondary_foreground(scopeNote);self->root.Children().Append(scopeNote);
        self->maximum=TextBox();self->maximum.Header(box_value(hstring(tr_text(L"Maximum old versions per file",L"每个文件最多保留旧版本数"))));
        self->maximum.PlaceholderText(hstring(tr_text(L"10 when first enabled",L"首次开启时默认 10")));
        Automation::AutomationProperties::SetAutomationId(self->maximum,L"HistoryMaximumVersions");self->root.Children().Append(self->maximum);
        self->saveRetention=button(hstring(tr_text(L"Save inactive retention preference",L"保存未启用历史的保留偏好")));Automation::AutomationProperties::SetAutomationId(self->saveRetention,L"HistorySaveInactiveRetention");self->root.Children().Append(self->saveRetention);
        self->capabilities=raw_text(L"",12);self->capabilities.TextWrapping(TextWrapping::Wrap);
        Automation::AutomationProperties::SetAutomationId(self->capabilities,L"HistoryCapabilityStatus");self->root.Children().Append(self->capabilities);
        self->inventoryStatus=raw_text(hstring(tr_text(L"No verified history inventory; this does not mean there are zero archives.",L"尚无已核验历史清单；这不表示归档为零。")),12);
        self->inventoryStatus.TextWrapping(TextWrapping::Wrap);Automation::AutomationProperties::SetAutomationId(self->inventoryStatus,L"HistoryInventoryStatus");self->root.Children().Append(self->inventoryStatus);
        self->ordinaryPage=ordinary_history_page_ui::View::create(ui::chinese());
        self->root.Children().Append(self->ordinaryPage->root);

        self->referenceInventory=raw_text(L"",12);self->referenceInventory.TextWrapping(TextWrapping::Wrap);
        apply_secondary_foreground(self->referenceInventory);
        Automation::AutomationProperties::SetAutomationId(self->referenceInventory,L"HistoryPackedReferenceInventory");
        self->root.Children().Append(self->referenceInventory);
        self->referencePage=reference_page_ui::View::create(ui::chinese(),true,L"History");
        self->root.Children().Append(self->referencePage->root);
        self->manage=button(hstring(tr_text(L"Preview and delete all CloudSync history",L"预览并删除全部 CloudSync 历史")));
        Automation::AutomationProperties::SetAutomationId(self->manage,L"HistoryPurgePreview");self->root.Children().Append(self->manage);
        self->recentWindow=TextBox();self->recentWindow.Header(box_value(hstring(tr_text(L"Recent same-path history window (seconds)",L"近期同路径历史窗口（秒）"))));
        self->recentWindow.Text(L"3600");self->recentWindow.IsEnabled(false);
        Automation::AutomationProperties::SetAutomationId(self->recentWindow,L"HistoryRecentWindow");self->root.Children().Append(self->recentWindow);
        self->recentHint=raw_text(hstring(tr_text(L"Only qualified CloudSync-owned recycle and history together use this window. Provider-native recycle never does.",L"仅已核验的 CloudSync 自有回收站与历史同时启用时使用此窗口；供应商原生回收站不使用。")),12);
        self->recentHint.TextWrapping(TextWrapping::Wrap);self->root.Children().Append(self->recentHint);
        self->observe=button(hstring(tr_text(L"Refresh history capability",L"刷新历史能力")));Automation::AutomationProperties::SetAutomationId(self->observe,L"HistoryObserveOwner");
        self->root.Children().Append(self->observe);
        self->seedPolicy=button(hstring(tr_text(L"Initialize management policy",L"初始化管理策略")));Automation::AutomationProperties::SetAutomationId(self->seedPolicy,L"HistoryInitializeManagementPolicy");self->root.Children().Append(self->seedPolicy);
        self->qualificationMaximum=TextBox();self->qualificationMaximum.Header(box_value(hstring(tr_text(L"Proposed test version limit (not saved)",L"拟测试版本上限（不保存）"))));
        self->qualificationMaximum.Text(L"10");Automation::AutomationProperties::SetAutomationId(self->qualificationMaximum,L"HistoryQualificationMaximum");self->root.Children().Append(self->qualificationMaximum);
        self->qualify=button(hstring(tr_text(L"Verify this workspace capability",L"验证此工作区能力")));Automation::AutomationProperties::SetAutomationId(self->qualify,L"HistoryVerifyCapability");
        self->root.Children().Append(self->qualify);
        auto weak=self->weak_from_this();
        self->saveRetention.Click([weak](auto&&,auto&&){if(auto live=weak.lock();live&&!live->busy&&!live->committed.enabled&&live->retentionAvailable&&live->requestRetention)live->requestRetention();});
        self->seedPolicy.Click([weak](auto&&,auto&&){if(auto live=weak.lock();live&&!live->busy&&live->seedAvailable&&live->requestSeed)live->requestSeed();});
        self->observe.Click([weak](auto&&,auto&&){if(auto live=weak.lock();live&&!live->busy&&!live->closed&&live->observationAvailable&&live->requestObserve){
            live->begin_request();
            live->pendingObserveRefresh=true;
            if(live->ordinaryPage)live->ordinaryPage->cancel_inflight();
            live->requestObserve();
        }});
        self->qualify.Click([weak](auto&&,auto&&){if(auto live=weak.lock();live&&!live->busy&&live->qualificationAvailable&&live->requestQualification)live->requestQualification();});
        self->enable.Toggled([weak](auto&&,auto&&){if(auto live=weak.lock();live&&!live->loading&&live->enable.IsOn()&&live->maximum.Text().empty())
            live->maximum.Text(L"10");});
        self->manage.Click([weak](auto&&,auto&&){if(auto live=weak.lock();live&&!live->busy&&
            processor_history_ui::access(live->facts,live->committed,live->ownerQualified).purge&&live->requestPurgePreview)
            live->requestPurgePreview();});
        self->load({}, {}, false);return self;
    }
    void load_reference_inventory(reference_inventory_ui::Summary const& summary,reference_page_ui::Binding const& scope={}){
        referenceSummary=summary;
        referenceInventory.Text(hstring(reference_inventory_ui::history_text(summary,ui::chinese())));
        referenceInventory.Visibility(reference_inventory_ui::reported(summary)?Visibility::Visible:Visibility::Collapsed);
        if(referencePage)referencePage->bind(summary,scope);
    }
    void load_recent(std::optional<uint64_t> seconds,std::wstring_view status){
        recentWindow.Text(hstring(std::to_wstring(seconds.value_or(3600))));recentWindow.IsEnabled(false);
        if(status==L"active")recentHint.Text(hstring(tr_text(L"Qualified CloudSync-owned recycle and history combination active; window observed. Editing requires a qualified policy owner.",L"已核验 CloudSync 自有回收站与历史组合生效，已读取近期窗口；编辑须经过合资格策略 Owner。")));
        else if(status==L"not_applicable_native")recentHint.Text(hstring(tr_text(L"Provider-native recycle does not use the recent window.",L"供应商原生回收不使用近期窗口。")));
        else if(status==L"not_applicable_disabled")recentHint.Text(hstring(tr_text(L"Both CloudSync-owned recycle and history must be enabled; saved window retained.",L"须同时开启 CloudSync 自有回收站与历史；保留已保存窗口。")));
        else recentHint.Text(hstring(tr_text(L"Combination is unqualified; no automatic reactivation.",L"组合尚未核验；不进行自动关联。")));
    }
    uint64_t begin_request(){
        activeCancel.cancel();
        activeCancel=ordinary_history_page_ui::CancelToken{};
        return ++generation;
    }
    bool is_request_current(uint64_t gen,ordinary_history_page_ui::CancelToken const& token) const noexcept{
        return !closed&&gen!=0&&gen==generation&&!token.is_cancelled();
    }
    bool consume_observe_refresh() noexcept{
        const bool requested=pendingObserveRefresh;
        pendingObserveRefresh=false;
        return requested;
    }
    bool accept_snapshot_epoch(std::optional<uint64_t> epoch) noexcept{
        if(!ordinary_history_page_ui::epoch_accepted(epoch,highestSnapshotEpoch))return false;
        if(epoch&&*epoch>highestSnapshotEpoch)highestSnapshotEpoch=*epoch;
        return true;
    }
    bool owns_ordinary_request(ordinary_history_page_ui::RequestTicket const& ticket) const noexcept{
        return ordinaryRequest&&ordinaryRequest->generation==ticket.generation&&
            ordinaryRequest->scope==ticket.scope&&ordinaryRequest->token.cancelled==ticket.token.cancelled;
    }
    bool ordinary_can_supersede() const noexcept{
        // Only the qualified typed browse owns a cancellable auxiliary pipe.
        // Do not dispatch overlapping reads through the legacy route.
        return ordinaryRequest&&ordinaryRequest->scope.browseWorkspaceGeneration.has_value();
    }
    bool begin_ordinary_request(ordinary_history_page_ui::RequestTicket const& ticket){
        if(closed||editorBusy||!ordinaryPage||owns_ordinary_request(ticket)||!ticket.active(ordinaryPage->serial,ordinaryPage->scope)||
           ticket.token.cancelled!=ordinaryPage->activeToken.cancelled||
           (busy&&!ordinary_can_supersede()))return false;
        if(ordinaryRequest)ordinaryRequest->token.cancel();
        ordinaryRequest=ticket;busy=true;refresh();return true;
    }
    bool end_ordinary_request(ordinary_history_page_ui::RequestTicket const& ticket) noexcept{
        if(!owns_ordinary_request(ticket))return false;
        ordinaryRequest.reset();busy=false;return true;
    }
    void cancel_ordinary_request(){
        if(ordinaryRequest){
            ordinaryRequest->token.cancel();ordinaryRequest.reset();busy=false;
        }else if(!ordinaryPage||!ordinaryPage->busy)return;
        if(ordinaryPage&&ordinaryPage->busy)ordinaryPage->cancel_inflight();
        refresh();
    }
    void sync_ordinary_access(){
        if(ordinaryPage)ordinaryPage->set_outer_busy((busy&&!ordinary_can_supersede())||editorBusy);
    }
    void cancel_inflight(){
        if(ordinaryRequest||(ordinaryPage&&ordinaryPage->busy))cancel_ordinary_request();
        else if(ordinaryPage)ordinaryPage->cancel_inflight();
        activeCancel.cancel();
        activeCancel=ordinary_history_page_ui::CancelToken{};
        ++generation;
        pendingObserveRefresh=false;
        busy=false;
        refresh();
    }
    void close(){
        closed=true;
        if(ordinaryRequest)ordinaryRequest->token.cancel();
        ordinaryRequest.reset();
        activeCancel.cancel();
        ++generation;
        highestSnapshotEpoch=0;
        pendingObserveRefresh=false;
        busy=false;
        if(ordinaryPage)ordinaryPage->close();
    }
    void load(State const& current,Capability const& observed,bool qualified){
        committed=current;facts=observed;ownerQualified=qualified;loading=true;
        if(!observed.observed){
            cancel_ordinary_request();
            activeCancel.cancel();activeCancel=ordinary_history_page_ui::CancelToken{};++generation;
            highestSnapshotEpoch=0;pendingObserveRefresh=false;
            load_recent({},L"unqualified");load_reference_inventory({});if(ordinaryPage)ordinaryPage->bind({});
        }
        enable.IsOn(current.enabled);strategy.SelectedIndex(current.strategy?0:-1);
        maximum.Text(current.maxVersions?hstring(std::to_wstring(*current.maxVersions)):hstring{});
        loading=false;refresh();
    }
    void refresh(){
        const auto a=processor_history_ui::access(facts,committed,ownerQualified&&!busy);
        enable.IsEnabled(a.enable||a.disable);strategy.IsEnabled(a.enable||a.disable);
        const bool preference=!busy&&!committed.enabled&&retentionAvailable&&bool(requestRetention);
        maximum.IsEnabled(a.retention||preference);saveRetention.IsEnabled(preference);manage.IsEnabled(a.purge&&bool(requestPurgePreview));
        seedPolicy.IsEnabled(!busy&&seedAvailable&&bool(requestSeed));
        observe.IsEnabled(!busy&&observationAvailable&&bool(requestObserve));
        qualify.IsEnabled(!busy&&qualificationAvailable&&bool(requestQualification));
        qualificationMaximum.IsEnabled(qualify.IsEnabled());
        if(referencePage)referencePage->set_outer_busy(busy);
        sync_ordinary_access();
        std::wstring message;
        if(!facts.observed)message=tr_text(L"Provider history capability has not been observed. No change can be applied.",L"尚未核验供应商历史能力，无法应用修改。");
        else if(facts.restic)message=tr_text(L"Restic uses its native snapshots; CloudSync history does not apply.",L"Restic 使用原生快照，不叠加 CloudSync 历史。");
        else if(!facts.ownedScope||!ownerQualified)message=tr_text(L"Current owned history scope is not qualified.",L"当前自有历史范围尚未核验。");
        else if(!facts.permanentDelete)message=tr_text(L"Permanent deletion capability unverified; retention and deletion are held.",L"永久删除能力尚未核验，保留上限和删除操作暂不可用。");
        else if(!facts.reliableMove)message=tr_text(L"Reliable move has not been verified; new history cannot be enabled.",L"尚未核验可靠移动，无法开启新历史。");
        else if(facts.native==processor_history_ui::NativeHistory::Native)message=tr_text(
            L"This provider reports native history. Additional CloudSync history is usually unnecessary and costs extra storage; enabling requires confirmation.",
            L"该供应商报告已有原生历史。通常无需启用 CloudSync 历史，会额外占用远端存储；开启前须再次确认。");
        else if(facts.native==processor_history_ui::NativeHistory::Unknown)message=tr_text(
            L"Native history capability unknown; enabling is held.",L"原生历史能力未知，暂不可开启。");
        else message=tr_text(L"Only CloudSync-owned archived versions are managed.",L"仅管理 CloudSync 自有归档旧版本。");
        capabilities.Text(hstring(message));
    }
    std::optional<State> draft() const{
        State next;next.enabled=enable.IsOn();
        if(strategy.SelectedIndex()!=0||!committed.strategy)return {};
        next.strategy=processor_history_ui::Strategy::MoveAndArchive;
        auto text=std::wstring(maximum.Text());
        if(!text.empty()){uint64_t n=0;for(auto ch:text){
            if(ch<L'0'||ch>L'9'||n>(UINT32_MAX-uint64_t(ch-L'0'))/10)return {};
            n=n*10+uint64_t(ch-L'0');}
            if(!n)return {};next.maxVersions=static_cast<uint32_t>(n);}
        return next;
    }
};
