// Member of App: isolated settings page, no provider names or account-wide
// trash endpoints. Actual owner bridge supplies all facts/commands separately.
struct RecyclePageControls{
    ToggleSwitch enabled{nullptr};ComboBox strategy{nullptr},originPicker{nullptr};
    TextBox days{nullptr},maxBytes{nullptr},deleteDelay{nullptr},historyWindow{nullptr},alternateName{nullptr};
    TextBlock status{nullptr},operationEvidence{nullptr},originEvidence{nullptr},inventory{nullptr},snapshotStatus{nullptr},referenceInventory{nullptr},restoreHint{nullptr},historyWindowHint{nullptr};
    ProgressBar loadingBar{nullptr};
    reference_inventory_ui::Summary referenceSummary;
    std::shared_ptr<reference_page_ui::View> referencePage;
    ListView rows{nullptr};Button saveRetention{nullptr},seedPolicy{nullptr},qualify{nullptr},save{nullptr},refresh{nullptr},preview{nullptr},restore{nullptr},erase{nullptr},purge{nullptr};
    recycle_settings_ui::Snapshot snapshot;
    bool busy=false,mutating=false,loading=false,qualificationSupported=false,qualificationUnknown=false;
    std::shared_ptr<std::atomic<bool>> activeCancel;
    std::optional<uint64_t> snapshotAsOfUnixMs,snapshotEpoch,snapshotTtlMs;
    uint64_t highestSnapshotEpoch=0;
    std::optional<uint64_t> browseWorkspaceGeneration;
    std::optional<browse_observe_ui::RecycleIdentity> browseIdentity;
    bool browseNeedsRequalification=false;
    recycle_settings_ui::Binding browseBinding;
    bool snapshotCached=false,snapshotHit=false,snapshotTruncated=false;
    std::wstring snapshotDegradedReason;
    recycle_settings_ui::Binding qualificationBinding,seedBinding,retentionBinding;
    std::optional<owner_qualification_ui::Receipt> qualificationReceipt;
    std::function<void()> saveRetentionPreference;
    std::function<void()> observe,observeRefresh,savePolicy,previewSelected,restoreSelected,previewErase,previewPurge;
} recyclePage;
uint64_t recyclePageEpoch=0;
void recycle_page_update_access(){
    using namespace recycle_settings_ui;
    if(!recyclePage.enabled)return;
    auto& p=recyclePage;auto a=access(p.snapshot,p.rows&&p.rows.SelectedIndex()>=0);
    if(p.busy)a={};
    p.enabled.IsEnabled((a.toggleOn||a.toggleOff)&&bool(p.savePolicy));
    // A selectable route is the owner's prospective qualified report,
    // never inferred from actual provider presence or effective send.
    p.strategy.IsEnabled(a.policy&&bool(p.savePolicy)&&(p.snapshot.canSelectNative||p.snapshot.canSelectManaged));
    for(int i=0;i<3&&i<static_cast<int>(p.strategy.Items().Size());++i){
        auto item=p.strategy.Items().GetAt(i).try_as<ComboBoxItem>();
        if(item){
            // Keep the displayed persisted/default value selectable internally
            // while its whole ComboBox is disabled. WinUI may otherwise clear
            // its selection as soon as the selected ComboBoxItem is disabled.
            const bool displayOnly=!p.strategy.IsEnabled()&&p.snapshot.policy.strategyKnown&&
                i==static_cast<int>(p.snapshot.policy.strategy);
            item.IsEnabled(displayOnly||strategy_selectable(p.snapshot,static_cast<Strategy>(i)));
        }
    }
    const bool preference=!p.busy&&owner_qualification_ui::valid_scope(p.retentionBinding)&&bool(p.saveRetentionPreference);
    for(auto b:{p.days,p.maxBytes})b.IsEnabled((a.policy&&bool(p.savePolicy))||preference);
    p.deleteDelay.IsEnabled(a.policy&&bool(p.savePolicy));
    if(p.saveRetention)p.saveRetention.IsEnabled(preference);
    p.historyWindow.IsEnabled(a.historyWindow&&bool(p.savePolicy));
    p.save.IsEnabled((a.policy||a.toggleOn||a.toggleOff)&&bool(p.savePolicy));
    p.refresh.IsEnabled(!p.mutating&&bool(p.observe));
    if(p.seedPolicy)p.seedPolicy.IsEnabled(!p.busy&&owner_management_policy_ui::seed_scope(p.seedBinding));
    if(p.qualify)p.qualify.IsEnabled(!p.busy&&!p.qualificationUnknown&&p.qualificationSupported&&p.qualificationBinding.observed&&
        p.snapshot.observed&&p.snapshot.ownerQualified&&!p.snapshot.canSelectManaged);
    // No current qualified origin inventory bridge exists. Origin selection
    // becomes interactive only with owner-scoped list callbacks; never infer
    // the historical origin from the selected deletion route.
    p.originPicker.IsEnabled(false);
    p.preview.IsEnabled(a.preview&&bool(p.previewSelected));p.restore.IsEnabled(a.restore&&bool(p.restoreSelected));
    p.alternateName.IsEnabled(a.restore&&bool(p.restoreSelected));
    p.erase.IsEnabled(a.permanentDelete&&bool(p.previewErase));p.purge.IsEnabled(a.purge&&bool(p.previewPurge));
    if(p.loadingBar){
        p.loadingBar.IsIndeterminate(p.busy);
        p.loadingBar.Visibility(p.busy?Visibility::Visible:Visibility::Collapsed);
    }
    if(p.referencePage)p.referencePage->set_outer_busy(p.busy);
}
void recycle_page_cancel_inflight(){
    if(recyclePage.activeCancel)recyclePage.activeCancel->store(true,std::memory_order_release);
    recyclePage.activeCancel.reset();
    ++recyclePageEpoch;
    if(!recyclePage.mutating)recyclePage.busy=false;
    recycle_page_update_access();
}
void recycle_page_update_snapshot_meta(std::optional<uint64_t> asOfUnixMs,std::optional<uint64_t> epoch,
    bool truncated,std::wstring const& degradedReason,bool cached=false,bool hit=false,std::optional<uint64_t> ttlMs={}){
    auto& p=recyclePage;
    p.snapshotAsOfUnixMs=asOfUnixMs;p.snapshotEpoch=epoch;p.snapshotTtlMs=ttlMs;
    p.snapshotCached=cached;p.snapshotHit=hit;
    p.snapshotTruncated=truncated;p.snapshotDegradedReason=degradedReason;
    if(!p.snapshotStatus)return;
    std::wstring text;
    if(asOfUnixMs){
        text+=(ui::chinese()?L"快照时间：":L"As-of snapshot: ")+ordinary_history_page_ui::time_text(*asOfUnixMs);
    }
    if(epoch){
        if(!text.empty())text+=L"  ·  ";
        text+=(ui::chinese()?L"代次 #":L"Epoch #")+std::to_wstring(*epoch);
    }
    if(cached){
        if(!text.empty())text+=L"  ·  ";
        text+=hit?(ui::chinese()?L"命中绑定快照":L"Bound snapshot page"):(ui::chinese()?L"已建立只读快照":L"Read-only snapshot created");
    }
    if(truncated){
        if(!text.empty())text+=L"\n";
        text+=ordinary_history_page_ui::degraded_notice(degradedReason,ui::chinese());
    }
    p.snapshotStatus.Text(hstring(text));
    p.snapshotStatus.Visibility(text.empty()?Visibility::Collapsed:Visibility::Visible);
}
void recycle_page_workspace_changed(){
    recycle_page_cancel_inflight();
    recyclePage.highestSnapshotEpoch=0;
    recyclePage.browseWorkspaceGeneration.reset();recyclePage.browseIdentity.reset();recyclePage.browseNeedsRequalification=false;recyclePage.browseBinding={};
    recyclePage.retentionBinding={};recyclePage.seedBinding={};recyclePage.qualificationBinding={};
    recyclePage.qualificationSupported=false;recyclePage.qualificationUnknown=false;
    recyclePage.qualificationReceipt.reset();
    recycle_page_update_snapshot_meta({},{},false,{},false,false,{});
    recycle_page_load({});
}
void recycle_page_reference_inventory(reference_inventory_ui::Summary const& summary,reference_page_ui::Binding const& scope={}){
    auto& p=recyclePage;p.referenceSummary=summary;
    if(!p.referenceInventory)return;
    p.referenceInventory.Text(hstring(reference_inventory_ui::recycle_text(summary,ui::chinese())));
    p.referenceInventory.Visibility(reference_inventory_ui::reported(summary)?Visibility::Visible:Visibility::Collapsed);
    if(p.referencePage)p.referencePage->bind(summary,scope);
}
void recycle_page_load(recycle_settings_ui::Snapshot const& snapshot,reference_inventory_ui::Summary const& reference={},reference_page_ui::Binding const& referenceBinding={}){
    using namespace recycle_settings_ui;
    auto& p=recyclePage;if(!p.enabled)return;p.snapshot=snapshot;p.loading=true;
    p.enabled.IsOn(snapshot.effectiveEnabled.value_or(false));
    p.strategy.Items().Clear();
    auto option=[&](wchar_t const* en,wchar_t const* zh){
        ComboBoxItem item;item.Content(box_value(hstring(ui::chinese()?zh:en)));
        p.strategy.Items().Append(item);
    };
    option(L"Provider default",L"供应商默认");
    option(L"Provider native recycle bin",L"供应商原生回收站");
    option(L"Move to CloudSync-owned recycle bin",L"移动到 CloudSync 自有回收站");
    p.strategy.SelectedIndex(snapshot.policy.strategyKnown?static_cast<int>(snapshot.policy.strategy):-1);
    p.days.Text(snapshot.policy.retentionDays?hstring(std::to_wstring(*snapshot.policy.retentionDays)):hstring{});
    p.maxBytes.Text(snapshot.policy.retentionMaxBytes?hstring(std::to_wstring(*snapshot.policy.retentionMaxBytes)):hstring{});
    p.deleteDelay.Text(hstring(std::to_wstring(snapshot.policy.deleteDelaySeconds)));
    p.historyWindow.Text(hstring(std::to_wstring(snapshot.policy.historyRecentSeconds)));
    auto recent=snapshot.recentReactivation;
    auto active=access(snapshot,false).historyWindow;
    p.historyWindowHint.Text(hstring(active?(ui::chinese()?L"仅适用于同时启用且已核验的 CloudSync 自有回收站与历史；在近期同路径重写时延续原逻辑文件。":L"Applies only when both CloudSync-owned recycle and history are enabled and qualified; recent same-path writes retain the logical file identity."):
        snapshot.route==Route::NativeRequired||snapshot.route==Route::NativeDisabled||recent==RecentReactivation::NotApplicableNative?
            (ui::chinese()?L"供应商原生回收站不使用第二层 CloudSync 近期历史关联；删除滞后仍独立适用。":L"Provider-native recycle does not use a second CloudSync recent-history layer; deletion delay still applies separately."):
        recent==RecentReactivation::NotApplicableDisabled?
            (ui::chinese()?L"须同时开启 CloudSync 自有回收站与历史后才可调整近期窗口。":L"Enable both CloudSync-owned recycle and history before editing the recent window."):
            (ui::chinese()?L"组合能力尚未核验；保留已有近期窗口设置，不进行自动关联。":L"Combination capability is unqualified; retain the saved window without automatic reactivation.")));
    std::wstring label;
    if(!snapshot.observed)label=ui::chinese()?L"尚未核验当前工作区回收站能力。操作暂不可用；这不表示回收站为空。":L"Workspace recycle capabilities not observed. Actions are unavailable; this does not mean the recycle bin is empty.";
    else if(snapshot.route==Route::ResticQualificationHold)label=ui::chinese()?L"Restic 使用原生快照；尚未核验本回收站能力。":L"Restic uses native snapshots; recycle capability is unqualified.";
    else if(snapshot.native==Presence::Present)label=ui::chinese()?
        L"默认使用供应商原生回收站；仅在自有方案能力已核验且无待处理操作时，才可明确切换。已有项目按原回收来源管理，不迁移。":
        L"Provider-native recycle is the default. Switching to CloudSync-owned requires qualified capability and no pending operations. Existing items stay with their original recycle origin; no migration.";
    else if(snapshot.native==Presence::Absent)label=ui::chinese()?L"CloudSync 自有回收站：默认关闭，开启须核验移动和永久删除能力。":L"CloudSync-owned recycle bin: off by default; enabling requires qualified move and permanent deletion.";
    else label=ui::chinese()?L"原生回收站能力未知；暂不可变更。":L"Native recycle presence unknown; changes are held.";
    p.status.Text(hstring(label));
    auto evidence=[](Evidence e){switch(e){case Evidence::Qualified:return ui::chinese()?L"已核验":L"Qualified";case Evidence::Advertised:return ui::chinese()?L"仅声明":L"Advertised";case Evidence::Unsupported:return ui::chinese()?L"不支持":L"Unsupported";default:return ui::chinese()?L"未知":L"Unknown";}};
    auto o=snapshot.operations;
    p.operationEvidence.Text(hstring(std::wstring(ui::chinese()?L"移入：":L"Send: ")+evidence(o.send)+L" | "+
        (ui::chinese()?L"浏览：":L"List: ")+evidence(o.list)+L" | "+(ui::chinese()?L"预览：":L"Preview: ")+evidence(o.preview)+L" | "+
        (ui::chinese()?L"还原：":L"Restore: ")+evidence(o.restore)+L" | "+(ui::chinese()?L"永久删除：":L"Permanent delete: ")+evidence(o.permanentDelete)+L" | "+
        (ui::chinese()?L"清空：":L"Purge: ")+evidence(o.purge)));
    // Do not clear an earlier verified list on a partial observation; label it
    // as unconfirmed until actual, owner-bound inventory is delivered.
    auto provenance=[&](wchar_t const* title,Operations const& op){
        return std::wstring(title)+(ui::chinese()?L" 浏览：":L" list: ")+evidence(op.list)+L" | "+
            (ui::chinese()?L"还原：":L"restore: ")+evidence(op.restore)+L" | "+
            (ui::chinese()?L"永删：":L"permanent delete: ")+evidence(op.permanentDelete);
    };
    p.originEvidence.Text(hstring(provenance(ui::chinese()?L"原生来源":L"Native origin",snapshot.nativeOperations)+L"\n"+
        provenance(ui::chinese()?L"CloudSync 自有来源":L"CloudSync-owned origin",snapshot.managedOperations)));
    p.inventory.Text(hstring(ui::chinese()?L"尚无已核验的当前工作区清单；列表不可视为零项。":L"No verified current workspace inventory; the list is not proof of zero items."));
    recycle_page_reference_inventory(reference,referenceBinding);
    p.loading=false;recycle_page_update_access();
}
std::optional<recycle_settings_ui::Policy> recycle_page_draft() const{
    using namespace recycle_settings_ui;
    auto const& p=recyclePage;
    if(!p.snapshot.observed||!p.snapshot.ownerQualified||!p.snapshot.effectiveEnabled)return {};
    Policy next=p.snapshot.policy;
    if(p.strategy.IsEnabled()){
        const auto selection=p.strategy.SelectedIndex();
        if(selection<0||selection>2||!strategy_selectable(p.snapshot,static_cast<Strategy>(selection)))return {};
        next.strategy=static_cast<Strategy>(selection);
    }
    if(p.enabled.IsOn()!=*p.snapshot.effectiveEnabled)next.requested=p.enabled.IsOn();
    const auto days=std::wstring(p.days.Text()),bytes=std::wstring(p.maxBytes.Text());
    if(days.empty())next.retentionDays.reset();else{
        auto n=positive_decimal(days,UINT32_MAX);if(!n)return {};next.retentionDays=static_cast<uint32_t>(*n);}
    if(bytes.empty())next.retentionMaxBytes.reset();else{
        auto n=positive_decimal(bytes,UINT64_MAX);if(!n)return {};next.retentionMaxBytes=*n;}
    auto delay=positive_decimal(std::wstring(p.deleteDelay.Text()),300);
    if(!delay)return {};next.deleteDelaySeconds=static_cast<uint32_t>(*delay);
    // Preserve the exact persisted window in disabled/native/unqualified
    // states. An incidental edit to 4s delay must not change 3600s policy.
    if(access(p.snapshot,false).historyWindow){
        auto window=positive_decimal(std::wstring(p.historyWindow.Text()),604800);
        if(!window)return {};next.historyRecentSeconds=static_cast<uint32_t>(*window);
    }
    if(!valid_policy(next))return {};return next;
}
// Typed request serializer for the exact common owner visitor. UInt64 values
// are emitted as integer JSON tokens, not rounded through WinRT double.
// No send happens here. The live bridge must qualify the operation first.
static std::optional<std::string> recycle_request_json(recycle_settings_ui::Request const& r,bool actualTransportQualified,bool explicitRefresh=false){
    using namespace recycle_settings_ui;
    if(!request_valid(r,actualTransportQualified))return {};
    if(explicitRefresh&&((r.operation!=Operation::Observe&&r.operation!=Operation::List)||!r.cursor.empty()))return {};
    using V=Windows::Data::Json::JsonValue;
    auto quoteJson=[](std::wstring_view value){return to_string(V::CreateStringValue(hstring(value)).Stringify());};
    std::string json="{";
    auto append=[&](char const* key,std::string value){
        if(json.size()>1)json+=',';
        json+='"';json+=key;json+="\":";json+=value;
    };
    auto str=[&](char const* key,std::wstring_view value){append(key,quoteJson(value));};
    auto num=[&](char const* key,uint64_t value){append(key,std::to_string(value));};
    str("action",action_wire(r.operation));str("root",r.binding.root);str("state",r.binding.state);str("storage",r.binding.storage);
    num("expected_control_generation",r.binding.revision.control);num("expected_revision",r.binding.revision.policy);num("expected_split_revision",r.binding.revision.split);
    if(r.origin)str("recycle_origin",origin_wire(*r.origin));
    if(r.policy){
        auto const& p=*r.policy;
        append("recycle_enabled",p.requested?(*p.requested?"true":"false"):"null");
        str("recycle_strategy",strategy_wire(p.strategy));
        std::string retention="{";
        if(p.retentionDays)retention+="\"days\":"+std::to_string(*p.retentionDays);
        if(p.retentionMaxBytes){if(retention.size()>1)retention+=',';retention+="\"max_bytes\":"+std::to_string(*p.retentionMaxBytes);}
        retention+='}';append("recycle_retention",std::move(retention));
        num("recycle_delete_delay_seconds",p.deleteDelaySeconds);
        // history_recent_delete_seconds belongs to the separate history
        // PolicyInput; never silently send it as a recycle change.
    }
    if(!r.groupToken.empty())str("recycle_group_token",r.groupToken);
    if(!r.previewToken.empty())str("recycle_preview_token",r.previewToken);
    if(r.operation==Operation::List){num("recycle_page_limit",r.pageLimit);if(!r.cursor.empty())str("recycle_cursor",r.cursor);}
    if(explicitRefresh){append("refresh","true");append("recycle_refresh","true");}
    if(!r.alternateRelative.empty())str("alternate_restore_relative",r.alternateRelative);
    if(mutation(r.operation))append("confirm_irreversible",r.confirmIrreversible?"true":"false");
    json+='}';return json;
}
winrt::Windows::Foundation::IAsyncOperation<bool> recycle_confirm_preview(
    recycle_settings_ui::PreviewReceipt receipt,recycle_settings_ui::Request requested,
    recycle_settings_ui::Binding current,bool actualTransportQualified){
    using namespace recycle_settings_ui;
    // Validate the exact shape before showing a dialog. This does NOT grant
    // the user confirmation bit; it only rejects an unusable receipt.
    if(!confirmed_request(receipt,requested,current,true,actualTransportQualified)||quitting||rebuilding||!settings)co_return false;
    auto lifetime=get_strong();const auto pageEpoch=recyclePageEpoch;
    ContentDialog dialog;
    auto root=settings.Content().try_as<FrameworkElement>();if(!root)co_return false;
    dialog.XamlRoot(root.XamlRoot());dialog.RequestedTheme(root.ActualTheme());
    const bool destructive=receipt.irreversibleRequired||requested.operation==Operation::PermanentDelete||requested.operation==Operation::Empty;
    dialog.Title(box_value(hstring(destructive?(ui::chinese()?L"确认永久删除":L"Confirm permanent deletion"):
        (ui::chinese()?L"确认回收站操作":L"Confirm recycle operation"))));
    std::wstring text;
    if(requested.origin)text+=*requested.origin==Origin::Native?(ui::chinese()?L"来源：供应商原生":L"Origin: provider native"):
        (ui::chinese()?L"来源：CloudSync 自有":L"Origin: CloudSync-owned");
    if(receipt.count)text+=std::wstring(L"\n")+(ui::chinese()?L"已核验项目数：":L"Verified item count: ")+std::to_wstring(*receipt.count);
    if(receipt.storedBytes)text+=std::wstring(L"\n")+(ui::chinese()?L"已核验存储字节：":L"Verified stored bytes: ")+std::to_wstring(*receipt.storedBytes);
    else if(destructive)text+=ui::chinese()?L"\n存储大小无法可靠核验。":L"\nStored size could not be reliably verified.";
    if(destructive)text+=ui::chinese()?L"\n仅此工作区预览中的项目将永久删除，无法恢复。":L"\nOnly the previewed items in this workspace are permanently deleted. This cannot be undone.";
    else text+=ui::chinese()?L"\n当前对象及其他来源不受影响。":L"\nOther objects and recycle origins remain unaffected.";
    auto content=raw_text(hstring(text),14);content.TextWrapping(TextWrapping::Wrap);dialog.Content(content);
    dialog.PrimaryButtonText(hstring(destructive?(ui::chinese()?L"确认永久删除":L"Permanently delete"):(ui::chinese()?L"确认":L"Confirm")));
    dialog.CloseButtonText(hstring(ui::chinese()?L"取消":L"Cancel"));dialog.DefaultButton(ContentDialogButton::Close);
    auto disposition=co_await dialog.ShowAsync();
    // A reconnect or page change invalidates this confirmation. Caller must
    // still compare the exact actual binding and preview again before dispatch.
    co_return disposition==ContentDialogResult::Primary&&!quitting&&!rebuilding&&pageEpoch==recyclePageEpoch&&
        child&&activeRoot.wstring()==current.root&&activeState.wstring()==current.state&&activeProcessorConfig==current.storage;
}
// The owner IPC sends exact revision/ControlGeneration fields. The first
// read-only preview is not mutation authority; no fallback to a standalone
// CLI or provider account-wide listing. No user account/credentials in JSON.
// Independent packed reference list. It never fills ordinary recyclePage.rows
// or binds preview/restore/erase/purge handlers.
winrt::fire_and_forget recycle_page_reference_read(reference_page_ui::Query query,reference_page_ui::Binding scope,
    reference_inventory_ui::Summary summary,uint64_t serial){
    auto lifetime=get_strong();auto view=recyclePage.referencePage;winrt::apartment_context uiThread;
    if(!view)co_return;
    const auto epoch=recyclePageEpoch;
    auto cancelToken=std::make_shared<std::atomic<bool>>(false);
    auto current=[&]{return !quitting&&!rebuilding&&child&&!cancelToken->load(std::memory_order_acquire)&&
        epoch==recyclePageEpoch&&recyclePage.referencePage==view&&
        activeRoot.wstring()==scope.root&&activeState.wstring()==scope.state&&activeProcessorConfig==scope.storage&&
        view->serial==serial&&view->binding==scope&&view->summary==summary;};
    if(recyclePage.busy||recyclePage.mutating||!current()||!reference_page_ui::ready(summary,scope,query.kind)){
        view->finish(serial,{});co_return;
    }
    if(recyclePage.activeCancel)recyclePage.activeCancel->store(true,std::memory_order_release);
    recyclePage.activeCancel=cancelToken;
    recyclePage.busy=true;recycle_page_update_access();
    co_await winrt::resume_background();
    if(cancelToken->load(std::memory_order_acquire))co_return;
    auto result=reference_page_ui::fetch(scope,summary,query);
    if(cancelToken->load(std::memory_order_acquire))co_return;
    co_await uiThread;
    if(!current()){
        if(epoch==recyclePageEpoch&&recyclePage.referencePage==view&&!recyclePage.mutating){
            recyclePage.busy=false;if(view->serial==serial)recycle_page_reference_inventory(reference_inventory_ui::held());recycle_page_update_access();
        }
        co_return;
    }
    recyclePage.busy=false;
    if(result)view->finish(serial,std::move(result));
    else recycle_page_reference_inventory(reference_inventory_ui::held());
    recycle_page_update_access();
}

winrt::fire_and_forget recycle_page_observe(bool explicitRefresh=false){
    auto lifetime=get_strong();winrt::apartment_context uiThread;
    if(quitting||rebuilding||!recyclePage.enabled||recyclePage.mutating)co_return;
    if(!child||activeRoot.empty()||activeState.empty()||activeProcessorConfig.empty()){
        recycle_page_workspace_changed();co_return;
    }
    using J=Windows::Data::Json::JsonObject;using V=Windows::Data::Json::JsonValue;
    using T=Windows::Data::Json::JsonValueType;
    using namespace recycle_settings_ui;
    if(recyclePage.activeCancel)recyclePage.activeCancel->store(true,std::memory_order_release);
    auto cancelToken=std::make_shared<std::atomic<bool>>(false);
    recyclePage.activeCancel=cancelToken;
    const auto generation=++recyclePageEpoch;
    const auto boundRoot=activeRoot.wstring(),boundState=activeState.wstring(),boundStorage=activeProcessorConfig;
    const auto previousBrowseBinding=recyclePage.browseBinding;
    const auto previousBrowseGeneration=recyclePage.browseWorkspaceGeneration;
    const auto previousBrowseIdentity=recyclePage.browseIdentity;
    const bool requalify=explicitRefresh&&recyclePage.browseNeedsRequalification;
    const auto priorSnapshotEpoch=recyclePage.highestSnapshotEpoch;
    recyclePage.busy=true;recycle_page_update_snapshot_meta({},{},false,{},false,false,{});recycle_page_update_access();
    const bool previouslyReported=reference_inventory_ui::reported(recyclePage.referenceSummary);
    auto reference=previouslyReported?reference_inventory_ui::held():reference_inventory_ui::Summary{};
    recycle_page_reference_inventory(reference);
    Snapshot decoded;Binding qualifiedBinding,seedBinding,retentionBinding,referenceBinding,browseBinding;bool qualifiedSupported=false;
    std::optional<uint64_t> browseGeneration;
    std::optional<browse_observe_ui::RecycleIdentity> browseIdentity;
    bool attemptedTyped=false;
    std::optional<uint64_t> asOfUnixMs,snapshotEpoch,snapshotTtlMs;bool snapshotCached=false,snapshotHit=false,snapshotTruncated=false;std::wstring snapshotDegradedReason;
    co_await winrt::resume_background();
    if(cancelToken->load(std::memory_order_acquire))co_return;
    try{
        auto request=[&](wchar_t const* action){
            J j;j.Insert(L"action",V::CreateStringValue(action));j.Insert(L"root",V::CreateStringValue(hstring(boundRoot)));
            j.Insert(L"state",V::CreateStringValue(hstring(boundState)));j.Insert(L"storage",V::CreateStringValue(hstring(boundStorage)));return j;
        };
        auto integer=[](J const& j,wchar_t const* key)->std::optional<uint64_t>{
            if(!j.HasKey(key)||j.GetNamedValue(key).ValueType()!=T::Number)return {};
            double n=j.GetNamedNumber(key);if(!std::isfinite(n)||n<0||n>9007199254740991.0||std::floor(n)!=n)return {};
            return static_cast<uint64_t>(n);
        };
        auto boolean=[](J const& j,wchar_t const* key)->std::optional<bool>{
            if(!j.HasKey(key)||j.GetNamedValue(key).ValueType()!=T::Boolean)return {};
            return j.GetNamedBoolean(key);
        };
        auto string=[](J const& j,wchar_t const* key)->std::wstring{
            if(!j.HasKey(key)||j.GetNamedValue(key).ValueType()!=T::String)return {};
            return std::wstring(j.GetNamedString(key));
        };
        auto get=[&](J const& j){
            if(cancelToken->load(std::memory_order_acquire))throw std::runtime_error("owner observation cancelled");
            std::string response;std::wstring error;
            if(!desktop_ipc::processor_policy_json(to_string(j.Stringify()),response,error,
                j.HasKey(L"browse_observe")?150000:60000,j.HasKey(L"browse_observe")?cancelToken.get():nullptr)||response.empty())
                throw std::runtime_error("owner observation held");
            if(cancelToken->load(std::memory_order_acquire))throw std::runtime_error("owner observation cancelled");
            return J::Parse(to_hstring(response));
        };
        const auto prior=get(request(L"get"));
        auto cg=integer(prior,L"control_generation"),rev=integer(prior,L"policy_revision"),split=integer(prior,L"split_revision");
        if(!cg||!rev||!split)throw std::runtime_error("current revision not observed");
        Binding observed{boundRoot,boundState,boundStorage,{*cg,*rev,*split},true};
        auto query=request(L"recycle-observe");
        query.Insert(L"expected_control_generation",V::CreateNumberValue(static_cast<double>(*cg)));
        query.Insert(L"expected_revision",V::CreateNumberValue(static_cast<double>(*rev)));
        query.Insert(L"expected_split_revision",V::CreateNumberValue(static_cast<double>(*split)));
        // A prior actual owner response must have advertised the asynchronous
        // endpoint for this exact current binding. Never synthesize a generation
        // from a local UI counter or fall back after explicit async dispatch.
        const bool typedBrowse=!requalify&&previousBrowseGeneration&&previousBrowseIdentity&&previousBrowseBinding==observed;
        attemptedTyped=typedBrowse;
        uint64_t requestedEpoch=0;
        if(typedBrowse){
            requestedEpoch=explicitRefresh||!priorSnapshotEpoch?browse_observe_ui::next_epoch(priorSnapshotEpoch):priorSnapshotEpoch;
            browse_observe_ui::attach(query,*previousBrowseGeneration,requestedEpoch,explicitRefresh,{},previousBrowseIdentity);
        }else if(explicitRefresh){
            query.Insert(L"refresh",V::CreateBooleanValue(true));
            query.Insert(L"recycle_refresh",V::CreateBooleanValue(true));
        }
        const auto result=get(query);
        if(typedBrowse&&!browse_observe_ui::matches(result,*previousBrowseGeneration,requestedEpoch))
            throw std::runtime_error("owner browse generation or epoch changed");
        browseGeneration=browse_observe_ui::owner_generation(result);
        browseIdentity=browse_observe_ui::recycle_identity(result);
        if(typedBrowse&&browseIdentity!=previousBrowseIdentity)
            throw std::runtime_error("owner recycle browse metadata binding changed");
        if(browseGeneration&&browseIdentity)browseBinding=observed;
        if(integer(result,L"expected_control_generation")!=cg||integer(result,L"expected_revision")!=rev||
           integer(result,L"expected_split_revision")!=split)throw std::runtime_error("owner observation revision changed");
        asOfUnixMs=integer(result,L"as_of_unix_ms");
        snapshotEpoch=integer(result,L"snapshot_epoch");
        snapshotTtlMs=integer(result,L"snapshot_ttl_ms");
        snapshotCached=boolean(result,L"snapshot_cached").value_or(false);
        snapshotHit=boolean(result,L"snapshot_hit").value_or(false);
        snapshotTruncated=boolean(result,L"truncated").value_or(false);
        snapshotDegradedReason=string(result,L"degraded_reason");
        if(!ordinary_history_page_ui::valid_degraded_reason(snapshotDegradedReason)||(!snapshotTruncated&&!snapshotDegradedReason.empty()))
            throw std::runtime_error("invalid recycle snapshot degradation metadata");
        auto current=result.GetNamedObject(L"current"),status=result.GetNamedObject(L"status"),ops=status.GetNamedObject(L"operations");
        auto route=string(status,L"route");
        if(route==L"native_required")decoded.route=Route::NativeRequired;else if(route==L"native_disabled")decoded.route=Route::NativeDisabled;
        else if(route==L"managed_off")decoded.route=Route::ManagedOff;else if(route==L"managed_enabled")decoded.route=Route::ManagedEnabled;
        else if(route==L"managed_qualification_hold")decoded.route=Route::ManagedQualificationHold;
        else if(route==L"presence_unknown_hold")decoded.route=Route::PresenceUnknownHold;
        else if(route==L"restic_qualification_hold")decoded.route=Route::ResticQualificationHold;
        else if(route==L"scope_unknown_hold")decoded.route=Route::ScopeUnknownHold;
        else throw std::runtime_error("unknown recycle route");
        auto native=string(status,L"native_presence");
        if(native==L"present")decoded.native=Presence::Present;else if(native==L"absent")decoded.native=Presence::Absent;
        else if(native!=L"unknown")throw std::runtime_error("unknown recycle presence");
        auto evidence=[&](wchar_t const* key){auto value=string(ops,key);
            if(value==L"qualified")return Evidence::Qualified;if(value==L"advertised")return Evidence::Advertised;
            if(value==L"unsupported")return Evidence::Unsupported;if(value==L"unknown")return Evidence::Unknown;
            throw std::runtime_error("unknown operation evidence");};
        decoded.operations={evidence(L"send"),evidence(L"list"),evidence(L"preview"),evidence(L"restore"),evidence(L"permanent_delete"),evidence(L"purge")};
        decoded.effectiveEnabled=boolean(status,L"effective_enabled");
        decoded.policy.requested=boolean(current,L"recycle_enabled");
        const auto strategy=parse_strategy(string(current,L"recycle_strategy"));
        const auto requested=parse_strategy(string(status,L"requested_strategy"));
        decoded.policy.strategyKnown=strategy&&requested&&strategy==requested;
        if(decoded.policy.strategyKnown)decoded.policy.strategy=*strategy;
        auto selected=parse_strategy(string(status,L"selected_strategy"));
        if(selected&&*selected!=Strategy::ProviderDefault)decoded.selectedStrategy=selected;
        auto parseOps=[&](J const& group){
            auto ev=[&](wchar_t const* key){auto value=string(group,key);
                if(value==L"qualified")return Evidence::Qualified;if(value==L"advertised")return Evidence::Advertised;
                if(value==L"unsupported")return Evidence::Unsupported;if(value==L"unknown")return Evidence::Unknown;
                throw std::runtime_error("unknown origin operation evidence");};
            return Operations{ev(L"send"),ev(L"list"),ev(L"preview"),ev(L"restore"),ev(L"permanent_delete"),ev(L"purge")};
        };
        decoded.nativeOperations=parseOps(status.GetNamedObject(L"native_operations"));
        decoded.managedOperations=parseOps(status.GetNamedObject(L"managed_operations"));
        auto retention=current.GetNamedObject(L"recycle_retention");
        auto days=integer(retention,L"days"),bytes=integer(retention,L"max_bytes");
        if(days){if(*days>UINT32_MAX)throw std::runtime_error("retention range");decoded.policy.retentionDays=static_cast<uint32_t>(*days);}
        if(bytes)decoded.policy.retentionMaxBytes=*bytes;
        auto delay=integer(current,L"recycle_delete_delay_seconds"),window=integer(result,L"history_recent_delete_seconds");
        if(!delay||*delay<1||*delay>300)throw std::runtime_error("delay range");
        decoded.policy.deleteDelaySeconds=static_cast<uint32_t>(*delay);
        if(window){if(*window<1||*window>604800)throw std::runtime_error("window range");decoded.policy.historyRecentSeconds=static_cast<uint32_t>(*window);}
        decoded.recentReactivation=window?parse_recent_status(string(result,L"recent_reactivation_status")):RecentReactivation::Unqualified;
        decoded.strategyLockedNative=boolean(status,L"strategy_locked_native").value_or(false);
        decoded.canToggleOn=boolean(status,L"can_toggle_on").value_or(false);
        decoded.canToggleOff=boolean(status,L"can_toggle_off").value_or(false);
        decoded.canSelectNative=boolean(status,L"can_select_native").value_or(false);
        decoded.canSelectManaged=boolean(status,L"can_select_managed").value_or(false);
        // This bridge is read-only. Do not treat status.view or even a
        // positive capability as a complete inventory/approved mutation.
        decoded.view=View::Unavailable;decoded.completeInventory=false;decoded.policyEditable=false;
        reference=reference_inventory_ui::decode(result);
        if(previouslyReported&&!reference_inventory_ui::reported(reference))reference=reference_inventory_ui::held();
        decoded.observed=true;decoded.ownerQualified=true;
        qualifiedSupported=*cg>0&&owner_qualification_ui::supports(result,owner_qualification_ui::Kind::Recycle);
        if(qualifiedSupported)qualifiedBinding={boundRoot,boundState,boundStorage,{*cg,*rev,*split},true};
        if(reference_page_ui::ready(reference,observed,reference_page_ui::Kind::TrashGroups))referenceBinding=observed;
        if(owner_management_policy_ui::seed_supported(result,observed))seedBinding=observed;
        if(owner_management_policy_ui::inactive_retention_supported(result,observed))retentionBinding=observed;
    }catch(...){decoded={};reference=previouslyReported||reference_inventory_ui::reported(reference)?reference_inventory_ui::held():reference_inventory_ui::Summary{};}
    co_await uiThread;
    if(quitting||rebuilding||cancelToken->load(std::memory_order_acquire)||generation!=recyclePageEpoch||!recyclePage.enabled)co_return;
    // Result epoch fence: never overwrite UI with a delayed older-epoch snapshot.
    if(decoded.observed&&!ordinary_history_page_ui::epoch_accepted(snapshotEpoch,recyclePage.highestSnapshotEpoch)){
        recyclePage.busy=false;recycle_page_update_access();co_return;
    }
    recyclePage.busy=false;
    if(!child||activeRoot.wstring()!=boundRoot||activeState.wstring()!=boundState||activeProcessorConfig!=boundStorage){
        recyclePage.highestSnapshotEpoch=0;
        recyclePage.browseWorkspaceGeneration.reset();recyclePage.browseIdentity.reset();recyclePage.browseNeedsRequalification=false;recyclePage.browseBinding={};
        recyclePage.retentionBinding={};recyclePage.seedBinding={};recyclePage.qualificationBinding={};recyclePage.qualificationSupported=false;recyclePage.qualificationReceipt.reset();
        recycle_page_update_snapshot_meta({},{},false,{},false,false,{});
        recycle_page_load({});co_return;
    }
    if(decoded.observed&&browseGeneration!=recyclePage.browseWorkspaceGeneration)recyclePage.highestSnapshotEpoch=0;
    if(decoded.observed&&snapshotEpoch&&*snapshotEpoch>recyclePage.highestSnapshotEpoch)recyclePage.highestSnapshotEpoch=*snapshotEpoch;
    // A held asynchronous request never falls back in that operation. The
    // next explicit user refresh may re-observe lightweight owner CAPABILITY
    // (not a synchronous inventory census) to acquire the new qualification.
    if(decoded.observed){
        recyclePage.browseWorkspaceGeneration=browseGeneration;recyclePage.browseIdentity=browseIdentity;
        recyclePage.browseBinding=browseBinding;recyclePage.browseNeedsRequalification=false;
    }else if(attemptedTyped)recyclePage.browseNeedsRequalification=true;
    recyclePage.qualificationSupported=qualifiedSupported;recyclePage.qualificationBinding=qualifiedBinding;recyclePage.seedBinding=seedBinding;recyclePage.retentionBinding=retentionBinding;
    if(recyclePage.qualificationReceipt&&!recyclePage.qualificationReceipt->matches(qualifiedBinding,recyclePage.qualificationReceipt->purpose,GetTickCount64()))recyclePage.qualificationReceipt.reset();
    // A fresh successful owner observation is required after an unknown
    // outcome. It grants neither automatic retry nor policy mutation.
    if(decoded.observed)recyclePage.qualificationUnknown=false;
    recycle_page_update_snapshot_meta(decoded.observed?asOfUnixMs:std::nullopt,decoded.observed?snapshotEpoch:std::nullopt,
        decoded.observed&&snapshotTruncated,decoded.observed?snapshotDegradedReason:std::wstring{},
        decoded.observed&&snapshotCached,decoded.observed&&snapshotHit,decoded.observed?snapshotTtlMs:std::nullopt);
    recycle_page_load(decoded,reference,decoded.observed?referenceBinding:reference_page_ui::Binding{});
    if(!decoded.observed&&recyclePage.browseNeedsRequalification)
        recyclePage.status.Text(hstring(ui::chinese()?L"异步回收站状态未确认；再次点击刷新可重新核验 Owner 能力，不读取完整清单。":L"Asynchronous recycle status unconfirmed. Refresh again to requalify the owner capability without a full inventory read."));
    if(recyclePage.qualificationReceipt&&(decoded.effectiveEnabled!=true||decoded.selectedStrategy!=Strategy::MoveToOwnedTrash))
        recyclePage.status.Text(hstring(ui::chinese()?L"合成能力验证通过；CloudSync 自有回收站尚未启用。实际启用仍需独立合资格策略预览。":L"Synthetic capability verified; CloudSync-owned recycle not enabled. Activation still requires a separate qualified policy preview."));
}
// One reusable owner-qualified transaction. The supplied capability comes
// only from a fresh actual owner observation; no provider-name shortcut.
winrt::fire_and_forget recycle_page_qualify(){
    using namespace owner_qualification_ui;
    auto lifetime=get_strong();auto& p=recyclePage;
    if(quitting||rebuilding||p.busy||p.qualificationUnknown||!p.qualificationSupported||!p.snapshot.observed||
       !p.snapshot.ownerQualified||p.snapshot.canSelectManaged)co_return;
    const auto scope=p.qualificationBinding;const auto epoch=recyclePageEpoch;
    auto current=[this,scope,epoch]{return !quitting&&!rebuilding&&epoch==recyclePageEpoch&&child&&activeRoot.wstring()==scope.root&&
        activeState.wstring()==scope.state&&activeProcessorConfig==scope.storage&&recyclePage.qualificationBinding==scope;};
    if(!current()||!valid_scope(scope))co_return;
    Purpose purpose{Kind::Recycle,0,p.snapshot.policy.retentionDays,p.snapshot.policy.retentionMaxBytes};
    if(!valid(purpose))co_return;
    p.retentionBinding={};p.busy=true;p.mutating=true;recycle_page_update_access();
    int32_t result=Held;auto receipt=std::make_shared<Receipt>();
    try{result=co_await verify(scope,purpose,settings.Content().try_as<FrameworkElement>(),current,receipt);}catch(...){result=owner_qualification_ui::Result::Unknown;}
    if(!current()){
        if(epoch==recyclePageEpoch){recyclePage.busy=false;recyclePage.mutating=false;recyclePage.qualificationSupported=false;recyclePage.qualificationBinding={};recycle_page_load({});}
        co_return;
    }
    if(result==Qualified||result==owner_qualification_ui::Result::Unknown||result==Stale){
        recyclePage.qualificationUnknown=result!=Qualified;recyclePage.qualificationSupported=false;
        recyclePage.qualificationReceipt=result==Qualified?std::optional<Receipt>{*receipt}:std::nullopt;
        recyclePage.status.Text(hstring(result==Qualified?(ui::chinese()?L"合成能力验证通过；策略未变更。请重新核验工作区状态后再单独开启。":L"Synthetic capability verified. Policy unchanged. Re-observe before separately enabling."):
            (ui::chinese()?L"验证结果未确认。请重新观察；不会自动重试或开启回收站。":L"Verification outcome unconfirmed. Re-observe; no automatic retry or enable.")));
    }else if(result==Held)recyclePage.status.Text(hstring(ui::chinese()?L"能力预览不可用；未执行测试。":L"Capability preview unavailable; no test performed."));
    recyclePage.busy=false;recyclePage.mutating=false;recycle_page_update_access();
}
winrt::fire_and_forget recycle_seed_owner_policy(){
    using namespace owner_management_policy_ui;
    auto lifetime=get_strong();const auto scope=recyclePage.seedBinding;const auto epoch=recyclePageEpoch;
    auto current=[this,scope,epoch]{return !quitting&&!rebuilding&&epoch==recyclePageEpoch&&child&&activeRoot.wstring()==scope.root&&
        activeState.wstring()==scope.state&&activeProcessorConfig==scope.storage&&recyclePage.seedBinding==scope;};
    if(recyclePage.busy||!seed_scope(scope)||!current())co_return;
    recyclePage.busy=true;recyclePage.mutating=true;recycle_page_update_access();
    int32_t result=Result::Held;
    try{result=co_await seed(scope,settings.Content().try_as<FrameworkElement>(),current);}catch(...){result=Result::Unknown;}
    if(!current()){if(epoch==recyclePageEpoch){recyclePage.busy=false;recyclePage.mutating=false;recyclePage.seedBinding={};recycle_page_load({});}co_return;}
    recyclePage.busy=false;recyclePage.mutating=false;
    if(result!=Result::Cancelled){recyclePage.seedBinding={};recyclePage.status.Text(hstring(result==Result::Qualified?
        (ui::chinese()?L"初始策略已建立（1/1/0）；功能未开启。请重新观察后验证能力。":L"Initial policy created (1/1/0). No feature enabled. Re-observe before qualification."):
        (ui::chinese()?L"初始化结果未确认；请重新观察，不自动重试。":L"Initialization unconfirmed; re-observe, no automatic retry.")));}
    recycle_page_update_access();
}
winrt::fire_and_forget recycle_save_inactive_retention(){
    using namespace owner_management_policy_ui;
    auto lifetime=get_strong();auto& p=recyclePage;const auto scope=p.retentionBinding;const auto epoch=recyclePageEpoch;
    auto current=[this,scope,epoch]{return !quitting&&!rebuilding&&epoch==recyclePageEpoch&&child&&activeRoot.wstring()==scope.root&&
        activeState.wstring()==scope.state&&activeProcessorConfig==scope.storage&&recyclePage.retentionBinding==scope;};
    if(p.busy||!valid_scope(scope)||!current())co_return;
    Change change;change.kind=Kind::Recycle;change.inactivePreference=true;
    auto days=std::wstring(p.days.Text()),bytes=std::wstring(p.maxBytes.Text());
    if(!days.empty()){auto value=recycle_settings_ui::positive_decimal(days,UINT32_MAX);if(!value){p.status.Text(hstring(ui::chinese()?L"保留天数须为正整数或留空。":L"Retention days must be positive or blank."));co_return;}change.retentionDays=static_cast<uint32_t>(*value);}
    if(!bytes.empty()){auto value=recycle_settings_ui::positive_decimal(bytes,maxExact);if(!value){p.status.Text(hstring(ui::chinese()?L"最大字节须为可精确表示的正整数或留空。":L"Maximum bytes must be an exactly representable positive integer or blank."));co_return;}change.retentionBytes=*value;}
    if(change.retentionDays==p.snapshot.policy.retentionDays&&change.retentionBytes==p.snapshot.policy.retentionMaxBytes)co_return;
    p.busy=true;p.mutating=true;recycle_page_update_access();int32_t result=Result::Held;
    try{result=co_await save_inactive_retention(scope,change,settings.Content().try_as<FrameworkElement>(),current);}catch(...){result=Result::Unknown;}
    if(!current()){if(epoch==recyclePageEpoch){recyclePage.busy=false;recyclePage.mutating=false;recyclePage.retentionBinding={};recycle_page_load({});}co_return;}
    p.busy=false;p.mutating=false;
    if(result==Result::Qualified){p.snapshot.policy.retentionDays=change.retentionDays;p.snapshot.policy.retentionMaxBytes=change.retentionBytes;p.qualificationReceipt.reset();}
    if(result==Result::Qualified||result==Result::Unknown||result==Result::Stale){p.retentionBinding={};p.qualificationSupported=false;p.qualificationBinding={};p.qualificationReceipt.reset();}
    recycle_page_update_access();
    if(result==Result::Qualified)p.status.Text(hstring(ui::chinese()?L"已保存 CloudSync 自有回收站保留偏好；启用状态及供应商原生策略未更改。进一步修改前请重新观察。":L"CloudSync-owned recycle retention preference saved. Activation and native provider policy unchanged. Re-observe before further edits."));
    else if(result==Result::Unknown||result==Result::Stale)p.status.Text(hstring(ui::chinese()?L"保存结果未确认；请重新观察，不自动重试。":L"Save result unconfirmed; re-observe, no automatic retry."));
    else if(result==Result::Held)p.status.Text(hstring(ui::chinese()?L"Owner 暂不允许保留偏好预览；策略未修改。":L"Owner held retention preview; policy not modified."));
}
StackPanel build_recycle_settings_page(){
    if(recyclePage.activeCancel)recyclePage.activeCancel->store(true,std::memory_order_release);
    ++recyclePageEpoch;recyclePage=RecyclePageControls{};
    auto label=[](wchar_t const* en,wchar_t const* zh){return hstring(ui::chinese()?zh:en);};
    auto result=page(label(L"Recycle bin",L"回收站"),label(L"Manage deleted files within this workspace.",L"管理当前工作区中已删除的文件。"));
    Automation::AutomationProperties::SetAutomationId(result,L"RecycleSettingsPage");
    auto note=StackPanel();note.Spacing(10);
    recyclePage.status=raw_text(L"",14);recyclePage.status.TextWrapping(TextWrapping::Wrap);note.Children().Append(recyclePage.status);
    Automation::AutomationProperties::SetAutomationId(recyclePage.status,L"RecycleCapabilityStatus");
    recyclePage.operationEvidence=raw_text(L"",12);recyclePage.operationEvidence.TextWrapping(TextWrapping::Wrap);note.Children().Append(recyclePage.operationEvidence);
    Automation::AutomationProperties::SetAutomationId(recyclePage.operationEvidence,L"RecycleOperationEvidence");
    recyclePage.originEvidence=raw_text(L"",12);recyclePage.originEvidence.TextWrapping(TextWrapping::Wrap);note.Children().Append(recyclePage.originEvidence);
    Automation::AutomationProperties::SetAutomationId(recyclePage.originEvidence,L"RecycleOriginEvidence");
    result.Children().Append(setting_card(label(L"Current capability",L"当前能力"),label(L"Actual scoped provider evidence, not account-wide permission.",L"仅依据实际工作区范围能力，不代表整个网盘账户权限。"),note));
    auto options=StackPanel();options.Spacing(10);
    auto field=[&](TextBox& b,wchar_t const* id,wchar_t const* en,wchar_t const* zh,wchar_t const* hint){
        b=TextBox();b.Header(box_value(label(en,zh)));b.PlaceholderText(hstring(hint));b.HorizontalAlignment(HorizontalAlignment::Stretch);
        Automation::AutomationProperties::SetAutomationId(b,id);options.Children().Append(b);
    };
    recyclePage.enabled=toggle(label(L"Use recycle bin",L"启用回收站"),false);
    Automation::AutomationProperties::SetAutomationId(recyclePage.enabled,L"RecycleEnabled");options.Children().Append(recyclePage.enabled);
    recyclePage.strategy=ComboBox();recyclePage.strategy.HorizontalAlignment(HorizontalAlignment::Stretch);recyclePage.strategy.Header(box_value(label(L"Deletion strategy",L"删除策略")));
    Automation::AutomationProperties::SetAutomationId(recyclePage.strategy,L"RecycleStrategy");options.Children().Append(recyclePage.strategy);
    field(recyclePage.days,L"RecycleRetentionDays",L"Retention days (optional)",L"保留天数（可选）",ui::chinese()?L"留空：不自动清理":L"Blank: no automatic cleanup");
    field(recyclePage.maxBytes,L"RecycleRetentionMaxBytes",L"Maximum stored bytes (optional)",L"最大存储字节数（可选）",ui::chinese()?L"留空：不自动清理":L"Blank: no automatic cleanup");
    recyclePage.saveRetention=button(label(L"Save inactive CloudSync-owned retention preference",L"保存未启用自有回收站的保留偏好"));
    Automation::AutomationProperties::SetAutomationId(recyclePage.saveRetention,L"RecycleSaveInactiveRetention");options.Children().Append(recyclePage.saveRetention);
    field(recyclePage.deleteDelay,L"RecycleDeleteDelaySeconds",L"Remote deletion delay (seconds)",L"远端删除滞后（秒）",L"4");
    field(recyclePage.historyWindow,L"HistoryRecentDeleteSeconds",L"Recent same-path history window (seconds)",L"近期同路径历史窗口（秒）",L"3600");
    recyclePage.historyWindowHint=raw_text(L"",12);recyclePage.historyWindowHint.TextWrapping(TextWrapping::Wrap);
    Automation::AutomationProperties::SetAutomationId(recyclePage.historyWindowHint,L"HistoryRecentWindowApplicability");
    options.Children().Append(recyclePage.historyWindowHint);
    recyclePage.seedPolicy=button(label(L"Initialize management policy",L"初始化管理策略"));Automation::AutomationProperties::SetAutomationId(recyclePage.seedPolicy,L"RecycleInitializeManagementPolicy");options.Children().Append(recyclePage.seedPolicy);
    recyclePage.qualify=button(label(L"Verify this workspace capability",L"验证此工作区能力"));
    Automation::AutomationProperties::SetAutomationId(recyclePage.qualify,L"RecycleVerifyCapability");
    options.Children().Append(recyclePage.qualify);
    auto explanation=raw_text(label(L"During the deletion delay a same-path rewrite replaces the current file without entering the recycle bin. History cleanup never enters recycle. With the provider-native route, packed files do not have history or recycle: member references are unlisted and garbage collected. With CloudSync-owned recycle, qualified packed history and trash use logical references, not copies of entire packs. Existing recycled items retain their original origin.",
        L"删除滞后期间同路径重写直接覆盖当前文件，不进入回收站。历史清理不进入回收站。使用原生回收路径时，已打包文件不享有历史或回收站，仅移除成员引用并由垃圾回收释放空间；使用 CloudSync 自有路径时，已打包文件可按合资格逻辑引用归档或回收，不复制整个包。已有回收项目保留原来源。"),12);
    explanation.TextWrapping(TextWrapping::Wrap);options.Children().Append(explanation);
    recyclePage.save=button(label(L"Save recycle settings",L"保存回收站设置"));Automation::AutomationProperties::SetAutomationId(recyclePage.save,L"RecycleSavePolicy");options.Children().Append(recyclePage.save);
    result.Children().Append(setting_card(label(L"Recycle policy",L"回收站策略"),label(L"Retention and history are separate from the recycle bin.",L"版本历史和回收站独立管理。"),options));
    auto list=StackPanel();list.Spacing(10);
    recyclePage.inventory=raw_text(L"",12);recyclePage.inventory.TextWrapping(TextWrapping::Wrap);list.Children().Append(recyclePage.inventory);
    recyclePage.snapshotStatus=raw_text(L"",12);recyclePage.snapshotStatus.TextWrapping(TextWrapping::Wrap);
    recyclePage.snapshotStatus.Visibility(Visibility::Collapsed);
    ordinary_history_page_ui::apply_secondary_theme_brush(recyclePage.snapshotStatus);
    Automation::AutomationProperties::SetAutomationId(recyclePage.snapshotStatus,L"RecycleSnapshotStatus");
    list.Children().Append(recyclePage.snapshotStatus);
    recyclePage.loadingBar=ProgressBar();recyclePage.loadingBar.IsIndeterminate(false);
    recyclePage.loadingBar.Visibility(Visibility::Collapsed);
    Automation::AutomationProperties::SetAutomationId(recyclePage.loadingBar,L"RecycleLoadingBar");
    list.Children().Append(recyclePage.loadingBar);
    recyclePage.referenceInventory=raw_text(L"",12);recyclePage.referenceInventory.TextWrapping(TextWrapping::Wrap);
    Automation::AutomationProperties::SetAutomationId(recyclePage.referenceInventory,L"RecyclePackedReferenceInventory");
    list.Children().Append(recyclePage.referenceInventory);
    recyclePage.referencePage=reference_page_ui::View::create(ui::chinese(),false,L"Recycle");
    list.Children().Append(recyclePage.referencePage->root);
    recyclePage.originPicker=ComboBox();recyclePage.originPicker.Header(box_value(label(L"Original recycle origin (select one)",L"原回收来源（单独选择）")));
    recyclePage.originPicker.Items().Append(box_value(label(L"Provider native",L"供应商原生")));
    recyclePage.originPicker.Items().Append(box_value(label(L"CloudSync-owned",L"CloudSync 自有")));
    recyclePage.originPicker.SelectedIndex(-1);
    Automation::AutomationProperties::SetAutomationId(recyclePage.originPicker,L"RecycleInventoryOrigin");
    list.Children().Append(recyclePage.originPicker);
    recyclePage.rows=ListView();recyclePage.rows.MinHeight(100);recyclePage.rows.MaxHeight(340);recyclePage.rows.SelectionMode(ListViewSelectionMode::Single);
    Automation::AutomationProperties::SetAutomationId(recyclePage.rows,L"RecycleScopedInventory");list.Children().Append(recyclePage.rows);
    recyclePage.alternateName=TextBox();recyclePage.alternateName.Header(box_value(label(L"Restore under another name (only if explicitly selected)",L"另存名称（仅明确选择时）")));
    Automation::AutomationProperties::SetAutomationId(recyclePage.alternateName,L"RecycleRestoreAlternateName");list.Children().Append(recyclePage.alternateName);
    recyclePage.restoreHint=raw_text(label(L"A name conflict never silently overwrites an existing file. Restoring preserves the selected logical identity.",L"同名冲突不会静默覆盖当前文件；还原保留所选逻辑文件身份。"),12);
    recyclePage.restoreHint.TextWrapping(TextWrapping::Wrap);list.Children().Append(recyclePage.restoreHint);
    auto action=[&](Button& b,wchar_t const* id,wchar_t const* en,wchar_t const* zh){
        b=button(label(en,zh));Automation::AutomationProperties::SetAutomationId(b,id);b.HorizontalAlignment(HorizontalAlignment::Stretch);list.Children().Append(b);
    };
    action(recyclePage.refresh,L"RecycleRefresh",L"Refresh workspace inventory",L"刷新工作区清单");
    action(recyclePage.preview,L"RecyclePreview",L"Preview selected item",L"预览所选项目");
    action(recyclePage.restore,L"RecycleRestore",L"Restore selected item",L"还原所选项目");
    action(recyclePage.erase,L"RecyclePermanentDelete",L"Preview permanent deletion",L"预览永久删除");
    action(recyclePage.purge,L"RecyclePurge",L"Preview and empty this workspace recycle bin",L"预览并清空本工作区回收站");
    auto warning=raw_text(label(L"Permanent deletion requires an exact owned count and size preview and separate irreversible confirmation. It never deletes current files or separate history.",
        L"永久删除须先核验自有范围实际数量和大小，再单独确认不可恢复；不会删除当前文件或独立版本历史。"),12);
    warning.TextWrapping(TextWrapping::Wrap);list.Children().Append(warning);
    result.Children().Append(setting_card(label(L"Deleted files",L"已删除文件"),label(L"Only the current workspace's qualified recycle inventory.",L"仅当前工作区已经核验的回收清单。"),list));
    // Actual transport hooks will be bound only by the owner bridge. The
    // initial layout is intentionally HOLD, not a fake empty/provider result.
    auto weak=get_weak();
    recyclePage.rows.SelectionChanged([weak](auto&&,auto&&){if(auto self=weak.get();self&&!self->quitting&&!self->rebuilding)self->recycle_page_update_access();});
    recyclePage.saveRetentionPreference=[weak]{if(auto self=weak.get();self&&!self->quitting&&!self->rebuilding)self->recycle_save_inactive_retention();};
    recyclePage.saveRetention.Click([weak](auto&&,auto&&){if(auto self=weak.get();self&&!self->quitting&&!self->rebuilding&&!self->recyclePage.busy&&self->recyclePage.saveRetentionPreference)self->recyclePage.saveRetentionPreference();});
    recyclePage.seedPolicy.Click([weak](auto&&,auto&&){if(auto self=weak.get();self&&!self->quitting&&!self->rebuilding)self->recycle_seed_owner_policy();});
    recyclePage.qualify.Click([weak](auto&&,auto&&){if(auto self=weak.get();self&&!self->quitting&&!self->rebuilding)self->recycle_page_qualify();});
    recyclePage.save.Click([weak](auto&&,auto&&){
        if(auto self=weak.get();self&&!self->quitting&&!self->rebuilding&&!self->recyclePage.busy&&self->recyclePage.savePolicy){
            if(!self->recycle_page_draft()){self->settings_message(ui::chinese()?L"保留限制、删除滞后或历史窗口无效。":L"Invalid retention limits, deletion delay or history window.",2);return;}
            self->recyclePage.savePolicy();
        }
    });
    recyclePage.refresh.Click([weak](auto&&,auto&&){if(auto self=weak.get();self&&!self->quitting&&!self->rebuilding&&!self->recyclePage.mutating&&self->recyclePage.observe){
        if(self->recyclePage.observeRefresh)self->recyclePage.observeRefresh();
        else self->recyclePage.observe();
    }});
    recyclePage.preview.Click([weak](auto&&,auto&&){if(auto self=weak.get();self&&!self->quitting&&!self->rebuilding&&!self->recyclePage.busy&&self->recyclePage.previewSelected&&recycle_settings_ui::access(self->recyclePage.snapshot,self->recyclePage.rows.SelectedIndex()>=0).preview)self->recyclePage.previewSelected();});
    recyclePage.restore.Click([weak](auto&&,auto&&){
        if(auto self=weak.get();self&&!self->quitting&&!self->rebuilding&&!self->recyclePage.busy&&self->recyclePage.restoreSelected&&
            recycle_settings_ui::access(self->recyclePage.snapshot,self->recyclePage.rows.SelectedIndex()>=0).restore){
            auto alternate=std::wstring(self->recyclePage.alternateName.Text());
            if(!alternate.empty()&&!recycle_settings_ui::alternate_leaf(alternate)){self->settings_message(ui::chinese()?L"另存名称无效；请选择单个有效文件名。":L"Invalid alternate name; enter one valid filename.",2);return;}
            self->recyclePage.restoreSelected();
        }
    });
    recyclePage.erase.Click([weak](auto&&,auto&&){if(auto self=weak.get();self&&!self->quitting&&!self->rebuilding&&!self->recyclePage.busy&&self->recyclePage.previewErase&&recycle_settings_ui::access(self->recyclePage.snapshot,self->recyclePage.rows.SelectedIndex()>=0).permanentDelete)self->recyclePage.previewErase();});
    recyclePage.purge.Click([weak](auto&&,auto&&){if(auto self=weak.get();self&&!self->quitting&&!self->rebuilding&&!self->recyclePage.busy&&self->recyclePage.previewPurge&&recycle_settings_ui::access(self->recyclePage.snapshot,false).purge)self->recyclePage.previewPurge();});
    recyclePage.observe=[weak]{if(auto self=weak.get();self&&!self->quitting&&!self->rebuilding)self->recycle_page_observe(false);};
    recyclePage.observeRefresh=[weak]{if(auto self=weak.get();self&&!self->quitting&&!self->rebuilding)self->recycle_page_observe(true);};
    recyclePage.referencePage->requestPage=[weak](auto query,auto scope,auto summary,uint64_t serial){
        if(auto self=weak.get();self&&!self->quitting&&!self->rebuilding)self->recycle_page_reference_read(std::move(query),std::move(scope),std::move(summary),serial);
    };
    recycle_page_load({});return result;
}
