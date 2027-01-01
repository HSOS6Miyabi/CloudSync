// Member of App: isolated settings page, no provider names or account-wide
// trash endpoints. Actual owner bridge supplies all facts/commands separately.
struct RecyclePageControls{
    ToggleSwitch enabled{nullptr};ComboBox strategy{nullptr},originPicker{nullptr};
    TextBox days{nullptr},maxBytes{nullptr},deleteDelay{nullptr},historyWindow{nullptr},alternateName{nullptr};
    TextBlock status{nullptr},operationEvidence{nullptr},originEvidence{nullptr},inventory{nullptr},restoreHint{nullptr},historyWindowHint{nullptr};
    ListView rows{nullptr};Button save{nullptr},refresh{nullptr},preview{nullptr},restore{nullptr},erase{nullptr},purge{nullptr};
    recycle_settings_ui::Snapshot snapshot;
    bool busy=false,loading=false;
    std::function<void()> observe,savePolicy,previewSelected,restoreSelected,previewErase,previewPurge;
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
        if(item)item.IsEnabled(strategy_selectable(p.snapshot,static_cast<Strategy>(i)));
    }
    for(auto b:{p.days,p.maxBytes,p.deleteDelay})b.IsEnabled(a.policy&&bool(p.savePolicy));
    p.historyWindow.IsEnabled(a.historyWindow&&bool(p.savePolicy));
    p.save.IsEnabled((a.policy||a.toggleOn||a.toggleOff)&&bool(p.savePolicy));
    p.refresh.IsEnabled(!p.busy&&bool(p.observe));
    // No current qualified origin inventory bridge exists. Origin selection
    // becomes interactive only with owner-scoped list callbacks; never infer
    // the historical origin from the selected deletion route.
    p.originPicker.IsEnabled(false);
    p.preview.IsEnabled(a.preview&&bool(p.previewSelected));p.restore.IsEnabled(a.restore&&bool(p.restoreSelected));
    p.alternateName.IsEnabled(a.restore&&bool(p.restoreSelected));
    p.erase.IsEnabled(a.permanentDelete&&bool(p.previewErase));p.purge.IsEnabled(a.purge&&bool(p.previewPurge));
}
void recycle_page_load(recycle_settings_ui::Snapshot const& snapshot){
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
StackPanel build_recycle_settings_page(){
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
    recyclePage.strategy=ComboBox();recyclePage.strategy.Header(box_value(label(L"Deletion strategy",L"删除策略")));
    Automation::AutomationProperties::SetAutomationId(recyclePage.strategy,L"RecycleStrategy");options.Children().Append(recyclePage.strategy);
    field(recyclePage.days,L"RecycleRetentionDays",L"Retention days (optional)",L"保留天数（可选）",ui::chinese()?L"留空：不自动清理":L"Blank: no automatic cleanup");
    field(recyclePage.maxBytes,L"RecycleRetentionMaxBytes",L"Maximum stored bytes (optional)",L"最大存储字节数（可选）",ui::chinese()?L"留空：不自动清理":L"Blank: no automatic cleanup");
    field(recyclePage.deleteDelay,L"RecycleDeleteDelaySeconds",L"Remote deletion delay (seconds)",L"远端删除滞后（秒）",L"4");
    field(recyclePage.historyWindow,L"HistoryRecentDeleteSeconds",L"Recent same-path history window (seconds)",L"近期同路径历史窗口（秒）",L"3600");
    recyclePage.historyWindowHint=raw_text(L"",12);recyclePage.historyWindowHint.TextWrapping(TextWrapping::Wrap);
    Automation::AutomationProperties::SetAutomationId(recyclePage.historyWindowHint,L"HistoryRecentWindowApplicability");
    options.Children().Append(recyclePage.historyWindowHint);
    auto explanation=raw_text(label(L"During the deletion delay a same-path rewrite replaces the current file without entering the recycle bin. History cleanup never enters recycle. With the provider-native route, packed files do not have history or recycle: member references are unlisted and garbage collected. With CloudSync-owned recycle, qualified packed history and trash use logical references, not copies of entire packs. Existing recycled items retain their original origin.",
        L"删除滞后期间同路径重写直接覆盖当前文件，不进入回收站。历史清理不进入回收站。使用原生回收路径时，已打包文件不享有历史或回收站，仅移除成员引用并由垃圾回收释放空间；使用 CloudSync 自有路径时，已打包文件可按合资格逻辑引用归档或回收，不复制整个包。已有回收项目保留原来源。"),12);
    explanation.TextWrapping(TextWrapping::Wrap);options.Children().Append(explanation);
    recyclePage.save=button(label(L"Save recycle settings",L"保存回收站设置"));Automation::AutomationProperties::SetAutomationId(recyclePage.save,L"RecycleSavePolicy");options.Children().Append(recyclePage.save);
    result.Children().Append(setting_card(label(L"Recycle policy",L"回收站策略"),label(L"Retention and history are separate from the recycle bin.",L"版本历史和回收站独立管理。"),options));
    auto list=StackPanel();list.Spacing(10);
    recyclePage.inventory=raw_text(L"",12);recyclePage.inventory.TextWrapping(TextWrapping::Wrap);list.Children().Append(recyclePage.inventory);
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
    recyclePage.save.Click([weak](auto&&,auto&&){
        if(auto self=weak.get();self&&!self->quitting&&!self->rebuilding&&!self->recyclePage.busy&&self->recyclePage.savePolicy){
            if(!self->recycle_page_draft()){self->settings_message(ui::chinese()?L"保留限制、删除滞后或历史窗口无效。":L"Invalid retention limits, deletion delay or history window.",2);return;}
            self->recyclePage.savePolicy();
        }
    });
    recyclePage.refresh.Click([weak](auto&&,auto&&){if(auto self=weak.get();self&&!self->quitting&&!self->rebuilding&&!self->recyclePage.busy&&self->recyclePage.observe)self->recyclePage.observe();});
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
    recycle_page_load({});return result;
}
