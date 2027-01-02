// Dedicated actual WinUI layout / draft fixture. Synthetic capability facts
// never leave this private SmokeIsolation process; no owner, provider,
 // remote deletion or account is contacted.
winrt::fire_and_forget smoke_recycle_settings_only(){
    using namespace recycle_settings_ui;
    auto lifetime=get_strong();winrt::apartment_context uiThread;
    unsigned cases=0,stage=0;UINT dpi=0;bool passed=false;
    unsigned predicate=0,failedPredicate=0;
    auto require=[&](bool ok){++predicate;if(!ok){failedPredicate=predicate;throw std::runtime_error("recycle UI fixture assertion");}};
    try{
        require(smoke&&smokeRecycleOnly&&!smokeDirectory.empty()&&profileId.starts_with(L"smoke-")&&!child&&fs::equivalent(fs::path(local_app_data()),smokeDirectory));
        auto host=settings.Content().as<Grid>();
        for(auto const& language:{std::wstring(L"en-US"),std::wstring(L"zh-CN")}){
            ui::set_language(language);
            for(int width:{940,640}){
                fit_settings(settings,width,width==940?740:540);host.Children().Clear();
                auto actual=build_recycle_settings_page();host.Children().Append(make_vertical_scroll(actual));
                co_await winrt::resume_after(std::chrono::milliseconds(150));co_await uiThread;
                auto& v=recyclePage;
                stage=1;predicate=0;
                // ScrollViewer may finish its first measure on the next UI turn.
                v.enabled.StartBringIntoView();
                for(int i=0;i<50&&(v.enabled.ActualWidth()<=0||v.strategy.ActualWidth()<=0);++i){host.UpdateLayout();co_await winrt::resume_after(std::chrono::milliseconds(20));co_await uiThread;}
                require(v.enabled.ActualWidth()>0);require(v.strategy.ActualWidth()>0);
                require(!v.enabled.IsEnabled());require(!v.save.IsEnabled());require(!v.purge.IsEnabled());require(!v.originPicker.IsEnabled());require(v.qualify&&!v.qualify.IsEnabled());
                require(v.strategy.SelectedIndex()==0);require(v.deleteDelay.Text()==L"4");require(v.historyWindow.Text()==L"3600");require(v.seedPolicy&&!v.seedPolicy.IsEnabled());++cases;
                // Exact synthetic readiness envelopes exercise the shared
                // predicate and wire, never invoking the owner or a probe.
                {
                    using Q=owner_qualification_ui::Kind;
                    using J=owner_qualification_ui::J;
                    auto none=J::Parse(LR"({})");
                    auto denied=J::Parse(LR"({"qualification_preview_supported":false,"qualification_purposes":["managed_recycle","history_move_and_archive"]})");
                    auto history=J::Parse(LR"({"qualification_preview_supported":true,"qualification_purposes":["history_move_and_archive"]})");
                    auto both=J::Parse(LR"({"qualification_preview_supported":true,"qualification_purposes":["managed_recycle","history_move_and_archive"]})");
                    require(!owner_qualification_ui::supports(none,Q::Recycle)&&!owner_qualification_ui::supports(denied,Q::History));
                    require(owner_qualification_ui::supports(history,Q::History)&&!owner_qualification_ui::supports(history,Q::Recycle));
                    require(owner_qualification_ui::supports(both,Q::History)&&owner_qualification_ui::supports(both,Q::Recycle));
                    owner_qualification_ui::Binding binding{L"synthetic-root",L"synthetic-state",L"synthetic-config",{1,2,3},true};
                    owner_qualification_ui::Purpose proposed{Q::History,10,{},{}};
                    auto preview=owner_qualification_ui::request(binding,proposed);
                    require(preview.GetNamedString(L"action")==L"qualification-preview"&&!preview.HasKey(L"confirm_synthetic_probe")&&!preview.HasKey(L"qualification_preview_token"));
                    auto confirm=owner_qualification_ui::request(binding,proposed,std::wstring(64,L'a'));
                    require(confirm.GetNamedString(L"action")==L"qualification-confirm"&&confirm.GetNamedBoolean(L"confirm_synthetic_probe")&&confirm.GetNamedString(L"qualification_preview_token")==hstring(std::wstring(64,L'a')));
                    auto purpose=preview.GetNamedObject(L"qualification_purpose");
                    require(purpose.GetNamedString(L"purpose")==L"history_move_and_archive"&&purpose.GetNamedNumber(L"max_versions")==10);
                    proposed.maxVersions=0;require(!owner_qualification_ui::valid(proposed));
                    {
                        // No live owner call: management-policy is a separate
                        // synthetic wire contract, never inferred from probe.
                        namespace M=owner_management_policy_ui;
                        M::Change change{Q::History,true,10,recycle_settings_ui::Strategy::ProviderDefault,{},{}};
                        owner_qualification_ui::Receipt receipt{binding,{Q::History,10,{},{}},std::wstring(64,L'a'),100};
                        require(M::proof_matches(change,binding,receipt,200));
                        require(!M::proof_matches(change,binding,receipt,600100));
                        auto changed=binding;changed.revision.control++;require(!M::proof_matches(change,changed,receipt,200));
                        auto request=M::request(binding,change,receipt,200);
                        require(request.GetNamedString(L"action")==L"management-policy-preview"&&!request.HasKey(L"confirm_management_policy_change"));
                        auto reply=J::Parse(LR"({"change":{"kind":"history","enabled":true,"max_versions":10},"probe_proof":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","preview_token":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","confirmation_required":true,"native_warning_required":true,"changes_policy":true,"deletes_payload":false,"expected_control_generation":1,"expected_revision":2,"expected_split_revision":3,"expires_seconds":120})");
                        auto preview=M::parse_preview(reply,binding,change,receipt,200);require(preview&&preview->nativeWarning);
                        bool rejected=false;try{(void)M::request(binding,change,receipt,200,preview,true,false);}catch(...){rejected=true;}require(rejected);
                        auto confirm=M::request(binding,change,receipt,200,preview,true,true);
                        require(confirm.GetNamedBoolean(L"confirm_management_policy_change")&&confirm.GetNamedBoolean(L"confirm_management_native_warning"));
                        reply.Insert(L"deletes_payload",owner_qualification_ui::V::CreateBooleanValue(true));require(!M::parse_preview(reply,binding,change,receipt,200));
                        change.enabled=false;require(!M::proof_matches(change,binding,receipt,200)&&M::proof_matches(change,binding,{},200));
                        auto absent=binding;absent.revision={};
                        auto seed=J::Parse(LR"({"initial_policy_seed_supported":true,"expected_control_generation":0,"expected_revision":0,"expected_split_revision":0})");
                        require(M::seed_supported(seed,absent)&&!M::seed_supported(seed,binding));
                        auto ask=M::seed_request(absent);require(ask.GetNamedString(L"action")==L"initialize-owner-policy"&&!ask.HasKey(L"management_policy_change"));
                        require(!M::seed_applied(seed)&&M::seed_applied(J::Parse(LR"({"expected_control_generation":1,"expected_revision":1,"expected_split_revision":0})")));
                        // Real button gate with synthetic binding; never invoke the
                        // production recycle seed callback from this fixture.
                        v.seedBinding=absent;recycle_page_update_access();
                        require(v.seedPolicy.IsEnabled()&&!v.enabled.IsEnabled()&&!v.save.IsEnabled()&&!v.purge.IsEnabled());
                        v.busy=true;recycle_page_update_access();require(!v.seedPolicy.IsEnabled());
                        v.busy=false;v.seedBinding={};recycle_page_update_access();require(!v.seedPolicy.IsEnabled());
                        seed.Insert(L"initial_policy_seed_supported",owner_qualification_ui::V::CreateBooleanValue(false));require(!M::seed_supported(seed,absent));
                        auto inactive=J::Parse(LR"({"management_policy_inactive_retention_supported":true,"expected_control_generation":1,"expected_revision":2,"expected_split_revision":3})");
                        require(M::inactive_retention_supported(inactive,binding)&&!M::inactive_retention_supported(inactive,absent));
                        M::Change preference;preference.kind=Q::History;preference.inactivePreference=true;preference.maxVersions=7;
                        auto pref=M::request(binding,preference,{},200);auto preferenceJson=pref.GetNamedObject(L"management_policy_change");
                        require(preferenceJson.GetNamedString(L"kind")==L"configure_inactive_history_retention"&&!preferenceJson.HasKey(L"enabled")&&!pref.HasKey(L"management_probe_proof"));
                        auto terminal=J::Parse(LR"({"changes_policy":true,"deletes_payload":false,"processor_enabled":false,"native_provider_retention_changed":false,"history_max_versions":7,"recycle_retention":{},"expected_control_generation":2,"expected_revision":2,"expected_split_revision":3})");
                        require(M::inactive_retention_applied(terminal,binding,preference));
                        terminal.Insert(L"processor_enabled",owner_qualification_ui::V::CreateBooleanValue(true));require(!M::inactive_retention_applied(terminal,binding,preference));
                        preference.kind=Q::Recycle;preference.maxVersions.reset();preference.retentionDays=9;
                        pref=M::request(binding,preference,{},200);preferenceJson=pref.GetNamedObject(L"management_policy_change");
                        require(preferenceJson.GetNamedString(L"kind")==L"configure_inactive_recycle_retention"&&!preferenceJson.HasKey(L"enabled")&&!preferenceJson.HasKey(L"strategy"));
                        // Actual UI controls: only preference inputs become editable
                        // with synthetic positive readiness; no activation/route/GC.
                        v.retentionBinding=binding;recycle_page_update_access();
                        require(v.saveRetention.IsEnabled()&&v.days.IsEnabled()&&v.maxBytes.IsEnabled());
                        require(!v.enabled.IsEnabled()&&!v.strategy.IsEnabled()&&!v.deleteDelay.IsEnabled()&&!v.purge.IsEnabled()&&!v.save.IsEnabled());
                        v.retentionBinding={};recycle_page_update_access();require(!v.saveRetention.IsEnabled()&&!v.days.IsEnabled());
                    }
                }
                // Synthetic scoped state mocked only at the presentation
                // boundary, not a real provider or actual owner capability.
                unsigned sent=0;v.savePolicy=[&]{++sent;};
                Snapshot native;native.observed=native.ownerQualified=native.policyEditable=true;
                native.native=Presence::Present;native.route=Route::NativeRequired;native.effectiveEnabled=true;native.selectedStrategy=Strategy::NativeProvider;
                native.canToggleOff=true;native.canSelectNative=true;native.canSelectManaged=true;
                native.recentReactivation=RecentReactivation::NotApplicableNative;
                stage=2;predicate=0;recycle_page_load(native);
                require(v.strategy.Items().Size()==3&&v.strategy.SelectedIndex()==0&&v.strategy.IsEnabled()&&v.deleteDelay.IsEnabled()&&!v.historyWindow.IsEnabled());
                require(v.strategy.Items().GetAt(2).as<ComboBoxItem>().IsEnabled());
                v.strategy.SelectedIndex(2);v.deleteDelay.Text(L"7");auto draft=recycle_page_draft();
                require(draft&&draft->strategy==Strategy::MoveToOwnedTrash&&draft->deleteDelaySeconds==7&&draft->historyRecentSeconds==3600&&sent==0);++cases;
                stage=3;predicate=0;auto own=native;own.route=Route::ManagedEnabled;own.selectedStrategy=Strategy::MoveToOwnedTrash;own.policy.strategy=Strategy::MoveToOwnedTrash;
                own.operations.send=own.operations.restore=Evidence::Qualified;own.recentReactivation=RecentReactivation::Active;
                recycle_page_load(own);require(v.strategy.SelectedIndex()==2&&v.historyWindow.IsEnabled()&&v.deleteDelay.IsEnabled());
                v.historyWindow.Text(L"7200");draft=recycle_page_draft();require(draft&&draft->historyRecentSeconds==7200);++cases;
                stage=4;predicate=0;own.route=Route::ManagedOff;own.effectiveEnabled=false;own.policy.requested=false;own.recentReactivation=RecentReactivation::NotApplicableDisabled;
                recycle_page_load(own);require(!v.enabled.IsOn()&&!v.historyWindow.IsEnabled()&&v.deleteDelay.IsEnabled()&&!v.purge.IsEnabled());
                v.historyWindow.Text(L"9999");draft=recycle_page_draft();require(draft&&draft->historyRecentSeconds==3600);++cases;
                stage=5;predicate=0;own.policy.strategyKnown=false;recycle_page_load(own);require(v.strategy.SelectedIndex()==-1&&!v.strategy.IsEnabled()&&!v.save.IsEnabled()&&!v.purge.IsEnabled());++cases;
                // No production packing controls are altered by selecting
                // recycle; check both origin selectors are separately visible
                // but cannot dispatch to a fabricated inventory.
                stage=6;predicate=0;require(v.originPicker.Items().Size()==2&&!v.originPicker.IsEnabled()&&sent==0);++cases;
                stage=7;predicate=0;
                namespace RI=reference_inventory_ui;
                auto verified=RI::J::Parse(LR"({"reference_inventory_state":"verified_readonly","reference_inventory_origin":"cloudsync_owned_pack_reference","reference_management_mutation_supported":false,"reference_inventory":{"head_generation":7,"head_pointer_digest":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","selected_history_versions":3,"selected_trash_groups":19,"selected_trash_members":27,"complete_for_selected_scope":true}})");
                auto observedRef=RI::decode(verified);require(observedRef.state==RI::State::VerifiedReadonly&&observedRef.trashGroups==19&&observedRef.trashMembers==27);
                Snapshot readonly;readonly.observed=readonly.ownerQualified=true;readonly.completeInventory=false;readonly.policyEditable=false;
                recycle_page_load(readonly,observedRef);
                auto ordinaryLabel=v.inventory.Text();
                auto referenceLabel=std::wstring(v.referenceInventory.Text());
                require(v.referenceInventory.Visibility()==Visibility::Visible&&referenceLabel.find(L"19")!=std::wstring::npos&&referenceLabel.find(L"27")!=std::wstring::npos);
                require(!v.preview.IsEnabled()&&!v.restore.IsEnabled()&&!v.erase.IsEnabled()&&!v.purge.IsEnabled()&&!v.originPicker.IsEnabled());
                auto hold=RI::J::Parse(LR"({"reference_inventory_state":"hold","reference_inventory_origin":"cloudsync_owned_pack_reference","reference_management_mutation_supported":false,"reference_inventory":null})");
                recycle_page_load(readonly,RI::decode(hold));
                require(v.inventory.Text()==ordinaryLabel&&std::wstring(v.referenceInventory.Text()).find(ui::chinese()?L"数量未知":L"count unknown")!=std::wstring::npos);
                require(std::wstring(v.referenceInventory.Text()).find(L"19")==std::wstring::npos&&!v.purge.IsEnabled());
                auto body=verified.GetNamedObject(L"reference_inventory");
                body.Insert(L"selected_trash_groups",owner_qualification_ui::V::CreateNumberValue(0));
                body.Insert(L"selected_trash_members",owner_qualification_ui::V::CreateNumberValue(0));
                auto zero=RI::decode(verified);require(zero.state==RI::State::VerifiedReadonly&&zero.trashGroups==0&&zero.trashMembers==0);
                recycle_page_load(readonly,zero);require(std::wstring(v.referenceInventory.Text()).find(L"0")!=std::wstring::npos&&!v.restore.IsEnabled());
                body.Insert(L"selected_trash_members",owner_qualification_ui::V::CreateNumberValue(1));
                require(RI::decode(verified).state==RI::State::Hold);
                recycle_page_load({});require(v.referenceInventory.Visibility()==Visibility::Collapsed&&sent==0);
                ++cases;
                stage=8;predicate=0;
                namespace RP=reference_page_ui;namespace PF=reference_page_ui_fixture;
                auto list=v.referencePage;require(bool(list));
                auto scope=PF::scope();auto summary=RI::decode(PF::summary());
                recycle_page_load(readonly,RI::decode(PF::summary(false,false)),scope);
                require(!list->load.IsEnabled()&&list->rows.Items().Size()==0);
                unsigned reads=0;bool callbackOK=true;
                list->requestPage=[&](auto q,auto b,auto sum,uint64_t serial){
                    ++reads;callbackOK=callbackOK&&PF::request_exact(q,b,sum);
                    list->finish(serial,RP::decode(PF::page(q,sum.trashGroups==0),sum,b,q));
                };
                recycle_page_load(readonly,summary,scope);require(list->load.IsEnabled()&&!list->details.IsEnabled());
                auto invoke=[](Button const& button){
                    auto peer=Automation::Peers::FrameworkElementAutomationPeer::CreatePeerForElement(button);
                    auto provider=peer.GetPattern(Automation::Peers::PatternInterface::Invoke).try_as<Automation::Provider::IInvokeProvider>();
                    if(!provider)throw std::runtime_error("fixture invoke unavailable");provider.Invoke();
                };
                list->load.StartBringIntoView();host.UpdateLayout();
                for(int i=0;i<50&&list->load.ActualWidth()<=0;++i){co_await winrt::resume_after(std::chrono::milliseconds(20));co_await uiThread;host.UpdateLayout();}
                require(list->load.ActualWidth()>0&&Automation::AutomationProperties::GetAutomationId(list->load)==L"RecyclePackedReferenceLoad");
                invoke(list->load);
                for(int i=0;i<50&&reads<1;++i){co_await winrt::resume_after(std::chrono::milliseconds(20));co_await uiThread;}
                require(reads==1&&callbackOK&&list->rows.Items().Size()==1&&v.rows.Items().Size()==0&&!v.restore.IsEnabled()&&!v.preview.IsEnabled());
                auto row=list->rows.Items().GetAt(0).as<TextBlock>();
                require(std::wstring(row.Text()).find(ui::chinese()?L"占用空间未知":L"stored size unknown")!=std::wstring::npos&&
                    std::wstring(row.Text()).find(ui::chinese()?L"回收时间未知":L"deletion time unknown")!=std::wstring::npos);
                list->rows.SelectedIndex(0);list->refresh_controls();require(list->details.IsEnabled());
                list->details.StartBringIntoView();host.UpdateLayout();invoke(list->details);
                for(int i=0;i<50&&reads<2;++i){co_await winrt::resume_after(std::chrono::milliseconds(20));co_await uiThread;}
                require(reads==2&&callbackOK&&list->current.kind==RP::Kind::TrashMembers&&list->page&& !list->page->rows[0].wasCurrent&&list->next.IsEnabled());
                list->next.StartBringIntoView();host.UpdateLayout();invoke(list->next);
                for(int i=0;i<50&&reads<3;++i){co_await winrt::resume_after(std::chrono::milliseconds(20));co_await uiThread;}
                require(reads==3&&callbackOK&&list->page&&list->page->rows[0].wasCurrent&&list->page->rows[0].revision==2&&!list->next.IsEnabled());
                require(!v.restore.IsEnabled()&&!v.erase.IsEnabled()&&!v.purge.IsEnabled()&&!v.preview.IsEnabled()&&list->back.IsEnabled());
                auto q=list->root_query();auto bad=PF::page(q);
                bad.GetNamedObject(L"reference_page").Insert(L"origin",RP::V::CreateStringValue(L"native"));require(!RP::decode(bad,summary,scope,q));
                bad=PF::page(q);bad.GetNamedObject(L"reference_page").Insert(L"permanent_delete_qualified",RP::V::CreateBooleanValue(true));require(!RP::decode(bad,summary,scope,q));
                bad=PF::page(q);bad.GetNamedObject(L"reference_page").GetNamedArray(L"rows").GetObjectAt(0).Insert(L"stored_bytes",RP::V::CreateNumberValue(0));
                require(!RP::decode(bad,summary,scope,q));
                auto oldSerial=list->serial;recycle_page_load(readonly,summary,PF::scope(L"changed-root"));
                list->finish(oldSerial,RP::decode(PF::page(q),summary,scope,q));require(list->rows.Items().Size()==0&&!list->details.IsEnabled());
                auto empty=RI::decode(PF::summary(true));recycle_page_load(readonly,empty,scope);list->dispatch(q);
                require(reads==4&&callbackOK&&list->rows.Items().Size()==0&&
                    std::wstring(list->status.Text()).find(ui::chinese()?L"没有此类引用":L"No matching references")!=std::wstring::npos);
                recycle_page_load(readonly,RI::held());require(list->rows.Items().Size()==0&&!list->load.IsEnabled()&&
                    std::wstring(list->status.Text()).find(ui::chinese()?L"数量未知":L"count unknown")!=std::wstring::npos);
                list->requestPage={};recycle_page_load({});require(list->root.Visibility()==Visibility::Collapsed);
                ++cases;
                // Actual recycle controls, synthetic observe callback only. No provider/owner.
                stage=9;predicate=0;
                unsigned refreshCalls=0;
                auto syntheticObserve=[&]{++refreshCalls;recycle_page_cancel_inflight();v.activeCancel=std::make_shared<std::atomic<bool>>(false);v.busy=true;recycle_page_update_access();};
                // The actual Refresh click prefers observeRefresh; replace
                // both callbacks with the same owned synthetic handler.
                v.observe=syntheticObserve;v.observeRefresh=syntheticObserve;
                auto oldCancel=std::make_shared<std::atomic<bool>>(false);v.activeCancel=oldCancel;v.busy=true;v.mutating=false;recycle_page_update_access();
                require(v.refresh.IsEnabled()&&v.loadingBar.IsIndeterminate()&&v.loadingBar.Visibility()==Visibility::Visible);
                v.refresh.StartBringIntoView();host.UpdateLayout();
                for(int i=0;i<50&&v.refresh.ActualWidth()<=0;++i){co_await winrt::resume_after(std::chrono::milliseconds(20));co_await uiThread;host.UpdateLayout();}
                require(v.refresh.ActualWidth()>0&&Automation::AutomationProperties::GetAutomationId(v.loadingBar)==L"RecycleLoadingBar");
                auto priorEpoch=recyclePageEpoch;invoke(v.refresh);
                for(int i=0;i<50&&refreshCalls<1;++i){co_await winrt::resume_after(std::chrono::milliseconds(20));co_await uiThread;}
                require(refreshCalls==1&&oldCancel->load(std::memory_order_acquire)&&recyclePageEpoch>priorEpoch&&v.busy&&v.activeCancel&&!v.activeCancel->load(std::memory_order_acquire));++cases;
                stage=10;predicate=0;
                recycle_page_update_snapshot_meta(1700000000000ULL,7,true,L"row_cap_exceeded");
                require(v.snapshotStatus.Visibility()==Visibility::Visible&&std::wstring(v.snapshotStatus.Text()).find(ui::chinese()?L"代次 #7":L"Epoch #7")!=std::wstring::npos);
                require(Automation::AutomationProperties::GetAutomationId(v.snapshotStatus)==L"RecycleSnapshotStatus"&&v.snapshotTruncated&&v.snapshotDegradedReason==L"row_cap_exceeded");
                auto active=v.activeCancel;recycle_page_workspace_changed();
                require(active->load(std::memory_order_acquire)&&!v.busy&&v.loadingBar.Visibility()==Visibility::Collapsed&&v.snapshotStatus.Visibility()==Visibility::Collapsed&&!v.snapshotEpoch);++cases;
                stage=11;predicate=0;
                v.mutating=true;v.busy=true;v.activeCancel=std::make_shared<std::atomic<bool>>(false);auto mutation=v.activeCancel;recycle_page_update_access();
                require(!v.refresh.IsEnabled()&&v.loadingBar.IsIndeterminate());recycle_page_cancel_inflight();
                require(mutation->load(std::memory_order_acquire)&&v.busy&&v.mutating&&!v.refresh.IsEnabled());
                v.mutating=false;v.busy=false;v.observe={};v.observeRefresh={};recycle_page_update_access();require(v.loadingBar.Visibility()==Visibility::Collapsed);++cases;
            }
        }
        dpi=GetDpiForWindow(hwnd(settings));require(cases==44&&dpi>0);passed=true;
    }catch(...){trace("recycle settings fixture: fixed assertion failure");}
    recyclePage.savePolicy={};recyclePage.observe={};recyclePage.observeRefresh={};
    wchar_t path[32768]{};auto n=GetEnvironmentVariableW(L"CLOUDSYNC_UI_TEST_RESULT",path,32768);
    if(n&&n<32768){
        auto file=CreateFileW(path,GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr);
        if(file!=INVALID_HANDLE_VALUE){
            auto data=std::string(passed?"PASS:":"FAIL:")+" recycle_ui cases="+std::to_string(cases)+" stage="+std::to_string(stage)+" dpi="+std::to_string(dpi)+" predicate="+std::to_string(failedPredicate)+" last="+std::to_string(predicate)+"\n";
            DWORD written=0;auto ok=WriteFile(file,data.data(),static_cast<DWORD>(data.size()),&written,nullptr)&&written==data.size()&&FlushFileBuffers(file);
            CloseHandle(file);passed=passed&&ok;
        }else passed=false;
    }else passed=false;
    smokePassed=passed;try{settings.Close();}catch(...){smokePassed=false;}Application::Current().Exit();
}
