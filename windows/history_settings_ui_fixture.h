// Actual embedded Preprocessors page in standard SmokeIsolation. Only the
// presentation inputs and callbacks are synthetic; no real backend/owner.
winrt::fire_and_forget smoke_history_settings_only(){
    using namespace processor_history_ui;
    auto lifetime=get_strong();winrt::apartment_context uiThread;
    unsigned cases=0,stage=0,predicate=0,failed=0;UINT dpi=0;bool passed=false;
    auto require=[&](bool ok){++predicate;if(!ok){failed=predicate;throw std::runtime_error("history fixture assertion");}};
    try{
        require(smoke&&smokeHistoryOnly&&!smokeDirectory.empty()&&profileId.starts_with(L"smoke-")&&!child&&fs::equivalent(fs::path(local_app_data()),smokeDirectory));
        auto host=settings.Content().as<Grid>();
        for(auto const& language:{std::wstring(L"en-US"),std::wstring(L"zh-CN")}){
            ui::set_language(language);
            for(int width:{940,640}){
                fit_settings(settings,width,width==940?740:540);host.Children().Clear();
                auto embedded=processor_policy_ui::build_embedded_page(settings);
                auto state=embedded->state;auto panel=state->historyPanel;
                // Make the actual configured surface visible; do not call
                // refresh(), which would issue a real policy request.
                state->workspace=smokeDirectory/L"history-synthetic-root";
                state->stateDir=smokeDirectory/L"history-synthetic-state";
                state->update_configured_visibility();
                host.Children().Append(make_vertical_scroll(embedded->root));
                stage=1;predicate=0;require(bool(panel));panel->enable.StartBringIntoView();
                for(int i=0;i<50&&panel->enable.ActualWidth()<=0;++i){host.UpdateLayout();co_await winrt::resume_after(std::chrono::milliseconds(20));co_await uiThread;}
                require(panel->enable.ActualWidth()>0);require(panel->strategy.ActualWidth()>0);
                require(Automation::AutomationProperties::GetAutomationId(embedded->root)==L"PreprocessorsSettingsPage");
                require(panel->root.Parent().try_as<Grid>()!=nullptr);
                require(!panel->enable.IsOn()&&!panel->enable.IsEnabled());require(panel->strategy.Items().Size()==1&&panel->strategy.SelectedIndex()==0);
                require(panel->maximum.Text().empty()&&!panel->maximum.IsEnabled());
                require(!panel->manage.IsEnabled()&&!panel->qualify.IsEnabled()&&!panel->qualificationMaximum.IsEnabled());
                require(panel->seedPolicy&&!panel->seedPolicy.IsEnabled());
                // OP11 wire/controls stay entirely synthetic; do not invoke
                // the real activate button on the test workspace.
                namespace IR=initial_route_owner_ui;
                require(state->initialRouteEnable&&!state->initialRouteEnable.IsEnabled()&&state->initialRouteEnable.Visibility()==Visibility::Collapsed);
                state->modeLabel=ui::tr(L"Standard storage (one-way)");state->storageConfig=L"owned-synthetic-config";state->isConnected=true;state->update_initial_route_controls();
                auto initialScope=state->initial_route_binding();require(IR::bound(initialScope)&&state->initialRouteEnable.IsEnabled()&&state->initialRouteEnable.Visibility()==Visibility::Visible);
                require(Automation::AutomationProperties::GetAutomationId(state->initialRouteEnable)==L"InitialRouteActivate");
                auto observe=IR::observe_request(initialScope);require(observe.GetNamedString(L"action")==L"initial-route-observe"&&observe.GetNamedNumber(L"expected_control_generation")==0&&!observe.HasKey(L"initial_route_selection")&&!observe.HasKey(L"confirm_initial_route_activation"));
                auto response=IR::J::Parse(LR"({"eligible":true,"workspace_key_required":true,"workspace_key_ready":true,"qualification_still_required":true,"experimental_packing":true,"layout_irreversible":true,"expected_control_generation":2,"expected_revision":1,"expected_split_revision":1})");
                auto observed=IR::observed(response,initialScope);require(observed&&observed->revision.control==2);
                response.Insert(L"workspace_key_ready",IR::V::CreateBooleanValue(false));require(!IR::observed(response,initialScope));
                IR::Selection selection{true,IR::Format::Rclone,1024*IR::mib,256*IR::mib,16*IR::mib};
                require(IR::valid(selection)&&!IR::valid(IR::Selection{})&&!IR::positive_mib(L"257",256)&&IR::positive_mib(L"256",256)==256*IR::mib);
                auto previewRequest=IR::preview_request(*observed,selection);
                require(previewRequest.GetNamedString(L"action")==L"initial-route-preview"&&IR::same_selection(previewRequest.GetNamedObject(L"initial_route_selection"),selection)&&!previewRequest.HasKey(L"confirm_initial_route_activation"));
                auto previewReply=IR::J::Parse(LR"({"preview_token":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","confirmation_required":true,"qualification_writes_after_confirm":true,"layout_irreversible":true,"experimental_packing":true,"expires_seconds":120,"expected_control_generation":2,"expected_revision":1,"expected_split_revision":1})");
                previewReply.Insert(L"selection",IR::selection_json(selection));auto preview=IR::decoded_preview(previewReply,*observed,selection,1000,1200);require(preview.has_value());
                auto confirm=IR::confirm_request(*preview,*observed,selection,true,1300);require(confirm&&confirm->GetNamedString(L"action")==L"initial-route-confirm"&&confirm->GetNamedBoolean(L"confirm_initial_route_activation")&&IR::same_selection(confirm->GetNamedObject(L"initial_route_selection"),selection));
                auto other=*observed;other.root=L"another-synthetic-root";auto changedSelection=selection;changedSelection.packTarget=8*IR::mib;
                require(!IR::confirm_request(*preview,*observed,selection,false,1300)&&!IR::confirm_request(*preview,other,selection,true,1300)&&!IR::confirm_request(*preview,*observed,changedSelection,true,1300)&&!IR::confirm_request(*preview,*observed,selection,true,121000));
                auto activated=IR::J::Parse(LR"({"activated":true,"phase":2,"experimental_packing":true,"expected_control_generation":3,"expected_revision":2,"expected_split_revision":1})");
                require(IR::applied(activated,*preview));activated.Insert(L"expected_control_generation",IR::V::CreateNumberValue(2));require(!IR::applied(activated,*preview));
                state->initialRouteAttemptScope=initialScope;state->update_initial_route_controls();require(!state->initialRouteEnable.IsEnabled());
                state->initialRouteAttemptScope.reset();state->storageConfig.clear();state->modeLabel.clear();state->isConnected=false;state->update_initial_route_controls();
                require(!state->initialRouteEnable.IsEnabled()&&state->initialRouteEnable.Visibility()==Visibility::Collapsed);
                auto inventory=std::wstring(panel->inventoryStatus.Text());
                require(inventory.find(ui::chinese()?L"不表示归档为零":L"does not mean there are zero")!=std::wstring::npos);
                require(state->splitChecksumEnabled&&!state->splitChecksumEnabled.IsChecked().Value()&&!state->splitChecksumEnabled.IsEnabled());
                require(state->splitChecksumRclone.Items().Size()==2&&!state->splitChecksumRefresh.IsEnabled()&&!state->splitChecksumSave.IsEnabled());
                namespace C=split_checksum_owner_ui;
                C::Binding cscope{L"root",L"state",L"storage",{1,2,3},true};
                auto q=C::request(cscope);require(q.GetNamedString(L"action")==L"checksum-compatibility-observe"&&!q.HasKey(L"split_checksum_compatibility"));
                auto visible=C::J::Parse(LR"({"expected_control_generation":1,"expected_revision":2,"expected_split_revision":3,"split_checksum_compatibility":"off","split_checksum_compatibility_editable":true,"split_checksum_preference_only":true})");
                auto owner=C::decode(visible,cscope);require(owner.confirmed&&owner.editable&&owner.preferenceOnly&&owner.value==L"off");
                auto next=C::request(cscope,C::draft(true,1));require(next.GetNamedString(L"action")==L"checksum-compatibility-set"&&next.GetNamedString(L"split_checksum_compatibility")==L"rclone_sha1_open_list_sha256");
                require(!C::applied(visible,owner,L"rclone_sha1_open_list_sha256").confirmed);
                visible.Insert(L"expected_control_generation",C::V::CreateNumberValue(2));visible.Insert(L"expected_split_revision",C::V::CreateNumberValue(4));
                visible.Insert(L"split_checksum_compatibility",C::V::CreateStringValue(L"rclone_sha1_open_list_sha256"));
                require(C::applied(visible,owner,L"rclone_sha1_open_list_sha256").confirmed&&!C::decode(visible,cscope).confirmed);
                visible.Insert(L"split_checksum_preference_only",C::V::CreateBooleanValue(false));
                require(!C::applied(visible,owner,L"rclone_sha1_open_list_sha256").confirmed);
                auto packTitle=state->defaultPack.Header().try_as<TextBlock>();require(bool(packTitle));
                require(std::wstring(packTitle.Text()).find(ui::chinese()?L"实验性特性":L"Experimental")!=std::wstring::npos);
                auto scopeNotice=[&](){
                    for(auto const& c:panel->root.Children())if(auto text=c.try_as<TextBlock>();text&&Automation::AutomationProperties::GetAutomationId(text)==L"HistoryPackingScopeNotice")return std::wstring(text.Text());
                    return std::wstring{};
                }();
                require(scopeNotice.find(ui::chinese()?L"已打包文件不享有历史或回收站":L"packed files have neither history nor recycle")!=std::wstring::npos);++cases;
                stage=2;predicate=0;
                Capability native{true,false,true,true,true,NativeHistory::Native};
                State off,on;on.enabled=true;on.maxVersions=10;
                panel->load(off,native,false);require(!panel->enable.IsEnabled()&&!panel->manage.IsEnabled());
                require(decide(off,on,native,false,false,false)==Decision::Hold);
                // Only synthetic presentation authority, never production.
                panel->load(off,native,true);require(panel->enable.IsEnabled()&&!panel->enable.IsOn());
                require(decide(off,on,native,true,false,false)==Decision::NeedNativeConfirmation);
                require(decide(off,on,native,true,true,false)==Decision::NeedRetentionPreview);
                require(decide(off,on,native,true,true,true)==Decision::Ready);
                require(!panel->committed.enabled);++cases;
                stage=3;predicate=0;
                unsigned purgePreview=0,probeRequests=0;
                panel->requestPurgePreview=[&]{++purgePreview;};panel->load(off,native,true);
                require(panel->manage.IsEnabled()&&!panel->enable.IsOn());
                auto invoke=[](Button const& button){
                    auto peer=Automation::Peers::FrameworkElementAutomationPeer::CreatePeerForElement(button);
                    auto provider=peer.GetPattern(Automation::Peers::PatternInterface::Invoke).try_as<Automation::Provider::IInvokeProvider>();
                    if(!provider)throw std::runtime_error("fixture invoke unavailable");provider.Invoke();
                };
                panel->manage.StartBringIntoView();host.UpdateLayout();invoke(panel->manage);
                for(int i=0;i<50&&purgePreview==0;++i){co_await winrt::resume_after(std::chrono::milliseconds(20));co_await uiThread;}
                require(purgePreview==1&&!panel->committed.enabled);
                panel->requestPurgePreview={};panel->load(off,native,false);require(!panel->manage.IsEnabled());++cases;
                stage=4;predicate=0;
                panel->load_recent(3600,L"active");require(panel->recentWindow.Text()==L"3600"&&!panel->recentWindow.IsEnabled());
                require(std::wstring(panel->recentHint.Text()).find(ui::chinese()?L"组合生效":L"combination active")!=std::wstring::npos);
                panel->load_recent(7200,L"not_applicable_native");require(panel->recentWindow.Text()==L"7200"&&!panel->recentWindow.IsEnabled());
                require(std::wstring(panel->recentHint.Text()).find(ui::chinese()?L"不使用近期窗口":L"does not use")!=std::wstring::npos);
                panel->load_recent(7200,L"not_applicable_disabled");require(panel->recentWindow.Text()==L"7200"&&!panel->recentWindow.IsEnabled());
                panel->load_recent(7200,L"unqualified");require(panel->recentWindow.Text()==L"7200"&&!panel->recentWindow.IsEnabled());++cases;
                stage=5;predicate=0;
                using namespace owner_qualification_ui;
                unsigned retentionRequests=0;
                panel->requestRetention=[&]{++retentionRequests;};panel->retentionAvailable=true;panel->refresh();
                require(panel->maximum.IsEnabled()&&panel->saveRetention.IsEnabled()&&!panel->enable.IsEnabled()&&!panel->manage.IsEnabled());
                panel->maximum.Text(L"7");
                panel->saveRetention.StartBringIntoView();host.UpdateLayout();invoke(panel->saveRetention);
                for(int i=0;i<50&&retentionRequests==0;++i){co_await winrt::resume_after(std::chrono::milliseconds(20));co_await uiThread;}
                require(retentionRequests==1&&!panel->committed.maxVersions&&!panel->committed.enabled);
                panel->retentionAvailable=false;panel->requestRetention={};panel->load(off,native,false);
                require(!panel->saveRetention.IsEnabled()&&!panel->maximum.IsEnabled());
                panel->requestQualification=[&]{++probeRequests;};
                auto absent=J::Parse(LR"({})"),positive=J::Parse(LR"({"qualification_preview_supported":true,"qualification_purposes":["history_move_and_archive"]})");
                panel->qualificationAvailable=supports(absent,Kind::History);panel->refresh();
                require(!panel->qualify.IsEnabled()&&!panel->qualificationMaximum.IsEnabled());
                panel->qualificationAvailable=supports(positive,Kind::History);panel->refresh();
                require(panel->qualify.IsEnabled()&&panel->qualificationMaximum.IsEnabled()&&panel->qualificationMaximum.Text()==L"10");
                panel->qualificationMaximum.Text(L"17");
                panel->qualify.StartBringIntoView();host.UpdateLayout();invoke(panel->qualify);
                for(int i=0;i<50&&probeRequests==0;++i){co_await winrt::resume_after(std::chrono::milliseconds(20));co_await uiThread;}
                require(probeRequests==1&&panel->qualificationMaximum.Text()==L"17"&&!panel->enable.IsOn()&&!panel->maximum.IsEnabled()&&panel->maximum.Text().empty()&&!panel->committed.maxVersions);
                panel->requestQualification={};panel->qualificationAvailable=false;panel->refresh();require(!panel->qualify.IsEnabled());
                // Synthetic presentation callback, never the real owner seed route.
                unsigned seedRequests=0;panel->requestSeed=[&]{++seedRequests;};
                owner_qualification_ui::Binding empty{L"synthetic-root",L"synthetic-state",L"synthetic-config",{},true};
                auto seeded=J::Parse(LR"({"initial_policy_seed_supported":true,"expected_control_generation":0,"expected_revision":0,"expected_split_revision":0})");
                panel->seedAvailable=owner_management_policy_ui::seed_supported(absent,empty);panel->refresh();
                require(!panel->seedPolicy.IsEnabled());
                panel->seedAvailable=owner_management_policy_ui::seed_supported(seeded,empty);panel->refresh();
                require(panel->seedPolicy.IsEnabled()&&!panel->enable.IsEnabled()&&!panel->enable.IsOn());
                panel->seedPolicy.StartBringIntoView();host.UpdateLayout();invoke(panel->seedPolicy);
                for(int i=0;i<50&&seedRequests==0;++i){co_await winrt::resume_after(std::chrono::milliseconds(20));co_await uiThread;}
                require(seedRequests==1&&!panel->committed.enabled&&!panel->committed.maxVersions);
                panel->seedAvailable=false;panel->requestSeed={};panel->refresh();require(!panel->seedPolicy.IsEnabled());
                state->closed=true;++state->requestEpoch;++cases;
                stage=6;predicate=0;
                // Same actual Observe JSON extension as product receiver.
                // Synthetic presentation only; do not call any real owner.
                namespace RI=reference_inventory_ui;
                auto verified=RI::J::Parse(LR"({"reference_inventory_state":"verified_readonly","reference_inventory_origin":"cloudsync_owned_pack_reference","reference_management_mutation_supported":false,"reference_inventory":{"head_generation":4,"head_pointer_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","selected_history_versions":17,"selected_trash_groups":2,"selected_trash_members":5,"complete_for_selected_scope":true}})");
                auto observedRef=RI::decode(verified);
                require(observedRef.state==RI::State::VerifiedReadonly&&observedRef.historyVersions==17&&observedRef.generation==4);
                auto ordinaryLabel=panel->inventoryStatus.Text();
                panel->load_reference_inventory(observedRef);
                require(panel->referenceInventory.Visibility()==Visibility::Visible&&std::wstring(panel->referenceInventory.Text()).find(L"17")!=std::wstring::npos);
                require(panel->inventoryStatus.Text()==ordinaryLabel&&!panel->enable.IsEnabled()&&!panel->manage.IsEnabled()&&!panel->saveRetention.IsEnabled());
                auto hold=RI::J::Parse(LR"({"reference_inventory_state":"hold","reference_inventory_origin":"cloudsync_owned_pack_reference","reference_management_mutation_supported":false,"reference_inventory":null})");
                panel->load_reference_inventory(RI::decode(hold));
                require(panel->referenceInventory.Visibility()==Visibility::Visible&&std::wstring(panel->referenceInventory.Text()).find(L"17")==std::wstring::npos);
                require(std::wstring(panel->referenceInventory.Text()).find(ui::chinese()?L"数量未知":L"count unknown")!=std::wstring::npos);
                auto body=verified.GetNamedObject(L"reference_inventory");
                body.Insert(L"selected_history_versions",owner_qualification_ui::V::CreateNumberValue(0));
                auto zero=RI::decode(verified);require(zero.state==RI::State::VerifiedReadonly&&zero.historyVersions==0);
                panel->load_reference_inventory(zero);
                require(std::wstring(panel->referenceInventory.Text()).find(L"0")!=std::wstring::npos&&!panel->manage.IsEnabled());
                body.Insert(L"selected_trash_groups",owner_qualification_ui::V::CreateNumberValue(6));
                require(RI::decode(verified).state==RI::State::Hold);
                body.Insert(L"selected_trash_groups",owner_qualification_ui::V::CreateNumberValue(2));
                body.Insert(L"complete_for_selected_scope",owner_qualification_ui::V::CreateBooleanValue(false));
                require(RI::decode(verified).state==RI::State::Hold);
                body.Insert(L"complete_for_selected_scope",owner_qualification_ui::V::CreateBooleanValue(true));
                verified.Insert(L"reference_management_mutation_supported",owner_qualification_ui::V::CreateBooleanValue(true));
                require(RI::decode(verified).state==RI::State::Hold);
                verified.Insert(L"reference_management_mutation_supported",owner_qualification_ui::V::CreateBooleanValue(false));
                verified.Insert(L"reference_inventory_origin",owner_qualification_ui::V::CreateStringValue(L"provider_native"));
                require(RI::decode(verified).state==RI::State::Hold);
                require(RI::decode(RI::J::Parse(LR"({})")).state==RI::State::NotReported);
                panel->load({}, {},false);require(panel->referenceInventory.Visibility()==Visibility::Collapsed);
                ++cases;
                stage=7;predicate=0;
                namespace RP=reference_page_ui;namespace PF=reference_page_ui_fixture;
                auto list=panel->referencePage;require(bool(list));
                auto scope=PF::scope();auto summary=RI::decode(PF::summary());
                auto noReady=RI::decode(PF::summary(false,false));panel->load_reference_inventory(noReady,scope);
                require(!list->load.IsEnabled()&&list->rows.Items().Size()==0);
                unsigned reads=0;bool callbackOK=true;
                list->requestPage=[&](auto q,auto b,auto sum,uint64_t serial){
                    ++reads;callbackOK=callbackOK&&PF::request_exact(q,b,sum);
                    list->finish(serial,RP::decode(PF::page(q,sum.historyVersions==0),sum,b,q));
                };
                panel->load_reference_inventory(summary,scope);
                require(list->load.IsEnabled()&&!list->next.IsEnabled()&&!list->details.IsEnabled());
                list->load.StartBringIntoView();host.UpdateLayout();
                for(int i=0;i<50&&list->load.ActualWidth()<=0;++i){co_await winrt::resume_after(std::chrono::milliseconds(20));co_await uiThread;host.UpdateLayout();}
                require(list->load.ActualWidth()>0&&Automation::AutomationProperties::GetAutomationId(list->load)==L"HistoryPackedReferenceLoad");
                invoke(list->load);
                for(int i=0;i<50&&reads<1;++i){co_await winrt::resume_after(std::chrono::milliseconds(20));co_await uiThread;}
                require(reads==1&&callbackOK&&list->rows.Items().Size()==1&&list->next.IsEnabled()&&!panel->manage.IsEnabled());
                list->next.StartBringIntoView();host.UpdateLayout();invoke(list->next);
                for(int i=0;i<50&&reads<2;++i){co_await winrt::resume_after(std::chrono::milliseconds(20));co_await uiThread;}
                require(reads==2&&callbackOK&&list->page&&list->page->rows[0].revision==2&&!list->next.IsEnabled());
                list->rows.SelectedIndex(0);list->refresh_controls();require(list->details.IsEnabled());
                list->details.StartBringIntoView();host.UpdateLayout();invoke(list->details);
                for(int i=0;i<50&&reads<3;++i){co_await winrt::resume_after(std::chrono::milliseconds(20));co_await uiThread;}
                require(reads==3&&callbackOK&&list->current.kind==RP::Kind::HistoryVersion&&list->page&&list->page->rows[0].revision==2&&!list->details.IsEnabled());
                require(list->back.IsEnabled()&&!panel->manage.IsEnabled()&&!panel->enable.IsEnabled());
                auto query=list->root_query();auto bad=PF::page(query);bad.GetNamedObject(L"reference_page").Insert(L"content_preview_qualified",V::CreateBooleanValue(true));
                require(!RP::decode(bad,summary,scope,query));
                bad=PF::page(query);bad.GetNamedObject(L"reference_page").Insert(L"head_pointer_digest",V::CreateStringValue(hstring(PF::digest(L'b'))));
                require(!RP::decode(bad,summary,scope,query));
                bad=PF::page(query);bad.Insert(L"expected_revision",V::CreateNumberValue(99));require(!RP::decode(bad,summary,scope,query));
                bad=PF::page(query);bad.Insert(L"reference_page_state",V::CreateStringValue(L"hold"));bad.Insert(L"reference_page",V::CreateNullValue());
                require(!RP::decode(bad,summary,scope,query));
                auto oldSerial=list->serial;panel->load_reference_inventory(summary,PF::scope(L"changed-root"));
                list->finish(oldSerial,RP::decode(PF::page(query),summary,scope,query));
                require(list->rows.Items().Size()==0&&!list->details.IsEnabled()&&!list->next.IsEnabled());
                auto emptyReferenceSummary=RI::decode(PF::summary(true));panel->load_reference_inventory(emptyReferenceSummary,scope);
                list->dispatch(query);require(reads==4&&callbackOK&&list->rows.Items().Size()==0&&
                    std::wstring(list->status.Text()).find(ui::chinese()?L"没有此类引用":L"No matching references")!=std::wstring::npos);
                panel->load_reference_inventory(RI::held());require(list->rows.Items().Size()==0&&!list->load.IsEnabled()&&
                    std::wstring(list->status.Text()).find(ui::chinese()?L"数量未知":L"count unknown")!=std::wstring::npos);
                list->requestPage={};panel->load_reference_inventory({});require(list->root.Visibility()==Visibility::Collapsed);
                ++cases;
                stage=8;predicate=0;
                namespace OH=ordinary_history_page_ui;
                auto ordinary=panel->ordinaryPage;require(bool(ordinary));
                auto ordinaryBinding=PF::scope(L"ordinary-history-synthetic-root");
                auto ordinaryReady=[&](){
                    J j;PF::flag(j,L"ordinary_history_metadata_supported",true);PF::flag(j,L"ordinary_history_metadata_readonly",true);
                    PF::put(j,L"ordinary_history_metadata_origin",L"cloudsync_owned_archive");
                    PF::put(j,L"ordinary_history_metadata_binding",PF::digest(L'f'));
                    PF::num(j,L"expected_control_generation",3);PF::num(j,L"expected_revision",4);PF::num(j,L"expected_split_revision",5);
                    return j;
                };
                auto ordinaryScope=OH::decode_scope(ordinaryReady(),ordinaryBinding);require(OH::ready(ordinaryScope));
                require(!OH::ready(OH::decode_scope(J::Parse(LR"({})"),ordinaryBinding)));
                require(!OH::ready(OH::decode_scope(PF::summary(),ordinaryBinding)));
                auto held=ordinaryReady();PF::flag(held,L"ordinary_history_metadata_supported",false);
                require(!OH::ready(OH::decode_scope(held,ordinaryBinding)));
                ordinary->bind({});require(!ordinary->load.IsEnabled()&&ordinary->rows.Items().Size()==0);
                auto makeOrdinaryPage=[&](OH::Query const& q,bool empty=false){
                    auto j=ordinaryReady();PF::flag(j,L"complete_owned_inventory",true);
                    PF::put(j,L"inventory_digest",PF::digest(L'd'));
                    const bool second=!q.cursor.empty()||(q.kind==OH::Kind::Version&&q.versionToken==PF::digest(L'b'));
                    J row;PF::put(row,L"logical_id",PF::digest(L'e'));PF::put(row,L"version_token",PF::digest(second?L'b':L'a'));
                    PF::put(row,L"original_relative",L"docs/alpha.txt");PF::num(row,L"unix_ms",1700000000000.0+(second?1.0:0.0));
                    if(second)PF::num(row,L"stored_bytes",20);else row.Insert(L"stored_bytes",V::CreateNullValue());
                    if(q.kind==OH::Kind::Version){j.Insert(L"version",row);PF::flag(j,L"content_preview_available",false);}
                    else{
                        winrt::Windows::Data::Json::JsonArray rows;if(!empty)rows.Append(row);j.Insert(L"rows",rows);
                        if(!empty&&!second)PF::put(j,L"next_cursor",L"1:"+PF::digest(L'c'));else j.Insert(L"next_cursor",V::CreateNullValue());
                    }return j;
                };
                // A legacy observation does not opt into the async endpoint.
                auto legacyQuery=OH::request(ordinaryScope,OH::Query{});require(!legacyQuery.HasKey(L"browse_observe"));
                auto advertised=ordinaryReady();PF::num(advertised,L"browse_workspace_generation",1);
                auto asyncScope=OH::decode_scope(advertised,ordinaryBinding);
                require(OH::ready(asyncScope)&&asyncScope.browseWorkspaceGeneration==1);
                auto badGeneration=ordinaryReady();PF::num(badGeneration,L"browse_workspace_generation",0);
                require(!OH::ready(OH::decode_scope(badGeneration,ordinaryBinding)));
                OH::Query asyncQuery;asyncQuery.refresh=true;asyncQuery.snapshotEpoch=browse_observe_ui::next_epoch();
                require(browse_observe_ui::next_epoch(asyncQuery.snapshotEpoch)>asyncQuery.snapshotEpoch);
                auto asyncRequest=OH::request(asyncScope,asyncQuery);
                auto browseArgs=asyncRequest.GetNamedObject(L"browse_observe");
                require(browseArgs.GetNamedNumber(L"workspace_generation")==1&&browseArgs.GetNamedBoolean(L"refresh")&&
                    browseArgs.GetNamedNumber(L"snapshot_epoch")==static_cast<double>(asyncQuery.snapshotEpoch)&&
                    browseArgs.GetNamedString(L"history_metadata_binding")==hstring(asyncScope.subject));
                auto asyncReply=makeOrdinaryPage(asyncQuery);
                PF::num(asyncReply,L"browse_workspace_generation",1);PF::num(asyncReply,L"snapshot_epoch",static_cast<double>(asyncQuery.snapshotEpoch));
                require(OH::decode(asyncReply,asyncScope,asyncQuery).has_value());
                PF::num(asyncReply,L"snapshot_epoch",static_cast<double>(asyncQuery.snapshotEpoch-1));
                require(!OH::decode(asyncReply,asyncScope,asyncQuery));
                require(!OH::decode(makeOrdinaryPage(asyncQuery),asyncScope,asyncQuery));
                auto recycleQuery=J();browse_observe_ui::RecycleIdentity recycleIdentity{PF::digest(L'c'),L"managed"};
                browse_observe_ui::attach(recycleQuery,1,asyncQuery.snapshotEpoch,true,{},recycleIdentity);
                require(!recycleQuery.GetNamedObject(L"browse_observe").HasKey(L"history_metadata_binding")&&
                    recycleQuery.GetNamedObject(L"browse_observe").GetNamedString(L"recycle_metadata_binding")==hstring(recycleIdentity.binding)&&
                    recycleQuery.GetNamedObject(L"browse_observe").GetNamedString(L"recycle_origin_label")==L"managed");
                unsigned ordinaryReads=0;bool ordinaryCallback=true,ordinaryEmpty=false;
                ordinary->requestPage=[&](auto q,auto ticket){
                    ++ordinaryReads;
                    auto const& selectedScope=ticket.scope;
                    auto request=OH::request(selectedScope,q);
                    ordinaryCallback=ordinaryCallback&&selectedScope==ordinaryScope&&
                        request.GetNamedString(L"action")== (q.kind==OH::Kind::Version?L"history-preview-version":L"history-list-versions")&&
                        request.GetNamedString(L"root")==hstring(ordinaryBinding.root)&&
                        request.GetNamedNumber(L"expected_control_generation")==3&&!request.HasKey(L"confirm_irreversible")&&!request.HasKey(L"management_preview_token");
                    if(q.kind==OH::Kind::Version)ordinaryCallback=ordinaryCallback&&
                        request.GetNamedString(L"history_logical_id")==hstring(q.logicalId)&&request.GetNamedString(L"history_version_token")==hstring(q.versionToken);
                    else ordinaryCallback=ordinaryCallback&&request.GetNamedNumber(L"history_page_limit")==32;
                    ordinary->finish(ticket,OH::decode(makeOrdinaryPage(q,ordinaryEmpty),selectedScope,q));
                };
                ordinary->bind(ordinaryScope);require(ordinary->load.IsEnabled()&&!ordinary->next.IsEnabled()&&!ordinary->details.IsEnabled());
                ordinary->load.StartBringIntoView();host.UpdateLayout();
                for(int i=0;i<50&&ordinary->load.ActualWidth()<=0;++i){co_await winrt::resume_after(std::chrono::milliseconds(20));co_await uiThread;host.UpdateLayout();}
                require(ordinary->load.ActualWidth()>0&&Automation::AutomationProperties::GetAutomationId(ordinary->load)==L"HistoryOrdinaryLoad");
                invoke(ordinary->load);
                for(int i=0;i<50&&ordinaryReads<1;++i){co_await winrt::resume_after(std::chrono::milliseconds(20));co_await uiThread;}
                require(ordinaryReads==1&&ordinaryCallback&&ordinary->page&&ordinary->rows.Items().Size()==1&&ordinary->next.IsEnabled());
                require(!ordinary->page->rows[0].storedBytes&&std::wstring(ordinary->rows.Items().GetAt(0).as<TextBlock>().Text()).find(ui::chinese()?L"占用空间未知":L"stored size unknown")!=std::wstring::npos);
                ordinary->next.StartBringIntoView();host.UpdateLayout();invoke(ordinary->next);
                for(int i=0;i<50&&ordinaryReads<2;++i){co_await winrt::resume_after(std::chrono::milliseconds(20));co_await uiThread;}
                require(ordinaryReads==2&&ordinaryCallback&&ordinary->page&&ordinary->page->rows[0].storedBytes==20&&!ordinary->next.IsEnabled());
                ordinary->rows.SelectedIndex(0);ordinary->refresh_controls();require(ordinary->details.IsEnabled()&&ordinary->filter.IsEnabled());
                ordinary->details.StartBringIntoView();host.UpdateLayout();invoke(ordinary->details);
                for(int i=0;i<50&&ordinaryReads<3;++i){co_await winrt::resume_after(std::chrono::milliseconds(20));co_await uiThread;}
                require(ordinaryReads==3&&ordinaryCallback&&ordinary->current.kind==OH::Kind::Version&&ordinary->page&&
                    ordinary->page->rows[0].versionToken==PF::digest(L'b')&&!ordinary->details.IsEnabled()&&!ordinary->filter.IsEnabled());
                require(!panel->enable.IsEnabled()&&!panel->manage.IsEnabled()&&!panel->saveRetention.IsEnabled());
                ordinary->back.StartBringIntoView();host.UpdateLayout();invoke(ordinary->back);
                for(int i=0;i<50&&ordinaryReads<4;++i){co_await winrt::resume_after(std::chrono::milliseconds(20));co_await uiThread;}
                ordinary->rows.SelectedIndex(0);ordinary->refresh_controls();ordinary->filter.StartBringIntoView();host.UpdateLayout();invoke(ordinary->filter);
                for(int i=0;i<50&&ordinaryReads<5;++i){co_await winrt::resume_after(std::chrono::milliseconds(20));co_await uiThread;}
                require(ordinaryReads==5&&ordinaryCallback&&ordinary->current.logicalId==PF::digest(L'e')&&ordinary->current.inventoryDigest==PF::digest(L'd'));
                auto ordinaryQuery=ordinary->current;
                auto malformed=makeOrdinaryPage(ordinaryQuery);PF::put(malformed,L"inventory_digest",PF::digest(L'6'));
                require(!OH::decode(malformed,ordinaryScope,ordinaryQuery));
                malformed=makeOrdinaryPage(ordinaryQuery);PF::put(malformed,L"ordinary_history_metadata_binding",PF::digest(L'7'));
                require(!OH::decode(malformed,ordinaryScope,ordinaryQuery));
                malformed=makeOrdinaryPage(ordinaryQuery);PF::num(malformed,L"expected_revision",99);require(!OH::decode(malformed,ordinaryScope,ordinaryQuery));
                malformed=makeOrdinaryPage(ordinaryQuery);PF::flag(malformed,L"complete_owned_inventory",false);require(!OH::decode(malformed,ordinaryScope,ordinaryQuery));
                malformed=makeOrdinaryPage(ordinaryQuery);PF::put(malformed.GetNamedArray(L"rows").GetAt(0).GetObject(),L"object_id",L"provider-id");
                require(!OH::decode(malformed,ordinaryScope,ordinaryQuery));
                require(!OH::valid_cursor(L"01:"+PF::digest(L'c'))&&!OH::valid_cursor(PF::cursor()));
                auto previousSerial=ordinary->serial;auto changed=ordinaryScope;changed.binding.root=L"changed-root";
                ordinary->bind(changed);ordinary->finish(previousSerial,OH::decode(makeOrdinaryPage(ordinaryQuery),ordinaryScope,ordinaryQuery));
                require(ordinary->rows.Items().Size()==0&&!ordinary->details.IsEnabled()&&!ordinary->next.IsEnabled());
                ordinary->bind(ordinaryScope);ordinaryEmpty=true;ordinary->dispatch({});
                require(ordinaryReads==6&&ordinaryCallback&&ordinary->rows.Items().Size()==0&&
                    std::wstring(ordinary->status.Text()).find(ui::chinese()?L"没有旧版本":L"No old versions")!=std::wstring::npos);
                ordinary->bind({});require(!ordinary->load.IsEnabled()&&ordinary->rows.Items().Size()==0&&
                    std::wstring(ordinary->status.Text()).find(ui::chinese()?L"数量未知":L"count unknown")!=std::wstring::npos);
                ordinary->requestPage={};++cases;

                // New OUT06 actual-control fixture: delayed synthetic callbacks,
                // explicit refresh, snapshot labels and stale generation fences.
                stage=10;predicate=0;
                struct PendingOrdinaryRead{OH::RequestTicket ticket;OH::Query query;OH::Scope selected;};
                std::vector<PendingOrdinaryRead> pending;
                ordinary->requestPage=[&](auto q,auto ticket){
                    require(ticket.active(ordinary->serial,ordinary->scope)&&ticket.token.cancelled==ordinary->activeToken.cancelled);
                    pending.push_back({ticket,q,ticket.scope});
                };
                ordinary->bind(ordinaryScope);ordinary->load.StartBringIntoView();host.UpdateLayout();invoke(ordinary->load);
                for(int i=0;i<50&&pending.size()<1;++i){co_await winrt::resume_after(std::chrono::milliseconds(20));co_await uiThread;}
                require(pending.size()==1&&ordinary->busy&&ordinary->loadingBar.IsIndeterminate()&&ordinary->loadingBar.Visibility()==Visibility::Visible);
                require(!ordinary->load.IsEnabled()&&ordinary->refresh.IsEnabled());
                ordinary->refresh.StartBringIntoView();host.UpdateLayout();
                for(int i=0;i<50&&ordinary->refresh.ActualWidth()<=0;++i){co_await winrt::resume_after(std::chrono::milliseconds(20));co_await uiThread;host.UpdateLayout();}
                require(ordinary->refresh.ActualWidth()>0&&Automation::AutomationProperties::GetAutomationId(ordinary->refresh)==L"HistoryOrdinaryRefresh");
                invoke(ordinary->refresh);
                for(int i=0;i<50&&pending.size()<2;++i){co_await winrt::resume_after(std::chrono::milliseconds(20));co_await uiThread;}
                require(pending.size()==2&&pending[0].ticket.token.is_cancelled()&&!pending[1].ticket.token.is_cancelled());
                require(pending[1].query.refresh&&OH::request(ordinaryScope,pending[1].query).GetNamedBoolean(L"history_refresh"));
                ordinary->finish(pending[0].ticket,OH::decode(makeOrdinaryPage(pending[0].query),ordinaryScope,pending[0].query));
                require(ordinary->busy&&ordinary->rows.Items().Size()==0&&ordinary->loadingBar.Visibility()==Visibility::Visible&&!ordinary->page);++cases;

                stage=11;predicate=0;
                auto withSnapshot=[&](OH::Query const& q,bool hit){auto j=makeOrdinaryPage(q);
                    PF::num(j,L"as_of_unix_ms",1700000000000.0);PF::num(j,L"snapshot_epoch",2);PF::num(j,L"snapshot_ttl_ms",60000);
                    PF::flag(j,L"snapshot_cached",true);PF::flag(j,L"snapshot_hit",hit);PF::flag(j,L"truncated",false);return j;};
                auto fresh=OH::decode(withSnapshot(pending[1].query,false),ordinaryScope,pending[1].query);require(fresh&&fresh->snapshotEpoch==2);
                ordinary->finish(pending[1].ticket,std::move(fresh));
                require(!ordinary->busy&&!ordinary->loadingBar.IsIndeterminate()&&ordinary->loadingBar.Visibility()==Visibility::Collapsed&&ordinary->rows.Items().Size()==1);
                require(ordinary->snapshotInfo.Visibility()==Visibility::Visible&&std::wstring(ordinary->snapshotInfo.Text()).find(ui::chinese()?L"代次 #2":L"Epoch #2")!=std::wstring::npos);
                require(ordinary->next.IsEnabled()&&Automation::AutomationProperties::GetAutomationId(ordinary->snapshotInfo)==L"HistoryOrdinarySnapshotInfo");
                auto malformedSnapshot=withSnapshot(pending[1].query,false);PF::put(malformedSnapshot,L"degraded_reason",L"unknown-reason");require(!OH::decode(malformedSnapshot,ordinaryScope,pending[1].query));++cases;

                stage=12;predicate=0;
                ordinary->next.StartBringIntoView();host.UpdateLayout();invoke(ordinary->next);
                for(int i=0;i<50&&pending.size()<3;++i){co_await winrt::resume_after(std::chrono::milliseconds(20));co_await uiThread;}
                require(pending.size()==3&&!pending[2].query.refresh&&!pending[2].query.cursor.empty()&&!OH::request(ordinaryScope,pending[2].query).HasKey(L"history_refresh"));
                ordinary->finish(pending[2].ticket,OH::decode(withSnapshot(pending[2].query,true),ordinaryScope,pending[2].query));
                require(ordinary->page&&ordinary->page->snapshotHit&&ordinary->page->rows[0].storedBytes==20&&!ordinary->next.IsEnabled());
                require(ordinary->snapshotInfo.Visibility()==Visibility::Visible&&std::wstring(ordinary->snapshotInfo.Text()).find(ui::chinese()?L"命中绑定快照":L"Bound snapshot page")!=std::wstring::npos);++cases;

                stage=13;predicate=0;
                ordinary->dispatch({});require(pending.size()==4&&ordinary->busy);
                ordinary->bind(changed);require(pending[3].ticket.token.is_cancelled()&&!ordinary->busy&&ordinary->rows.Items().Size()==0);
                ordinary->finish(pending[3].ticket,OH::decode(withSnapshot(pending[3].query,false),ordinaryScope,pending[3].query));
                require(ordinary->scope==changed&&!ordinary->page&&ordinary->rows.Items().Size()==0&&ordinary->snapshotInfo.Visibility()==Visibility::Collapsed);
                ordinary->bind(ordinaryScope);ordinary->dispatch({});require(pending.size()==5&&ordinary->busy);
                ordinary->cancel_inflight();ordinary->finish(pending[4].ticket,OH::decode(withSnapshot(pending[4].query,false),ordinaryScope,pending[4].query));
                require(pending[4].ticket.token.is_cancelled()&&!ordinary->busy&&ordinary->available()&&!ordinary->page&&ordinary->load.IsEnabled()&&ordinary->refresh.IsEnabled()&&ordinary->rows.Items().Size()==0);
                ordinary->requestPage={};++cases;

                // Exercise the production panel's exact ticket ownership
                // with qualified typed browse; the callback is synthetic
                // (no real owner or IPC), but controls/generations are real.
                stage=14;predicate=0;
                pending.clear();ordinary->bind(asyncScope);
                ordinary->requestPage=[&](auto q,auto ticket){
                    require(panel->begin_ordinary_request(ticket));
                    pending.push_back({ticket,q,ticket.scope});
                };
                ordinary->dispatch({});require(pending.size()==1&&panel->busy&&ordinary->busy&&ordinary->refresh.IsEnabled()&&!panel->observe.IsEnabled());
                ordinary->refresh_snapshot();
                require(pending.size()==2&&panel->busy&&ordinary->busy&&pending[0].ticket.token.is_cancelled()&&!pending[1].ticket.token.is_cancelled());
                require(!panel->end_ordinary_request(pending[0].ticket)&&panel->owns_ordinary_request(pending[1].ticket)&&panel->busy);
                ordinary->finish(pending[0].ticket,{});require(ordinary->busy&&ordinary->scope==asyncScope);
                auto foreign=pending[1].ticket;foreign.token=OH::CancelToken{};
                require(!panel->end_ordinary_request(foreign));ordinary->finish(foreign,{});
                require(panel->busy&&ordinary->busy&&ordinary->scope==asyncScope);
                // Actual embedded host lifecycle entry (used by navigation
                // and settings-window hiding) must release exact old work.
                embedded->cancel_history_browse();
                require(pending[1].ticket.token.is_cancelled()&&!ordinary->busy&&!panel->busy&&ordinary->load.IsEnabled());
                ordinary->dispatch({});require(pending.size()==3&&!pending[2].ticket.token.is_cancelled()&&panel->busy);
                require(!panel->end_ordinary_request(pending[1].ticket)&&panel->busy);
                panel->load({}, {},false);
                require(pending[2].ticket.token.is_cancelled()&&!panel->busy&&!ordinary->busy&&!ordinary->available());
                ordinary->bind(ordinaryScope);ordinary->dispatch({});
                require(pending.size()==4&&panel->busy&&!ordinary->refresh.IsEnabled());
                embedded->cancel_history_browse();require(pending[3].ticket.token.is_cancelled()&&!panel->busy);
                ordinary->bind(asyncScope);ordinary->dispatch({});require(pending.size()==5&&panel->busy);
                auto typedReply=makeOrdinaryPage(pending[4].query);PF::num(typedReply,L"browse_workspace_generation",1);PF::num(typedReply,L"snapshot_epoch",static_cast<double>(pending[4].query.snapshotEpoch));
                auto typedPage=OH::decode(typedReply,asyncScope,pending[4].query);require(typedPage.has_value());
                require(panel->end_ordinary_request(pending[4].ticket));ordinary->finish(pending[4].ticket,std::move(typedPage));panel->refresh();
                require(!panel->busy&&!ordinary->busy&&ordinary->page&&ordinary->next.IsEnabled());
                ordinary->dispatch({});require(pending.size()==6&&panel->busy);
                panel->close();ordinary->finish(pending[5].ticket,{});
                require(pending[5].ticket.token.is_cancelled()&&ordinary->closed&&panel->closed&&!panel->busy&&!ordinary->available()&&!ordinary->page&&!ordinary->load.IsEnabled()&&!ordinary->refresh.IsEnabled()&&ordinary->rows.Items().Size()==0);
                ordinary->requestPage={};++cases;

            }
        }
        stage=9;predicate=0;dpi=GetDpiForWindow(hwnd(settings));require(cases==52&&dpi>0);passed=true;
    }catch(...){trace("history settings fixture: fixed assertion failure");}
    wchar_t path[32768]{};auto n=GetEnvironmentVariableW(L"CLOUDSYNC_UI_TEST_RESULT",path,32768);
    if(n&&n<32768){
        auto file=CreateFileW(path,GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr);
        if(file!=INVALID_HANDLE_VALUE){
            auto data=std::string(passed?"PASS:":"FAIL:")+" history_ui cases="+std::to_string(cases)+" stage="+std::to_string(stage)+" dpi="+std::to_string(dpi)+" predicate="+std::to_string(failed)+" last="+std::to_string(predicate)+"\n";
            DWORD written=0;auto ok=WriteFile(file,data.data(),static_cast<DWORD>(data.size()),&written,nullptr)&&written==data.size()&&FlushFileBuffers(file);
            CloseHandle(file);passed=passed&&ok;
        }else passed=false;
    }else passed=false;
    smokePassed=passed;try{settings.Close();}catch(...){smokePassed=false;}Application::Current().Exit();
}
