// Developer-only managed Local initial setup integration. The experimental
// command is not an ordinary product Connect or an automatic sync mode.
winrt::fire_and_forget first_use_managed_local_native_test(){
    auto lifetime=get_strong();winrt::apartment_context ui;
    auto report=[](std::string const& value){wchar_t path[32768]{};auto n=GetEnvironmentVariableW(L"CLOUDSYNC_UI_TEST_RESULT",path,32768);if(n&&n<32768){std::ofstream out(fs::path(path),std::ios::trunc);out<<value<<"\n";}};
    auto check=[](bool value,char const* what){if(!value)throw std::runtime_error(what);};
    std::string step="isolated managed Local fixture";
    try{
        namespace mf=managed_master_fixture;
        using mf::Command;using namespace Automation;
        check(profileId.starts_with(L"dot-first-use-test-managed-")&&!workspace_configured()&&!child&&load_setting(L"SetupWizardCompleted").empty(),"requires a dedicated new managed test profile");
        auto fixture=fs::temp_directory_path()/(L"cloudsync-managed-local-fixture-"+profileId+L"-"+std::to_wstring(GetCurrentProcessId()));
        check(!fs::exists(fixture),"fixture already exists");fs::create_directory(fixture);
        auto workspace=fixture/L"workspace",repository=fixture/L"repository",state=fixture/L"state",secondWorkspace=fixture/L"second-workspace",secondState=fixture/L"second-state",wrongWorkspace=fixture/L"wrong-workspace",wrongState=fixture/L"wrong-state";
        for(auto const& p:{workspace,secondWorkspace,wrongWorkspace})fs::create_directory(p);
        // Every synthetic owner has an explicit stable profile/config/root/state
        // tuple. In particular, the second and wrong-master attempts must
        // reach repository authentication, not fail on the first owner's fence.
        struct FixtureOwner {fs::path state,workspace,storage;std::wstring profile;};
        auto tag=L"dot-first-use-test-managed-"+std::to_wstring(GetCurrentProcessId());
        FixtureOwner first{state,workspace,fixture/L"storage-first.json",profileId},
            second{secondState,secondWorkspace,fixture/L"storage-second.json",tag+L"-second"},
            wrong{wrongState,wrongWorkspace,fixture/L"storage-wrong.json",tag+L"-wrong"};
        check(first.profile!=second.profile&&first.profile!=wrong.profile&&second.profile!=wrong.profile,"fixture profiles overlap");
        for(auto const* owner:{&first,&second,&wrong}){
            check(managed_master_cache::valid_profile(owner->profile)&&!fs::exists(owner->storage),"invalid isolated owner");
            StorageJson config;
            config.Insert(L"backend",StorageValue::CreateStringValue(L"local"));
            config.Insert(L"processor_family",StorageValue::CreateStringValue(L"cloudsync"));
            config.Insert(L"options",storage_object({{L"root",repository.wstring()}}));
            config.Insert(L"credentials",StorageJson{});
            std::ofstream out(owner->storage,std::ios::binary);auto raw=to_string(config.Stringify());
            out.write(raw.data(),static_cast<std::streamsize>(raw.size()));out.close();
            check(static_cast<bool>(out),"cannot write isolated owner configuration");
        }
        std::wstring master=L"synthetic-managed-native-shared-passphrase-v1-62";mf::Wipe masterWipe{master};
        auto prior=settings.Content();auto form=std::make_shared<managed_setup_ui::Form>(false);TextBlock label=raw_text(L"Developer fixture only; awaiting valid native setup",13);form->body.Children().Append(label);
        settings.Content(form->view);settings.Activate();
        struct FixtureAction : std::enable_shared_from_this<FixtureAction>{
            std::shared_ptr<managed_setup_ui::Form> form;TextBlock label{nullptr};
            fs::path fixture,repository,workspace,state,storage;std::wstring ownerProfile;Command command=Command::Init;bool busy=false,finished=false;mf::Result result;
            winrt::fire_and_forget execute(){
                auto lifetime=shared_from_this();winrt::apartment_context ui;
                if(busy||!form->valid())co_return;
                auto proposal=form->draft();
                if((command==Command::Init)!=(proposal.mode==managed_setup_ui::Mode::Create)||fs::path(proposal.workspace)!=workspace||fs::path(proposal.repository)!=repository||
                   (command==Command::Init&&(proposal.compression!=L"zstd"||!proposal.contentCrypt))){result.failure="native-draft-mismatch";finished=true;co_return;}
                auto supplied=form->take_master();mf::Wipe wipe{supplied};busy=true;finished=false;form->set_running(true);
                auto verb=command;auto root=workspace,index=state;label.Text(L"Running isolated local operation…");
                mf::Result observed;co_await winrt::resume_background();
                try{observed=mf::run(verb,fixture,index,root,repository,ownerProfile,storage,std::move(supplied));}
                catch(std::exception const& e){ // fixed own-helper exceptions only; never report raw stream text.
                    std::string why=e.what();
                    if(why=="invalid synthetic master")observed.failure="invalid-synthetic-input";
                    else if(why=="managed test requires isolated physical roots")observed.failure="invalid-fixture-roots";
                    else if(why=="cannot create managed command pipe")observed.failure="pipe-creation";
                    else if(why=="cannot allocate managed handle restriction"||why=="cannot restrict managed command handles"||why=="cannot apply managed handle restriction")observed.failure="handle-restriction";
                    else observed.failure="native-helper-exception";
                }catch(...){observed.failure="native-helper-exception";}
                co_await ui;result=std::move(observed);busy=false;finished=true;form->set_running(false);label.Text(result.success?L"Actual managed operation completed":L"Managed operation not completed or not authorized");
            }
        };
        auto action=std::make_shared<FixtureAction>();action->form=form;action->label=label;action->fixture=fixture;action->repository=repository;action->workspace=workspace;action->state=state;
        std::weak_ptr<FixtureAction> weak=action;
        auto handler=form->submit.Click([weak](auto&&,auto&&){if(auto self=weak.lock())self->execute();});
        struct Revoke{Button button;event_token handler;~Revoke(){try{button.Click(handler);}catch(...){}}} revoke{form->submit,handler};
        co_await winrt::resume_after(std::chrono::milliseconds(600));co_await ui;
        auto select=[](RadioButton const& value){auto peer=Peers::FrameworkElementAutomationPeer::CreatePeerForElement(value);auto selection=peer.GetPattern(Peers::PatternInterface::SelectionItem).try_as<Provider::ISelectionItemProvider>();if(!selection||!value.IsEnabled())throw std::runtime_error("managed native mode unavailable");selection.Select();};
        auto run=[&](Command verb,fs::path const& index,fs::path const& root,std::wstring const& value)->winrt::Windows::Foundation::IAsyncAction{
            auto originalStep=step;
            auto const* owner=index==first.state&&root==first.workspace?&first:
                index==second.state&&root==second.workspace?&second:
                index==wrong.state&&root==wrong.workspace?&wrong:nullptr;
            check(owner!=nullptr,"fixture owner scope mismatch");
            if(verb==Command::List){
                // Listing is an actual authenticated verification, not a new
                // setup action or a claim that automatic synchronization runs.
                mf::Result observed;co_await winrt::resume_background();try{observed=mf::run(verb,fixture,index,root,repository,owner->profile,owner->storage,value);}catch(...){}co_await ui;
                action->result=std::move(observed);co_return;
            }
            action->command=verb;action->state=index;action->workspace=root;action->ownerProfile=owner->profile;action->storage=owner->storage;action->finished=false;
            step=originalStep+" (native mode and paths)";
            select(verb==Command::Init?form->create:form->attach);form->workspace.Text(hstring(root.wstring()));form->repository.Text(hstring(repository.wstring()));
            if(verb==Command::Init){check(!form->contentCrypt.IsEnabled(),"crypt enabled before key input");form->compression.SelectedIndex(2);}
            step=originalStep+" (native master input)";form->master.StartBringIntoView();form->master.Focus(FocusState::Programmatic);form->master.Password(hstring(value));
            if(verb==Command::Init){check(!form->submit.IsEnabled()&&!form->contentCrypt.IsEnabled(),"create or crypt enabled without key confirmation");form->confirmMaster.Password(hstring(value));check(form->contentCrypt.IsEnabled(),"crypt unavailable after matching key confirmation");form->contentCrypt.IsChecked(true);}
            for(int i=0;i<60&&(!form->submit.IsEnabled()||form->submit.ActualWidth()<15);++i){co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;}
            if(form->master.Password().empty()){step=originalStep+" (native master input empty)";throw std::runtime_error("managed master input not set");}
            if(!form->submit.IsEnabled()){step=originalStep+" (native action remained disabled)";throw std::runtime_error("managed action unavailable");}
            if(form->submit.ActualWidth()<15){step=originalStep+" (native action not realized)";throw std::runtime_error("managed action unavailable");}
            step=originalStep+" (native invoke peer)";form->submit.StartBringIntoView();form->submit.Focus(FocusState::Programmatic);co_await winrt::resume_after(std::chrono::milliseconds(200));co_await ui;
            auto peer=Peers::FrameworkElementAutomationPeer::CreatePeerForElement(form->submit);auto click=peer.GetPattern(Peers::PatternInterface::Invoke).try_as<Provider::IInvokeProvider>();
            if(!click){step=originalStep+" (native invoke provider unavailable)";throw std::runtime_error("managed action unavailable");}
            step=originalStep+" (native invoke call)";click.Invoke();step=originalStep+" (native waiting for callback)";
            for(int i=0;i<750&&(action->busy||!action->finished);++i){co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;}
            if(action->busy||!action->finished){step=originalStep+" (native callback incomplete)";throw std::runtime_error("managed developer operation incomplete");}
            if(!form->master.Password().empty()||!form->confirmMaster.Password().empty()){step=originalStep+" (native input not cleared)";throw std::runtime_error("managed input not cleared");}
            step=originalStep;
        };
        auto& result=action->result;
        step="native master required";check(!form->submit.IsEnabled(),"empty paths or master enabled managed operation");
        step="actual isolated init";co_await run(Command::Init,state,workspace,master);if(!result.success){step+=" ("+result.failure+")";}check(result.success&&mf::valid_repository_id(result.repositoryId)&&fs::is_directory(repository),"managed Local init failed");
        auto repoId=result.repositoryId;auto generation=result.generation;
        step="actual profile-bound DPAPI persistence";
        auto encrypted=mf::protect(master,profileId,repoId);
        HKEY key{};check(RegCreateKeyExW(HKEY_CURRENT_USER,settingsKey,0,nullptr,0,KEY_QUERY_VALUE|KEY_SET_VALUE,nullptr,&key,nullptr)==ERROR_SUCCESS,"cannot open exact isolated profile key");
        struct RegistryValue{HKEY key;bool created=false;~RegistryValue(){if(created)RegDeleteValueW(key,L"ManagedMasterFixtureBlob");RegCloseKey(key);}} registry{key};
        DWORD exists=0;check(RegQueryValueExW(key,L"ManagedMasterFixtureBlob",nullptr,nullptr,nullptr,&exists)==ERROR_FILE_NOT_FOUND,"fixture secret already exists");
        check(RegSetValueExW(key,L"ManagedMasterFixtureBlob",0,REG_BINARY,encrypted.data(),static_cast<DWORD>(encrypted.size()))==ERROR_SUCCESS,"cannot persist isolated DPAPI blob");registry.created=true;
        DWORD count=0,type=0;check(RegQueryValueExW(key,L"ManagedMasterFixtureBlob",nullptr,&type,nullptr,&count)==ERROR_SUCCESS&&type==REG_BINARY&&count==encrypted.size(),"fixture encrypted blob missing");
        std::vector<BYTE> restored(count);check(RegQueryValueExW(key,L"ManagedMasterFixtureBlob",nullptr,&type,restored.data(),&count)==ERROR_SUCCESS&&mf::matches(restored,profileId,repoId,master),"same profile could not decrypt isolated blob");
        auto otherRepo=repoId;otherRepo[0]=otherRepo[0]==L'a'?L'b':L'a';check(!mf::matches(restored,profileId,otherRepo,master)&&!mf::matches(restored,profileId+L"-other",repoId,master),"managed cache escaped profile or repository binding");
        step="actual initialized repository list";co_await run(Command::List,state,workspace,master);check(result.success&&result.repositoryId==repoId&&result.generation==generation&&result.fileCount==0&&result.directoryCount==0,"new empty authenticated repository listing mismatch");
        step="actual wrong master attach rejected";co_await run(Command::Attach,wrongState,wrongWorkspace,L"wrong-synthetic-master-61");check(!result.success,"wrong master accepted by real repository");
        co_await run(Command::List,state,workspace,master);check(result.success&&result.repositoryId==repoId&&result.generation==generation&&result.fileCount==0,"wrong-master attempt mutated authenticated catalog");
        step="second independently configured workspace attach";co_await run(Command::Attach,secondState,secondWorkspace,master);check(result.success&&result.repositoryId==repoId&&result.generation==generation,"second workspace did not attach authenticated stable repository");
        co_await run(Command::List,secondState,secondWorkspace,master);check(result.success&&result.repositoryId==repoId&&result.generation==generation&&result.fileCount==0,"second profile list identity mismatch");
        step="managed form cancel clears pending input";form->master.Password(hstring(master));form->cancel.StartBringIntoView();form->cancel.Focus(FocusState::Programmatic);co_await winrt::resume_after(std::chrono::milliseconds(200));co_await ui;
        {auto peer=Peers::FrameworkElementAutomationPeer::CreatePeerForElement(form->cancel);auto click=peer.GetPattern(Peers::PatternInterface::Invoke).try_as<Provider::IInvokeProvider>();check(static_cast<bool>(click),"native cancel unavailable");click.Invoke();}
        co_await winrt::resume_after(std::chrono::milliseconds(200));co_await ui;check(form->cancelled&&form->master.Password().empty()&&!form->submit.IsEnabled(),"managed native cancel did not clear key and disable setup");
        step="ordinary setup unaffected";check(!workspace_configured()&&!child&&load_setting(L"SetupWizardCompleted").empty(),"experimental managed fixture entered ordinary production configuration");
        step="native Chinese compact form and mode safety";
        {
            managed_setup_ui::Form chinese(true);settings.Content(chinese.view);fit_settings(settings,700,540);
            co_await winrt::resume_after(std::chrono::milliseconds(600));co_await ui;
            check(chinese.workspace.ActualWidth()>15&&chinese.repository.ActualWidth()>15&&chinese.master.ActualWidth()>15&&
                unbox_value<hstring>(chinese.workspace.Header())==L"全新空工作目录"&&unbox_value<hstring>(chinese.master.Header())==L"共享密钥"&&
                unbox_value<hstring>(chinese.submit.Content())==L"创建受管理仓库", "native Chinese managed form labels or compact layout unavailable");
            auto position=[&](FrameworkElement const& item){return item.TransformToVisual(chinese.body).TransformPoint({0,0}).Y;};
            check(position(chinese.workspace)<position(chinese.repository)&&position(chinese.repository)<position(chinese.master),"managed compact form order is not top-down");
            chinese.workspace.Text(hstring(workspace.wstring()));chinese.repository.Text(hstring(repository.wstring()));chinese.master.Password(hstring(master));chinese.confirmMaster.Password(L"mismatched-synthetic-confirmation");
            check(!chinese.submit.IsEnabled()&&!chinese.contentCrypt.IsEnabled(),"mismatched native confirmation enabled create or crypt");chinese.confirmMaster.Password(hstring(master));check(chinese.contentCrypt.IsEnabled(),"crypt unavailable after matching key confirmation");chinese.contentCrypt.IsChecked(true);chinese.confirmMaster.Password(L"mismatched-synthetic-confirmation");check(!chinese.contentCrypt.IsEnabled()&&!chinese.submit.IsEnabled()&&chinese.contentCrypt.IsChecked().Value(),"temporary mismatch must block submission and preserve draft intent");chinese.confirmMaster.Password(hstring(master));check(chinese.contentCrypt.IsEnabled()&&chinese.contentCrypt.IsChecked().Value(),"restoring matching key lost draft intent");
            for(int i=0;i<40&&!chinese.submit.IsEnabled();++i){co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;}
            check(chinese.submit.IsEnabled(),"matching confirmation did not enable create");chinese.attach.StartBringIntoView();co_await winrt::resume_after(std::chrono::milliseconds(150));co_await ui;select(chinese.attach);
            co_await winrt::resume_after(std::chrono::milliseconds(150));co_await ui;
            check(chinese.mode()==managed_setup_ui::Mode::Attach&&chinese.master.Password().empty()&&chinese.confirmMaster.Visibility()==Visibility::Collapsed&&
                chinese.compression.Visibility()==Visibility::Collapsed&&chinese.contentCrypt.Visibility()==Visibility::Collapsed&&!chinese.submit.IsEnabled()&&
                unbox_value<hstring>(chinese.submit.Content())==L"连接受管理仓库","native Chinese attach did not clear key and retain separate processing semantics");
            settings.Content(prior);
        }
        report("PASS: actual managed Local developer Native initial setup, shared master required and cleared, separate empty workspace/repository initialization, profile/repository-bound DPAPI persisted only in exact synthetic profile and removed, wrong master rejected unchanged catalog, same master independently attaches stable repository; actual compact Chinese top-down, key confirmation and attach mode clear; no ordinary production Connect");
    }catch(...){report("FAIL at "+step+": isolated managed test failed (no raw credential or provider output displayed)");}
    quit();
}