// Developer-only integration: actual experimental ordinary-local CLI with
// two newly created physical roots. This is not the production Connect path.
struct OrdinaryLocalUiFixture : std::enable_shared_from_this<OrdinaryLocalUiFixture>{
    fs::path left,right,state;
    ordinary_setup_preview::Dialog* proposal=nullptr;
    Button action{nullptr};CheckBox folder{nullptr};TextBlock status{nullptr};
    bool running=false,initialized=false,hasSummary=false,normalSuccess=false;
    uint64_t revision=1,conflicts=0,deferred=0,applied=0,rounds=0;
    std::optional<ordinary_setup_preview::Scope> lastScope;
    void set_status(std::wstring const& value){status.Text(hstring(value));}
    winrt::fire_and_forget execute(){
        auto keep=shared_from_this();winrt::apartment_context ui;
        if(running)co_return;
        auto draft=proposal->draft;
        using ordinary_setup_preview::Direction;using ordinary_setup_preview::Scope;
        if(draft.direction!=Direction::TwoWayPreview||draft.backend!=0){set_status(L"Only the isolated ordinary Local fixture is available.");co_return;}
        if(draft.scope==Scope::SelectedFolders&&(!folder.IsChecked()||!folder.IsChecked().Value())){
            set_status(L"Choose the explicit synthetic Docs folder before running.");co_return;
        }
        if(!initialized&&lastScope)throw std::runtime_error("inconsistent ordinary fixture initialization");
        auto proposedRevision=revision+((lastScope&&*lastScope!=draft.scope)?1:0);
        std::wstring command=L"ordinary-local --root "+quote(left.wstring())+L" --peer "+quote(right.wstring())+
            L" --state "+quote(state.wstring())+L" --once --policy-revision "+std::to_wstring(proposedRevision);
        if(!initialized)command+=L" --initialize";
        if(draft.localDeletesRemote)command+=L" --delete-remote";
        if(draft.remoteDeletesLocal)command+=L" --delete-local";
        if(draft.scope==Scope::SelectedFolders)command+=L" --include Docs"; // only the owned synthetic authorized subtree
        running=true;action.IsEnabled(false);hasSummary=false;normalSuccess=false;conflicts=deferred=applied=0;
        set_status(L"Synchronizing two isolated local roots…");
        bool success=false;std::string raw;
        co_await winrt::resume_background();
        try{raw=run_agent(command);success=true;}catch(std::exception const& e){raw=e.what();}catch(...){}
        co_await ui;
        try{
            auto uint_value=[](Windows::Data::Json::JsonObject const& event,wchar_t const* key){
                double n=event.GetNamedNumber(key);
                if(!std::isfinite(n)||n<0||n>9007199254740991.0||std::floor(n)!=n)throw std::runtime_error("invalid ordinary summary");
                return static_cast<uint64_t>(n);
            };
            bool ok=false;std::istringstream stream(raw);std::string line;
            while(std::getline(stream,line)){
                if(!line.empty()&&line.back()=='\r')line.pop_back();
                if(line=="SYNC OK")ok=true;
                if(!line.starts_with("SYNC SUMMARY ")||line.size()>1024)continue;
                auto event=Windows::Data::Json::JsonObject::Parse(to_hstring(line.substr(13)));
                if(event.GetNamedString(L"ordinary_mode")!=L"visible-local")continue;
                // Validate fixed counts; no real paths or arbitrary provider log text is shown.
                (void)uint_value(event,L"files");(void)uint_value(event,L"bytes");
                applied=uint_value(event,L"files_applied");conflicts=uint_value(event,L"ordinary_conflicts");deferred=uint_value(event,L"ordinary_deferred");
                (void)uint_value(event,L"directories_created");(void)uint_value(event,L"directories_removed");hasSummary=true;
            }
            if(hasSummary&&fs::is_regular_file(state/L"ordinary-pair.sqlite")){
                initialized=true;revision=proposedRevision;lastScope=draft.scope;
            }
            normalSuccess=hasSummary&&success&&ok&&conflicts==0;
            if(hasSummary&&!normalSuccess&&conflicts>0&&!ok)
                set_status(L"Unresolved conflicts: "+std::to_wstring(conflicts)+L". Both versions preserved; review required.");
            else if(normalSuccess)set_status(L"Ordinary Local sync completed. Actual files applied: "+std::to_wstring(applied)+L"; deferred: "+std::to_wstring(deferred)+L".");
            else set_status(L"Ordinary Local fixture did not complete. Review isolated test state.");
        }catch(...){hasSummary=false;normalSuccess=false;set_status(L"Invalid ordinary Local result. No success inferred.");}
        running=false;action.IsEnabled(true);++rounds;
    }
};

winrt::fire_and_forget first_use_ordinary_local_fixture_test(){
    auto lifetime=get_strong();winrt::apartment_context ui;
    auto report=[](std::string const& value){wchar_t path[32768]{};auto n=GetEnvironmentVariableW(L"CLOUDSYNC_UI_TEST_RESULT",path,32768);
        if(n&&n<32768){std::ofstream out(fs::path(path),std::ios::trunc);out<<value<<"\n";}};
    auto check=[](bool value,char const* why){if(!value)throw std::runtime_error(why);};
    auto bytes=[](fs::path const& path){std::ifstream in(path,std::ios::binary);if(!in)throw std::runtime_error("expected fixture file missing");return std::string(std::istreambuf_iterator<char>(in),{});};
    auto write=[](fs::path const& path,std::string const& value){std::ofstream out(path,std::ios::binary|std::ios::trunc);out<<value;out.close();if(!out)throw std::runtime_error("could not write synthetic fixture file");};
    std::string step="blank native fixture";
    try{
        using namespace Automation;
        using ordinary_setup_preview::Direction;using ordinary_setup_preview::Scope;
        check(profileId.starts_with(L"dot-first-use-test-ordinary-local-")&&!workspace_configured()&&!child&&load_setting(L"SetupWizardCompleted").empty(),"requires a dedicated unconfigured native profile");
        auto temp=fs::temp_directory_path()/(L"cloudsync-ordinary-local-ui-"+profileId+L"-"+std::to_wstring(GetCurrentProcessId()));
        check(!fs::exists(temp),"fixture directory already exists");fs::create_directory(temp);
        auto left=temp/L"left",right=temp/L"right",state=temp/L"ordinary-state",legacyRoot=temp/L"legacy-root",legacyState=temp/L"legacy-state",legacyPeer=temp/L"legacy-peer";
        for(auto const& dir:{left,right,state,legacyRoot,legacyState,legacyPeer})fs::create_directory(dir);
        fs::create_directory(left/L"Docs");fs::create_directory(right/L"Docs");fs::create_directory(left/L"Other");
        write(left/L"Docs"/L"left.txt","left initial");write(right/L"Docs"/L"right.txt","right initial");
        write(left/L"Docs"/L"conflict.txt","agreed baseline");write(right/L"Docs"/L"conflict.txt","agreed baseline");write(left/L"Other"/L"keep.txt","keep physical other");
        // Separate real legacy Direct baseline, never reused by ordinary mode.
        write(legacyRoot/L"legacy.txt","legacy one-way bytes");StorageJson config,options;config.Insert(L"backend",StorageValue::CreateStringValue(L"local"));config.Insert(L"processor_family",StorageValue::CreateStringValue(L"cloudsync"));options.Insert(L"root",StorageValue::CreateStringValue(hstring(legacyPeer.wstring())));config.Insert(L"options",options);
        auto legacyConfig=temp/L"legacy-storage.json";write(legacyConfig,to_string(config.Stringify()));
        step="actual legacy one-way baseline";co_await winrt::resume_background();bool legacyOk=false;
        try{run_agent(L"direct --root "+quote(legacyRoot.wstring())+L" --state "+quote(legacyState.wstring())+L" --storage "+
                      quote(legacyConfig.wstring())+L" --once --initialize",L"",legacyConfig.wstring());legacyOk=true;}catch(...){}
        co_await ui;check(legacyOk&&bytes(legacyPeer/L"files"/L"legacy.txt")=="legacy one-way bytes","legacy actual baseline failed");
        auto oldDb=bytes(legacyState/L"direct.db"),oldOwner=bytes(legacyPeer/L".cloudsync-direct"/L"owner.json"),oldConfig=bytes(legacyConfig);
        auto prior=settings.Content();Grid frame;RowDefinition top,bottom;top.Height({1,GridUnitType::Star});bottom.Height({1,GridUnitType::Auto});frame.RowDefinitions().Append(top);frame.RowDefinitions().Append(bottom);
        ordinary_setup_preview::Dialog proposal(true);frame.Children().Append(proposal.view);
        StackPanel footer;footer.Spacing(6);footer.Padding({12,8,12,12});Grid::SetRow(footer,1);
        auto action=std::make_shared<OrdinaryLocalUiFixture>();action->left=left;action->right=right;action->state=state;action->proposal=&proposal;
        action->folder=CheckBox();action->folder.Content(box_value(L"Choose only the synthetic Docs subtree"));action->folder.IsChecked(false);footer.Children().Append(action->folder);
        action->action=button(L"Run isolated ordinary Local fixture (not product Connect)");AutomationProperties::SetAutomationId(action->action,L"OrdinaryFixtureRun");
        action->status=raw_text(L"No real fixture run yet.",13);footer.Children().Append(action->action);footer.Children().Append(action->status);frame.Children().Append(footer);
        std::weak_ptr<OrdinaryLocalUiFixture> weak=action;action->action.Click([weak](auto&&,auto&&){if(auto self=weak.lock())self->execute();});
        settings.Content(frame);settings.Activate();co_await winrt::resume_after(std::chrono::milliseconds(600));co_await ui;
        auto select=[](RadioButton const& c){
            auto native=Peers::FrameworkElementAutomationPeer::CreatePeerForElement(c).GetPattern(Peers::PatternInterface::SelectionItem).try_as<Provider::ISelectionItemProvider>();
            if(!native||!c.IsEnabled())throw std::runtime_error("ordinary native choice unavailable");native.Select();};
        auto toggle=[](CheckBox const& c){
            auto native=Peers::FrameworkElementAutomationPeer::CreatePeerForElement(c).GetPattern(Peers::PatternInterface::Toggle).try_as<Provider::IToggleProvider>();
            if(!native||!c.IsEnabled())throw std::runtime_error("ordinary native toggle unavailable");native.Toggle();};
        auto click=[](Button const& c){
            auto native=Peers::FrameworkElementAutomationPeer::CreatePeerForElement(c).GetPattern(Peers::PatternInterface::Invoke).try_as<Provider::IInvokeProvider>();
            if(!native||!c.IsEnabled())throw std::runtime_error("ordinary native action unavailable");native.Invoke();};
        auto run=[&]()->winrt::Windows::Foundation::IAsyncAction{
            auto before=action->rounds;click(action->action);
            for(int i=0;i<400&&(action->running||action->rounds==before);++i){co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;}
            if(action->running||action->rounds!=before+1||!action->hasSummary)throw std::runtime_error("actual Local run did not yield one authoritative summary");
        };
        step="ordinary native choice and initial sync";select(proposal.twoWay);co_await winrt::resume_after(std::chrono::milliseconds(100));co_await ui;
        check(proposal.draft.direction==Direction::TwoWayPreview&&!proposal.draft.localDeletesRemote&&!proposal.draft.remoteDeletesLocal&&!proposal.connectDisabled.IsEnabled(),"ordinary proposal unsafe default or released connection");
        co_await run();check(action->normalSuccess&&bytes(right/L"Docs"/L"left.txt")=="left initial"&&bytes(left/L"Docs"/L"right.txt")=="right initial"&&bytes(right/L"Other"/L"keep.txt")=="keep physical other","initial actual two-way file sync failed");
        step="two directions and conflict";write(left/L"Docs"/L"left.txt","left updated");write(right/L"Docs"/L"right.txt","right updated");co_await run();
        check(action->normalSuccess&&bytes(right/L"Docs"/L"left.txt")=="left updated"&&bytes(left/L"Docs"/L"right.txt")=="right updated","actual modifications failed to sync both directions");
        write(left/L"Docs"/L"conflict.txt","left conflict version");write(right/L"Docs"/L"conflict.txt","right conflict version");co_await run();
        check(!action->normalSuccess&&action->conflicts==1&&bytes(left/L"Docs"/L"conflict.txt")=="left conflict version"&&bytes(right/L"Docs"/L"conflict.txt")=="right conflict version"&&std::wstring(action->status.Text()).find(L"Both versions preserved")!=std::wstring::npos,"ordinary actual conflict falsely completed or overwrote version");
        write(left/L"Docs"/L"conflict.txt","manually resolved");write(right/L"Docs"/L"conflict.txt","manually resolved");co_await run();check(action->normalSuccess,"synthetic conflict did not resolve after both copies matched");
        step="default deletion is not retroactive";check(fs::remove(left/L"Docs"/L"left.txt"),"could not remove owned left test file");co_await run();
        check(action->normalSuccess&&bytes(right/L"Docs"/L"left.txt")=="left updated","default deletion propagated remotely");
        toggle(proposal.localDeletion);co_await winrt::resume_after(std::chrono::milliseconds(80));co_await ui;check(proposal.draft.localDeletesRemote&&!proposal.draft.remoteDeletesLocal,"local deletion policy not independent");
        write(left/L"Docs"/L"new-local-delete.txt","new left delete");co_await run();check(action->normalSuccess&&bytes(right/L"Docs"/L"new-local-delete.txt")=="new left delete","new local file did not reach peer");
        check(fs::remove(left/L"Docs"/L"new-local-delete.txt"),"could not delete owned new left fixture");co_await run();
        check(action->normalSuccess&&!fs::exists(right/L"Docs"/L"new-local-delete.txt")&&bytes(right/L"Docs"/L"left.txt")=="left updated","explicit deletion failed or propagated protected historic deletion");
        toggle(proposal.localDeletion);toggle(proposal.remoteDeletion);co_await winrt::resume_after(std::chrono::milliseconds(80));co_await ui;
        check(!proposal.draft.localDeletesRemote&&proposal.draft.remoteDeletesLocal,"remote deletion policy not independent");
        write(right/L"Docs"/L"new-remote-delete.txt","new right delete");co_await run();check(action->normalSuccess&&bytes(left/L"Docs"/L"new-remote-delete.txt")=="new right delete","new right file did not reach local");
        check(fs::remove(right/L"Docs"/L"new-remote-delete.txt"),"could not delete owned new right fixture");co_await run();
        check(action->normalSuccess&&!fs::exists(left/L"Docs"/L"new-remote-delete.txt")&&bytes(right/L"Docs"/L"left.txt")=="left updated","explicit remote deletion failed or unrelated data removed");
        step="scope change and reinclude";toggle(proposal.remoteDeletion);
        proposal.scope.SelectedIndex(1);toggle(action->folder);co_await winrt::resume_after(std::chrono::milliseconds(80));co_await ui;
        check(proposal.draft.scope==Scope::SelectedFolders&&action->folder.IsChecked().Value(),"actual scope choice failed");
        co_await run();check(action->normalSuccess&&action->revision==2&&bytes(right/L"Other"/L"keep.txt")=="keep physical other","exclude scope not bound under new revision");
        check(fs::remove(left/L"Other"/L"keep.txt"),"could not remove owned unselected fixture file");co_await run();
        check(action->normalSuccess&&action->revision==2&&bytes(right/L"Other"/L"keep.txt")=="keep physical other","scope exclusion propagated deletion");
        proposal.scope.SelectedIndex(0);co_await winrt::resume_after(std::chrono::milliseconds(80));co_await ui;co_await run();
        check(action->normalSuccess&&action->revision==3&&bytes(right/L"Other"/L"keep.txt")=="keep physical other","reinclusion incorrectly deleted peer data");
        step="legacy index and existing profile untouched";
        check(bytes(legacyState/L"direct.db")==oldDb&&bytes(legacyPeer/L".cloudsync-direct"/L"owner.json")==oldOwner&&bytes(legacyConfig)==oldConfig&&bytes(legacyPeer/L"files"/L"legacy.txt")=="legacy one-way bytes","independent legacy Direct state/config/data changed");
        check(fs::is_regular_file(state/L"ordinary-pair.sqlite")&&!child&&!workspace_configured()&&load_setting(L"SetupWizardCompleted").empty()&&!proposal.connectDisabled.IsEnabled(),"experimental Local fixture escaped into ordinary product configuration");
        settings.Content(prior);
        report("PASS: native explicit ordinary Local two-way fixture; two physical roots, actual CLI authoritative summaries, bidirectional edits, conflict preserves both versions, independent deletes/non-retroactive deletion, scope revisions2/3 preserve unselected data, legacy Direct index/owner/config/bytes unchanged; production Connect remains unavailable");
    }catch(hresult_error const& e){report("FAIL at "+step+": "+to_string(e.message()));}
    catch(std::exception const& e){report("FAIL at "+step+": "+e.what());}
    quit();
}