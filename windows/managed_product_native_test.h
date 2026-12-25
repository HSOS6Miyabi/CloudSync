// Developer-only acceptance for the ACTUAL normal managed manual window and
// persistence/explicit SyncOnce handlers. The driver creates all synthetic
// workspace roots and unique profile IDs; no real user profile is opened.
winrt::fire_and_forget managed_product_native_test(){
    auto lifetime=get_strong();winrt::apartment_context ui;
    auto report=[](std::string const& value){wchar_t path[32768]{};auto n=GetEnvironmentVariableW(L"CLOUDSYNC_UI_TEST_RESULT",path,32768);if(n&&n<32768){std::ofstream out(fs::path(path),std::ios::trunc);out<<value<<"\n";}};
    auto check=[](bool value,char const* why){if(!value)throw std::runtime_error(why);};
    std::string step="normal managed capability gate";
    try{
        using namespace Automation;
        check(profileId.starts_with(L"dot-first-use-test-managed-product-")&&managedLocalSetupRequested&&!child&&!trayWindow,"requires dedicated new product-test profile and no ordinary process");
        wchar_t expectation[32]{};auto n=GetEnvironmentVariableW(L"CLOUDSYNC_MANAGED_PRODUCT_EXPECT",expectation,32);std::wstring expected(expectation,n<32?n:0);
        if(expected==L"unavailable"){
            check(!managedCapabilities.managedManual&&!managedForm&&!managedRecord&&!profile_exists(profileId),"older companion exposed or persisted managed mode");
            report("PASS: old/unknown ordinary companion did not expose or persist managed Local product setup; no ordinary agent");settings.Close();co_return;
        }
        check(expected==L"available"&&managedCapabilities.managedManual&&managedCapabilities.managedSyncOnce&&!managedCapabilities.managedContinuous&&managedForm&&!managedRecord&&!profile_exists(profileId),"explicit managed capability/product profile unavailable");
        wchar_t path[32768]{},kind[32]{};auto m=GetEnvironmentVariableW(L"CLOUDSYNC_MANAGED_PRODUCT_ROOT",path,32768),k=GetEnvironmentVariableW(L"CLOUDSYNC_MANAGED_PRODUCT_KIND",kind,32);
        fs::path fixture(std::wstring(path,m<32768?m:0));std::wstring mode(kind,k<32?k:0);bool attaching=mode==L"attach";
        check((attaching||mode==L"create")&&fixture.is_absolute()&&fixture.filename().wstring().starts_with(L"cloudsync-managed-product-fixture-")&&setup_ui::path_within(fixture.wstring(),fs::temp_directory_path().wstring()),"invalid product test fixture root");
        auto workspace=fixture/(attaching?L"workspace-b":L"workspace-a"),repository=fixture/L"repository";
        check(fs::is_directory(workspace)&&fs::is_empty(workspace)&&(attaching?fs::is_directory(repository):!fs::exists(repository)),"fixture workspace/repository state is not isolated as expected");
        std::wstring master=L"synthetic-product-managed-key-confirmed-only-7d";managed_master_cache::Wipe wipe{master};
        auto click=[](Button const& action){auto peer=Peers::FrameworkElementAutomationPeer::CreatePeerForElement(action);auto invoke=peer.GetPattern(Peers::PatternInterface::Invoke).try_as<Provider::IInvokeProvider>();if(!invoke||!action.IsEnabled())throw std::runtime_error("native product action unavailable");invoke.Invoke();};
        auto select=[](RadioButton const& item){auto peer=Peers::FrameworkElementAutomationPeer::CreatePeerForElement(item);auto selection=peer.GetPattern(Peers::PatternInterface::SelectionItem).try_as<Provider::ISelectionItemProvider>();if(!selection||!item.IsEnabled())throw std::runtime_error("native product mode unavailable");selection.Select();};
        auto wait_result=[&]()->winrt::Windows::Foundation::IAsyncAction{
            for(int i=0;i<6000&&(managedBusy||!managedLastResult);++i){co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;}
            if(managedBusy||!managedLastResult)throw std::runtime_error("native product operation did not finish");
        };
        auto form=managedForm;
        step="normal product Native form";co_await winrt::resume_after(std::chrono::milliseconds(600));co_await ui;
        check(!form->submit.IsEnabled(),"empty product form enabled submit");select(attaching?form->attach:form->create);co_await winrt::resume_after(std::chrono::milliseconds(150));co_await ui;
        form->workspace.Text(hstring(workspace.wstring()));form->repository.Text(hstring(repository.wstring()));
        if(!attaching){form->compression.SelectedIndex(2);form->contentCrypt.IsChecked(true);}
        form->master.StartBringIntoView();form->master.Focus(FocusState::Programmatic);form->master.Password(hstring(master));
        if(!attaching){check(!form->submit.IsEnabled(),"create product form enabled before key confirmation");form->confirmMaster.Password(hstring(master));}
        for(int i=0;i<60&&(!form->submit.IsEnabled()||form->submit.ActualWidth()<15);++i){co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;}
        step="actual normal product managed submit";form->submit.StartBringIntoView();form->submit.Focus(FocusState::Programmatic);co_await winrt::resume_after(std::chrono::milliseconds(200));co_await ui;managedLastResult.reset();click(form->submit);co_await wait_result();
        check(managedLastResult->success&&managedRecord&&profile_is_managed_manual(profileId)&&!managedForm,"normal managed setup did not persist authenticated profile");
        auto record=*managedRecord;check(managed_local_manual::same_existing(record.workspace,workspace)&&managed_local_manual::same_existing(record.repository,repository)&&record.compression==L"zstd"&&record.contentCrypt&&managed_state_matches(record),"actual product managed receipt mismatch");
        check(form->master.Password().empty()&&form->confirmMaster.Password().empty(),"normal submit retained key input");
        step="product durable isolated profile and key";auto loaded=managed_local_manual::parse_record(load_setting(managedRecordName));auto cached=managed_cached_master(loaded);
        check(cached&&*cached==master&&loaded.repositoryId==record.repositoryId,"actual product DPAPI cache roundtrip failed");if(cached&&!cached->empty())SecureZeroMemory(cached->data(),cached->size()*sizeof(wchar_t));
        for(auto field:{L"Mode",L"Root",L"StorageConfig",L"SetupWizardCompleted",L"Autostart",L"ShellRoot",L"RegisteredRoot"})check(load_setting(field).empty(),"manual product profile altered ordinary setting");
        check(!profile_autostart(profileId)&&!child&&!trayWindow,"manual product started ordinary background or tray");
        step="explicit actual Native SyncOnce";auto file=workspace/L"product-upload.txt";std::string payload="actual managed product SyncOnce fixture bytes\n";
        if(!attaching){std::ofstream out(file,std::ios::binary);out<<payload;out.close();check(static_cast<bool>(out),"could not create synthetic local file");}
        managedSyncButton.StartBringIntoView();managedSyncButton.Focus(FocusState::Programmatic);co_await winrt::resume_after(std::chrono::milliseconds(200));co_await ui;managedLastResult.reset();click(managedSyncButton);co_await wait_result();
        check(managedLastResult->success&&managedLastResult->conflicts==0&&managedLastResult->deferred==0&&(attaching?managedLastResult->downloaded>=1:managedLastResult->uploaded>=1),"explicit product sync-once failed or did not apply actual file");
        {std::ifstream in(file,std::ios::binary);auto bytes=std::string(std::istreambuf_iterator<char>(in),{});check(bytes==payload,"manual product workspace actual bytes mismatch");}
        check(!fs::exists(repository/L"product-upload.txt"),"managed content was written as ordinary visible file");
        step="explicit normal authenticated list";managedListButton.StartBringIntoView();managedListButton.Focus(FocusState::Programmatic);co_await winrt::resume_after(std::chrono::milliseconds(200));co_await ui;managedLastResult.reset();click(managedListButton);co_await wait_result();
        check(managedLastResult->success&&managedLastResult->record.repositoryId==record.repositoryId&&managedLastResult->files>=1,"normal product list did not confirm repository contents/identity");
        check(!child&&!trayWindow&&!profile_autostart(profileId)&&load_setting(L"SetupWizardCompleted").empty(),"manual profile escaped explicit operation boundaries");
        report(attaching?"PASS: actual normal product Attach persisted separate DPAPI-bound profile; explicit SyncOnce downloaded exact physical file, authenticated List same repository; no ordinary mode/background/tray/CFAPI":"PASS: actual normal product Create persisted separate DPAPI-bound profile; explicit SyncOnce uploaded exact physical file, authenticated List same repository; no ordinary mode/background/tray/CFAPI");
        settings.Close();
    }catch(std::exception const& e){
        // Only the test's fixed stage is reported, never raw provider error or
        // the entered master. The isolated driver retains fixture on failure.
        (void)e;report("FAIL at "+step+": managed product acceptance failed");if(!managedBusy)settings.Close();
    }catch(...){report("FAIL at "+step+": managed product acceptance failed");if(!managedBusy)settings.Close();}
}
// Exercise the Account page's ordinary action and its real companion gate.
winrt::fire_and_forget managed_product_launcher_test(){
    auto lifetime=get_strong();winrt::apartment_context ui;
    auto report=[](std::string const& value){wchar_t path[32768]{};auto n=GetEnvironmentVariableW(L"CLOUDSYNC_MANAGED_LAUNCHER_RESULT",path,32768);if(n&&n<32768){std::ofstream out(fs::path(path),std::ios::trunc);out<<value<<"\n";}};
    auto check=[](bool value,char const* why){if(!value)throw std::runtime_error(why);};
    std::string step="isolated Account launcher";
    try{
        using namespace Automation;
        wchar_t expectation[32]{},target[128]{};auto n=GetEnvironmentVariableW(L"CLOUDSYNC_MANAGED_LAUNCHER_EXPECT",expectation,32),m=GetEnvironmentVariableW(L"CLOUDSYNC_MANAGED_TARGET_PROFILE",target,128);
        std::wstring expected(expectation,n<32?n:0),id(target,m<128?m:0);
        check(profileId.starts_with(L"dot-first-use-test-managed-launcher-")&&id.starts_with(L"dot-first-use-test-managed-product-")&&!profile_exists(id)&&!child,"requires dedicated test profile and target");
        step="actual Account companion capability";check(static_cast<bool>(workspaceAddExpander),"Add workspace entry unavailable");workspaceAddExpander.IsExpanded(true);
        for(int i=0;i<200&&(!managedEntryChecked||!managedNewProfileName||managedNewProfileName.ActualWidth()<15);++i){co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;}
        check(managedEntryChecked&&managedAddButton&&managedNewProfileName&&managedNewProfileName.ActualWidth()>15,"Account capability probe did not finish");
        if(expected==L"unavailable"){
            check(!managedAddButton.IsEnabled()&&managedAddButton.Visibility()==Visibility::Collapsed&&!profile_exists(id),"unsupported companion exposed managed setup");report("PASS: actual Account disabled managed setup for older companion; no target profile created");quit();co_return;
        }
        check(expected==L"available"&&managedAddButton.IsEnabled()&&managedAddButton.Visibility()==Visibility::Visible,"confirmed companion unavailable in Account");
        managedNewProfileName.Text(hstring(id));managedAddButton.StartBringIntoView();managedAddButton.Focus(FocusState::Programmatic);co_await winrt::resume_after(std::chrono::milliseconds(200));co_await ui;
        step="actual Account managed launcher";
        auto peer=Peers::FrameworkElementAutomationPeer::CreatePeerForElement(managedAddButton);auto invoke=peer.GetPattern(Peers::PatternInterface::Invoke).try_as<Provider::IInvokeProvider>();check(static_cast<bool>(invoke),"Account action is not accessible");invoke.Invoke();
        for(int i=0;i<200&&!managedLauncherFinished;++i){co_await winrt::resume_after(std::chrono::milliseconds(50));co_await ui;}
        check(managedLauncherFinished&&managedLauncherOpened,"Account normal launch did not finish");report("PASS: actual Account launched new manual managed profile with confirmed companion");quit();
    }catch(...){report("FAIL at "+step);quit();}
}
