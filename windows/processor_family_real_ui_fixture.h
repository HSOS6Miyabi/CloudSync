// Actual isolated WinUI WizardUi. No real provider or child sync, and no
// desktop/global per-user settings; SmokeIsolation admission is mandatory.
winrt::fire_and_forget smoke_family_wizard_only(){
    using F=processor_family_ui::Family;
    using S=setup_ui::Step;
    auto lifetime=get_strong();winrt::apartment_context uiThread;
    bool passed=false;unsigned cases=0,step=0;UINT dpi=0;
    unsigned predicate=0,failedPredicate=0;
    bool defaultPresent=false,resticPresent=false,defaultChecked=false,resticEnabled=false,modelCloud=false,layoutReady=false,windowVisible=false;
    auto require=[&](bool value){++predicate;if(!value){failedPredicate=predicate;throw std::runtime_error("family fixture assertion");}};
    std::shared_ptr<setup_ui::WizardUi> wizard;
    try{
        require(smoke&&smokeFamilyWizardOnly&&!smokeDirectory.empty()&&profileId.starts_with(L"smoke-")&&!child);
        require(fs::equivalent(fs::path(local_app_data()),smokeDirectory));
        auto local=smokeDirectory/L"family-local",remote=smokeDirectory/L"family-remote";
        require(fs::create_directory(local)&&fs::create_directory(remote));
        StorageJson cloud;cloud.Insert(L"processor_family",StorageValue::CreateStringValue(L"cloudsync"));
        cloud.Insert(L"backend",StorageValue::CreateStringValue(L"local"));
        StorageMap options{{L"root",remote.wstring()}},secrets;
        cloud.Insert(L"options",storage_object(options));cloud.Insert(L"credentials",StorageJson{});
        auto restic=StorageJson::Parse(cloud.Stringify());restic.Insert(L"processor_family",StorageValue::CreateStringValue(L"restic"));
        auto cloudPath=save_storage_configuration(cloud,secrets);
        require(secrets.empty());
        auto resticPath=save_storage_configuration(restic,secrets);
        auto readBytes=[](fs::path const& path){std::ifstream in(path,std::ios::binary);
            if(!in)throw std::runtime_error("fixture read failed");
            return std::string((std::istreambuf_iterator<char>(in)),{});};
        auto before=readBytes(cloudPath),beforeRestic=readBytes(resticPath);
        auto existingRestic=StorageJson::Parse(restic.Stringify());existingRestic.Insert(L"restic_repository_format",StorageValue::CreateStringValue(L"restic_sha256"));
        auto existingResticPath=save_storage_configuration(existingRestic,secrets);
        // Exact isolated newly-created synthetic configuration, never a repo.
        auto formatProof=StorageJson::Parse(restic.Stringify());auto formatProofPath=save_storage_configuration(formatProof,secrets);
        formatProof.Insert(L"restic_repository_format",StorageValue::CreateStringValue(L"native_blake3"));
        require(!storage_configuration_can_update(formatProofPath,formatProof));
        save_storage_configuration(formatProof,secrets,formatProofPath,false,true);
        auto formatBytes=readBytes(formatProofPath);
        require(storage_configuration_can_update(formatProofPath,formatProof));
        auto otherFormat=StorageJson::Parse(formatProof.Stringify());otherFormat.Insert(L"restic_repository_format",StorageValue::CreateStringValue(L"restic_sha256"));
        require(!storage_configuration_can_update(formatProofPath,otherFormat));
        bool switchRejected=false;try{save_storage_configuration(otherFormat,secrets,formatProofPath,false,true);}catch(...){switchRejected=true;}
        require(switchRejected&&readBytes(formatProofPath)==formatBytes);
        auto wrongFamily=StorageJson::Parse(cloud.Stringify());wrongFamily.Insert(L"restic_repository_format",StorageValue::CreateStringValue(L"native_blake3"));
        require(!storage_compatibility_fields_valid(wrongFamily));
        auto seededCloud=StorageJson::Parse(cloud.Stringify());seededCloud.Insert(L"cloudsync_checksum_compatibility_seed",StorageValue::CreateStringValue(L"off"));
        require(storage_compatibility_fields_valid(seededCloud));
        step=1;predicate=0;
        require(storage_configuration_can_update(cloudPath,cloud)&&!storage_configuration_can_update(cloudPath,restic));
        bool rejected=false;try{(void)save_storage_configuration(restic,secrets,cloudPath);}catch(...){rejected=true;}
        require(rejected&&readBytes(cloudPath)==before);
        auto legacy=fs::path(cloudPath).parent_path()/L"family-legacy-owned-fixture.json";
        require(!fs::exists(legacy));
        {auto old=StorageJson::Parse(cloud.Stringify());old.Remove(L"processor_family");std::ofstream out(legacy,std::ios::binary);out<<to_string(old.Stringify());require(bool(out));}
        auto legacyBefore=readBytes(legacy);
        require(!storage_configuration_can_update(legacy.wstring(),cloud));
        rejected=false;try{(void)save_storage_configuration(cloud,secrets,legacy.wstring());}catch(...){rejected=true;}
        require(rejected&&readBytes(legacy)==legacyBefore);
        auto parent=settings.Content().as<Grid>();
        std::function<FrameworkElement(DependencyObject const&,wchar_t const*)> find;
        find=[&](DependencyObject const& node,wchar_t const* id)->FrameworkElement{
            if(auto element=node.try_as<FrameworkElement>();element&&Automation::AutomationProperties::GetAutomationId(element)==hstring(id))return element;
            for(int i=0;i<VisualTreeHelper::GetChildrenCount(node);++i)
                if(auto child=find(VisualTreeHelper::GetChild(node,i),id))return child;
            return nullptr;
        };
        auto checked=[](RadioButton const& b){return b&&b.IsChecked()&&b.IsChecked().Value();};
        auto lookup=[&](wchar_t const* id){wizard->root().as<FrameworkElement>().UpdateLayout();return find(wizard->root(),id);};
        unsigned detachedCalls=0;bool syntheticChecksumReady=false,syntheticStandardReady=false,syntheticNativeReady=false;
        auto open=[&](bool existing,std::optional<F> family,std::wstring config){
            if(wizard)wizard->abandon();parent.Children().Clear();
            setup_ui::Host host;host.theme=[this]{return settings_theme();};
            host.connect=[&](auto const&,auto&)->setup_ui::ConnectResult{++detachedCalls;return setup_ui::ConnectResult::Failed;};
            host.split_checksum_seed_ready=[&](auto const&){return syntheticChecksumReady;};
            host.restic_format_writer_ready=[&](auto const&,bool standard){return standard?syntheticStandardReady:syntheticNativeReady;};
            host.mount=[&]{++detachedCalls;};host.connected=[&](bool){++detachedCalls;};
            wizard=std::make_shared<setup_ui::WizardUi>(std::move(host));wizard->build(parent);
            setup_ui::Initial initial;initial.mode_index=1;initial.configured=existing;initial.processor_family=family;
            initial.root=local.wstring();initial.state=(smokeDirectory/L"family-index").wstring();
            initial.storage_config=std::move(config);initial.restic_label=L"isolated-fixture";
            wizard->open(initial);wizard->choose_mode(setup_ui::Mode::Direct);wizard->next();require(wizard->step()==S::Family);
        };
        auto enterEncryption=[&](std::wstring const& config,bool fresh){
            wizard->next();require(wizard->step()==S::Configure);
            wizard->on_external_storage_config(config,fresh);wizard->next();require(wizard->step()==S::Encryption);
        };
        auto setPassword=[&](wchar_t const* id,wchar_t const* value){
            auto box=lookup(id).try_as<PasswordBox>();require(bool(box));box.Password(hstring(value));
        };
        for(auto const& language:{std::wstring(L"en-US"),std::wstring(L"zh-CN")}){
            ui::set_language(language);
            for(auto width:{940,640}){
                fit_settings(settings,width,width==940?740:540);
                step=2;predicate=0;open(false,F::CloudSync,L"");
                RadioButton defaultRadio{nullptr},resticRadio{nullptr};
                // Wait only for actual visual-tree/layout admission. Do not
                // wait for model selection, IsChecked, or IsEnabled to change.
                // Those independent business assertions are evaluated once.
                for(int attempt=0;attempt<100;++attempt){
                    co_await winrt::resume_after(std::chrono::milliseconds(20));co_await uiThread;
                    dpi=GetDpiForWindow(hwnd(settings));windowVisible=IsWindowVisible(hwnd(settings))&&!IsIconic(hwnd(settings));
                    defaultRadio=lookup(L"WizardFamilyCloudSync").try_as<RadioButton>();
                    resticRadio=lookup(L"WizardFamilyRestic").try_as<RadioButton>();
                    layoutReady=windowVisible&&dpi>0&&defaultRadio&&resticRadio
                        &&defaultRadio.Visibility()==Visibility::Visible&&resticRadio.Visibility()==Visibility::Visible
                        &&defaultRadio.ActualWidth()>0&&resticRadio.ActualWidth()>0
                        &&defaultRadio.ActualHeight()>0&&resticRadio.ActualHeight()>0;
                    if(layoutReady)break;
                }
                defaultPresent=bool(defaultRadio);resticPresent=bool(resticRadio);
                defaultChecked=checked(defaultRadio);resticEnabled=resticPresent&&resticRadio.IsEnabled();modelCloud=wizard->family()==F::CloudSync;
                require(defaultChecked&&resticPresent&&resticEnabled&&modelCloud);
                require(layoutReady&&defaultRadio.ActualWidth()>0&&resticRadio.ActualWidth()>0&&wizard->runtime_mode_index()==1);
                enterEncryption(cloudPath,true);auto toggle=lookup(L"WizardContentEncryption").try_as<ToggleSwitch>();
                require(toggle&&toggle.IsEnabled()&&!toggle.IsOn()&&!lookup(L"WizardContentPassword"));
                auto checksum=lookup(L"WizardSplitChecksumCompatibility").try_as<CheckBox>();
                auto checksumAlgorithm=lookup(L"WizardSplitChecksumRcloneAlgorithm").try_as<ComboBox>();
                require(checksum&&!checksum.IsChecked().Value()&&!checksum.IsEnabled()&&checksumAlgorithm&&!checksumAlgorithm.IsEnabled()&&checksumAlgorithm.Items().Size()==2);
                wizard->next();require(wizard->step()==S::Folder);++cases;
                step=3;predicate=0;syntheticChecksumReady=true;open(false,F::CloudSync,L"");enterEncryption(cloudPath,true);
                checksum=lookup(L"WizardSplitChecksumCompatibility").try_as<CheckBox>();
                checksumAlgorithm=lookup(L"WizardSplitChecksumRcloneAlgorithm").try_as<ComboBox>();
                require(checksum&&checksum.IsEnabled()&&!checksum.IsChecked().Value()&&!checksumAlgorithm.IsEnabled());
                checksum.IsChecked(true);
                for(int i=0;i<50&&!checksumAlgorithm.IsEnabled();++i){co_await winrt::resume_after(std::chrono::milliseconds(20));co_await uiThread;}
                require(checksumAlgorithm.IsEnabled());checksumAlgorithm.SelectedIndex(1);
                checksum.IsChecked(false);syntheticChecksumReady=false;
                toggle=lookup(L"WizardContentEncryption").try_as<ToggleSwitch>();require(bool(toggle)&&toggle.IsEnabled()&&!toggle.IsOn());toggle.IsOn(true);
                // Toggled may be delivered on the next UI turn; password fields
                // are real template descendants of the newly rendered card.
                for(int i=0;i<50&&!lookup(L"WizardContentPassword");++i){co_await winrt::resume_after(std::chrono::milliseconds(20));co_await uiThread;}
                require(bool(lookup(L"WizardContentPassword"))&&bool(lookup(L"WizardContentPasswordConfirm")));
                setPassword(L"WizardContentPassword",L"synthetic-content-pass");setPassword(L"WizardContentPasswordConfirm",L"mismatch");
                wizard->next();require(wizard->step()==S::Encryption&&!wizard->error().empty());
                setPassword(L"WizardContentPasswordConfirm",L"synthetic-content-pass");
                wizard->next();require(wizard->step()==S::Folder);++cases;
                step=4;predicate=0;open(false,F::CloudSync,L"");
                resticRadio=lookup(L"WizardFamilyRestic").try_as<RadioButton>();require(bool(resticRadio));resticRadio.IsChecked(true);
                for(int i=0;i<50&&wizard->family()!=F::Restic;++i){co_await winrt::resume_after(std::chrono::milliseconds(20));co_await uiThread;}
                require(wizard->family()==F::Restic&&wizard->mode()==setup_ui::Mode::Direct&&wizard->runtime_mode_index()==2);
                enterEncryption(resticPath,true);auto init=lookup(L"WizardResticInitialize").try_as<ToggleSwitch>();
                require(init&&init.IsEnabled()&&!init.IsOn()&&!lookup(L"WizardResticPasswordConfirm")&&!lookup(L"WizardContentEncryption"));
                wizard->next();require(wizard->step()==S::Encryption&&!wizard->error().empty());
                init=lookup(L"WizardResticInitialize").try_as<ToggleSwitch>();require(bool(init));init.IsOn(true);
                for(int i=0;i<50&&!lookup(L"WizardResticCompression");++i){co_await winrt::resume_after(std::chrono::milliseconds(20));co_await uiThread;}
                require(bool(lookup(L"WizardResticCompression")));
                auto compatible=lookup(L"WizardResticCompatibility").try_as<CheckBox>();
                require(compatible&&!compatible.IsChecked().Value()&&!compatible.IsEnabled()&&!lookup(L"WizardSplitChecksumCompatibility"));
                setPassword(L"WizardResticPassword",L"synthetic-native-pass");setPassword(L"WizardResticPasswordConfirm",L"wrong");
                wizard->next();require(wizard->step()==S::Encryption&&!wizard->error().empty());
                setPassword(L"WizardResticPasswordConfirm",L"synthetic-native-pass");
                wizard->next();require(wizard->step()==S::Encryption&&!wizard->error().empty());
                syntheticStandardReady=true;wizard->next();require(wizard->step()==S::Encryption);
                compatible=lookup(L"WizardResticCompatibility").try_as<CheckBox>();
                require(compatible&&compatible.IsEnabled()&&!compatible.IsChecked().Value());
                compatible.IsChecked(true);wizard->next();require(wizard->step()==S::Folder);syntheticStandardReady=false;
                // Native readiness is independent of standard. In a new
                // isolated instance, the default unchecked format proceeds
                // only after the mandatory password confirmation.
                syntheticNativeReady=true;open(false,F::CloudSync,L"");
                resticRadio=lookup(L"WizardFamilyRestic").try_as<RadioButton>();require(bool(resticRadio));resticRadio.IsChecked(true);
                for(int i=0;i<50&&wizard->family()!=F::Restic;++i){co_await winrt::resume_after(std::chrono::milliseconds(20));co_await uiThread;}
                require(wizard->family()==F::Restic);enterEncryption(resticPath,true);
                init=lookup(L"WizardResticInitialize").try_as<ToggleSwitch>();require(bool(init));init.IsOn(true);
                for(int i=0;i<50&&!lookup(L"WizardResticCompatibility");++i){co_await winrt::resume_after(std::chrono::milliseconds(20));co_await uiThread;}
                compatible=lookup(L"WizardResticCompatibility").try_as<CheckBox>();
                require(compatible&&!compatible.IsChecked().Value()&&!compatible.IsEnabled());
                wizard->next();require(wizard->step()==S::Encryption);
                setPassword(L"WizardResticPassword",L"synthetic-native-pass");setPassword(L"WizardResticPasswordConfirm",L"synthetic-native-pass");
                syntheticNativeReady=false;wizard->next();require(wizard->step()==S::Encryption);
                syntheticNativeReady=true;wizard->next();require(wizard->step()==S::Folder);
                syntheticNativeReady=false;++cases;
                step=5;predicate=0;open(true,F::Restic,existingResticPath);
                require(!lookup(L"WizardFamilyCloudSync").as<RadioButton>().IsEnabled()&&checked(lookup(L"WizardFamilyRestic").as<RadioButton>()));
                enterEncryption(existingResticPath,false);init=lookup(L"WizardResticInitialize").try_as<ToggleSwitch>();
                require(init&&!init.IsEnabled()&&!init.IsOn()&&!lookup(L"WizardResticPasswordConfirm")&&!lookup(L"WizardResticCompression"));
                wizard->next();require(wizard->step()==S::Encryption);
                setPassword(L"WizardResticPassword",L"synthetic-native-unlock");wizard->next();require(wizard->step()==S::Folder);++cases;
                step=6;predicate=0;open(true,std::nullopt,legacy.wstring());wizard->next();
                require(wizard->step()==S::Family&&!wizard->error().empty()&&!wizard->family());++cases;
                require(detachedCalls==0&&readBytes(cloudPath)==before&&readBytes(resticPath)==beforeRestic&&readBytes(legacy)==legacyBefore);
            }
        }
        // Exercise actual one-shot mode admission without running the agent.
        step=7;predicate=0;
        const auto priorConfigured=savedWorkspaceConfigured;const auto priorFamily=processorFamily;
        savedWorkspaceConfigured=true;processorFamily=F::CloudSync;
        auto index=(smokeDirectory/L"family-index").wstring(),rootPath=local.wstring();
        require(!consume_cloud_transition(0,true,rootPath,index,L"",L"http://127.0.0.1:1",false));
        request_cloud_transition(0,true,rootPath,index,L"",L"http://127.0.0.1:1");
        require(consume_cloud_transition(0,true,rootPath,index,L"",L"http://127.0.0.1:1",false));
        require(!consume_cloud_transition(0,true,rootPath,index,L"",L"http://127.0.0.1:1",false));
        request_cloud_transition(3,true,rootPath,index,cloudPath,L"");
        rejected=false;try{(void)consume_cloud_transition(3,true,rootPath,index,resticPath,L"",false);}catch(...){rejected=true;}
        require(rejected&&!pendingCloudTransition);
        request_cloud_transition(0,false,rootPath,index,L"",L"http://127.0.0.1:1");
        rejected=false;try{(void)consume_cloud_transition(0,false,rootPath,index,L"",L"http://127.0.0.1:1",true);}catch(...){rejected=true;}
        require(rejected&&!pendingCloudTransition);
        processorFamily=F::Restic;request_cloud_transition(0,true,rootPath,index,L"",L"http://127.0.0.1:1");
        require(!pendingCloudTransition);processorFamily=priorFamily;savedWorkspaceConfigured=priorConfigured;
        dpi=GetDpiForWindow(hwnd(settings));require(dpi>0&&cases==20);passed=true;
    }catch(...){trace("family wizard fixture: assertion failed");}
    if(wizard)wizard->abandon();
    // No raw paths/passwords in results; the caller owns this exact leaf.
    wchar_t resultPath[32768]{};auto n=GetEnvironmentVariableW(L"CLOUDSYNC_UI_TEST_RESULT",resultPath,32768);
    if(n&&n<32768){
        auto file=CreateFileW(resultPath,GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr);
        if(file!=INVALID_HANDLE_VALUE){
            auto data=std::string(passed?"PASS:":"FAIL:")+" family_ui cases="+std::to_string(cases)+" stage="+std::to_string(step)+" dpi="+std::to_string(dpi)+" predicate="+std::to_string(failedPredicate)+" last="+std::to_string(predicate)
                +" window_visible="+std::to_string(windowVisible)+" layout_ready="+std::to_string(layoutReady)
                +" default_present="+std::to_string(defaultPresent)+" restic_present="+std::to_string(resticPresent)
                +" default_checked="+std::to_string(defaultChecked)+" restic_enabled="+std::to_string(resticEnabled)
                +" model_cloud="+std::to_string(modelCloud)+"\n";
            DWORD written=0;const bool ok=WriteFile(file,data.data(),static_cast<DWORD>(data.size()),&written,nullptr)&&written==data.size()&&FlushFileBuffers(file);
            CloseHandle(file);passed=passed&&ok;
        }else passed=false;
    }else passed=false;
    smokePassed=passed;try{settings.Close();}catch(...){smokePassed=false;}Application::Current().Exit();
}
