// Synthetic controls only. No real key store, picker or IPC.
if(GetEnvironmentVariableW(L"CLOUDSYNC_UI_TEST_CONTENT_KEYS_ONLY",only,8)==1&&only[0]==L'1'){
    check(visualReview&&baseSettings.starts_with(L"Software\\CloudSyncDesktop-smoke-"),"content key isolation");
    if(GetEnvironmentVariableW(L"CLOUDSYNC_UI_TEST_CONTENT_KEYS_ENGLISH",only,8)==1&&only[0]==L'1')ui::set_language(L"en-US");
    namespace policy=processor_policy_ui;
    using State=processor_keys::State;
    host.Children().Clear();
    ScrollViewer viewport;
    settings.Content(nullptr);viewport.Content(host);settings.Content(viewport);
    fit_settings(settings,460,760,true);
    auto page=policy::build_embedded_page(settings);
    auto editor=page->state;
    editor->workspace=activeRoot;editor->stateDir=activeState;
    editor->closed=true;editor->qualifiedSnapshot=true;editor->modeLabel=L"WPS 365";
    editor->update_configured_visibility();
    host.Children().Append(page->root);
    auto panel=editor->keyPanel;
    unsigned sent=0;
    policy::KeyAction last=policy::KeyAction::Setup;
    panel->send=[&](policy::KeyAction action,std::shared_ptr<policy::KeyInput> input){
        last=action;++sent;input->clear();
    };
    panel->update(State::Empty);editor->set_busy(false);
    auto reveal=[&](FrameworkElement const& element){
        host.UpdateLayout();
        auto y=element.TransformToVisual(host).TransformPoint({0,0}).Y;
        viewport.ChangeView(nullptr,box_value((std::max)(0.,static_cast<double>(y)-12.)).as<Windows::Foundation::IReference<double>>(),nullptr,true);
    };
    co_await settle();reveal(editor->defaultCrypt);co_await settle();
    check(panel->setup.ActualWidth()>0&&panel->backup.Visibility()==Visibility::Collapsed&&!panel->status.IsTextTrimmed(),"empty state");
    capture(L"content-key-empty");
    editor->defaultCrypt.IsOn(true);co_await settle();
    check(!editor->defaultCrypt.IsOn()&&panel->dialogOpen&&panel->form.Visibility()==Visibility::Visible,"encryption requires key");
    for(auto const& box:{panel->password,panel->confirmation,panel->salt})
        check(box.PasswordRevealMode()==PasswordRevealMode::Hidden&&box.ActualWidth()>0,"masked key input");
    reveal(panel->form);co_await settle();
    capture(L"content-key-setup");
    auto fake=hstring(std::wstring(18,L'x'));
    panel->password.Password(fake);panel->confirmation.Password(L"x");
    invoke(panel->submit);co_await settle();
    check(!sent&&panel->validation.Visibility()==Visibility::Visible,"mismatched password");
    panel->confirmation.Password(fake);panel->salt.Password(L"y");
    invoke(panel->submit);co_await settle();
    check(sent==1&&last==policy::KeyAction::Setup&&panel->password.Password().empty()&&panel->salt.Password().empty(),"clear setup input");
    panel->update(State::Ready);reveal(editor->defaultCrypt);co_await settle();
    check(!editor->defaultCrypt.IsOn()&&panel->setup.Visibility()==Visibility::Collapsed&&panel->restore.Visibility()==Visibility::Collapsed,"no replacement");
    capture(L"content-key-ready");
    invoke(panel->backup);co_await settle();reveal(panel->form);co_await settle();
    capture(L"content-key-export");
    panel->password.Password(fake);invoke(panel->submit);co_await settle();
    check(sent==1,"backup confirmation required");
    panel->confirmation.Password(fake);invoke(panel->submit);co_await settle();
    check(sent==2&&last==policy::KeyAction::Export,"backup dispatch");
    panel->update(State::Missing,true);co_await settle();
    invoke(panel->restore);co_await settle();reveal(panel->status);co_await settle();
    check(panel->setup.Visibility()==Visibility::Collapsed&&panel->confirmation.Visibility()==Visibility::Collapsed,"restore only");
    capture(L"content-key-restore");
    panel->password.Password(fake);invoke(panel->submit);co_await settle();
    check(sent==3&&last==policy::KeyAction::Restore,"restore dispatch");
    panel->update(State::Empty,true);
    check(!panel->can(policy::KeyAction::Setup)&&!panel->can(policy::KeyAction::Restore),"bound format");
    panel->update(State::External);
    check(!panel->can(policy::KeyAction::Setup)&&!panel->can(policy::KeyAction::Restore)&&
        !panel->can(policy::KeyAction::Export),"external key must remain read-only");
    policy::PolicySnapshot fixed;
    fixed.success=true;fixed.executionScope=L"wps_storage_transforms";
    fixed.formatBound=true;fixed.formatEditable=false;fixed.compressionLevelEditable=true;
    fixed.formatLimitReason=L"wps-format-bound";fixed.defaults.compression=L"zstd";
    fixed.defaults.compressionLevel=21;
    panel->update(State::Ready,true);
    editor->apply_snapshot(fixed,false);editor->set_busy(false);co_await settle();
    check(!editor->defaultCompression.IsEnabled()&&!editor->defaultCrypt.IsEnabled()&&
        !editor->ruleCompression.IsEnabled()&&!editor->ruleCrypt.IsEnabled()&&
        editor->defaultLevel->slider.IsEnabled()&&editor->defaultLevel->slider.Maximum()==22&&
        panel->backup.IsEnabled()&&panel->backup.Visibility()==Visibility::Visible,"bound level and backup permissions");
    editor->rulePath.Text(L"Team/notes.txt");co_await settle();
    check(editor->ruleLevel->algorithm==L"inherit"&&editor->ruleLevel->level==-1&&
        editor->ruleLevel->slider.Value()==21,"fixed format path inheritance");
    reveal(editor->defaultCrypt);co_await settle();capture(L"content-key-ready-fixed");
    // A local key must not unlock an already bound storage format.
    panel->update(State::Empty,true,true);co_await settle();
    reveal(editor->defaultCrypt);co_await settle();
    check(panel->setup.Visibility()==Visibility::Visible&&panel->restore.Visibility()==Visibility::Visible&&
        !editor->defaultCrypt.IsOn()&&!editor->defaultCrypt.IsEnabled()&&!panel->status.IsTextTrimmed(),
        "preparing a local key must not unlock encryption");
    capture(L"content-key-prepare-fixed");
    invoke(panel->setup);co_await settle();
    panel->password.Password(fake);panel->confirmation.Password(fake);
    invoke(panel->submit);co_await settle();
    check(sent==4&&last==policy::KeyAction::Setup&&!editor->defaultCrypt.IsOn(),"prepare while bound");
    invoke(panel->restore);co_await settle();
    panel->password.Password(fake);invoke(panel->submit);co_await settle();
    check(sent==5&&last==policy::KeyAction::Restore,"import while bound");
    panel->update(State::Ready,true,true);co_await settle();
    reveal(editor->defaultCrypt);co_await settle();
    check(panel->backup.Visibility()==Visibility::Visible&&panel->setup.Visibility()==Visibility::Collapsed&&
        panel->restore.Visibility()==Visibility::Collapsed&&!editor->defaultCrypt.IsOn()&&!editor->defaultCrypt.IsEnabled()&&
        !editor->defaultCompression.IsEnabled()&&editor->defaultLevel->slider.Value()==21&&
        std::wstring(panel->status.Text())==policy::ContentKeyPanel::local_key_saved()&&!panel->status.IsTextTrimmed(),
        "preparation did not preserve workspace settings");
    capture(L"content-key-prepared-fixed");
    panel->send=nullptr;
    trace("content-key-ui: setup, confirmation, export while off, restore, bound format PASS");
    smokePassed=true;child=wpsDiagnosticChild=nullptr;Application::Current().Exit();co_return;
}
