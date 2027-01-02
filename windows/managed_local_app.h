// Included in App. The managed Local manual window is deliberately separate
// from the ordinary wizard, tray, agent, Mode and Files On-Demand controls.
std::shared_ptr<managed_setup_ui::Form> managedForm;
std::optional<managed_local_manual::Record> managedRecord;
std::optional<managed_local_manual::Result> managedLastResult;
// Ordinary Desktop has no in-process picker launch or master handoff. The
// optional verified dedicated helper process is retained to natural exit.
std::shared_ptr<managed_selection_settings_installed::Verified const> managedPickerInstalled;
std::shared_ptr<managed_selection_settings_launch::OwnedProcess> managedSettingsProcess;
Microsoft::UI::Dispatching::DispatcherQueueTimer managedSettingsTimer{nullptr};
Button managedSelectionButton{nullptr};
TransportCapabilities managedCapabilities{};bool managedProcessorPolicySupported=false;
TextBlock managedStatus{nullptr},managedGeneration{nullptr};PasswordBox managedReplacementKey{nullptr};Button managedListButton{nullptr},managedSyncButton{nullptr},managedPreviewSyncButton{nullptr},managedNativePreviewStatusButton{nullptr},managedProcessorPolicyButton{nullptr},managedCloseButton{nullptr};
ProgressBar managedProgress{nullptr};bool managedBusy=false,managedStartupProbing=false,managedFormEvents=false;
Button managedAddButton{nullptr};TextBox managedNewProfileName{nullptr};TextBlock managedEntryHint{nullptr};bool managedEntryChecking=false,managedEntryChecked=false;
HWND managedCopyDataHwnd=nullptr;
#ifdef CLOUDSYNC_FIRST_USE_TESTS
bool managedLauncherFinished=false,managedLauncherOpened=false;
#endif
winrt::event_token managedSubmitToken{},managedCancelToken{};
static constexpr wchar_t managedRecordName[]=L"ManagedLocalManualV1";
static constexpr wchar_t managedMasterName[]=L"ManagedLocalMasterV1";
void managed_bind_window_chrome(FrameworkElement const& content){
    if(!settings||!content)return;
    apply_window_icon(settings);
    apply_title_theme(settings,content.ActualTheme());
    auto weak=get_weak();
    content.ActualThemeChanged([weak](FrameworkElement const& el,auto&&){
        if(auto self=weak.get();self&&!self->quitting&&self->settings){
            apply_title_theme(self->settings,el.ActualTheme());
        }
    });
}
static LRESULT CALLBACK managed_copydata_proc(HWND h,UINT msg,WPARAM w,LPARAM l){
    if(msg==WM_NCCREATE){
        SetWindowLongPtrW(h,GWLP_USERDATA,reinterpret_cast<LONG_PTR>(reinterpret_cast<CREATESTRUCTW*>(l)->lpCreateParams));
    }
    auto self=reinterpret_cast<App*>(GetWindowLongPtrW(h,GWLP_USERDATA));
    if(self&&!self->quitting&&msg==WM_COPYDATA){
        auto data=reinterpret_cast<COPYDATASTRUCT*>(l);
        if(data&&data->dwData==0x43534835&&data->cbData>=sizeof(wchar_t)&&data->cbData<=65536&&data->cbData%sizeof(wchar_t)==0){
            auto b=static_cast<const wchar_t*>(data->lpData);
            auto n=data->cbData/sizeof(wchar_t);
            if(b&&b[n-1]==0){
                std::wstring target(b,n-1);
                auto weak=self->get_weak();
                if(self->settings){
                    if(auto dq=self->settings.DispatcherQueue()){
                        dq.TryEnqueue([weak,target]{
                            auto app=weak.get();
                            if(!app||app->quitting||!app->settings)return;
                            ShowWindow(hwnd(app->settings),SW_RESTORE);
                            SetForegroundWindow(hwnd(app->settings));
                            if(app->managedRecord){
                                app->open_managed_processor_policy(target);
                            }else{
                                shellProcessorPolicyPath=target;
                            }
                        });
                    }
                }
                return TRUE;
            }
        }
        return FALSE;
    }
    return DefWindowProcW(h,msg,w,l);
}
void managed_ensure_copydata_host(){
    if(managedCopyDataHwnd)return;
    WNDCLASSW wc{};
    wc.lpfnWndProc=managed_copydata_proc;
    wc.hInstance=GetModuleHandleW(nullptr);
    wc.lpszClassName=trayClass;
    RegisterClassW(&wc);
    managedCopyDataHwnd=CreateWindowExW(
        WS_EX_TOOLWINDOW,
        trayClass,
        profile_title().c_str(),
        WS_OVERLAPPED,
        0,0,0,0,
        nullptr,nullptr,wc.hInstance,this);
}
void managed_destroy_copydata_host(){
    if(managedCopyDataHwnd){
        DestroyWindow(managedCopyDataHwnd);
        managedCopyDataHwnd=nullptr;
    }
}
std::wstring managed_text(wchar_t const* en,wchar_t const* zh)const{return ui::chinese()?zh:en;}
void managed_message(std::wstring const& message){
    if(managedStatus){
        managedStatus.Text(hstring(message));
        managedStatus.Visibility(message.empty()?Visibility::Collapsed:Visibility::Visible);
    }
}
std::wstring managed_error(std::wstring const& code){
    if(code==L"workspace-not-empty")return managed_text(L"Choose a new empty workspace folder.",L"请选择全新空的工作目录。");
    if(code==L"files-unreadable")return managed_text(L"Some files could not be read from the repository and were not restored. Nothing was deleted or changed for them; the other files were synchronized.",L"部分文件无法从仓库读取，未能恢复。这些文件没有被删除或更改；其他文件已完成同步。");
    if(code==L"master-required")return managed_text(L"Enter the original shared master key.",L"请输入原共享密钥。");
    if(code==L"paths-overlap"||code==L"invalid-local-path")return managed_text(L"Use distinct absolute local workspace, repository and private state paths.",L"请使用彼此独立的绝对本地工作目录、仓库目录和私有状态目录。");
    if(code==L"binding-mismatch")return managed_text(L"The authenticated repository identity does not match this profile. Existing state is retained.",L"认证仓库身份与此配置不匹配，既有状态已保留。");
    if(code==L"filesystem-not-supported")return managed_text(L"Use an ordinary local NTFS folder with the required private permissions. Links or unsupported storage are not accepted.",L"请选择普通本地 NTFS 文件夹并满足私有权限要求，不接受链接或不受支持的存储。");
    if(code==L"mutation-uncertain")return managed_text(L"The operation may still be running. Check the repository status before another change.",L"操作可能仍在进行，请核对仓库状态后再变更。");
    if(code==L"operation-interrupted")return managed_text(L"The status query was interrupted. Refresh the repository status.",L"状态查询已中断，请刷新仓库状态。");
    if(code==L"result-too-large")return managed_text(L"The operation result exceeds the display limit. Refresh the repository status before another change.",L"操作结果超过显示限制，请先刷新仓库状态再变更。");
    return managed_text(L"The managed operation did not complete. Check the shared key, local paths and repository, then explicitly retry if appropriate.",L"受管理操作未完成。请核对共享密钥、本地路径和仓库后再明确重试。");
}
fs::path managed_state_parent()const{return fs::path(local_app_data())/L"CloudSync"/L"ManagedLocal"/profileId;}
fs::path managed_new_state(){
    if(!managed_master_cache::valid_profile(profileId))throw std::runtime_error("Invalid managed profile");
    auto current=fs::path(local_app_data());
    for(auto name:{std::wstring(L"CloudSync"),std::wstring(L"ManagedLocal"),profileId}){
        current/=name;std::error_code ec;if(!fs::exists(current,ec)&&!ec)fs::create_directory(current,ec);
        auto attrs=GetFileAttributesW(current.c_str());
        if(ec||attrs==INVALID_FILE_ATTRIBUTES||(attrs&FILE_ATTRIBUTE_DIRECTORY)==0||(attrs&FILE_ATTRIBUTE_REPARSE_POINT)!=0)throw std::runtime_error("Cannot prepare private managed profile state");
    }
    auto state=current/(L"state-"+storage_id());if(fs::exists(state))throw std::runtime_error("Managed state path already exists");return state;
}
bool managed_state_matches(managed_local_manual::Record const& record)const{
    try{
        auto parent=managed_state_parent();auto attrs=GetFileAttributesW(parent.c_str()),stateAttrs=GetFileAttributesW(record.state.c_str());
        return record.profileId==profileId&&managed_local_manual::owner_config_matches(record,false)&&attrs!=INVALID_FILE_ATTRIBUTES&&stateAttrs!=INVALID_FILE_ATTRIBUTES&&(attrs&FILE_ATTRIBUTE_DIRECTORY)&&(stateAttrs&FILE_ATTRIBUTE_DIRECTORY)&&
          (attrs&FILE_ATTRIBUTE_REPARSE_POINT)==0&&(stateAttrs&FILE_ATTRIBUTE_REPARSE_POINT)==0&&managed_local_manual::same_existing(parent,record.state.parent_path());
    }catch(...){return false;}
}
void managed_store_new(managed_local_manual::Record const& record,std::wstring const& master){
    if(profile_exists(profileId)||!managed_state_matches(record))throw std::runtime_error("New managed profile cannot be saved");
    auto protectedKey=managed_master_cache::protect(master,profileId,record.repositoryId);auto json=managed_local_manual::record_json(record);
    HKEY key{};DWORD disposition=0;auto status=RegCreateKeyExW(HKEY_CURRENT_USER,profile_key(profileId).c_str(),0,nullptr,0,KEY_QUERY_VALUE|KEY_SET_VALUE,nullptr,&key,&disposition);
    if(status!=ERROR_SUCCESS)throw std::runtime_error("Cannot create managed profile");
    struct Close{HKEY key;~Close(){RegCloseKey(key);}} close{key};
    if(disposition!=REG_CREATED_NEW_KEY)throw std::runtime_error("Managed profile name is already in use");
    if(RegSetValueExW(key,managedMasterName,0,REG_BINARY,protectedKey.data(),static_cast<DWORD>(protectedKey.size()))!=ERROR_SUCCESS)throw std::runtime_error("Cannot save protected master key");
    if(RegSetValueExW(key,managedRecordName,0,REG_SZ,reinterpret_cast<const BYTE*>(json.c_str()),static_cast<DWORD>((json.size()+1)*sizeof(wchar_t)))!=ERROR_SUCCESS){RegDeleteValueW(key,managedMasterName);throw std::runtime_error("Cannot save managed configuration");}
    create_workspace_desktop_entry_best_effort(profileId);
}
std::optional<std::wstring> managed_cached_master(managed_local_manual::Record const& record){
    DWORD bytes=0;if(RegGetValueW(HKEY_CURRENT_USER,settingsKey,managedMasterName,RRF_RT_REG_BINARY,nullptr,nullptr,&bytes)!=ERROR_SUCCESS||!bytes||bytes>131072)return {};
    std::vector<BYTE> encrypted(bytes);if(RegGetValueW(HKEY_CURRENT_USER,settingsKey,managedMasterName,RRF_RT_REG_BINARY,nullptr,encrypted.data(),&bytes)!=ERROR_SUCCESS)return {};
    return managed_master_cache::unprotect(encrypted,profileId,record.repositoryId);
}
void managed_replace_cache(managed_local_manual::Record const& record,std::wstring const& master){
    // Replace only after authenticating this same configured repository.
    auto blob=managed_master_cache::protect(master,profileId,record.repositoryId);HKEY key{};
    if(RegOpenKeyExW(HKEY_CURRENT_USER,settingsKey,0,KEY_SET_VALUE,&key)!=ERROR_SUCCESS)throw std::runtime_error("Cannot open managed profile");
    auto status=RegSetValueExW(key,managedMasterName,0,REG_BINARY,blob.data(),static_cast<DWORD>(blob.size()));RegCloseKey(key);if(status!=ERROR_SUCCESS)throw std::runtime_error("Cannot save protected master key");
}
void managed_browse(TextBox const& target,bool existing){
    auto dialog=create_instance<IFileOpenDialog>(CLSID_FileOpenDialog);DWORD options{};check_hresult(dialog->GetOptions(&options));check_hresult(dialog->SetOptions(options|FOS_PICKFOLDERS|FOS_FORCEFILESYSTEM|FOS_PATHMUSTEXIST));
    auto hr=dialog->Show(hwnd(settings));if(hr==HRESULT_FROM_WIN32(ERROR_CANCELLED))return;check_hresult(hr);com_ptr<IShellItem> item;check_hresult(dialog->GetResult(item.put()));PWSTR name=nullptr;check_hresult(item->GetDisplayName(SIGDN_FILESYSPATH,&name));
    fs::path path(name);CoTaskMemFree(name);if(!existing)path/=L"CloudSync-managed-"+profileId;target.Text(hstring(path.wstring()));
}
bool managed_picker_available()const{return managedPickerInstalled&&managedPickerInstalled->recheck()&&baseSettings==L"Software\\CloudSync\\Desktop";}
void managed_poll_active_picker(){
    auto owner=managedSettingsProcess;if(!owner)return;
    if(auto terminal=owner->poll()){
        if(managedSettingsTimer)managedSettingsTimer.Stop();managedSettingsProcess.reset();managed_busy(false);
        managed_message(*terminal==0?managed_text(L"Selection settings closed. Refresh its verified scope on reopening; no sync was started by the helper.",L"选择同步设置已关闭。再次打开时请刷新已验证范围；设置程序不会启动同步。"):managed_text(L"Selection settings was unavailable or did not complete. Inspect current scope before another confirmation.",L"选择同步设置不可用或未完成。再次确认前请核对当前同步范围。"));
    }
}
bool managed_close_active_picker_for_quit(){
    if(!managedSettingsProcess)return true;managed_poll_active_picker();if(!managedSettingsProcess)return true;
    managed_message(managed_text(L"Wait for the separate selection settings window to close naturally. Confirmation is not canceled or retried.",L"请等待独立选择同步设置窗口自然关闭。不会取消或重试已提交确认。"));return false;
}
void managed_open_active_picker(){
    if(managedBusy||managedSettingsProcess||!managed_picker_available()||!managedRecord||!managed_state_matches(*managedRecord))return;
    // No master retrieval or registry/key write in the Desktop parent. The
    // qualified installed helper receives only this normal profile ID, via
    // exact held image launch with bInheritHandles=FALSE and sterile env.
    try{
        // Prepare observation before launch; after CreateProcess assignment
        // retains the exact owner even if starting the timer is refused.
        auto weak=get_weak();auto watch=settings.DispatcherQueue().CreateTimer();watch.Interval(std::chrono::milliseconds(100));watch.Tick([weak](auto&&,auto&&){if(auto self=weak.get())self->managed_poll_active_picker();});
        auto owner=managed_selection_settings_launch::OwnedProcess::launch(managedPickerInstalled,profileId);
        if(!owner){managed_message(managed_text(L"The verified selection settings helper could not be started.",L"无法启动已验证的选择同步设置程序。"));return;}
        managedSettingsProcess=owner;managedSettingsTimer=watch;managed_busy(true);managedSettingsTimer.Start();
        if(owner->unknown())managed_message(managed_text(L"Selection helper launch identity is uncertain; retained process PID ",L"选择同步设置程序启动身份未确认；已保留进程 PID ")+std::to_wstring(owner->pid()));
        else managed_message(managed_text(L"Selection settings opened in a separate qualified window. No automatic sync.",L"已打开独立选择同步设置窗口，不会自动同步。"));
    }catch(...){if(managedSettingsProcess){managed_message(managed_text(L"Selection settings lifecycle is held; wait for natural exit.",L"选择同步设置程序生命周期待确认；请等待自然退出。"));return;}managed_message(managed_text(L"Could not open selection settings; existing configuration is unchanged.",L"无法打开选择同步设置；既有配置不变。"));}
}
void managed_release_form(){
    if(managedFormEvents&&managedForm){managedForm->submit.Click(managedSubmitToken);managedForm->cancel.Click(managedCancelToken);managedFormEvents=false;}
    if(managedForm)managedForm->clear_master();managedForm.reset();
}
void managed_render_unavailable(std::wstring const& message){
    managed_release_form();managedCloseButton=nullptr;managedProgress=nullptr;managedStatus=nullptr;StackPanel body;body.Spacing(12);body.Padding({24,20,24,20});body.Children().Append(raw_text(hstring(managed_text(L"Managed Local repository",L"受管理本地仓库")),20,true));body.Children().Append(raw_text(hstring(message),14));
    auto close=button(hstring(managed_text(L"Close",L"关闭")));auto weak=get_weak();close.Click([weak](auto&&,auto&&){if(auto self=weak.get();self&&self->settings)self->settings.Close();});body.Children().Append(close);settings.Content(body);managed_bind_window_chrome(body);
}
void managed_render_setup(){
    managed_release_form();managedCloseButton=nullptr;auto weak=get_weak();managedForm=std::make_shared<managed_setup_ui::Form>(ui::chinese(),[weak](TextBox const& box,bool existing){auto self=weak.get();if(!self||self->quitting)return;try{self->managed_browse(box,existing);}catch(...){self->managed_message(self->managed_text(L"Could not choose the local folder.",L"无法选择本地文件夹。"));}});
    // The final action stores only a DPAPI-protected local copy in this new
    // profile after successful authenticated initialization/attachment.
    managedForm->body.Children().Append(raw_text(hstring(managed_text(L"After successful setup, the shared key is protected with Windows DPAPI for this device and profile. It is not included in the configuration or command line.",L"设置成功后，共享密钥将通过 Windows DPAPI 保存在本设备的专属配置中，不写入配置文件或命令行。")),13));
    managedProgress=nullptr;
    managedStatus=raw_text(L"",13);managedStatus.TextWrapping(TextWrapping::Wrap);managedStatus.IsTextSelectionEnabled(true);managedStatus.Visibility(Visibility::Collapsed);
    Automation::AutomationProperties::SetLiveSetting(managedStatus,Automation::Peers::AutomationLiveSetting::Polite);
    auto footerChildren=managedForm->footerBox.Children();
    footerChildren.InsertAt(footerChildren.Size()>0?footerChildren.Size()-1:0,managedStatus);
    managedSubmitToken=managedForm->submit.Click([weak](auto&&,auto&&){if(auto self=weak.get();self&&!self->quitting)self->managed_submit();});
    managedCancelToken=managedForm->cancel.Click([weak](auto&&,auto&&){if(auto self=weak.get();self&&!self->managedBusy){if(self->managedForm)self->managedForm->clear_master();if(self->settings)self->settings.Close();}});managedFormEvents=true;
    settings.Content(managedForm->view);managed_bind_window_chrome(managedForm->view);
}
void managed_render_summary(){
    managed_release_form();if(!managedRecord){managed_render_unavailable(managed_text(L"Managed configuration unavailable.",L"受管理配置不可用。"));return;}
    auto weak=get_weak();
    auto const& record=*managedRecord;StackPanel body;body.Spacing(12);body.Padding({22,20,22,22});
    body.Children().Append(raw_text(hstring(managed_text(L"Managed Local repository (manual)",L"受管理本地仓库（手动）")),21,true));
    body.Children().Append(raw_text(hstring(managed_text(L"A managed Local repository supports manual two-way file synchronization between authorized workspaces. It is a private repository, not a writable ordinary S3, WebDAV, FTP, FTPS or SFTP folder. No background synchronization, automatic deletion or rename, Files On-Demand, ordinary mount or automatic migration is enabled. Conflicts and unsafe changes are retained for review; existing folder permissions are not changed automatically.",L"受管理本地仓库支持授权工作区之间手动双向同步文件。它是专用仓库，不是供普通客户端直接修改的 S3、WebDAV、FTP、FTPS 或 SFTP 目录。未启用后台同步、自动删除或重命名、按需文件、普通挂载或自动迁移。冲突和不安全的修改会保留待处理，不会自动更改已有目录权限。")),14));
    auto recycleInfo=provider_recycle_readonly_row({provider_recycle::Mode::managed_local,provider_recycle::Storage::local},provider_recycle::ActiveEvidence{});
    Automation::AutomationProperties::SetAutomationId(recycleInfo,L"ManagedRecycleCapabilityReadOnly");body.Children().Append(recycleInfo);
    body.Children().Append(raw_text(hstring(managed_text(L"Workspace: ",L"工作目录：")+record.workspace.wstring()),13));body.Children().Append(raw_text(hstring(managed_text(L"Repository: ",L"仓库：")+record.repository.wstring()),13));
    body.Children().Append(raw_text(hstring(managed_text(L"Repository ID: ",L"仓库 ID：")+record.repositoryId),12));
    body.Children().Append(raw_text(hstring(managed_text(L"Compression: ",L"压缩：")+record.compression+managed_text(L"; content encryption: ",L"；内容加密：")+(record.contentCrypt?managed_text(L"on",L"开启"):managed_text(L"off",L"关闭"))),13));
    auto processingNotice=raw_text(hstring(explorer_processing_notice::managed(ui::chinese())),13);Automation::AutomationProperties::SetAutomationId(processingNotice,L"ManagedProcessingNoticeReadOnly");body.Children().Append(processingNotice);
    managedGeneration=raw_text(hstring(managed_text(L"Authenticated generation: ",L"认证代次：")+std::to_wstring(record.generation)),13);body.Children().Append(managedGeneration);
    managedReplacementKey=PasswordBox();managedReplacementKey.Header(box_value(hstring(managed_text(L"Shared master key (only if the saved local key is unavailable)",L"共享密钥（仅在本机已保存密钥不可用时输入）"))));managedReplacementKey.PasswordRevealMode(PasswordRevealMode::Hidden);Automation::AutomationProperties::SetAutomationId(managedReplacementKey,L"ManagedManualReplacementKey");body.Children().Append(managedReplacementKey);
    managedSelectionButton=nullptr;
    if(managed_picker_available()){
        managedSelectionButton=button(hstring(managed_text(L"Choose sync folders and confirm scope",L"选择同步文件夹并确认范围")));Automation::AutomationProperties::SetAutomationId(managedSelectionButton,L"ManagedOpenActiveSelection");managedSelectionButton.Click([weak](auto&&,auto&&){if(auto self=weak.get();self&&!self->quitting)self->managed_open_active_picker();});body.Children().Append(managedSelectionButton);
    }else body.Children().Append(raw_text(hstring(managed_text(L"Selection settings are unavailable until the protected matching companion and dedicated helper are verified. Existing ordinary sync behavior is unchanged.",L"配套程序与独立选择设置程序尚未通过保护性验证时，选择同步设置不可用；既有普通同步行为保持不变。")),13));
    managedListButton=button(hstring(managed_text(L"Refresh authenticated repository status",L"刷新认证仓库状态")));Automation::AutomationProperties::SetAutomationId(managedListButton,L"ManagedManualList");managedListButton.Click([weak](auto&&,auto&&){if(auto self=weak.get();self&&!self->quitting)self->managed_operation(managed_local_manual::Action::List);});body.Children().Append(managedListButton);
    managedProcessorPolicyButton=button(hstring(managed_text(L"Configure per-folder / per-file preprocessors…",L"配置子文件夹 / 单文件透明预处理开关…")));
    Automation::AutomationProperties::SetAutomationId(managedProcessorPolicyButton,L"ManagedProcessorPolicyButton");
    managedProcessorPolicyButton.IsEnabled(managedProcessorPolicySupported);
    managedProcessorPolicyButton.Click([weak](auto&&,auto&&){if(auto self=weak.get();self&&!self->quitting)self->open_managed_processor_policy(L"");});
    body.Children().Append(managedProcessorPolicyButton);
    managedSyncButton=button(hstring(managed_text(L"Synchronize once",L"立即同步一次")));Automation::AutomationProperties::SetAutomationId(managedSyncButton,L"ManagedManualSyncOnce");managedSyncButton.IsEnabled(managedCapabilities.managedSyncOnce);managedSyncButton.Click([weak](auto&&,auto&&){if(auto self=weak.get();self&&!self->quitting)self->managed_operation(managed_local_manual::Action::SyncOnce);});body.Children().Append(managedSyncButton);
    if(managedCapabilities.managedPackedPreviews){
        managedPreviewSyncButton=button(hstring(managed_text(L"Synchronize once and publish encrypted thumbnails",L"同步一次并生成加密缩略图")));
        Automation::AutomationProperties::SetAutomationId(managedPreviewSyncButton,L"ManagedManualSyncPreviews");
        managedPreviewSyncButton.IsEnabled(managedCapabilities.managedSyncOnce);
        managedPreviewSyncButton.Click([weak](auto&&,auto&&){if(auto self=weak.get();self&&!self->quitting)self->managed_operation(managed_local_manual::Action::SyncOnceWithPreviews);});
        body.Children().Append(managedPreviewSyncButton);
        body.Children().Append(raw_text(hstring(managed_text(L"Only previews of resident supported images are currently available. PDF, video and Office previews require an authorized renderer; an ordinary sync does not publish thumbnails.",L"当前可生成本地完整图片的缩略图。PDF、视频及 Office 文档需要已授权的渲染器；普通同步不生成缩略图。")),13));
        managedNativePreviewStatusButton=button(hstring(managed_text(L"Check document and video thumbnail support",L"查看文档和视频缩略图支持情况")));
        Automation::AutomationProperties::SetAutomationId(managedNativePreviewStatusButton,L"ManagedManualNativePreviewStatus");
        managedNativePreviewStatusButton.Click([weak](auto&&,auto&&){if(auto self=weak.get();self&&!self->quitting)self->managed_operation(managed_local_manual::Action::NativePreviewStatus);});
        body.Children().Append(managedNativePreviewStatusButton);
    }else {managedPreviewSyncButton=nullptr;managedNativePreviewStatusButton=nullptr;}
    if(!managedCapabilities.managedSyncOnce)body.Children().Append(raw_text(hstring(managed_text(L"This companion has not confirmed manual synchronization support.",L"当前配套程序尚未确认支持手动同步。")),13));
    managedProgress=ProgressBar();managedProgress.IsIndeterminate(true);managedProgress.Visibility(Visibility::Collapsed);body.Children().Append(managedProgress);managedStatus=raw_text(L"",14);managedStatus.TextWrapping(TextWrapping::Wrap);managedStatus.Visibility(Visibility::Collapsed);body.Children().Append(managedStatus);
    managedCloseButton=button(hstring(managed_text(L"Close",L"关闭")));managedCloseButton.Click([weak](auto&&,auto&&){if(auto self=weak.get();self&&!self->managedBusy&&self->settings&&self->managed_close_active_picker_for_quit())self->settings.Close();});body.Children().Append(managedCloseButton);ScrollViewer view;view.Content(body);settings.Content(view);managed_bind_window_chrome(view);
}
void managed_busy(bool value){
    managedBusy=value;if(managedProgress)managedProgress.Visibility(value?Visibility::Visible:Visibility::Collapsed);
    if(managedForm)managedForm->set_running(value);
    if(managedListButton)managedListButton.IsEnabled(!value&&managedCapabilities.managedManual);
    if(managedProcessorPolicyButton)managedProcessorPolicyButton.IsEnabled(!value&&managedCapabilities.managedManual&&managedProcessorPolicySupported);
    if(managedSyncButton)managedSyncButton.IsEnabled(!value&&managedCapabilities.managedManual&&managedCapabilities.managedSyncOnce);
    if(managedPreviewSyncButton)managedPreviewSyncButton.IsEnabled(!value&&managedCapabilities.managedManual&&managedCapabilities.managedSyncOnce&&managedCapabilities.managedPackedPreviews);
    if(managedNativePreviewStatusButton)managedNativePreviewStatusButton.IsEnabled(!value&&managedCapabilities.managedManual&&managedCapabilities.managedPackedPreviews);
    if(managedSelectionButton)managedSelectionButton.IsEnabled(!value&&managed_picker_available());
    if(managedReplacementKey)managedReplacementKey.IsEnabled(!value);
    if(managedCloseButton)managedCloseButton.IsEnabled(!value);
}
winrt::fire_and_forget managed_submit(){
    auto lifetime=get_strong();winrt::apartment_context ui;
    if(managedBusy||!managedCapabilities.managedManual||!managedForm||!managedForm->valid()||profile_exists(profileId))co_return;
    auto proposal=managedForm->draft();std::wstring master(managedForm->master.Password());managed_master_cache::Wipe wipe{master};managed_busy(true);managed_message(managed_text(L"Authenticating the local repository. Do not close this window.",L"正在认证本地仓库，请不要关闭窗口。"));
    auto verb=proposal.mode==managed_setup_ui::Mode::Create?managed_local_manual::Action::Init:managed_local_manual::Action::Attach;
    managed_local_manual::Result result;bool repositoryReady=false,saved=false;
    co_await winrt::resume_background();try{
        managed_local_manual::Record requested;requested.workspace=proposal.workspace;requested.repository=proposal.repository;requested.state=managed_new_state();requested.compression=proposal.compression;requested.contentCrypt=proposal.contentCrypt;requested.profileId=profileId;requested.storage=managed_local_manual::fresh_owner_config(profileId,requested.repository);
        result=managed_local_manual::run(verb,requested,master);
        if(result.success){repositoryReady=true;result.record.state=fs::canonical(result.record.state);managed_store_new(result.record,master);saved=true;}
    }catch(...){if(!repositoryReady)result=managed_local_manual::failure(L"local-setup-failed");}
    co_await ui;managedLastResult=result;if(result.success&&managedForm)managedForm->clear_master();managed_busy(false);
    if(saved){managedRecord=result.record;managed_render_summary();managed_message(managed_text(L"The managed repository was authenticated and saved on this device. No background synchronization has been started.",L"受管理仓库已认证并保存在本设备，尚未启动后台同步。"));}
    else if(repositoryReady)managed_message(managed_text(L"The repository was authenticated, but local profile persistence failed. Its data was not removed; use Attach with the same key and an unused profile.",L"仓库已认证，但本机配置保存失败。未删除仓库数据；请使用原密钥和未使用的配置名称连接已有仓库。"));
    else managed_message(managed_error(result.failure));
}
winrt::fire_and_forget managed_operation(managed_local_manual::Action verb){
    auto lifetime=get_strong();winrt::apartment_context ui;
    if(managedBusy||!managedCapabilities.managedManual||!managedRecord||(managed_local_manual::is_sync_action(verb)&&!managedCapabilities.managedSyncOnce)||((verb==managed_local_manual::Action::SyncOnceWithPreviews||verb==managed_local_manual::Action::NativePreviewStatus)&&!managedCapabilities.managedPackedPreviews))co_return;
    if(!managed_state_matches(*managedRecord)){managed_message(managed_error(L"binding-mismatch"));co_return;}
    auto record=*managedRecord;std::wstring master;bool entered=false;
    if(managedReplacementKey&&!managedReplacementKey.Password().empty()){master=std::wstring(managedReplacementKey.Password());entered=true;}
    else if(auto cached=managed_cached_master(record))master=std::move(*cached);
    managed_master_cache::Wipe wipe{master};if(master.empty()){managed_message(managed_text(L"The local protected key is unavailable. Enter the original shared key and refresh.",L"本机保护的密钥不可用，请输入原共享密钥后刷新。"));co_return;}
    const bool statusOnly=verb==managed_local_manual::Action::NativePreviewStatus;
    managed_busy(true);managed_message(statusOnly?managed_text(L"Checking local document and video thumbnail support…",L"正在查询本机文档和视频缩略图支持情况…"):managed_local_manual::is_sync_action(verb)?managed_text(L"Authenticating and synchronizing once…",L"正在认证并手动同步一次…"):managed_text(L"Reading authenticated repository status…",L"正在读取认证仓库状态…"));
    managed_local_manual::Result result;bool refreshed=false,cacheSaved=true;
    co_await winrt::resume_background();try{
        auto checked=managed_local_manual::run(managed_local_manual::Action::List,record,master);
        if(!checked.success)result=checked;
        else if(managed_local_manual::is_sync_action(verb)){
            result=managed_local_manual::run(verb,checked.record,master);
            if(result.success){auto after=managed_local_manual::run(managed_local_manual::Action::List,checked.record,master);if(after.success){result.record=after.record;result.files=after.files;result.directories=after.directories;refreshed=true;}else result.record=checked.record;}
        }else if(statusOnly){result=managed_local_manual::run(verb,checked.record,master);}else{result=checked;refreshed=true;}
        if(result.success&&!statusOnly){
            if(entered)try{managed_replace_cache(result.record,master);}catch(...){cacheSaved=false;}
            if(refreshed)try{save_setting(managedRecordName,managed_local_manual::record_json(result.record));}catch(...){cacheSaved=false;}
        }
    }catch(...){result=managed_local_manual::failure(L"local-operation-failed");}
    co_await ui;if(!statusOnly)managedLastResult=result;if(entered&&result.success&&managedReplacementKey)managedReplacementKey.Password(L"");managed_busy(false);
    if(statusOnly){
        using NativeStatus=managed_native_preview_readiness::Status;
        if(!result.success){managed_message(managed_text(L"Could not check this local renderer. Synchronization and existing image previews are unchanged.",L"无法查询本机渲染器，普通同步及已有图片缩略图不受影响。"));co_return;}
        std::wstring status;
        switch(result.nativePreviewStatus){
            case NativeStatus::NotCompiled:status=managed_text(L"This companion has no native document or video renderer.",L"当前配套程序未包含文档或视频渲染器。");break;
            case NativeStatus::Portable:status=managed_text(L"Portable installation: document and video thumbnail rendering is not available.",L"当前为便携安装，文档和视频缩略图暂不可用。");break;
            case NativeStatus::Missing:status=managed_text(L"The document and video renderer is not installed.",L"尚未安装文档和视频缩略图渲染器。");break;
            case NativeStatus::Unverified:status=managed_text(L"The local renderer could not be verified; document and video thumbnails are not available.",L"未能验证本机渲染器，文档和视频缩略图暂不可用。");break;
            case NativeStatus::SignedNeedsOwner:status=managed_text(L"A signed renderer is installed, but repository authorization is required before it can generate document or video thumbnails.",L"已安装签名渲染器，但生成文档或视频缩略图仍需仓库授权。");break;
            default:status=managed_text(L"Renderer status is unavailable.",L"暂无法确认渲染器状态。");break;
        }
        managed_message(status+managed_text(L" Image previews and ordinary synchronization are unchanged. This check does not install or enable a renderer.",L" 图片缩略图及普通同步不受影响。本次仅查询，不会安装或启用渲染器。"));co_return;
    }
    if(!result.success){managed_message(managed_error(result.failure));co_return;}
    if(refreshed){managedRecord=result.record;managedGeneration.Text(hstring(managed_text(L"Authenticated generation: ",L"认证代次：")+std::to_wstring(result.record.generation)));}
    std::wstring status;
    if(verb==managed_local_manual::Action::List)status=managed_text(L"Authenticated repository status. Files: ",L"认证仓库状态。文件：")+std::to_wstring(result.files)+managed_text(L"; directories: ",L"；目录：")+std::to_wstring(result.directories);
    else{status=managed_text(L"Manual synchronization pass finished. Uploaded: ",L"手动同步已执行。上传：")+std::to_wstring(result.uploaded)+managed_text(L"; downloaded: ",L"；下载：")+std::to_wstring(result.downloaded)+managed_text(L"; local updates: ",L"；本地更新：")+std::to_wstring(result.localUpdates)+managed_text(L"; conflicts: ",L"；冲突：")+std::to_wstring(result.conflicts)+managed_text(L"; deferred: ",L"；待处理：")+std::to_wstring(result.deferred);
        if(result.adopted)status+=managed_text(L"; adopted entries: ",L"；已接纳项目：")+std::to_wstring(result.adopted);
        if(result.localDirectories)status+=managed_text(L"; local directories prepared: ",L"；已准备本地目录：")+std::to_wstring(result.localDirectories);
        if(result.remoteDirectories)status+=managed_text(L"; repository directories added: ",L"；已新增仓库目录：")+std::to_wstring(result.remoteDirectories);
        if(result.conflicts||result.deferred)status+=managed_text(L". Some entries need review; no overall completion is claimed.",L"。部分项目需要处理，不视为全部同步完成。");if(!refreshed)status+=managed_text(L". Refresh failed; check repository status before another change.",L"。刷新状态失败，请核对仓库再进行变更。");}
    if(verb==managed_local_manual::Action::SyncOnceWithPreviews){
        if(result.previewReceiptAvailable){
            status+=managed_text(L". Encrypted thumbnails published: ",L"。已生成加密缩略图：")+std::to_wstring(result.previewsPublished)+managed_text(L"; reused: ",L"；已复用：")+std::to_wstring(result.previewsHits)+managed_text(L"; deferred: ",L"；待处理：")+std::to_wstring(result.previewsDeferred);
            if(!result.previewScanComplete||result.previewsDeferred)status+=managed_text(L". Thumbnail pass incomplete.",L"。缩略图未全部处理完成。");
        }else status+=managed_text(L". Thumbnail result unavailable; synchronization receipt retained.",L"。缩略图结果不可用，已保留同步结果。");
    }
    if(!cacheSaved)status+=managed_text(L". Local key or status cache could not be saved.",L"。本机密钥或状态记录未能保存。");managed_message(status);
}
winrt::fire_and_forget initialize_managed_window(){
    auto lifetime=get_strong();winrt::apartment_context ui;managedStartupProbing=true;co_await winrt::resume_background();auto capabilities=parse_transport_capabilities(probe_transport_capabilities());bool processorPolicySupported=parse_processor_policy_capability(probe_transport_capabilities(false,false,true));auto picker=managed_selection_settings_installed::read(managed_selection_settings_installed::Role::DesktopParent);co_await ui;managedStartupProbing=false;if(quitting)co_return;managedPickerInstalled=std::move(picker);managedCapabilities=capabilities;managedProcessorPolicySupported=processorPolicySupported;
    if(!capabilities.confirmed||!capabilities.managedManual){managed_render_unavailable(managed_text(L"This companion has not confirmed managed Local manual setup support. Existing configuration is unchanged.",L"当前配套程序未确认支持受管理本地仓库手动设置，既有配置不变。"));
#ifdef CLOUDSYNC_FIRST_USE_TESTS
        if(managedProductTestRequested)managed_product_native_test();
#endif
        co_return;}
    if(!managed_master_cache::valid_profile(profileId)){managed_render_unavailable(managed_text(L"Use a separate new named profile.",L"请使用一个新的独立命名配置。"));co_return;}
    if(profile_is_managed_manual(profileId)){
        try{auto record=managed_local_manual::parse_record(load_setting(managedRecordName));if(!managed_state_matches(record))throw std::runtime_error("Managed state identity unavailable");managedRecord=std::move(record);managed_render_summary();
            if(!shellProcessorPolicyPath.empty()&&managedProcessorPolicySupported){
                auto pendingTarget=std::exchange(shellProcessorPolicyPath,std::wstring{});
                auto weak=get_weak();
                settings.DispatcherQueue().TryEnqueue([weak,pendingTarget]{if(auto self=weak.get();self&&!self->quitting)self->open_managed_processor_policy(pendingTarget);});
            }
        }
        catch(...){managed_render_unavailable(managed_text(L"The saved managed configuration or state is invalid. It has been retained without opening a connection.",L"已保存的受管理配置或状态无效。已保留原配置，未建立连接。"));}
    }else if(managedLocalSetupRequested&&!profile_exists(profileId))managed_render_setup();
    else managed_render_unavailable(managed_text(L"The profile name is already in use. Create a separate new managed profile.",L"该配置名称已被占用，请创建新的独立受管理配置。"));
#ifdef CLOUDSYNC_FIRST_USE_TESTS
    if(managedProductTestRequested)managed_product_native_test();
#endif
}
void open_managed_processor_policy(std::wstring const& initialTarget){
    if(managedBusy||!managedCapabilities.managedManual||!managedProcessorPolicySupported||!managedRecord)return;
    if(!initialTarget.empty()&&!setup_ui::path_within(initialTarget,managedRecord->workspace.wstring()))return;
    if(!managed_state_matches(*managedRecord)){managed_message(managed_error(L"binding-mismatch"));return;}
    std::wstring master;
    if(managedReplacementKey&&!managedReplacementKey.Password().empty()){
        master=std::wstring(managedReplacementKey.Password());
        managedReplacementKey.Password(L"");
    }else if(auto cached=managed_cached_master(*managedRecord)){
        master=std::move(*cached);
    }
    managed_master_cache::Wipe wipe{master};
    if(master.empty()){
        managed_message(managed_text(L"The local protected key is unavailable. Enter the original shared key and refresh.",L"本机保护的密钥不可用，请输入原共享密钥后刷新。"));
        return;
    }
    auto weak=get_weak();
    processor_policy_ui::show_dialog(
        settings,
        processor_policy_ui::Surface::ManagedLocal,
        managedRecord->workspace,
        managedRecord->state,
        initialTarget,
        std::move(master),
        [weak]{if(auto self=weak.get();self&&!self->quitting)self->managed_message(self->managed_text(L"Transparent preprocessor policy updated for this repository.",L"当前受管理仓库的透明预处理策略已更新。"));},managedRecord->storage.wstring(),L"managed_local",nullptr,false,managedRecord->profileId);
}
void open_managed_window(){
    settings=Window();settings.Title(hstring(managed_window_title()));settings.SystemBackdrop(MicaBackdrop());fit_settings(settings,940,740);
    managed_ensure_copydata_host();
    auto weak=get_weak();
    settings.AppWindow().Closing([weak](auto&&,auto const& args){
        if(auto self=weak.get()){
            if(!self->managed_close_active_picker_for_quit()){
                args.Cancel(true);
                return;
            }
            if(self->managedBusy&&!self->managedStartupProbing){
                args.Cancel(true);
                self->managed_message(self->managed_text(L"Wait for the manual operation to finish.",L"请等待手动操作完成。"));
            }
        }
    });
    settings.Closed([weak](auto&&,auto&&){if(auto self=weak.get()){self->quitting=true;self->managed_destroy_copydata_host();self->managed_release_form();if(self->managedReplacementKey)self->managedReplacementKey.Password(L"");}Application::Current().Exit();});
    StackPanel waiting;waiting.Padding({24,20,24,20});waiting.Children().Append(raw_text(hstring(managed_text(L"Checking managed Local companion support…",L"正在检查受管理本地仓库配套能力…")),18));settings.Content(waiting);managed_bind_window_chrome(waiting);settings.Activate();initialize_managed_window();
}
winrt::fire_and_forget refresh_managed_entry(){
    auto lifetime=get_strong();winrt::apartment_context ui;
    if(managedEntryChecking||!managedAddButton||!managedEntryHint)co_return;managedEntryChecking=true;
    auto button=managedAddButton;auto hint=managedEntryHint;button.IsEnabled(false);button.Visibility(Visibility::Collapsed);hint.Text(hstring(managed_text(L"Checking installed companion support…",L"正在检查配套程序支持…")));
    co_await winrt::resume_background();auto raw=probe_transport_capabilities();co_await ui;managedEntryChecking=false;auto capabilities=parse_transport_capabilities(raw);
    if(button!=managedAddButton||hint!=managedEntryHint||quitting)co_return;managedEntryChecked=true;
    bool known=false;try{auto json=Windows::Data::Json::JsonObject::Parse(to_hstring(raw));known=capabilities.confirmed&&json.HasKey(L"managed_local_manual")&&json.HasKey(L"managed_local_sync_once")&&json.HasKey(L"managed_local_continuous_auto");}catch(...){}
    bool supported=known&&capabilities.managedManual;button.IsEnabled(supported);button.Visibility(supported?Visibility::Visible:Visibility::Collapsed);
    hint.Text(hstring(supported?managed_text(L"Manual Local setup is available. It does not start background synchronization.",L"支持本地手动设置，不会启动后台同步。"):known?managed_text(L"Managed Local setup is unavailable in this companion.",L"当前配套程序不支持受管理本地仓库设置。"):managed_text(L"Managed Local support has not been confirmed.",L"尚未确认配套程序支持受管理本地仓库设置。")));
}
winrt::fire_and_forget open_new_managed_profile(std::wstring id,Button action){
    auto lifetime=get_strong();winrt::apartment_context ui;
    if(!managed_master_cache::valid_profile(id)||profile_exists(id)){settings_message(managed_text(L"Choose a unique new lowercase profile name.",L"请选择未使用的小写配置名称。"),2);co_return;}
    action.IsEnabled(false);co_await winrt::resume_background();auto capabilities=parse_transport_capabilities(probe_transport_capabilities());co_await ui;action.IsEnabled(capabilities.confirmed&&capabilities.managedManual);
    if(!capabilities.confirmed||!capabilities.managedManual){settings_message(managed_text(L"The companion has not confirmed managed Local manual setup support.",L"该配套程序未确认支持受管理本地仓库手动设置。"),2);co_return;}
    if(profile_exists(id)){settings_message(managed_text(L"The profile name is already in use.",L"该配置名称已被占用。"),2);co_return;}
    bool opened=false,packedBlocked=false;try{open_profile(id,false,true,[this,&packedBlocked]{packedBlocked=true;show_packed_marker2_owner_notice();});opened=!packedBlocked;}catch(...){settings_message(managed_text(L"Could not open the new managed profile.",L"无法打开新的受管理配置。"),2);}
#ifdef CLOUDSYNC_FIRST_USE_TESTS
    if(managedLauncherTestRequested){managedLauncherOpened=opened;managedLauncherFinished=true;}
#endif
}
