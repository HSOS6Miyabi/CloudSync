#pragma once
#include "managed_repository_parent_draft.h"
// Isolated native managed Local manual-setup component. This is not wired to
// ordinary Connect, production mode selection, migration, or automatic sync.
// The caller must gate it on an actually supported manual CLI capability and
// verify the authenticated receipt before persisting any profile or master.
namespace managed_setup_ui {
using namespace winrt;
using namespace Microsoft::UI::Xaml;
using namespace Microsoft::UI::Xaml::Controls;
using namespace Microsoft::UI::Xaml::Automation;
enum class Mode{Create,Attach};
struct Draft{Mode mode=Mode::Create;std::wstring workspace,repository,compression=L"raw";bool contentCrypt=false;};
inline hstring localized(bool zh,wchar_t const* en,wchar_t const* cn){return hstring(zh?cn:en);}
inline TextBlock note(hstring const& value,double size=13,bool bold=false){
    TextBlock t;t.Text(value);t.TextWrapping(TextWrapping::Wrap);t.FontSize(size);
    if(bold)t.FontWeight(Microsoft::UI::Text::FontWeights::SemiBold());
    return t;
}
inline void id(DependencyObject const& item,wchar_t const* automationId){AutomationProperties::SetAutomationId(item,automationId);}
inline void apply_accent_style(Button const& target) noexcept {
    try{
        if(auto app=Application::Current()){
            if(auto found=app.Resources().TryLookup(box_value(L"AccentButtonStyle"))){
                if(auto style=found.try_as<Style>())target.Style(style);
            }
        }
    }catch(...){}
}
inline void apply_secondary_foreground(TextBlock const& target) noexcept {
    try{
        if(auto app=Application::Current()){
            if(auto found=app.Resources().TryLookup(box_value(L"TextFillColorSecondaryBrush"))){
                if(auto brushObj=found.try_as<Media::Brush>()){target.Foreground(brushObj);return;}
            }
        }
    }catch(...){}
}
inline Border section_card(UIElement const& child){
    Border b;b.CornerRadius({8,8,8,8});b.Padding({14,12,14,14});b.BorderThickness({1,1,1,1});
    try{
        if(auto app=Application::Current()){
            auto res=app.Resources();
            if(auto bg=res.TryLookup(box_value(L"CardBackgroundFillColorDefaultBrush"))){
                if(auto brushObj=bg.try_as<Media::Brush>())b.Background(brushObj);
            }
            if(auto stroke=res.TryLookup(box_value(L"CardStrokeColorDefaultBrush"))){
                if(auto brushObj=stroke.try_as<Media::Brush>())b.BorderBrush(brushObj);
            }
        }
    }catch(...){}
    b.Child(child);return b;
}
inline Grid path_row(TextBox const& box,Button const& browseBtn){
    Grid row;row.ColumnSpacing(8);
    ColumnDefinition c0;c0.Width({1,GridUnitType::Star});row.ColumnDefinitions().Append(c0);
    ColumnDefinition c1;c1.Width({1,GridUnitType::Auto});row.ColumnDefinitions().Append(c1);
    Grid::SetColumn(box,0);Grid::SetColumn(browseBtn,1);
    browseBtn.VerticalAlignment(VerticalAlignment::Bottom);
    row.Children().Append(box);row.Children().Append(browseBtn);
    return row;
}
struct Form{
    bool zh=false;bool running=false;bool cancelled=false;bool updating=false;Mode previousMode=Mode::Create;
    Grid view;ScrollViewer scroll;StackPanel body,footerBox;Border procCard{nullptr};RadioButton create,attach;
    TextBox workspace,repository;PasswordBox master,confirmMaster;managed_repository_parent::Draft repositoryParent;
    ComboBox compression;CheckBox contentCrypt;TextBlock explanation,stateNote,cryptPrerequisite,validationHint;
    ProgressBar setupProgress;
    Button chooseWorkspace,chooseRepository,submit,cancel;
    std::function<void(TextBox const&,bool)> browse;
    event_token createChecked{},createUnchecked{},attachChecked{},attachUnchecked{},workspaceChanged{},repositoryChanged{},masterChanged{},confirmChanged{},compressionChanged{},workspaceBrowse{},repositoryBrowse{},cancelClicked{},viewKeyDown{};
    explicit Form(bool chinese,std::function<void(TextBox const&,bool)> browsePath={}):zh(chinese),browse(std::move(browsePath)){
        {RowDefinition r0;r0.Height({1,GridUnitType::Star});view.RowDefinitions().Append(r0);}
        {RowDefinition r1;r1.Height({1,GridUnitType::Auto});view.RowDefinitions().Append(r1);}

        body.Spacing(12);body.Padding({18,16,18,16});
        scroll.Content(body);scroll.VerticalScrollBarVisibility(ScrollBarVisibility::Auto);scroll.HorizontalScrollBarVisibility(ScrollBarVisibility::Disabled);
        Grid::SetRow(scroll,0);view.Children().Append(scroll);

        body.Children().Append(note(localized(zh,L"Managed Local repository (manual)",L"受管理本地仓库（手动）"),21,true));
        auto intro=note(localized(zh,L"A managed repository stores immutable objects and an authenticated catalogue instead of an ordinary visible file tree. Existing data is not migrated automatically. Automatic synchronization is not enabled by this setup.",L"受管理仓库以不可变对象和认证目录保存数据，不同于普通可见文件树。不会自动迁移既有数据；此设置不会启用自动同步。"),13);
        apply_secondary_foreground(intro);body.Children().Append(intro);

        // Section 1: Mode & Paths
        StackPanel pathSection;pathSection.Spacing(10);
        pathSection.Children().Append(note(localized(zh,L"1. Mode and folders",L"1. 模式与文件夹路径"),15,true));
        create.GroupName(L"ManagedLocalSetupMode");attach.GroupName(L"ManagedLocalSetupMode");
        create.Content(box_value(localized(zh,L"Create a new repository",L"创建新仓库")));
        attach.Content(box_value(localized(zh,L"Attach to an existing managed repository",L"连接已有受管理仓库")));
        id(create,L"ManagedSetupCreate");id(attach,L"ManagedSetupAttach");create.IsChecked(true);
        pathSection.Children().Append(create);pathSection.Children().Append(attach);

        auto wsHeader=localized(zh,L"New empty workspace folder",L"全新空工作目录");
        workspace.Header(box_value(wsHeader));
        workspace.PlaceholderText(localized(zh,L"e.g. D:\\Workspaces\\ProjectA",L"例如 D:\\Workspaces\\ProjectA"));
        id(workspace,L"ManagedSetupWorkspace");AutomationProperties::SetName(workspace,wsHeader);
        auto wsBtnLabel=localized(zh,L"Choose workspace…",L"选择工作目录…");
        chooseWorkspace.Content(box_value(wsBtnLabel));
        id(chooseWorkspace,L"ManagedSetupChooseWorkspace");AutomationProperties::SetName(chooseWorkspace,wsBtnLabel);
        pathSection.Children().Append(path_row(workspace,chooseWorkspace));

        auto repoHeader=localized(zh,L"Repository folder",L"仓库目录");
        repository.Header(box_value(repoHeader));
        repository.PlaceholderText(localized(zh,L"e.g. D:\\Repositories\\ProjectA-repo",L"例如 D:\\Repositories\\ProjectA-repo"));
        id(repository,L"ManagedSetupRepository");AutomationProperties::SetName(repository,repoHeader);
        auto repoBtnLabel=localized(zh,L"Choose folder…",L"选择文件夹…");
        chooseRepository.Content(box_value(repoBtnLabel));
        id(chooseRepository,L"ManagedSetupChooseRepository");AutomationProperties::SetName(chooseRepository,repoBtnLabel);
        pathSection.Children().Append(path_row(repository,chooseRepository));

        explanation=note(L"",12);apply_secondary_foreground(explanation);pathSection.Children().Append(explanation);
        stateNote=note(localized(zh,L"Local setup state is stored separately in this new profile's private directory; existing indexes are not reused.",L"本地设置状态保存在此新配置的专属私有目录中，不复用既有索引。"),12);
        apply_secondary_foreground(stateNote);pathSection.Children().Append(stateNote);
        body.Children().Append(section_card(pathSection));

        // Section 2: Shared Master Key
        StackPanel keySection;keySection.Spacing(10);
        keySection.Children().Append(note(localized(zh,L"2. Shared master key",L"2. 共享主密钥"),15,true));
        auto masterHeader=localized(zh,L"Shared master key",L"共享密钥");
        master.Header(box_value(masterHeader));
        master.PlaceholderText(localized(zh,L"Enter the shared key",L"输入共享密钥"));
        master.PasswordRevealMode(PasswordRevealMode::Peek);
        id(master,L"ManagedSetupMaster");AutomationProperties::SetName(master,masterHeader);
        keySection.Children().Append(master);

        auto confirmHeader=localized(zh,L"Confirm the new key",L"再次输入新密钥");
        confirmMaster.Header(box_value(confirmHeader));
        confirmMaster.PlaceholderText(localized(zh,L"Re-enter the shared key",L"再次输入相同的共享密钥"));
        confirmMaster.PasswordRevealMode(PasswordRevealMode::Peek);
        id(confirmMaster,L"ManagedSetupConfirmMaster");AutomationProperties::SetName(confirmMaster,confirmHeader);
        keySection.Children().Append(confirmMaster);

        auto keyNote=note(localized(zh,L"A key is required even when content encryption is disabled. A separate device must use the same original shared key; a Windows-protected copy is not transferable.",L"即使关闭内容加密，也必须配置共享密钥。其他设备须输入原共享密钥；本机 Windows 保护后的密钥副本不能跨设备使用。"),12);
        apply_secondary_foreground(keyNote);keySection.Children().Append(keyNote);
        body.Children().Append(section_card(keySection));

        // Section 3: Processing
        StackPanel procSection;procSection.Spacing(10);
        procSection.Children().Append(note(localized(zh,L"3. Processing options",L"3. 数据处理选项"),15,true));
        auto compHeader=localized(zh,L"Compression",L"压缩");
        compression.Header(box_value(compHeader));compression.HorizontalAlignment(HorizontalAlignment::Stretch);
        id(compression,L"ManagedSetupCompression");AutomationProperties::SetName(compression,compHeader);
        compression.Items().Append(box_value(localized(zh,L"None (raw)",L"不压缩（raw）")));
        compression.Items().Append(box_value(L"Gzip"));
        compression.Items().Append(box_value(L"Zstandard"));
        compression.SelectedIndex(0);
        procSection.Children().Append(compression);

        auto cryptLabel=localized(zh,L"Encrypt file contents",L"加密文件内容");
        contentCrypt.Content(box_value(cryptLabel));contentCrypt.IsChecked(false);
        id(contentCrypt,L"ManagedSetupContentCrypt");AutomationProperties::SetName(contentCrypt,cryptLabel);
        procSection.Children().Append(contentCrypt);

        cryptPrerequisite=note(L"",12);apply_secondary_foreground(cryptPrerequisite);id(cryptPrerequisite,L"ManagedSetupCryptPrerequisite");
        procSection.Children().Append(cryptPrerequisite);
        auto procNote=note(localized(zh,L"File-name encryption and self-hosted previews are separate capabilities; this manual setup does not enable unsupported options.",L"文件名加密与自托管预览是独立能力；本手动设置不会启用尚未支持的选项。"),12);
        apply_secondary_foreground(procNote);procSection.Children().Append(procNote);
        procCard=section_card(procSection);
        body.Children().Append(procCard);

        // Row 1: Pinned footer with indeterminate progress, live validation hint, and right-aligned buttons
        footerBox.Spacing(8);footerBox.Padding({18,10,18,14});
        setupProgress.IsIndeterminate(true);setupProgress.Visibility(Visibility::Collapsed);
        id(setupProgress,L"ManagedSetupProgress");
        footerBox.Children().Append(setupProgress);

        validationHint=note(L"",12);validationHint.IsTextSelectionEnabled(true);
        apply_secondary_foreground(validationHint);
        id(validationHint,L"ManagedSetupValidationHint");
        AutomationProperties::SetLiveSetting(validationHint,Peers::AutomationLiveSetting::Polite);
        footerBox.Children().Append(validationHint);

        StackPanel actionRow;actionRow.Orientation(Orientation::Horizontal);actionRow.Spacing(8);
        actionRow.HorizontalAlignment(HorizontalAlignment::Right);
        auto submitLabel=localized(zh,L"Create managed repository",L"创建受管理仓库");
        submit.Content(box_value(submitLabel));apply_accent_style(submit);
        id(submit,L"ManagedSetupSubmit");AutomationProperties::SetName(submit,submitLabel);
        auto cancelLabel=localized(zh,L"Cancel",L"取消");
        cancel.Content(box_value(cancelLabel));
        id(cancel,L"ManagedSetupCancel");AutomationProperties::SetName(cancel,cancelLabel);
        actionRow.Children().Append(submit);actionRow.Children().Append(cancel);
        footerBox.Children().Append(actionRow);

        Border footerWrap;footerWrap.BorderThickness({0,1,0,0});
        try{
            if(auto app=Application::Current()){
                if(auto stroke=app.Resources().TryLookup(box_value(L"CardStrokeColorDefaultBrush"))){
                    if(auto brushObj=stroke.try_as<Media::Brush>())footerWrap.BorderBrush(brushObj);
                }
            }
        }catch(...){}
        footerWrap.Child(footerBox);
        Grid::SetRow(footerWrap,1);view.Children().Append(footerWrap);

        auto changed=[this](auto&&,auto&&){update();};
        createChecked=create.Checked(changed);createUnchecked=create.Unchecked(changed);
        attachChecked=attach.Checked(changed);attachUnchecked=attach.Unchecked(changed);
        workspaceChanged=workspace.TextChanged(changed);repositoryChanged=repository.TextChanged(changed);
        masterChanged=master.PasswordChanged(changed);confirmChanged=confirmMaster.PasswordChanged(changed);
        compressionChanged=compression.SelectionChanged(changed);

        chooseWorkspace.IsEnabled(static_cast<bool>(browse));chooseRepository.IsEnabled(static_cast<bool>(browse));
        workspaceBrowse=chooseWorkspace.Click([this](auto&&,auto&&){if(browse&&!running&&!cancelled)browse(workspace,true);});
        repositoryBrowse=chooseRepository.Click([this](auto&&,auto&&){
            if(!browse||running||cancelled)return;
            if(mode()==Mode::Attach){browse(repository,true);return;}
            // Create requires a new repository path, but the ordinary picker can
            // only select an existing directory. Use a temporary picker target;
            // cancellation leaves the typed path alone. Never create a directory.
            TextBox pickedParent;browse(pickedParent,true);
            auto parent=std::wstring(pickedParent.Text());
            if(parent.empty())return;
            auto prefix=repositoryParent.choose(std::move(parent));
            repository.Text(hstring(prefix));update();
        });
        cancelClicked=cancel.Click([this](auto&&,auto&&){if(!running){cancelled=true;clear_master();update();}});
        viewKeyDown=view.PreviewKeyDown([this](auto&&,Input::KeyRoutedEventArgs const& args){
            if(running||cancelled)return;
            using Windows::System::VirtualKey;
            if(args.Key()==VirtualKey::Escape){
                args.Handled(true);
                if(auto peer=Automation::Peers::FrameworkElementAutomationPeer::CreatePeerForElement(cancel)){
                    if(auto inv=peer.GetPattern(Automation::Peers::PatternInterface::Invoke).try_as<Automation::Provider::IInvokeProvider>()){
                        inv.Invoke();
                        return;
                    }
                }
                cancelled=true;clear_master();update();
                return;
            }
            if(args.Key()==VirtualKey::Enter&&valid()){
                auto xr=view.XamlRoot();
                auto focused=xr?Input::FocusManager::GetFocusedElement(xr):nullptr;
                if(focused&&(focused.try_as<TextBox>()||focused.try_as<PasswordBox>())){
                    args.Handled(true);
                    if(auto peer=Automation::Peers::FrameworkElementAutomationPeer::CreatePeerForElement(submit)){
                        if(auto inv=peer.GetPattern(Automation::Peers::PatternInterface::Invoke).try_as<Automation::Provider::IInvokeProvider>()){
                            inv.Invoke();
                        }
                    }
                }
            }
        });
        update();
    }
    ~Form(){
        // Controls can outlive the containing dialog during a window transition.
        // Explicitly revoke callbacks before releasing this form.
        updating=true;try{clear_master();}catch(...){}
        try{create.Checked(createChecked);create.Unchecked(createUnchecked);attach.Checked(attachChecked);attach.Unchecked(attachUnchecked);
            workspace.TextChanged(workspaceChanged);repository.TextChanged(repositoryChanged);master.PasswordChanged(masterChanged);confirmMaster.PasswordChanged(confirmChanged);compression.SelectionChanged(compressionChanged);
            chooseWorkspace.Click(workspaceBrowse);chooseRepository.Click(repositoryBrowse);cancel.Click(cancelClicked);view.PreviewKeyDown(viewKeyDown);}catch(...){}
    }
    Form(Form const&)=delete;Form& operator=(Form const&)=delete;
    Mode mode()const{return attach.IsChecked()&&attach.IsChecked().Value()?Mode::Attach:Mode::Create;}
    hstring validation_reason()const{
        if(cancelled)return localized(zh,L"Setup was canceled.",L"已取消设置。");
        auto localPath=std::wstring(workspace.Text()),repoPath=std::wstring(repository.Text());
        if(localPath.find_first_not_of(L" \t\r\n")==std::wstring::npos)
            return localized(zh,L"Choose or enter an empty workspace folder.",L"请选择或输入一个空的工作目录。");
        if(repoPath.find_first_not_of(L" \t\r\n")==std::wstring::npos)
            return localized(zh,L"Choose or enter a repository folder path.",L"请选择或输入仓库目录路径。");
        if(_wcsicmp(localPath.c_str(),repoPath.c_str())==0)
            return localized(zh,L"Workspace folder and repository folder must be different paths.",L"工作目录与仓库目录不能是同一路径。");
        if(mode()==Mode::Create&&repositoryParent.waiting(repoPath))
            return localized(zh,L"Append a new repository folder name after the chosen parent directory.",L"请在所选上级目录路径后输入新的仓库文件夹名称。");
        if(master.Password().empty())
            return localized(zh,L"Enter the shared master key.",L"请输入共享密钥。");
        if(mode()==Mode::Create&&confirmMaster.Password()!=master.Password())
            return localized(zh,L"Confirm the shared master key so both entries match.",L"请再次输入相同的共享密钥以完成确认。");
        if(mode()==Mode::Create&&(compression.SelectedIndex()<0||compression.SelectedIndex()>2))
            return localized(zh,L"Select a compression mode.",L"请选择压缩模式。");
        return L"";
    }
    bool valid()const{
        if(running||cancelled||workspace.Text().empty()||repository.Text().empty()||master.Password().empty())return false;
        auto localPath=std::wstring(workspace.Text()),repoPath=std::wstring(repository.Text());if(localPath.find_first_not_of(L" \t\r\n")==std::wstring::npos||repoPath.find_first_not_of(L" \t\r\n")==std::wstring::npos||_wcsicmp(localPath.c_str(),repoPath.c_str())==0)return false;
        if(mode()==Mode::Create&&(confirmMaster.Password()!=master.Password()||compression.SelectedIndex()<0||compression.SelectedIndex()>2||repositoryParent.waiting(repoPath)))return false;
        return true;
    }
    Draft draft()const{Draft d;d.mode=mode();d.workspace=std::wstring(workspace.Text());d.repository=std::wstring(repository.Text());if(d.mode==Mode::Create){d.compression=compression.SelectedIndex()==1?L"gzip":compression.SelectedIndex()==2?L"zstd":L"raw";d.contentCrypt=contentCrypt.IsChecked()&&contentCrypt.IsChecked().Value();}return d;}
    std::wstring take_master(){if(!valid())throw std::runtime_error("managed setup is incomplete");std::wstring result(master.Password());clear_master();return result;}
    void clear_master(){master.Password(L"");confirmMaster.Password(L"");}
    void set_running(bool value){running=value;update();}
    void update(){
        if(updating)return;updating=true;auto current=mode();bool creating=current==Mode::Create;if(current!=previousMode){previousMode=current;clear_master();contentCrypt.IsChecked(false);repositoryParent.clear();}
        explanation.Text(creating?localized(zh,L"Choose a new repository path that does not yet exist. If you choose its existing parent, type the new folder name afterward; choosing a parent alone creates nothing. The service independently verifies the local workspace is empty and creates private repository/state directories.",L"请选择尚不存在的新仓库路径。若选择已有上级目录，请随后输入新文件夹名；选择上级目录本身不会创建任何目录。后端独立验证工作目录为空，并创建私有仓库及状态目录。"):localized(zh,L"Choose the existing authenticated managed repository. The original shared key is required; its stored processing format is retained.",L"请选择已有的认证受管理仓库。必须输入原共享密钥；保留仓库已有处理格式。"));
        confirmMaster.Visibility(creating?Visibility::Visible:Visibility::Collapsed);compression.Visibility(creating?Visibility::Visible:Visibility::Collapsed);contentCrypt.Visibility(creating?Visibility::Visible:Visibility::Collapsed);
        if(procCard)procCard.Visibility(creating?Visibility::Visible:Visibility::Collapsed);
        if(!creating&&!confirmMaster.Password().empty())confirmMaster.Password(L"");
        bool interactive=!running&&!cancelled;
        bool keyConfirmed=creating&&!master.Password().empty()&&master.Password()==confirmMaster.Password();
        for(auto const& control:{create.as<Control>(),attach.as<Control>(),workspace.as<Control>(),repository.as<Control>(),master.as<Control>(),confirmMaster.as<Control>(),compression.as<Control>(),contentCrypt.as<Control>()})control.IsEnabled(interactive);
        contentCrypt.IsEnabled(interactive&&keyConfirmed);
        cryptPrerequisite.Visibility(creating?Visibility::Visible:Visibility::Collapsed);
        cryptPrerequisite.Text(keyConfirmed?localized(zh,L"The new key has been entered and confirmed. It will be verified during repository creation.",L"新共享密钥已输入并确认，将在创建仓库时验证。"):localized(zh,L"Enter and confirm the shared key before choosing content encryption.",L"请先输入并确认共享密钥，再选择内容加密。"));
        chooseWorkspace.IsEnabled(interactive&&static_cast<bool>(browse));
        chooseRepository.IsEnabled(interactive&&static_cast<bool>(browse));
        auto repoBrowseLabel=creating?localized(zh,L"Choose repository parent…",L"选择仓库上级目录…"):localized(zh,L"Choose repository…",L"选择仓库…");
        chooseRepository.Content(box_value(repoBrowseLabel));
        AutomationProperties::SetName(chooseRepository,repoBrowseLabel);
        cancel.IsEnabled(interactive);
        auto submitLabel=creating?localized(zh,L"Create managed repository",L"创建受管理仓库"):localized(zh,L"Attach managed repository",L"连接受管理仓库");
        submit.Content(box_value(submitLabel));
        AutomationProperties::SetName(submit,submitLabel);
        bool isValid=valid();
        submit.IsEnabled(isValid);
        setupProgress.Visibility(running?Visibility::Visible:Visibility::Collapsed);
        auto reason=running?hstring{}:validation_reason();
        validationHint.Text(reason);
        validationHint.Visibility(reason.empty()?Visibility::Collapsed:Visibility::Visible);
        updating=false;
    }
};
}