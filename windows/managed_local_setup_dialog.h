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
inline TextBlock note(hstring const& value,double size=13){TextBlock t;t.Text(value);t.TextWrapping(TextWrapping::Wrap);t.FontSize(size);return t;}
inline void id(DependencyObject const& item,wchar_t const* automationId){AutomationProperties::SetAutomationId(item,automationId);}
struct Form{
    bool zh=false;bool running=false;bool cancelled=false;bool updating=false;Mode previousMode=Mode::Create;
    ScrollViewer view;StackPanel body;RadioButton create,attach;
    TextBox workspace,repository;PasswordBox master,confirmMaster;managed_repository_parent::Draft repositoryParent;
    ComboBox compression;CheckBox contentCrypt;TextBlock explanation,stateNote,cryptPrerequisite;
    Button chooseWorkspace,chooseRepository,submit,cancel;
    std::function<void(TextBox const&,bool)> browse;
    event_token createChecked{},createUnchecked{},attachChecked{},attachUnchecked{},workspaceChanged{},repositoryChanged{},masterChanged{},confirmChanged{},compressionChanged{},workspaceBrowse{},repositoryBrowse{},cancelClicked{};
    explicit Form(bool chinese,std::function<void(TextBox const&,bool)> browsePath={}):zh(chinese),browse(std::move(browsePath)){
        body.Spacing(12);body.Padding({18,16,18,18});view.Content(body);view.VerticalScrollBarVisibility(ScrollBarVisibility::Auto);view.HorizontalScrollBarVisibility(ScrollBarVisibility::Disabled);
        body.Children().Append(note(localized(zh,L"Managed Local repository (manual)",L"受管理本地仓库（手动）"),21));
        body.Children().Append(note(localized(zh,L"A managed repository stores immutable objects and an authenticated catalogue instead of an ordinary visible file tree. Existing data is not migrated automatically. Automatic synchronization is not enabled by this setup.",L"受管理仓库以不可变对象和认证目录保存数据，不同于普通可见文件树。不会自动迁移既有数据；此设置不会启用自动同步。")));
        create.GroupName(L"ManagedLocalSetupMode");attach.GroupName(L"ManagedLocalSetupMode");create.Content(box_value(localized(zh,L"Create a new repository",L"创建新仓库")));attach.Content(box_value(localized(zh,L"Attach to an existing managed repository",L"连接已有受管理仓库")));id(create,L"ManagedSetupCreate");id(attach,L"ManagedSetupAttach");create.IsChecked(true);body.Children().Append(create);body.Children().Append(attach);
        workspace.Header(box_value(localized(zh,L"New empty workspace folder",L"全新空工作目录")));id(workspace,L"ManagedSetupWorkspace");body.Children().Append(workspace);
        chooseWorkspace.Content(box_value(localized(zh,L"Choose workspace…",L"选择工作目录…")));id(chooseWorkspace,L"ManagedSetupChooseWorkspace");body.Children().Append(chooseWorkspace);
        repository.Header(box_value(localized(zh,L"Repository folder",L"仓库目录")));id(repository,L"ManagedSetupRepository");body.Children().Append(repository);
        chooseRepository.Content(box_value(localized(zh,L"Choose folder…",L"选择文件夹…")));id(chooseRepository,L"ManagedSetupChooseRepository");body.Children().Append(chooseRepository);
        explanation=note(L"");body.Children().Append(explanation);
        stateNote=note(localized(zh,L"Local setup state is stored separately in this new profile's private directory; existing indexes are not reused.",L"本地设置状态保存在此新配置的专属私有目录中，不复用既有索引。"));body.Children().Append(stateNote);
        master.Header(box_value(localized(zh,L"Shared master key",L"共享密钥")));master.PlaceholderText(localized(zh,L"Enter the shared key",L"输入共享密钥"));master.PasswordRevealMode(PasswordRevealMode::Hidden);id(master,L"ManagedSetupMaster");body.Children().Append(master);
        confirmMaster.Header(box_value(localized(zh,L"Confirm the new key",L"再次输入新密钥")));confirmMaster.PasswordRevealMode(PasswordRevealMode::Hidden);id(confirmMaster,L"ManagedSetupConfirmMaster");body.Children().Append(confirmMaster);
        body.Children().Append(note(localized(zh,L"A key is required even when content encryption is disabled. A separate device must use the same original shared key; a Windows-protected copy is not transferable.",L"即使关闭内容加密，也必须配置共享密钥。其他设备须输入原共享密钥；本机 Windows 保护后的密钥副本不能跨设备使用。")));
        compression.Header(box_value(localized(zh,L"Compression",L"压缩")));id(compression,L"ManagedSetupCompression");compression.Items().Append(box_value(localized(zh,L"None (raw)",L"不压缩（raw）")));compression.Items().Append(box_value(L"Gzip"));compression.Items().Append(box_value(L"Zstandard"));compression.SelectedIndex(0);body.Children().Append(compression);
        contentCrypt.Content(box_value(localized(zh,L"Encrypt file contents",L"加密文件内容")));contentCrypt.IsChecked(false);id(contentCrypt,L"ManagedSetupContentCrypt");body.Children().Append(contentCrypt);cryptPrerequisite=note(L"");id(cryptPrerequisite,L"ManagedSetupCryptPrerequisite");body.Children().Append(cryptPrerequisite);
        body.Children().Append(note(localized(zh,L"File-name encryption and self-hosted previews are separate capabilities; this manual setup does not enable unsupported options.",L"文件名加密与自托管预览是独立能力；本手动设置不会启用尚未支持的选项。")));
        submit.Content(box_value(localized(zh,L"Create managed repository",L"创建受管理仓库")));id(submit,L"ManagedSetupSubmit");body.Children().Append(submit);
        cancel.Content(box_value(localized(zh,L"Cancel",L"取消")));id(cancel,L"ManagedSetupCancel");body.Children().Append(cancel);
        auto changed=[this](auto&&,auto&&){update();};createChecked=create.Checked(changed);createUnchecked=create.Unchecked(changed);attachChecked=attach.Checked(changed);attachUnchecked=attach.Unchecked(changed);workspaceChanged=workspace.TextChanged(changed);repositoryChanged=repository.TextChanged(changed);masterChanged=master.PasswordChanged(changed);confirmChanged=confirmMaster.PasswordChanged(changed);compressionChanged=compression.SelectionChanged(changed);
        chooseWorkspace.IsEnabled(static_cast<bool>(browse));chooseRepository.IsEnabled(static_cast<bool>(browse));
        workspaceBrowse=chooseWorkspace.Click([this](auto&&,auto&&){if(browse&&!running)browse(workspace,true);});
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
        update();
    }
    ~Form(){
        // Controls can outlive the containing dialog during a window transition.
        // Explicitly revoke callbacks before releasing this form.
        updating=true;try{clear_master();}catch(...){}
        try{create.Checked(createChecked);create.Unchecked(createUnchecked);attach.Checked(attachChecked);attach.Unchecked(attachUnchecked);
            workspace.TextChanged(workspaceChanged);repository.TextChanged(repositoryChanged);master.PasswordChanged(masterChanged);confirmMaster.PasswordChanged(confirmChanged);compression.SelectionChanged(compressionChanged);
            chooseWorkspace.Click(workspaceBrowse);chooseRepository.Click(repositoryBrowse);cancel.Click(cancelClicked);}catch(...){}
    }
    Form(Form const&)=delete;Form& operator=(Form const&)=delete;
    Mode mode()const{return attach.IsChecked()&&attach.IsChecked().Value()?Mode::Attach:Mode::Create;}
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
        if(!creating&&!confirmMaster.Password().empty())confirmMaster.Password(L"");
        bool keyConfirmed=creating&&!master.Password().empty()&&master.Password()==confirmMaster.Password();
        for(auto const& control:{create.as<Control>(),attach.as<Control>(),workspace.as<Control>(),repository.as<Control>(),master.as<Control>(),confirmMaster.as<Control>(),compression.as<Control>(),contentCrypt.as<Control>()})control.IsEnabled(!running);
        contentCrypt.IsEnabled(!running&&!cancelled&&keyConfirmed);
        cryptPrerequisite.Visibility(creating?Visibility::Visible:Visibility::Collapsed);
        cryptPrerequisite.Text(keyConfirmed?localized(zh,L"The new key has been entered and confirmed. It will be verified during repository creation.",L"新共享密钥已输入并确认，将在创建仓库时验证。"):localized(zh,L"Enter and confirm the shared key before choosing content encryption.",L"请先输入并确认共享密钥，再选择内容加密。"));
        chooseWorkspace.IsEnabled(!running&&static_cast<bool>(browse));chooseRepository.IsEnabled(!running&&static_cast<bool>(browse));chooseRepository.Content(box_value(creating?localized(zh,L"Choose repository parent…",L"选择仓库上级目录…"):localized(zh,L"Choose repository…",L"选择仓库…")));cancel.IsEnabled(!running&&!cancelled);
        submit.Content(box_value(creating?localized(zh,L"Create managed repository",L"创建受管理仓库"):localized(zh,L"Attach managed repository",L"连接受管理仓库")));submit.IsEnabled(valid());updating=false;
    }
};
}