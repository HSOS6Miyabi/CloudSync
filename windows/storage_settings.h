// Storage configuration editor for the native WinUI desktop.
#include "storage_ordinary_reference_contract.h"
#include "processor_family_ui.h"
#include "storage_sftp_literal_validation.h"
#include "storage_ftp_literal_validation.h"
#include "connection_security_ui.h"
using StorageJson=Windows::Data::Json::JsonObject;
using StorageValue=Windows::Data::Json::JsonValue;
using StorageMap=std::map<std::wstring,std::wstring>;

std::wstring storage_id(){
    GUID id{};check_hresult(CoCreateGuid(&id));
    wchar_t value[40]{};StringFromGUID2(id,value,40);
    std::wstring result;
    for(auto ch:std::wstring(value))if(iswxdigit(ch))result+=ch;
    return result;
}
StorageJson read_storage_json(fs::path const& path){
    if(!fs::is_regular_file(path)||fs::file_size(path)>1024*1024)throw std::runtime_error("Choose a valid storage configuration file (up to 1 MiB)");
    std::ifstream stream(path,std::ios::binary);
    std::string data((std::istreambuf_iterator<char>(stream)),{});
    if(!stream&&!stream.eof())throw std::runtime_error("Cannot read storage configuration");
    if(data.starts_with("\xef\xbb\xbf"))data.erase(0,3);
    return StorageJson::Parse(to_hstring(data));
}
// Read only the backend label for Direct deletion control availability.
inline std::wstring storage_backend_for_direct_deletion(std::wstring const& path){
    if(path.empty())return {};
    try{return std::wstring(read_storage_json(fs::path(path)).GetNamedString(L"backend"));}catch(...){return {};}
}
processor_family_ui::Family required_storage_family(StorageJson const& json){
    auto family=processor_family_ui::parse(std::wstring(json.GetNamedString(L"processor_family",L"")));
    if(!family)throw std::runtime_error("Storage configuration has missing or invalid processor family. Existing bytes were retained.");
    return *family;
}
StorageMap storage_map(StorageJson const& json,wchar_t const* key){
    StorageMap out;
    if(json.HasKey(key))for(auto const& item:json.GetNamedObject(key))
        out.emplace(std::wstring(item.Key()),std::wstring(item.Value().GetString()));
    return out;
}
StorageJson storage_object(StorageMap const& values){
    StorageJson result;
    for(auto const& [key,value]:values)result.Insert(hstring(key),StorageValue::CreateStringValue(hstring(value)));
    return result;
}
constexpr wchar_t storage_secret_prefix[]=L"CLOUDSYNC_UI_STORAGE_";
bool managed_storage_secret(std::wstring const& name){
    return name.starts_with(storage_secret_prefix)&&name.size()==wcslen(storage_secret_prefix)+32&&
        name.substr(wcslen(storage_secret_prefix)).find_first_not_of(L"0123456789abcdefABCDEF")==std::wstring::npos;
}
bool storage_env_name(std::wstring const& name){
    return !name.empty()&&name.size()<=256&&_wcsicmp(name.c_str(),L"CLOUDSYNC_MANAGED_MASTER")!=0&&name.find_first_not_of(L"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_")==std::wstring::npos;
}
inline unsigned storage_bounded_decimal(std::wstring const& value,unsigned low,unsigned high,char const* error){
    if(value.empty())throw std::runtime_error(error);
    unsigned number=0;
    for(auto ch:value){
        if(ch<L'0'||ch>L'9')throw std::runtime_error(error);
        unsigned digit=static_cast<unsigned>(ch-L'0');
        if(digit>high||number>(high-digit)/10)throw std::runtime_error(error);
        number=number*10+digit;
    }
    if(number<low||number>high)throw std::runtime_error(error);
    return number;
}
// Same lexical-only restrictions as the agent. This does not verify or
// authorize any SSH filesystem operation.
inline std::vector<std::wstring> storage_sftp_mapping_parts(std::wstring const& value){
    if(value.empty()||value.front()!=L'/'||value.find(L"//")!=std::wstring::npos)
        throw std::runtime_error("Invalid SFTP mapping path");
    for(auto ch:value)if(ch==L'\\'||ch==L':'||ch<0x20||(ch>=0x7f&&ch<=0x9f))
        throw std::runtime_error("Invalid SFTP mapping path");
    std::vector<std::wstring> parts;
    if(value==L"/")return parts;
    size_t end=value.size();if(value.back()==L'/')--end;
    for(size_t start=1;start<end;){
        auto slash=value.find(L'/',start);if(slash==std::wstring::npos||slash>end)slash=end;
        auto part=value.substr(start,slash-start);
        if(part.empty()||part==L"."||part==L"..")throw std::runtime_error("Invalid SFTP mapping path");
        parts.push_back(std::move(part));start=slash+1;
    }
    return parts;
}
struct StorageField{
    std::wstring key,defaultValue;
    TextBox input{nullptr};
    ComboBox choice{nullptr};
    std::vector<std::wstring> values;
    CheckBox check{nullptr};bool checkAvailable=true;Button browse{nullptr};
    StackPanel ownerPanel{nullptr};
    std::wstring value()const{
        if(input)return std::wstring(input.Text());
        if(check)return check.IsChecked()&&check.IsChecked().Value()?L"true":L"false";
        auto selected=choice.SelectedIndex();
        return selected>=0&&static_cast<size_t>(selected)<values.size()?values[selected]:L"";
    }
    void set(std::wstring const& value)const{
        if(input)input.Text(hstring(value));
        else if(check){
            if(value!=L"true"&&value!=L"false")throw std::runtime_error("HTTP version settings must be true or false");
            check.IsChecked(value==L"true");if(!checkAvailable)check.IsEnabled(value==L"true");
        }
        else{
            auto found=std::find(values.begin(),values.end(),value);
            if(found==values.end())throw std::runtime_error("Unsupported value in configuration; use the JSON file directly or edit it before importing");
            choice.SelectedIndex(static_cast<int>(found-values.begin()));
        }
    }
};
struct StorageCredential{
    std::wstring key,managedName;
    PasswordBox secret{nullptr};
    TextBox environment{nullptr};
};
struct StoragePane{
    StackPanel page{nullptr},authentication{nullptr},transfers{nullptr},advancedPage{nullptr};
    Expander environment{nullptr};
    TextBlock ftpsCaReferenceNote{nullptr};
    std::vector<StorageField> fields;
    std::vector<StorageCredential> credentials;
    std::unique_ptr<connection_security_card_ui::Card> security;
};
#include "transport_capabilities_parse.h"
inline void validate_storage_ca_file(std::wstring const& value,char const* error){
    if(value.empty())return;
    auto path=fs::path(value);std::error_code ec;
    auto attrs=GetFileAttributesW(path.c_str());
    auto drive=GetDriveTypeW(path.root_path().c_str());
    if(!path.is_absolute()||drive==DRIVE_REMOTE||drive==DRIVE_UNKNOWN||drive==DRIVE_NO_ROOT_DIR||attrs==INVALID_FILE_ATTRIBUTES||(attrs&FILE_ATTRIBUTE_DIRECTORY)||(attrs&FILE_ATTRIBUTE_REPARSE_POINT)||
        !fs::is_regular_file(path,ec)||ec||fs::file_size(path,ec)>1024*1024||ec)
        throw std::runtime_error(error);
}
inline void validate_ftps_ca_file(std::wstring const& value){validate_storage_ca_file(value,"Choose an existing local FTPS CA PEM file (up to 1 MiB, no symbolic links)");}
inline void validate_webdav_ca_file(std::wstring const& value){validate_storage_ca_file(value,"Choose an existing local WebDAV CA PEM or DER file (up to 1 MiB, no symbolic links)");}
struct StorageEditor{
    TransportCapabilities transportCapabilities{};Button removeUnsupportedWebdavCa{nullptr};
    ContentDialog dialog;
    ComboBox backend;
    ScrollViewer scroll;
    StackPanel form,contents;
    InfoBar browseError;
    Grid categories;
    std::vector<Button> categoryButtons;
    std::vector<StoragePane> panes;
    Style accentTabStyle{nullptr};
    winrt::weak_ref<FrameworkElement> rootRef;
    winrt::event_token rootSizeToken{};
    ~StorageEditor(){
        try{
            if(auto r=rootRef.get();r&&rootSizeToken.value)r.SizeChanged(rootSizeToken);
        }catch(...){}
    }
    static constexpr wchar_t const* categoryNames[]={L"Connection",L"Credentials",L"Transfer",L"Advanced"};
    static constexpr wchar_t const* categoryKeys[]={L"connection",L"credentials",L"transfer",L"advanced"};
    int activeCategory=0;
    std::vector<int> available_categories(int selected)const{
        if(selected==0)return {0};
        if(selected==1)return {0,1,2,3};
        if(selected==2)return {0,1,2,3};
        if(selected==3)return {0,1,3};
        return {0,1};
    }
    void select_category(int category){
        int selected=backend.SelectedIndex();if(selected<0||selected>=static_cast<int>(panes.size()))return;
        auto available=available_categories(selected);
        if(std::find(available.begin(),available.end(),category)==available.end())category=0;
        activeCategory=category;
        categories.Visibility(available.size()>1?Visibility::Visible:Visibility::Collapsed);
        for(int i=0;i<4;++i){
            bool visible=std::find(available.begin(),available.end(),i)!=available.end();
            categoryButtons[i].Visibility(visible?Visibility::Visible:Visibility::Collapsed);
            categories.ColumnDefinitions().GetAt(i).Width({visible?1.0:0.0,visible?GridUnitType::Star:GridUnitType::Pixel});
            auto tab=categoryButtons[i];
            if(i==category){
                if(accentTabStyle)tab.Style(accentTabStyle);
            }else{
                tab.ClearValue(FrameworkElement::StyleProperty());
            }
            Automation::AutomationProperties::SetItemStatus(tab,i==category?ui::htr(L"Selected"):hstring{});
        }
        for(size_t i=0;i<panes.size();++i){
            auto& pane=panes[i];StackPanel panels[]={pane.page,pane.authentication,pane.transfers,pane.advancedPage};
            for(int j=0;j<4;++j)panels[j].Visibility(static_cast<int>(i)==selected&&j==category?Visibility::Visible:Visibility::Collapsed);
        }
        if(browseError)browseError.IsOpen(false);
        scroll.ChangeView(nullptr,box_value(0.0).as<Windows::Foundation::IReference<double>>(),nullptr,true);
    }
    StorageMap originalOptions,originalCredentials;
    int originalBackend=-1;
    static constexpr wchar_t const* names[]={L"Local folder",L"S3 / S3-compatible",L"WebDAV",L"SFTP (SSH)",L"FTP",L"FTPS (explicit TLS)"};
    static constexpr wchar_t const* keys[]={L"local",L"s3",L"webdav",L"sftp",L"ftp",L"ftps"};
    StorageField& field(StoragePane& pane,StackPanel const& parent,wchar_t const* key,wchar_t const* label,wchar_t const* fallback=L"",wchar_t const* placeholder=L""){
        TextBox box;box.Header(box_value(ui::htr(label)));box.PlaceholderText(ui::htr(placeholder));box.Text(fallback);
        Automation::AutomationProperties::SetName(box,ui::htr(label));
        parent.Children().Append(box);
        pane.fields.push_back({key,fallback,box,nullptr,{},nullptr,true,nullptr,parent});
        return pane.fields.back();
    }
    void choice(StoragePane& pane,StackPanel const& parent,wchar_t const* key,wchar_t const* label,
                std::initializer_list<std::pair<wchar_t const*,wchar_t const*>> options,int selected=0){
        ComboBox box;box.Header(box_value(ui::htr(label)));box.HorizontalAlignment(HorizontalAlignment::Stretch);
        std::vector<std::wstring> values;
        for(auto const& [value,caption]:options){values.emplace_back(value);box.Items().Append(box_value(ui::htr(caption)));}
        box.SelectedIndex(selected);Automation::AutomationProperties::SetName(box,ui::htr(label));parent.Children().Append(box);
        auto initial=values.at(selected);pane.fields.push_back({key,initial,nullptr,box,std::move(values),nullptr,true,nullptr,parent});
    }
    void flag(StoragePane& pane,StackPanel const& parent,wchar_t const* key,wchar_t const* label){
        choice(pane,parent,key,label,{{L"",L"Default"},{L"true",L"Enabled"},{L"false",L"Disabled"}});
    }
    void boolean_check(StoragePane& pane,StackPanel const& parent,wchar_t const* key,wchar_t const* label,bool enabled,bool available=true){
        CheckBox control;control.Content(box_value(ui::htr(label)));control.IsChecked(enabled);control.IsEnabled(available);
        Automation::AutomationProperties::SetName(control,ui::htr(label));Automation::AutomationProperties::SetAutomationId(control,hstring(key));
        if(!available)control.Unchecked([](auto const& sender,auto&&){sender.template as<CheckBox>().IsEnabled(false);});
        parent.Children().Append(control);
        pane.fields.push_back({key,enabled?L"true":L"false",nullptr,nullptr,{},control,available,nullptr,parent});
    }
    void credential(StoragePane& pane,StackPanel const& parent,StackPanel const& env,wchar_t const* key,wchar_t const* label){
        PasswordBox password;password.Header(box_value(ui::htr(label)));password.PlaceholderText(ui::htr(L"Enter value or use an environment variable"));
        Automation::AutomationProperties::SetName(password,ui::htr(label));parent.Children().Append(password);
        auto envHeader=hstring(ui::tr(label)+ui::tr(L" environment variable"));
        TextBox name;name.Header(box_value(envHeader));name.PlaceholderText(ui::htr(L"Optional variable name"));
        Automation::AutomationProperties::SetName(name,envHeader);
        env.Children().Append(name);pane.credentials.push_back({key,L"",password,name});
    }
    TextBox browse_field(StoragePane& pane,StackPanel const& parent,wchar_t const* key,wchar_t const* label,HWND owner,bool directory,bool enabled=true){
        Grid row;ColumnDefinition mainColumn,buttonColumn;mainColumn.Width({1,GridUnitType::Star});buttonColumn.Width({1,GridUnitType::Auto});row.ColumnDefinitions().Append(mainColumn);row.ColumnDefinitions().Append(buttonColumn);row.ColumnSpacing(8);
        StackPanel input;auto box=field(pane,input,key,label).input;box.IsEnabled(enabled);row.Children().Append(input);
        auto select=button(L"Browse…");select.IsEnabled(enabled);Automation::AutomationProperties::SetName(select,hstring(ui::tr(L"Browse ")+ui::tr(label)));select.VerticalAlignment(VerticalAlignment::Bottom);Grid::SetColumn(select,1);
        auto weakError=winrt::make_weak(browseError);
        select.Click([box,owner,directory,weakError](auto&&,auto&&){
            try{
                if(auto err=weakError.get())err.IsOpen(false);
                auto picker=create_instance<IFileOpenDialog>(CLSID_FileOpenDialog);
                DWORD options{};check_hresult(picker->GetOptions(&options));
                check_hresult(picker->SetOptions(options|FOS_FORCEFILESYSTEM|FOS_PATHMUSTEXIST|(directory?FOS_PICKFOLDERS:FOS_FILEMUSTEXIST)));
                auto result=picker->Show(owner);if(result==HRESULT_FROM_WIN32(ERROR_CANCELLED))return;check_hresult(result);
                com_ptr<IShellItem> item;check_hresult(picker->GetResult(item.put()));
                PWSTR raw=nullptr;check_hresult(item->GetDisplayName(SIGDN_FILESYSPATH,&raw));box.Text(hstring(raw));CoTaskMemFree(raw);
            }catch(hresult_error const& e){
                if(auto err=weakError.get()){
                    err.Message(e.message().empty()?hstring(ui::chinese()?L"无法打开文件选择器。":L"Could not open the file picker."):e.message());
                    err.IsOpen(true);
                }
            }catch(...){
                if(auto err=weakError.get()){
                    err.Message(hstring(ui::chinese()?L"无法打开文件选择器。":L"Could not open the file picker."));
                    err.IsOpen(true);
                }
            }
        });pane.fields.back().browse=select;pane.fields.back().ownerPanel=parent;row.Children().Append(select);parent.Children().Append(row);return box;
    }
    processor_family_ui::Family family=processor_family_ui::Family::CloudSync;
    StorageJson originalDocument{nullptr};
    explicit StorageEditor(Window const& window,std::wstring const& source,TransportCapabilities capabilities={},
        processor_family_ui::Family freshFamily=processor_family_ui::Family::CloudSync):transportCapabilities(capabilities),family(freshFamily){
        auto owner=hwnd(window);auto root=window.Content().as<FrameworkElement>();
        try{
            if(auto app=Application::Current()){
                if(auto found=app.Resources().TryLookup(box_value(L"AccentButtonStyle")))accentTabStyle=found.try_as<Style>();
            }
        }catch(...){}
        dialog.XamlRoot(root.XamlRoot());dialog.RequestedTheme(root.ActualTheme());dialog.Title(box_value(ui::htr(L"Configure storage")));
        dialog.Resources().Insert(box_value(L"ContentDialogMaxWidth"),box_value(600.0));
        dialog.PrimaryButtonText(ui::htr(L"Save configuration"));dialog.CloseButtonText(ui::htr(L"Cancel"));dialog.DefaultButton(ContentDialogButton::Primary);
        form.HorizontalAlignment(HorizontalAlignment::Stretch);form.MinWidth(300.0);form.MaxWidth(std::max(320.0,std::min(520.0,root.ActualWidth()-100.0)));form.Spacing(10);form.Padding({0,0,4,4});contents.Padding({0,4,12,8});
        contents.Spacing(0);
        browseError.Severity(InfoBarSeverity::Error);browseError.IsClosable(true);browseError.IsOpen(false);
        backend.Header(box_value(ui::htr(L"Storage backend")));backend.HorizontalAlignment(HorizontalAlignment::Stretch);
        Automation::AutomationProperties::SetName(backend,ui::htr(L"Storage backend"));
        for(auto name:names)backend.Items().Append(box_value(ui::htr(name)));
        form.Children().Append(backend);
        categories.ColumnSpacing(4);
        for(int i=0;i<4;++i){
            ColumnDefinition column;column.Width({1,GridUnitType::Star});categories.ColumnDefinitions().Append(column);
            auto tabLabel=ui::htr(categoryNames[i]);
            TextBlock tabText;tabText.Text(tabLabel);tabText.TextWrapping(TextWrapping::Wrap);tabText.TextAlignment(TextAlignment::Center);
            Button tab;tab.Content(tabText);tab.HorizontalAlignment(HorizontalAlignment::Stretch);tab.VerticalAlignment(VerticalAlignment::Stretch);tab.HorizontalContentAlignment(HorizontalAlignment::Stretch);tab.Padding({6,6,6,6});
            Automation::AutomationProperties::SetName(tab,tabLabel);
            ToolTipService::SetToolTip(tab,box_value(tabLabel));
            tab.Click([this,i](auto&&,auto&&){select_category(i);});Grid::SetColumn(tab,i);categories.Children().Append(tab);categoryButtons.push_back(tab);
        }
        form.Children().Append(categories);
        form.Children().Append(browseError);
        panes.resize(std::size(keys));
        for(size_t i=0;i<panes.size();++i){
            auto& pane=panes[i];pane.page=StackPanel();pane.page.Spacing(12);
            auto main=pane.page;
            pane.authentication=StackPanel();pane.authentication.Spacing(10);auto auth=pane.authentication;
            auto env=StackPanel();env.Spacing(10);
            pane.transfers=StackPanel();pane.transfers.Spacing(10);auto transfers=pane.transfers;
            pane.advancedPage=StackPanel();pane.advancedPage.Spacing(10);auto advanced=pane.advancedPage;
            if(i==0){
                main.Children().Append(subdued(L"Choose a destination on a local disk, removable drive or mounted network share. It must not overlap the local sync folder or its index."));
                browse_field(pane,main,L"root",L"Destination folder",owner,true);
            }else{
                if(i==1){
                    main.Children().Append(subdued(L"Use Amazon S3 or a compatible object storage service."));
                    field(pane,main,L"endpoint",L"Endpoint URL (optional for AWS)",L"",L"https://s3.example.com");
                    field(pane,main,L"bucket",L"Bucket name",L"",L"my-bucket");
                    field(pane,main,L"root",L"Object prefix",L"/",L"/documents");
                    field(pane,main,L"region",L"Signing region (optional)",L"",L"us-east-1");
                    
                    choice(pane,main,L"enable_virtual_host_style",L"Bucket addressing",{{L"",L"Path style (default)"},{L"true",L"Virtual-host style"},{L"false",L"Path style (explicit)"}});
                    main.Children().Append(subdued(L"Custom endpoint + empty region: sign with us-east-1. Use the region required by your provider if different."));
                    credential(pane,auth,env,L"access_key_id",L"Access key ID");
                    credential(pane,auth,env,L"secret_access_key",L"Secret access key");
                    credential(pane,auth,env,L"session_token",L"Session token (optional)");
                    auth.Children().Append(subdued(L"Leave both keys empty to use the AWS credential provider chain, or supply both keys."));
                    transfers.Children().Append(text(L"S3 native multipart uploads",15,true));
                    field(pane,transfers,L"multipart_part_mib",L"Part size (MiB, 5–512)",L"16");
                    field(pane,transfers,L"multipart_concurrency",L"Concurrent parts (1–16)",L"4");
                    transfers.Children().Append(subdued(L"Objects at or below the configured part size use a single upload; larger objects use S3 native multipart uploads, not CloudSync packs. Set part size × concurrency to at most 1024 MiB before saving. This limits the multipart part-buffer budget, not total CloudSync memory use. For large objects, the client may then increase part size and reduce concurrency to stay within 10,000 parts and this budget."));
                    transfers.Children().Append(subdued(L"Defaults: 16 MiB per part and 4 concurrent parts (64 MiB configured part-buffer budget, not actual process memory). Enter whole numbers using digits only; the configured size × concurrency must not exceed 1024 MiB."));
                    advanced.Children().Append(text(L"Compatibility and authentication",15,true));
                    field(pane,advanced,L"profile",L"AWS profile (optional)");
                    field(pane,advanced,L"role_arn",L"Assume-role ARN (optional)");
                    field(pane,advanced,L"external_id",L"External ID (optional)");
                    field(pane,advanced,L"role_session_name",L"Role session name (optional)");
                    flag(pane,advanced,L"disable_config_load",L"Disable AWS environment and profile discovery");
                    flag(pane,advanced,L"disable_ec2_metadata",L"Disable EC2 metadata credentials");
                    flag(pane,advanced,L"skip_signature",L"Unsigned requests (public storage)");
                    flag(pane,advanced,L"disable_list_objects_v2",L"Use legacy ListObjects V1");
                    flag(pane,advanced,L"enable_request_payer",L"Requester pays");
                    choice(pane,advanced,L"checksum_algorithm",L"Request checksum",{{L"",L"Default"},{L"crc32c",L"CRC32C"},{L"md5",L"MD5"}});
                    field(pane,advanced,L"default_storage_class",L"Storage class (optional)",L"",L"STANDARD");
                    choice(pane,advanced,L"server_side_encryption",L"Server-side encryption",{{L"",L"Provider default"},{L"AES256",L"SSE-S3 (AES256)"},{L"aws:kms",L"SSE-KMS"}});
                    field(pane,advanced,L"server_side_encryption_aws_kms_key_id",L"KMS key ID (optional)");
                    advanced.Children().Append(subdued(L"Use immediately readable storage classes for a synchronized workspace."));
                }else if(i==2){
                    field(pane,main,L"endpoint",L"WebDAV endpoint URL",L"",L"https://dav.example.com/remote.php/dav/files/user/");
                    bool caKnown=transportCapabilities.confirmed;bool canCa=caKnown&&transportCapabilities.webdavCa;
                    auto ca=browse_field(pane,main,L"tls_ca_file",canCa?L"Custom WebDAV CA file (PEM or DER, optional)":caKnown?L"Custom WebDAV CA file (not supported by this companion)":L"Custom WebDAV CA file (support not confirmed)",owner,false,canCa);
                    if(canCa){main.Children().Append(subdued(ui::chinese()?L"仅 HTTPS。此文件仅补充本连接的信任，不更改系统信任。未启用忽略 TLS 证书错误时仍验证服务器证书；留空则使用系统信任。":L"HTTPS only. This file augments trust for this connection, not system trust. Server certificates are verified unless Ignore TLS certificate errors is enabled. Leave empty for system trust."));main.Children().Append(subdued(ui::chinese()?L"请使用独立可信来源的 CA。默认验证证书链、服务器名称和有效期；取消不会更改已保存配置。":L"Use a CA obtained through an independently trusted source. Certificate chain, server name and validity period are checked by default. Cancel leaves the saved configuration unchanged."));main.Children().Append(subdued(L"Changing the CA of an existing workspace requires controlled trust re-verification. The existing binding and saved index are not automatically changed."));}
                    else if(!caKnown){
                        main.Children().Append(subdued(L"Could not confirm custom WebDAV CA support. Saved CA settings remain unchanged. Reopen storage settings and verify the companion before changing the CA."));
                    }else{
                        main.Children().Append(subdued(L"This companion explicitly reports no custom WebDAV CA support. A saved CA file will not be ignored. Use a compatible companion, or explicitly remove the CA setting only if system trust is appropriate. Changing trust for an existing bound workspace requires controlled re-verification."));
                        auto clear=button(L"Remove unsupported CA setting");removeUnsupportedWebdavCa=clear;clear.IsEnabled(false);clear.Visibility(Visibility::Collapsed);
                        Automation::AutomationProperties::SetAutomationId(clear,L"RemoveUnsupportedWebdavCa");main.Children().Append(clear);
                        auto weakCa=winrt::make_weak(ca);auto weakClear=winrt::make_weak(clear);
                        ca.TextChanged([weakClear](auto const& sender,auto&&){if(auto clear=weakClear.get()){bool present=!sender.template as<TextBox>().Text().empty();clear.IsEnabled(present);clear.Visibility(present?Visibility::Visible:Visibility::Collapsed);}});
                        clear.Click([weakCa](auto const& sender,auto&&){if(auto ca=weakCa.get())ca.Text(L"");auto control=sender.template as<Button>();control.IsEnabled(false);control.Visibility(Visibility::Collapsed);});
                    }
                    field(pane,main,L"root",L"Remote folder",L"/",L"/documents");
                    field(pane,auth,L"username",L"Username (optional)");
                    credential(pane,auth,env,L"password",L"Password / app password");
                    credential(pane,auth,env,L"token",L"Bearer token (optional)");
                    auth.Children().Append(subdued(L"Use username and password or a bearer token. HTTPS is recommended."));
                    transfers.Children().Append(text(L"WebDAV HTTP protocol",15,true));
                    boolean_check(pane,transfers,L"http2_enabled",L"Use HTTP/2 when available",true);
                    bool canH3=transportCapabilities.confirmed&&transportCapabilities.http3;
                    boolean_check(pane,transfers,L"http3_enabled",canH3?L"Use HTTP/3 when available":L"Use HTTP/3 (unavailable in this build)",false,canH3);
                    transfers.Children().Append(subdued(L"Default: HTTP/2 enabled, HTTP/3 disabled. HTTP/2 is preferred for HTTPS when enabled. Without strict mode, HTTP/1.1 is the compatibility fallback. Actual protocol appears only after a server response."));
                    if(canH3)transfers.Children().Append(subdued(L"HTTP/3 uses QUIC and requires an HTTPS endpoint. When enabled, it is tried first; the actual response protocol is reported after negotiation."));
                    else if(!transportCapabilities.confirmed)transfers.Children().Append(subdued(L"Companion agent capabilities could not be confirmed. HTTP/3 remains unavailable."));
                    else transfers.Children().Append(subdued(L"HTTP/3 requires QUIC support in this build. A previously enabled HTTP/3 setting must be switched off before connecting."));
                    boolean_check(pane,transfers,L"http_strict",L"Require the selected HTTP protocol",false);
                    transfers.Children().Append(subdued(L"Strict mode allows only the enabled HTTP versions. When both are enabled, HTTP/3 is preferred and HTTP/2 is allowed; there is no HTTP/1.1 fallback. Disable both to use HTTP/1.1."));
                    flag(pane,advanced,L"disable_create_dir",L"Skip automatic directory creation");
                    field(pane,advanced,L"user_metadata_prefix",L"Metadata XML prefix (optional)",L"",L"opendal");
                    field(pane,advanced,L"user_metadata_uri",L"Metadata XML namespace (optional)",L"",L"https://opendal.apache.org/ns");
                }else if(i==3){
                    field(pane,main,L"endpoint",L"SFTP endpoint URL",L"",L"sftp://ssh.example.com:22");
                    field(pane,main,L"root",L"Existing remote folder",L"/",L"/documents");
                    main.Children().Append(subdued(L"Enter the SFTP server address and optional port only. Put the absolute folder path shown after SFTP login in Existing remote folder. The SFTP path can differ from the SSH host filesystem path."));
                    field(pane,advanced,L"sftp_mapping_root",L"SFTP mapping root (optional)");
                    field(pane,advanced,L"ssh_mapping_root",L"SSH host mapping root (optional)");
                    advanced.Children().Append(subdued(L"Configure both absolute roots or leave both empty. The SSH path is derived from these names; it is not proof of the same file on the host. File operations use SFTP. These fields do not enable SSH commands or extra offload."));
                    field(pane,auth,L"user",L"SSH username");
                    credential(pane,auth,env,L"password",L"SSH password");
                    browse_field(pane,auth,L"private_key",L"Private key file (optional)",owner,false);
                    credential(pane,auth,env,L"passphrase",L"Private key passphrase (optional)");
                    browse_field(pane,auth,L"known_hosts",L"Verified OpenSSH known_hosts file",owner,false);
                    auth.Children().Append(subdued(ui::chinese()?L"默认严格验证 SSH 主机密钥。指纹变化或无法核实时，请断开连接，独立向管理员核实该主机和端口的新指纹，并选择已验证的 known_hosts 文件。连接安全设置中的显式例外仅允许已验证主机和端口的指纹变更，不接受未知主机；CloudSync 不会自动修改 known_hosts。":L"SSH host keys are checked strictly by default. If a fingerprint changes or is unverified, disconnect, independently verify the host and port with your administrator, then select a verified known_hosts file. An explicit connection security exception can allow a changed fingerprint for a previously verified host and port, but not an unknown host; CloudSync never modifies known_hosts automatically."));
                }else{
                    field(pane,main,L"endpoint",i==4?L"FTP endpoint URL":L"FTPS endpoint URL",L"",i==4?L"ftp://ftp.example.com:21":L"ftps://ftp.example.com:21");
                    field(pane,main,L"root",L"Remote folder",L"/",L"/documents");
                    main.Children().Append(subdued(L"Enter only the FTP or FTPS server address and optional port in the endpoint. Enter the absolute FTP folder path shown after login separately."));
                    if(i==5){browse_field(pane,main,L"tls_ca_file",L"Custom FTPS CA file (PEM, optional)",owner,false);main.Children().Append(subdued(ui::chinese()?L"仅供此存储连接使用。默认验证证书和主机名；不配置 CA 时使用系统信任。":L"Used only by this storage connection. Certificates and hostnames are verified by default. Without a CA setting, system trust is used."));pane.ftpsCaReferenceNote=subdued(L"An existing environment variable supplies the FTPS CA. Leave this file field empty to preserve the reference, or select a local CA file to replace it. The reference value is not displayed.");pane.ftpsCaReferenceNote.Visibility(Visibility::Collapsed);main.Children().Append(pane.ftpsCaReferenceNote);main.Children().Append(subdued(ui::chinese()?L"请使用独立可信来源的 CA。默认验证证书链、服务器名称和有效期；取消不会更改已保存配置。":L"Use a CA obtained through an independently trusted source. Certificate chain, server name and validity period are checked by default. Cancel leaves the saved configuration unchanged."));main.Children().Append(subdued(L"Changing the CA of an existing workspace requires controlled trust re-verification. The existing binding and saved index are not automatically changed."));}
                    field(pane,auth,L"user",L"Username");
                    credential(pane,auth,env,L"password",L"Password");
                    auth.Children().Append(subdued(i==4?L"FTP transfers credentials and data without transport encryption. Prefer FTPS or SFTP.":(ui::chinese()?L"身份验证和数据传输均使用显式 TLS。默认验证服务器证书。":L"Explicit TLS is used for authentication and data transfers. Server certificates are verified by default.")));
                }
                auth.Children().Append(subdued(L"Credentials entered here are encrypted with Windows DPAPI for your Windows account and stay saved on this PC after you close CloudSync. Direct storage always remembers its credentials, even though the Remember credentials toggle is hidden for that mode."));
                if(!pane.credentials.empty()){
                    pane.environment=Expander();pane.environment.Header(box_value(ui::htr(L"Environment variable credentials")));pane.environment.HorizontalAlignment(HorizontalAlignment::Stretch);pane.environment.HorizontalContentAlignment(HorizontalAlignment::Stretch);env.HorizontalAlignment(HorizontalAlignment::Stretch);pane.environment.Content(env);auth.Children().Append(pane.environment);
                }
            }
            using connection_security_ui::Transport;
            auto transport=i==1||i==2?Transport::Http:i==3?Transport::Ssh:i==5?Transport::Ftps:Transport::NoTls;
            pane.security=std::make_unique<connection_security_card_ui::Card>(transport);
            main.Children().Append(pane.security->panel);
            contents.Children().Append(pane.page);contents.Children().Append(pane.authentication);contents.Children().Append(pane.transfers);contents.Children().Append(pane.advancedPage);
        }
        if(!source.empty()){
            auto json=read_storage_json(fs::path(source));
            family=required_storage_family(json);originalDocument=StorageJson::Parse(json.Stringify());
            auto type=std::wstring(json.GetNamedString(L"backend"));
            for(size_t i=0;i<std::size(keys);++i)if(type==keys[i])originalBackend=static_cast<int>(i);
            if(originalBackend<0)throw std::runtime_error("Unsupported storage backend");
            originalOptions=storage_map(json,L"options");originalCredentials=storage_map(json,L"credentials");
            if(originalBackend==2&&originalCredentials.contains(L"tls_ca_file"))throw std::runtime_error("WebDAV CA must be an explicit local file setting, not an environment credential");
            connection_security_ui::reject_credentials(originalCredentials);
            auto& pane=panes[originalBackend];
            pane.security->set(connection_security_ui::from_options(originalOptions));
            if(originalBackend==5&&originalCredentials.contains(L"tls_ca_file")){
                auto const& ref=originalCredentials.at(L"tls_ca_file");
                if(ref.empty()||(originalOptions.contains(L"tls_ca_file")&&!originalOptions.at(L"tls_ca_file").empty()))
                    throw std::runtime_error("The FTPS CA configuration has an empty reference or both a file and an environment reference. Review the original configuration; no changes were saved.");
                if(!pane.ftpsCaReferenceNote)throw std::runtime_error("Could not display the existing FTPS CA reference. The original configuration was not changed.");
                pane.ftpsCaReferenceNote.Visibility(Visibility::Visible);
            }
            bool s3TuningReferenceNotice=false;
            for(auto& f:pane.fields){
                if(storage_reference_contract::preserve(true,originalBackend==5&&f.key==L"tls_ca_file",originalCredentials.contains(f.key))){
                    // The CLI resolves this opaque reference; never read or materialize its value here.
                    if(f.input)f.input.Visibility(Visibility::Collapsed);
                    if(f.choice)f.choice.Visibility(Visibility::Collapsed);
                    if(f.check)f.check.Visibility(Visibility::Collapsed);
                    if(f.browse)f.browse.Visibility(Visibility::Collapsed);
                    auto targetPanel=f.ownerPanel?f.ownerPanel:pane.page;
                    targetPanel.Children().Append(raw_subdued(hstring(ui::chinese()
                        ?(L"已原样保留现有的环境变量引用设置："+f.key+L"。如需替换此引用，请直接编辑配置 JSON 文件；此处不显示其值。")
                        :(L"Existing environment-referenced setting retained unchanged: "+f.key+L". Edit the configuration JSON directly to replace this reference; the value is not displayed."))));
                    if(originalBackend==1&&!s3TuningReferenceNotice&&(f.key==L"multipart_part_mib"||f.key==L"multipart_concurrency")){
                        targetPanel.Children().Append(subdued(L"For imported environment-referenced S3 multipart settings, this editor retains the reference name. Changing its resolved numeric value changes transfer tuning; replacing or removing the reference name may change the existing workspace index binding. No automatic rebind is performed."));
                        s3TuningReferenceNotice=true;
                    }
                    continue;
                }
                auto value=originalOptions.find(f.key);if(value!=originalOptions.end())f.set(value->second);
            }
            for(auto& f:pane.credentials){
                auto mapped=originalCredentials.find(f.key);
                if(mapped!=originalCredentials.end()){
                    if(managed_storage_secret(mapped->second)){f.managedName=mapped->second;auto secret=load_secret(f.managedName.c_str());f.secret.Password(hstring(secret));SecureZeroMemory(secret.data(),secret.size()*sizeof(wchar_t));}
                    else{f.environment.Text(hstring(mapped->second));if(pane.environment)pane.environment.IsExpanded(true);}
                }else if(auto it=originalOptions.find(f.key);it!=originalOptions.end())f.secret.Password(hstring(it->second));
            }
        }
        scroll.Content(contents);scroll.VerticalScrollBarVisibility(ScrollBarVisibility::Visible);scroll.HorizontalScrollBarVisibility(ScrollBarVisibility::Disabled);
        scroll.MaxHeight(std::max(180.0,std::min(460.0,root.ActualHeight()-240.0)));
        rootRef=winrt::make_weak(root);
        auto weakForm=winrt::make_weak(form);
        auto weakScroll=winrt::make_weak(scroll);
        rootSizeToken=root.SizeChanged([weakForm,weakScroll](auto&&,SizeChangedEventArgs const& args){
            auto w=static_cast<double>(args.NewSize().Width);
            auto h=static_cast<double>(args.NewSize().Height);
            if(auto f=weakForm.get();f&&w>0)f.MaxWidth(std::max(320.0,std::min(520.0,w-100.0)));
            if(auto s=weakScroll.get();s&&h>0)s.MaxHeight(std::max(180.0,std::min(460.0,h-240.0)));
        });
        form.Children().Append(scroll);dialog.Content(form);
        backend.SelectionChanged([this](auto&&,auto&&){select_category(0);});backend.SelectedIndex(originalBackend<0?0:originalBackend);select_category(0);
    }
    std::pair<StorageJson,StorageMap> configuration(){
        int selected=backend.SelectedIndex();
        if(selected<0||static_cast<size_t>(selected)>=panes.size())throw std::runtime_error("Select a storage backend");
        auto& pane=panes[selected];bool same=selected==originalBackend;
        StorageMap options=same?originalOptions:StorageMap{},credentials=same?originalCredentials:StorageMap{},secrets;
        // Unsupported flags stay untouched in existing configurations. Do not
        // copy opt-ins to another backend: each pane owns its separate draft.
        pane.security->save(options);
        if(selected==3&&same&&(originalCredentials.contains(L"sftp_mapping_root")||originalCredentials.contains(L"ssh_mapping_root")))
            throw std::runtime_error("SFTP mapping roots must be explicit path options");
        for(auto const& field:pane.fields){
            if(storage_reference_contract::preserve(same,selected==5&&field.key==L"tls_ca_file",originalCredentials.contains(field.key)))continue;
            auto value=field.value();auto existed=options.contains(field.key);
            // A blank path is not an instruction to downgrade an imported FTPS CA reference to system trust.
            // Only a nonempty, explicitly selected local file replaces the existing reference.
            if(same&&selected==5&&field.key==L"tls_ca_file"&&value.empty()&&originalCredentials.contains(L"tls_ca_file"))continue;
            options.erase(field.key);credentials.erase(field.key);
            if(!value.empty()&&(!same||existed||value!=field.defaultValue))options[field.key]=value;
        }
        for(auto const& field:pane.credentials){
            auto name=std::wstring(field.environment.Text());auto value=std::wstring(field.secret.Password());
            options.erase(field.key);credentials.erase(field.key);
            if(!name.empty()){
                if(!storage_env_name(name)||name.starts_with(storage_secret_prefix))throw std::runtime_error("Enter a valid, non-reserved environment variable name");
                if(!value.empty())throw std::runtime_error("For each credential, enter a value or an environment variable, not both");
                credentials[field.key]=name;
            }else if(!value.empty()){
                auto previous=field.managedName.empty()?std::wstring{}:load_secret(field.managedName.c_str());
                bool unchanged=!field.managedName.empty()&&previous==value;
                SecureZeroMemory(previous.data(),previous.size()*sizeof(wchar_t));
                auto variable=unchanged?field.managedName:std::wstring(storage_secret_prefix)+storage_id();
                credentials[field.key]=variable;
                if(unchanged)SecureZeroMemory(value.data(),value.size()*sizeof(wchar_t));
                else secrets.emplace(variable,std::move(value));
            }
        }
        auto entered=[&](std::wstring const& key){
            return options.contains(key)||credentials.contains(key);
        };
        auto require=[&](wchar_t const* key,char const* message){if(!entered(key))throw std::runtime_error(message);};
        auto integer=[&](wchar_t const* key,unsigned fallback,unsigned low,unsigned high,char const* error){
            if(credentials.contains(key))return 0u; // opaque reference: backend validates resolved value, never assume fallback here
            if(!options.contains(key))return fallback;
            return storage_bounded_decimal(options.at(key),low,high,error);
        };
        if(selected==0){require(L"root","Choose the destination folder");}
        if(selected==1){
            require(L"bucket","Enter the S3 bucket name");
            if(entered(L"access_key_id")!=entered(L"secret_access_key"))throw std::runtime_error("Enter both S3 access keys or leave both empty");
            auto part=integer(L"multipart_part_mib",16,5,512,"Enter an S3 part size from 5 to 512 MiB using digits only"),parallel=integer(L"multipart_concurrency",4,1,16,"Enter S3 concurrent parts from 1 to 16 using digits only");
            if(part&&parallel&&part*parallel>1024)throw std::runtime_error("Reduce the part size or concurrency so their configured product is at most 1024 MiB");
        }
        if(selected>=2){
            require(L"endpoint","Enter the endpoint URL");
            if(!credentials.contains(L"endpoint")){
            auto endpoint=options.at(L"endpoint");
            bool valid=selected==2?(endpoint.starts_with(L"https://")||endpoint.starts_with(L"http://")):selected==3?endpoint.starts_with(L"sftp://"):selected==4?endpoint.starts_with(L"ftp://"):endpoint.starts_with(L"ftps://");
            if(!valid)throw std::runtime_error("Endpoint scheme must match the selected protocol");
            }
        }
        if(selected==2&&!credentials.contains(L"http3_enabled")&&options.contains(L"http3_enabled")&&options.at(L"http3_enabled")==L"true"){
            if(!transportCapabilities.confirmed||!transportCapabilities.http3)throw std::runtime_error("HTTP/3 is not available in this build; disable HTTP/3 before connecting");
            if(!credentials.contains(L"endpoint")&&!options.at(L"endpoint").starts_with(L"https://"))throw std::runtime_error("WebDAV HTTP/3 requires an HTTPS endpoint");
        }
        if(selected==2)if(auto ca=options.find(L"tls_ca_file");ca!=options.end()&&!ca->second.empty()){
            if(!transportCapabilities.confirmed)throw std::runtime_error("Could not confirm custom WebDAV CA support. The saved CA setting cannot be removed here; reopen storage settings and verify the companion.");
            if(!transportCapabilities.webdavCa)throw std::runtime_error("Custom WebDAV CA is not supported by this agent; remove the setting explicitly or use a compatible agent");
            if(!credentials.contains(L"endpoint")&&!options.at(L"endpoint").starts_with(L"https://"))throw std::runtime_error("Custom WebDAV CA is only supported with HTTPS");
            validate_webdav_ca_file(ca->second);
        }
        if(selected==2&&entered(L"token")&&entered(L"password"))throw std::runtime_error("Choose password or bearer-token authentication");
        if(selected==3){
            require(L"user","Enter the SSH username");require(L"known_hosts","Choose a verified known_hosts file");
            require(L"root","Enter the existing remote folder");
            // Explicit imported environment references remain opaque. Keep
            // unchanged literal legacy values for other settings edits, but
            // reject newly entered malformed shapes before saving.
            auto changedLiteral=[&](wchar_t const* key){
                if(credentials.contains(key)||!options.contains(key))return false;
                return !same||!originalOptions.contains(key)||originalOptions.at(key)!=options.at(key);
            };
            if(changedLiteral(L"root")&&!storage_sftp_literal::root(options.at(L"root")))
                throw std::runtime_error("SFTP root must be absolute");
            if(changedLiteral(L"endpoint")&&!storage_sftp_literal::endpoint_shape(options.at(L"endpoint")))
                throw std::runtime_error("Enter the SFTP server address and optional port only");
            auto visible=options.find(L"sftp_mapping_root"),host=options.find(L"ssh_mapping_root");
            if((visible==options.end())!=(host==options.end()))throw std::runtime_error("Configure both SFTP and SSH mapping roots or leave both empty");
            if(visible!=options.end()){
                if(!options.contains(L"root")||credentials.contains(L"root"))throw std::runtime_error("SFTP mapping requires an explicit selected remote root");
                auto selectedRoot=storage_sftp_mapping_parts(options.at(L"root")),visibleRoot=storage_sftp_mapping_parts(visible->second);
                (void)storage_sftp_mapping_parts(host->second);
                if(selectedRoot.size()<visibleRoot.size()||!std::equal(visibleRoot.begin(),visibleRoot.end(),selectedRoot.begin()))
                    throw std::runtime_error("SFTP selected folder is outside the configured mapping root");
            }
            if(!entered(L"private_key")&&!entered(L"password"))throw std::runtime_error("Enter the SSH password or choose a private key");
            if(entered(L"private_key")&&entered(L"password"))throw std::runtime_error("Choose password or private-key authentication");
        }
        if(selected>=4){
            require(L"user","Enter the FTP username");require(L"password","Enter the FTP password or environment variable");
            // Like SFTP, only validate newly entered/changed literal shapes.
            // Existing opaque environment references are not materialized.
            auto changedLiteral=[&](std::wstring const& key){
                if(credentials.contains(key)||!options.contains(key))return false;
                return !same||!originalOptions.contains(key)||originalOptions.at(key)!=options.at(key);
            };
            if(changedLiteral(L"endpoint")&&!storage_ftp_literal::endpoint_shape(options.at(L"endpoint"),selected==5))
                throw std::runtime_error("Enter the FTP or FTPS server address and optional port only");
            if(changedLiteral(L"root")&&!storage_ftp_literal::root(options.at(L"root")))
                throw std::runtime_error("FTP or FTPS remote folder must be absolute");
        }
        if(selected==5)if(auto it=options.find(L"tls_ca_file");it!=options.end())validate_ftps_ca_file(it->second);
        // Preserve unknown top-level metadata on edit; no automatic family migration.
        StorageJson result=originalDocument?StorageJson::Parse(originalDocument.Stringify()):StorageJson{};
        result.Insert(L"processor_family",StorageValue::CreateStringValue(hstring(processor_family_ui::key(family))));
        result.Insert(L"backend",StorageValue::CreateStringValue(keys[selected]));
        result.Insert(L"options",storage_object(options));result.Insert(L"credentials",storage_object(credentials));
        return {result,std::move(secrets)};
    }
    void sample(int selected){
        backend.SelectedIndex(selected);
        for(auto& field:panes[selected].fields){
            if(field.key==L"root")field.set(selected==0?L"C:\\Users\\Example\\Documents\\Storage":L"/documents");
            else if(field.key==L"endpoint")field.set(selected==1?L"https://s3.example.com":selected==2?L"https://dav.example.com":selected==3?L"sftp://ssh.example.com:22":selected==4?L"ftp://ftp.example.com:21":L"ftps://ftp.example.com:21");
            else if(field.key==L"bucket")field.set(L"documents");
            else if(field.key==L"user"||field.key==L"username")field.set(L"sync");
            else if(field.key==L"known_hosts")field.set(L"C:\\Users\\Example\\.ssh\\known_hosts");
        }
        for(auto& credential:panes[selected].credentials){
            if(credential.key==L"access_key_id"||credential.key==L"secret_access_key"||credential.key==L"password")credential.secret.Password(L"sample-credential");
        }
        if(panes[selected].environment)panes[selected].environment.IsExpanded(true);
    }
};
fs::path managed_storage_directory(){
    return fs::path(local_app_data())/L"CloudSync"/L"Storage"/profileId;
}
// The currently supported configuration editor cannot silently rebind
// an existing trust identity. Path changes require controlled revalidation;
// actual certificate-content binding is enforced separately by the backend.
bool storage_ca_change_requires_reverification(std::wstring const& current,StorageJson const& next){
    auto backend=next.GetNamedString(L"backend",L"");
    if(backend!=L"webdav"&&backend!=L"ftps")return false;
    if(current.empty())return true;
    try{
        auto previous=read_storage_json(fs::path(current));
        if(previous.GetNamedString(L"backend",L"")!=backend)return false;
        auto trust=[](StorageJson const& json){
            auto opts=storage_map(json,L"options"),refs=storage_map(json,L"credentials");
            return std::pair<std::wstring,std::wstring>{opts[L"tls_ca_file"],refs[L"tls_ca_file"]};
        };
        return trust(previous)!=trust(next);
    }catch(...){return true;} // no verified prior configuration, never redirect its trust silently
}
// New-format settings are immutable after their one-time fresh wizard seed.
// Unknown values and cross-family fields never enter a persisted document.
inline std::optional<std::wstring> storage_format_field(StorageJson const& json,wchar_t const* key){
    if(!json.HasKey(key))return {};
    return std::wstring(json.GetNamedString(key));
}
inline bool storage_compatibility_fields_valid(StorageJson const& json){
    auto family=required_storage_family(json);
    auto restic=storage_format_field(json,L"restic_repository_format");
    auto cloud=storage_format_field(json,L"cloudsync_checksum_compatibility_seed");
    if(restic&&(*restic!=L"native_blake3"&&*restic!=L"restic_sha256"))return false;
    if(cloud&&(*cloud!=L"off"&&*cloud!=L"rclone_md5_open_list_sha256"&&*cloud!=L"rclone_sha1_open_list_sha256"))return false;
    return family==processor_family_ui::Family::Restic?!cloud:!restic;
}
inline bool storage_compatibility_update_valid(StorageJson const& prior,StorageJson const& next,bool freshSeed=false){
    if(!storage_compatibility_fields_valid(prior)||!storage_compatibility_fields_valid(next))return false;
    for(auto key:{L"restic_repository_format",L"cloudsync_checksum_compatibility_seed"}){
        auto old=storage_format_field(prior,key),now=storage_format_field(next,key);
        if(old!=now&&!(freshSeed&&!old&&now))return false;
    }
    return true;
}
bool storage_configuration_can_update(std::wstring const& current,StorageJson const& next){
    try{
        auto path=fs::path(current);
        if(!fs::equivalent(path.parent_path(),managed_storage_directory())||path.extension()!=L".json")return false;
        auto previous=read_storage_json(path);
        if(required_storage_family(previous)!=required_storage_family(next)||!storage_compatibility_update_valid(previous,next))return false;
        auto type=std::wstring(previous.GetNamedString(L"backend"));
        if(type!=std::wstring(next.GetNamedString(L"backend")))return false;
        auto a=storage_map(previous,L"options"),b=storage_map(next,L"options");
        auto ac=storage_map(previous,L"credentials"),bc=storage_map(next,L"credentials");
        if(type==L"wps"){
            auto scope=[](StorageMap const& values){auto found=values.find(L"scope");return found!=values.end()&&!found->second.empty()?found->second:L"drive";};
            auto folders=[](StorageMap const& values){auto found=values.find(L"folders");return found!=values.end()?found->second:L"";};
            return scope(a)==scope(b)&&folders(a)==folders(b);
        }
        for(auto key:{L"endpoint",L"root",L"bucket"}){
            if(a[key]!=b[key]||ac[key]!=bc[key])return false;
        }
        return true;
    }catch(...){return false;}
}
std::wstring save_storage_configuration(StorageJson const& json,StorageMap& secrets,std::wstring const& current={},bool retain_previous_references=false,bool freshCompatibilitySeed=false){
    auto family=required_storage_family(json);
    if(!storage_compatibility_fields_valid(json))throw std::runtime_error("Invalid or cross-family compatibility format");
    std::vector<std::wstring> previousManaged;
    // Verify exact existing family before even creating temp or touching DPAPI.
    // Missing prior family, malformed JSON, and changed family preserve bytes.
    if(!current.empty()){
        auto previous=read_storage_json(fs::path(current));
        if(required_storage_family(previous)!=family)throw std::runtime_error("The preprocessor family is fixed when storage is created. Existing configuration was retained.");
        if(!storage_compatibility_update_valid(previous,json,freshCompatibilitySeed))throw std::runtime_error("The repository format and creation compatibility seed cannot be changed. Existing configuration was retained.");
        for(auto const& [key,name]:storage_map(previous,L"credentials"))if(managed_storage_secret(name))previousManaged.push_back(name);
    }
    auto directory=managed_storage_directory();
    fs::create_directories(directory);
    auto path=current.empty()?directory/(storage_id()+L".json"):fs::path(current);
    auto staged=path.parent_path()/(L".cloudsync-config-"+storage_id()+L".tmp");
    bool ownStaged=false;
    std::set<std::wstring> retained;
    for(auto const& [key,name]:storage_map(json,L"credentials"))if(managed_storage_secret(name))retained.insert(name);
    try{
        for(auto& [name,value]:secrets){save_secret(value,name.c_str());SecureZeroMemory(value.data(),value.size()*sizeof(wchar_t));}
        auto data=to_string(json.Stringify());
        HANDLE output=CreateFileW(staged.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL|FILE_FLAG_WRITE_THROUGH,nullptr);
        if(output==INVALID_HANDLE_VALUE)throw std::runtime_error("Cannot create exclusive storage configuration stage");
        ownStaged=true;DWORD count=0;bool written=data.size()<=MAXDWORD&&WriteFile(output,data.data(),static_cast<DWORD>(data.size()),&count,nullptr)&&count==data.size()&&FlushFileBuffers(output);CloseHandle(output);
        if(!written)throw std::runtime_error("Cannot save storage configuration");
        if(!MoveFileExW(staged.c_str(),path.c_str(),MOVEFILE_WRITE_THROUGH|(current.empty()?0:MOVEFILE_REPLACE_EXISTING)))throw std::runtime_error("Cannot publish storage configuration");
    }catch(...){
        std::error_code ec;if(ownStaged)fs::remove(staged,ec);
        for(auto& [name,value]:secrets){RegDeleteKeyValueW(HKEY_CURRENT_USER,settingsKey,name.c_str());SecureZeroMemory(value.data(),value.size()*sizeof(wchar_t));}
        throw;
    }
    // The new configuration is published. Only now retire DPAPI values that
    // belonged to replaced or removed managed credentials, so a failed save
    // leaves the previous configuration and its secrets intact.
    if(!retain_previous_references)for(auto const& name:previousManaged)if(!retained.contains(name))RegDeleteKeyValueW(HKEY_CURRENT_USER,settingsKey,name.c_str());
    return path.wstring();
}
