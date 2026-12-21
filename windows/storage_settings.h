// Storage configuration editor for the native WinUI desktop.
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
    return !name.empty()&&name.size()<=256&&name.find_first_not_of(L"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_")==std::wstring::npos;
}
struct StorageField{
    std::wstring key,defaultValue;
    TextBox input{nullptr};
    ComboBox choice{nullptr};
    std::vector<std::wstring> values;
    std::wstring value()const{
        if(input)return std::wstring(input.Text());
        auto selected=choice.SelectedIndex();
        return selected>=0&&static_cast<size_t>(selected)<values.size()?values[selected]:L"";
    }
    void set(std::wstring const& value)const{
        if(input)input.Text(hstring(value));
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
    std::vector<StorageField> fields;
    std::vector<StorageCredential> credentials;
};
struct StorageEditor{
    ContentDialog dialog;
    ComboBox backend;
    ScrollViewer scroll;
    StackPanel form,contents;
    Grid categories;
    std::vector<Button> categoryButtons;
    std::vector<StoragePane> panes;
    static constexpr wchar_t const* categoryNames[]={L"Connection",L"Credentials",L"Transfer",L"Advanced"};
    static constexpr wchar_t const* categoryKeys[]={L"connection",L"credentials",L"transfer",L"advanced"};
    int activeCategory=0;
    std::vector<int> available_categories(int selected)const{
        if(selected==0)return {0};
        if(selected==1)return {0,1,2,3};
        if(selected==2)return {0,1,3};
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
            if(i==category){tab.Background(brush(0,103,192));tab.Foreground(brush(255,255,255));}
            else{tab.ClearValue(Control::BackgroundProperty());tab.ClearValue(Control::ForegroundProperty());}
            Automation::AutomationProperties::SetItemStatus(tab,i==category?ui::htr(L"Selected"):hstring{});
        }
        for(size_t i=0;i<panes.size();++i){
            auto& pane=panes[i];StackPanel panels[]={pane.page,pane.authentication,pane.transfers,pane.advancedPage};
            for(int j=0;j<4;++j)panels[j].Visibility(static_cast<int>(i)==selected&&j==category?Visibility::Visible:Visibility::Collapsed);
        }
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
        pane.fields.push_back({key,fallback,box,nullptr,{}});
        return pane.fields.back();
    }
    void choice(StoragePane& pane,StackPanel const& parent,wchar_t const* key,wchar_t const* label,
                std::initializer_list<std::pair<wchar_t const*,wchar_t const*>> options,int selected=0){
        ComboBox box;box.Header(box_value(ui::htr(label)));box.HorizontalAlignment(HorizontalAlignment::Stretch);
        std::vector<std::wstring> values;
        for(auto const& [value,caption]:options){values.emplace_back(value);box.Items().Append(box_value(ui::htr(caption)));}
        box.SelectedIndex(selected);Automation::AutomationProperties::SetName(box,ui::htr(label));parent.Children().Append(box);
        auto initial=values.at(selected);pane.fields.push_back({key,initial,nullptr,box,std::move(values)});
    }
    void flag(StoragePane& pane,StackPanel const& parent,wchar_t const* key,wchar_t const* label){
        choice(pane,parent,key,label,{{L"",L"Default"},{L"true",L"Enabled"},{L"false",L"Disabled"}});
    }
    void credential(StoragePane& pane,StackPanel const& parent,StackPanel const& env,wchar_t const* key,wchar_t const* label){
        PasswordBox password;password.Header(box_value(ui::htr(label)));password.PlaceholderText(ui::htr(L"Enter value or use an environment variable"));
        Automation::AutomationProperties::SetName(password,ui::htr(label));parent.Children().Append(password);
        TextBox name;name.Header(box_value(hstring(ui::tr(label)+ui::tr(L" environment variable"))));name.PlaceholderText(ui::htr(L"Optional variable name"));
        env.Children().Append(name);pane.credentials.push_back({key,L"",password,name});
    }
    void browse_field(StoragePane& pane,StackPanel const& parent,wchar_t const* key,wchar_t const* label,HWND owner,bool directory){
        Grid row;ColumnDefinition mainColumn,buttonColumn;mainColumn.Width({1,GridUnitType::Star});buttonColumn.Width({1,GridUnitType::Auto});row.ColumnDefinitions().Append(mainColumn);row.ColumnDefinitions().Append(buttonColumn);row.ColumnSpacing(8);
        StackPanel input;auto box=field(pane,input,key,label).input;row.Children().Append(input);
        auto select=button(L"Browse…");Automation::AutomationProperties::SetName(select,hstring(ui::tr(L"Browse ")+ui::tr(label)));select.VerticalAlignment(VerticalAlignment::Bottom);Grid::SetColumn(select,1);
        select.Click([box,owner,directory](auto&&,auto&&){
            try{
                auto picker=create_instance<IFileOpenDialog>(CLSID_FileOpenDialog);
                DWORD options{};check_hresult(picker->GetOptions(&options));
                check_hresult(picker->SetOptions(options|FOS_FORCEFILESYSTEM|FOS_PATHMUSTEXIST|(directory?FOS_PICKFOLDERS:FOS_FILEMUSTEXIST)));
                auto result=picker->Show(owner);if(result==HRESULT_FROM_WIN32(ERROR_CANCELLED))return;check_hresult(result);
                com_ptr<IShellItem> item;check_hresult(picker->GetResult(item.put()));
                PWSTR raw=nullptr;check_hresult(item->GetDisplayName(SIGDN_FILESYSPATH,&raw));box.Text(hstring(raw));CoTaskMemFree(raw);
            }catch(hresult_error const& e){MessageBoxW(owner,e.message().c_str(),L"CloudSync",MB_ICONERROR);}
        });row.Children().Append(select);parent.Children().Append(row);
    }
    explicit StorageEditor(Window const& window,std::wstring const& source){
        auto owner=hwnd(window);auto root=window.Content().as<FrameworkElement>();
        dialog.XamlRoot(root.XamlRoot());dialog.RequestedTheme(root.ActualTheme());dialog.Title(box_value(ui::htr(L"Configure storage")));
        dialog.PrimaryButtonText(ui::htr(L"Save configuration"));dialog.CloseButtonText(ui::htr(L"Cancel"));
        form.Width(std::max(300.0,std::min(480.0,root.ActualWidth()-100.0)));form.Spacing(10);form.Padding({0,0,4,4});contents.Padding({0,4,12,8});
        contents.Spacing(0);
        backend.Header(box_value(ui::htr(L"Storage backend")));backend.HorizontalAlignment(HorizontalAlignment::Stretch);
        Automation::AutomationProperties::SetName(backend,ui::htr(L"Storage backend"));
        for(auto name:names)backend.Items().Append(box_value(ui::htr(name)));
        form.Children().Append(backend);
        categories.ColumnSpacing(4);
        for(int i=0;i<4;++i){ColumnDefinition column;column.Width({1,GridUnitType::Star});categories.ColumnDefinitions().Append(column);Button tab;tab.Content(box_value(ui::htr(categoryNames[i])));tab.HorizontalAlignment(HorizontalAlignment::Stretch);tab.Padding({4,6,4,6});tab.Click([this,i](auto&&,auto&&){select_category(i);});Grid::SetColumn(tab,i);categories.Children().Append(tab);categoryButtons.push_back(tab);}
        form.Children().Append(categories);
        panes.resize(std::size(keys));
        for(size_t i=0;i<panes.size();++i){
            auto& pane=panes[i];pane.page=StackPanel();pane.page.Spacing(12);
            auto main=pane.page;
            pane.authentication=StackPanel();pane.authentication.Spacing(10);auto auth=pane.authentication;
            auto env=StackPanel();env.Spacing(10);
            pane.transfers=StackPanel();pane.transfers.Spacing(10);auto transfers=pane.transfers;
            pane.advancedPage=StackPanel();pane.advancedPage.Spacing(10);auto advanced=pane.advancedPage;
            if(i==0){
                main.Children().Append(subdued(L"Use a local disk, removable drive or an operating-system mounted network share."));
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
                    transfers.Children().Append(text(L"S3 multipart uploads",15,true));
                    field(pane,transfers,L"multipart_part_mib",L"Part size (MiB, 5–512)",L"16");
                    field(pane,transfers,L"multipart_concurrency",L"Concurrent parts (1–16)",L"4");
                    transfers.Children().Append(subdued(L"Maximum configured part buffers: 1024 MiB. Large objects automatically use larger parts to stay within the 10,000-part limit."));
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
                    field(pane,main,L"root",L"Remote folder",L"/",L"/documents");
                    field(pane,auth,L"username",L"Username (optional)");
                    credential(pane,auth,env,L"password",L"Password / app password");
                    credential(pane,auth,env,L"token",L"Bearer token (optional)");
                    auth.Children().Append(subdued(L"Use username and password or a bearer token. HTTPS is recommended."));
                    flag(pane,advanced,L"disable_create_dir",L"Skip automatic directory creation");
                    field(pane,advanced,L"user_metadata_prefix",L"Metadata XML prefix (optional)",L"",L"opendal");
                    field(pane,advanced,L"user_metadata_uri",L"Metadata XML namespace (optional)",L"",L"https://opendal.apache.org/ns");
                }else if(i==3){
                    field(pane,main,L"endpoint",L"SFTP endpoint URL",L"",L"sftp://ssh.example.com:22");
                    field(pane,main,L"root",L"Existing remote folder",L"/",L"/documents");
                    field(pane,auth,L"user",L"SSH username");
                    credential(pane,auth,env,L"password",L"SSH password");
                    browse_field(pane,auth,L"private_key",L"Private key file (optional)",owner,false);
                    credential(pane,auth,env,L"passphrase",L"Private key passphrase (optional)");
                    browse_field(pane,auth,L"known_hosts",L"Verified OpenSSH known_hosts file",owner,false);
                    auth.Children().Append(subdued(L"Use a password or private key. A verified SSH host key is required."));
                }else{
                    field(pane,main,L"endpoint",i==4?L"FTP endpoint URL":L"FTPS endpoint URL",L"",i==4?L"ftp://ftp.example.com:21":L"ftps://ftp.example.com:21");
                    field(pane,main,L"root",L"Remote folder",L"/",L"/documents");
                    field(pane,auth,L"user",L"Username");
                    credential(pane,auth,env,L"password",L"Password");
                    auth.Children().Append(subdued(i==4?L"FTP transfers credentials and data without transport encryption. Prefer FTPS or SFTP.":L"Explicit TLS is used for authentication and data transfers. Server certificates are verified."));
                }
                auth.Children().Append(subdued(L"Credentials entered here are encrypted with Windows DPAPI for your Windows account and stay saved on this PC after you close CloudSync. Direct storage always remembers its credentials, even though the Remember credentials toggle is hidden for that mode."));
                if(!pane.credentials.empty()){
                    pane.environment=Expander();pane.environment.Header(box_value(ui::htr(L"Environment variable credentials")));pane.environment.HorizontalAlignment(HorizontalAlignment::Stretch);pane.environment.HorizontalContentAlignment(HorizontalAlignment::Stretch);env.HorizontalAlignment(HorizontalAlignment::Stretch);pane.environment.Content(env);auth.Children().Append(pane.environment);
                }
            }
            contents.Children().Append(pane.page);contents.Children().Append(pane.authentication);contents.Children().Append(pane.transfers);contents.Children().Append(pane.advancedPage);
        }
        if(!source.empty()){
            auto json=read_storage_json(fs::path(source));
            auto type=std::wstring(json.GetNamedString(L"backend"));
            for(size_t i=0;i<std::size(keys);++i)if(type==keys[i])originalBackend=static_cast<int>(i);
            if(originalBackend<0)throw std::runtime_error("Unsupported storage backend");
            originalOptions=storage_map(json,L"options");originalCredentials=storage_map(json,L"credentials");
            auto& pane=panes[originalBackend];
            for(auto& f:pane.fields){auto value=originalOptions.find(f.key);if(value!=originalOptions.end())f.set(value->second);}
            for(auto& f:pane.credentials){
                auto mapped=originalCredentials.find(f.key);
                if(mapped!=originalCredentials.end()){
                    if(managed_storage_secret(mapped->second)){f.managedName=mapped->second;auto secret=load_secret(f.managedName.c_str());f.secret.Password(hstring(secret));SecureZeroMemory(secret.data(),secret.size()*sizeof(wchar_t));}
                    else{f.environment.Text(hstring(mapped->second));if(pane.environment)pane.environment.IsExpanded(true);}
                }else if(auto it=originalOptions.find(f.key);it!=originalOptions.end())f.secret.Password(hstring(it->second));
            }
        }
        scroll.Content(contents);scroll.VerticalScrollBarVisibility(ScrollBarVisibility::Visible);scroll.HorizontalScrollBarVisibility(ScrollBarVisibility::Disabled);
        scroll.MaxHeight(std::max(96.0,std::min(460.0,root.ActualHeight()-320.0)));
        form.Children().Append(scroll);dialog.Content(form);
        backend.SelectionChanged([this](auto&&,auto&&){select_category(0);});backend.SelectedIndex(originalBackend<0?0:originalBackend);select_category(0);
    }
    std::pair<StorageJson,StorageMap> configuration(){
        int selected=backend.SelectedIndex();
        if(selected<0||static_cast<size_t>(selected)>=panes.size())throw std::runtime_error("Select a storage backend");
        auto& pane=panes[selected];bool same=selected==originalBackend;
        StorageMap options=same?originalOptions:StorageMap{},credentials=same?originalCredentials:StorageMap{},secrets;
        for(auto const& field:pane.fields){
            auto value=field.value();auto existed=options.contains(field.key);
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
        auto integer=[&](wchar_t const* key,unsigned fallback,unsigned low,unsigned high){
            if(!options.contains(key))return fallback;
            auto value=options.at(key);size_t end=0;unsigned long number=std::stoul(value,&end);
            if(end!=value.size()||number<low||number>high)throw std::runtime_error("Multipart settings are outside the displayed range");
            return static_cast<unsigned>(number);
        };
        if(selected==0){require(L"root","Choose the destination folder");}
        if(selected==1){
            require(L"bucket","Enter the S3 bucket name");
            if(entered(L"access_key_id")!=entered(L"secret_access_key"))throw std::runtime_error("Enter both S3 access keys or leave both empty");
            auto part=integer(L"multipart_part_mib",16,5,512),parallel=integer(L"multipart_concurrency",4,1,16);
            if(part*parallel>1024)throw std::runtime_error("Reduce the part size or concurrency to keep buffers within 1024 MiB");
        }
        if(selected>=2){
            require(L"endpoint","Enter the endpoint URL");
            auto endpoint=options[L"endpoint"];
            bool valid=selected==2?(endpoint.starts_with(L"https://")||endpoint.starts_with(L"http://")):selected==3?endpoint.starts_with(L"sftp://"):selected==4?endpoint.starts_with(L"ftp://"):endpoint.starts_with(L"ftps://");
            if(!valid)throw std::runtime_error("Endpoint scheme must match the selected protocol");
        }
        if(selected==2&&entered(L"token")&&entered(L"password"))throw std::runtime_error("Choose password or bearer-token authentication");
        if(selected==3){
            require(L"user","Enter the SSH username");require(L"known_hosts","Choose a verified known_hosts file");
            if(!entered(L"private_key")&&!entered(L"password"))throw std::runtime_error("Enter the SSH password or choose a private key");
            if(entered(L"private_key")&&entered(L"password"))throw std::runtime_error("Choose password or private-key authentication");
        }
        if(selected>=4){require(L"user","Enter the FTP username");require(L"password","Enter the FTP password or environment variable");}
        StorageJson result;result.Insert(L"backend",StorageValue::CreateStringValue(keys[selected]));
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
bool storage_configuration_can_update(std::wstring const& current,StorageJson const& next){
    try{
        auto path=fs::path(current);
        if(!fs::equivalent(path.parent_path(),managed_storage_directory())||path.extension()!=L".json")return false;
        auto previous=read_storage_json(path);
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
std::wstring save_storage_configuration(StorageJson const& json,StorageMap& secrets,std::wstring const& current={}){
    auto directory=managed_storage_directory();
    fs::create_directories(directory);
    auto path=current.empty()?directory/(storage_id()+L".json"):fs::path(current);
    auto staged=directory/(storage_id()+L".tmp");
    std::vector<std::wstring> previousManaged;
    if(!current.empty())try{
        auto previous=read_storage_json(fs::path(current));
        for(auto const& [key,name]:storage_map(previous,L"credentials"))if(managed_storage_secret(name))previousManaged.push_back(name);
    }catch(...){}
    std::set<std::wstring> retained;
    for(auto const& [key,name]:storage_map(json,L"credentials"))if(managed_storage_secret(name))retained.insert(name);
    try{
        for(auto& [name,value]:secrets){save_secret(value,name.c_str());SecureZeroMemory(value.data(),value.size()*sizeof(wchar_t));}
        std::ofstream output(staged,std::ios::binary|std::ios::trunc);
        auto data=to_string(json.Stringify());output.write(data.data(),static_cast<std::streamsize>(data.size()));output.close();
        if(!output)throw std::runtime_error("Cannot save storage configuration");
        if(!MoveFileExW(staged.c_str(),path.c_str(),MOVEFILE_WRITE_THROUGH|(current.empty()?0:MOVEFILE_REPLACE_EXISTING)))throw std::runtime_error("Cannot publish storage configuration");
    }catch(...){
        std::error_code ec;fs::remove(staged,ec);
        for(auto& [name,value]:secrets){RegDeleteKeyValueW(HKEY_CURRENT_USER,settingsKey,name.c_str());SecureZeroMemory(value.data(),value.size()*sizeof(wchar_t));}
        throw;
    }
    // The new configuration is published. Only now retire DPAPI values that
    // belonged to replaced or removed managed credentials, so a failed save
    // leaves the previous configuration and its secrets intact.
    for(auto const& name:previousManaged)if(!retained.contains(name))RegDeleteKeyValueW(HKEY_CURRENT_USER,settingsKey,name.c_str());
    return path.wstring();
}
