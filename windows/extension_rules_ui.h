// Included in App. The text editor only accepts extension tokens. The worker
// repeats validation and owns the forward and reverse name mapping.
    ToggleSwitch extensionEnabled{nullptr};
    TextBox extensionEditor{nullptr};
    TextBlock extensionPreview{nullptr},extensionHelp{nullptr};
    struct ParsedExtensionMap {
        std::wstring argument,preview,error;
    };
    static bool accepts_extension_rules(int selected){
        auto entry=provider_registry::from_persisted_int(selected);
        return entry&&provider_registry::descriptor(*entry).supports_extension_map;
    }
    static constexpr wchar_t default_extension_suffix[]=L"clsy";
    static ParsedExtensionMap parse_extension_editor(std::wstring raw,bool zh){
        ParsedExtensionMap out;
        auto bad=[&](wchar_t const* en,wchar_t const* cn){out.error=zh?cn:en;return out;};
        auto trim=[](std::wstring s){
            auto i=s.find_first_not_of(L" \t\r\n");
            return i==std::wstring::npos?std::wstring{}:s.substr(i,s.find_last_not_of(L" \t\r\n")-i+1);
        };
        auto token=[&](std::wstring s){
            s=trim(s);
            if(!s.empty()&&s.front()==L'.')s.erase(0,1);
            if(s.empty()||s.size()>24||s.front()==L'-'||s.front()==L'_'||
                s.find_first_not_of(L"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_-")!=std::wstring::npos)return std::wstring{};
            return s;
        };
        auto lower=[](std::wstring s){for(auto& c:s)if(c>=L'A'&&c<=L'Z')c+=L'a'-L'A';return s;};
        std::map<std::wstring,std::wstring> entries;
        for(size_t start=0;start<raw.size();){
            auto end=raw.find_first_of(L"\r\n,;",start);
            if(end==std::wstring::npos)end=raw.size();
            auto row=trim(raw.substr(start,end-start));start=end+1;
            if(row.empty())continue;
            auto split=row.find(L'=');
            auto from=lower(token(row.substr(0,split)));
            auto suffix=split==std::wstring::npos?std::wstring(default_extension_suffix):lower(token(row.substr(split+1)));
            if(from.empty()||suffix.empty())return bad(L"Use one rule per line, such as exe (appends .clsy) or exe=custom. Use 1–24 letters or numbers, with optional dashes or underscores after the first character.",
                L"每行写一条规则，例如 exe（默认追加 .clsy）或 exe=自定义后缀。两侧各限 1–24 个英文字母、数字、短横线或下划线，以字母或数字开头。");
            if(!entries.emplace(from,suffix).second)
                return bad(L"Enter each extension only once.",L"同一扩展名只能设置一次。");
            if(entries.size()>32)return bad(L"Use up to 32 rules.",L"最多支持 32 条规则。");
            if(out.preview.empty())out.preview=(zh?L"示例　应用.":L"Example   App.")+from+(zh?L"  →  应用.":L"  →  App.")+from+L"."+suffix;
            if(!out.argument.empty())out.argument+=L",";
            out.argument+=from+L"="+suffix;
        }
        if(entries.empty())return bad(L"Add a rule such as exe or exe=clsy.",L"请添加一条规则，例如 exe 或 exe=clsy。");
        for(auto const& entry:entries)if(entries.count(entry.second))
            return bad(L"A suffix cannot also be an extension to change.",L"追加的后缀不能同时作为要更改的扩展名。");
        return out;
    }
    std::wstring extension_argument(int selected)const{
        if(!accepts_extension_rules(selected)||!extensionEnabled||!extensionEnabled.IsOn())return {};
        auto parsed=parse_extension_editor(std::wstring(extensionEditor.Text()),ui::chinese());
        if(!parsed.error.empty())throw hresult_error(E_INVALIDARG,hstring(parsed.error));
        return parsed.argument;
    }

    void refresh_extension_settings(){
        if(!extensionEditor||!extensionEnabled||!extensionHelp||!extensionPreview)return;
        const bool zh=ui::chinese(),supported=accepts_extension_rules(mode()),enabled=supported&&extensionEnabled.IsOn();
        extensionHelp.Text(supported?
            (zh?L"给新上传的文件名追加后缀，本机名称不变。文件名已加密时自动跳过。其他设备也需设置相同规则。":L"Append a suffix to new uploads. Local names stay the same. Encrypted names are skipped. Use the same rules on other devices."):
            (zh?L"此连接由存储服务管理对象名称，无法单独更改扩展名。":L"This connection manages object names internally and cannot map file extensions."));
        extensionEnabled.Visibility(supported?Visibility::Visible:Visibility::Collapsed);
        extensionEditor.Visibility(enabled?Visibility::Visible:Visibility::Collapsed);
        extensionPreview.Visibility(enabled?Visibility::Visible:Visibility::Collapsed);
        if(!enabled)return;
        auto parsed=parse_extension_editor(std::wstring(extensionEditor.Text()),zh);
        extensionPreview.Text(hstring(parsed.error.empty()?parsed.preview:parsed.error));
    }
    void save_extension_settings(int selected){
        if(!accepts_extension_rules(selected)||!extensionEnabled)return;
        save_setting(L"ExtensionRules",std::wstring(extensionEditor.Text()));
        save_setting(L"ExtensionRulesEnabled",extensionEnabled.IsOn()?L"1":L"0");
    }
    UIElement build_extension_settings(){
        const bool zh=ui::chinese();
        StackPanel content;
        content.Spacing(10);
        extensionHelp=raw_subdued(L"",14);
        extensionHelp.TextWrapping(TextWrapping::Wrap);extensionHelp.LineHeight(22);
        content.Children().Append(extensionHelp);
        extensionEnabled=ToggleSwitch();
        extensionEnabled.IsOn(load_setting(L"ExtensionRulesEnabled")==L"1");
        Automation::AutomationProperties::SetAutomationId(extensionEnabled,L"ExtensionRulesEnabled");
        Automation::AutomationProperties::SetName(extensionEnabled,zh?L"更改扩展名":L"Change extensions");
        content.Children().Append(extensionEnabled);
        extensionEditor=TextBox();
        extensionEditor.AcceptsReturn(true);extensionEditor.TextWrapping(TextWrapping::Wrap);
        extensionEditor.MinHeight(86);extensionEditor.MaxHeight(176);extensionEditor.MaxLength(4096);
        extensionEditor.Header(box_value(hstring(zh?L"每行一条，可直接写扩展名（默认追加 .clsy）或 扩展名=后缀":L"One rule per line: extension (appends .clsy) or extension=suffix")));
        extensionEditor.PlaceholderText(L"exe\rmsi\rbat=clsy");
        extensionEditor.Text(hstring(load_setting(L"ExtensionRules")));
        Automation::AutomationProperties::SetAutomationId(extensionEditor,L"ExtensionRules");
        content.Children().Append(extensionEditor);
        extensionPreview=raw_text(L"",14);
        extensionPreview.TextWrapping(TextWrapping::Wrap);extensionPreview.LineHeight(22);
        Automation::AutomationProperties::SetAutomationId(extensionPreview,L"ExtensionRulesPreview");
        content.Children().Append(extensionPreview);
        auto update=[weak=get_weak()](auto&&,auto&&){if(auto self=weak.get();self&&!self->quitting&&!self->rebuilding)self->refresh_extension_settings();};
        extensionEnabled.Toggled(update);extensionEditor.TextChanged(update);
        refresh_extension_settings();
        auto result=setting_card(zh?L"更改扩展名":L"Change extensions",L"",content);
        Automation::AutomationProperties::SetAutomationId(result,L"ExtensionSettings");
        return result;
    }
