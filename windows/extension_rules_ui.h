// Included in App. The text editor only accepts extension tokens. The worker
// repeats validation and owns the forward and reverse name mapping.
    ToggleSwitch extensionEnabled{nullptr};
    TextBox extensionDefaultSuffix{nullptr};
    ToggleSwitch extensionRewriteAll{nullptr};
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
    static ParsedExtensionMap parse_extension_editor(
        std::wstring raw,std::wstring defaultSuffixRaw,bool rewriteAll,bool zh){
        ParsedExtensionMap out;
        auto bad=[&](std::wstring const& en,std::wstring const& cn){out.error=zh?cn:en;return out;};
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
        defaultSuffixRaw=trim(defaultSuffixRaw);
        std::wstring defaultSuffix=defaultSuffixRaw.empty()
            ?std::wstring(default_extension_suffix)
            :lower(token(defaultSuffixRaw));
        if(defaultSuffix.empty()){
            return bad(
                L"Default suffix must be 1–24 letters or numbers, with optional dashes or underscores after the first character.",
                L"默认追加后缀须为 1–24 个英文字母、数字、短横线或下划线，且以字母或数字开头。");
        }
        std::wstring wildcardSuffix=rewriteAll?defaultSuffix:std::wstring{};
        size_t totalRules=wildcardSuffix.empty()?0:1;
        std::map<std::wstring,std::wstring> entries;
        std::vector<std::pair<std::wstring,std::wstring>> ordered;
        for(size_t start=0;start<raw.size();){
            auto end=raw.find_first_of(L"\r\n,;",start);
            if(end==std::wstring::npos)end=raw.size();
            auto row=trim(raw.substr(start,end-start));start=end+1;
            if(row.empty())continue;
            auto split=row.find(L'=');
            auto fromRaw=trim(row.substr(0,split));
            if(fromRaw==L"*"){
                auto suffix=split==std::wstring::npos?defaultSuffix:lower(token(row.substr(split+1)));
                if(suffix.empty()){
                    return bad(
                        L"Use one rule per line, such as exe (appends ."+defaultSuffix+L") or exe=custom. Use 1–24 letters or numbers, with optional dashes or underscores after the first character.",
                        L"每行写一条规则，例如 exe（默认追加 ."+defaultSuffix+L"）或 exe=自定义后缀。两侧各限 1–24 个英文字母、数字、短横线或下划线，以字母或数字开头。");
                }
                if(!wildcardSuffix.empty())
                    return bad(L"Enter each extension only once.",L"同一扩展名只能设置一次。");
                wildcardSuffix=suffix;
                ++totalRules;
                if(totalRules>32)return bad(L"Use up to 32 rules.",L"最多支持 32 条规则。");
                continue;
            }
            auto from=lower(token(fromRaw));
            auto suffix=split==std::wstring::npos?defaultSuffix:lower(token(row.substr(split+1)));
            if(from.empty()||suffix.empty())return bad(
                L"Use one rule per line, such as exe (appends ."+defaultSuffix+L") or exe=custom. Use 1–24 letters or numbers, with optional dashes or underscores after the first character.",
                L"每行写一条规则，例如 exe（默认追加 ."+defaultSuffix+L"）或 exe=自定义后缀。两侧各限 1–24 个英文字母、数字、短横线或下划线，以字母或数字开头。");
            if(!entries.emplace(from,suffix).second)
                return bad(L"Enter each extension only once.",L"同一扩展名只能设置一次。");
            ++totalRules;
            if(totalRules>32)return bad(L"Use up to 32 rules.",L"最多支持 32 条规则。");
            ordered.emplace_back(std::move(from),std::move(suffix));
        }
        if(entries.empty()&&wildcardSuffix.empty())return bad(
            L"Add a rule such as exe or exe="+defaultSuffix+L".",
            L"请添加一条规则，例如 exe 或 exe="+defaultSuffix+L"。");
        for(auto const& entry:entries)if(entries.count(entry.second))
            return bad(L"A suffix cannot also be an extension to change.",L"追加的后缀不能同时作为要更改的扩展名。");
        if(!wildcardSuffix.empty()&&entries.count(wildcardSuffix))
            return bad(L"A suffix cannot also be an extension to change.",L"追加的后缀不能同时作为要更改的扩展名。");
        if(!wildcardSuffix.empty()){
            out.argument=L"*="+wildcardSuffix;
            out.preview=zh
                ?L"示例　所有文件  →  文件."+wildcardSuffix+L"（如 报告.pdf → 报告.pdf."+wildcardSuffix+L"）"
                :L"Example   All files  →  file."+wildcardSuffix+L" (e.g. report.pdf → report.pdf."+wildcardSuffix+L")";
        }
        for(auto const& entry:ordered){
            if(out.preview.empty())out.preview=(zh?L"示例　应用.":L"Example   App.")+entry.first+(zh?L"  →  应用.":L"  →  App.")+entry.first+L"."+entry.second;
            if(!out.argument.empty())out.argument+=L",";
            out.argument+=entry.first+L"="+entry.second;
        }
        return out;
    }
    static ParsedExtensionMap parse_extension_editor(std::wstring raw,bool zh){
        return parse_extension_editor(std::move(raw),std::wstring{},false,zh);
    }
    std::wstring extension_argument(int selected)const{
        if(!accepts_extension_rules(selected)||!extensionEnabled||!extensionEnabled.IsOn())return {};
        auto parsed=parse_extension_editor(
            std::wstring(extensionEditor.Text()),
            extensionDefaultSuffix?std::wstring(extensionDefaultSuffix.Text()):std::wstring{},
            extensionRewriteAll&&extensionRewriteAll.IsOn(),
            ui::chinese());
        if(!parsed.error.empty())throw hresult_error(E_INVALIDARG,hstring(parsed.error));
        return parsed.argument;
    }

    void refresh_extension_settings(){
        if(!extensionEditor||!extensionEnabled||!extensionDefaultSuffix||!extensionRewriteAll||!extensionHelp||!extensionPreview)return;
        const bool zh=ui::chinese(),supported=accepts_extension_rules(mode()),enabled=supported&&extensionEnabled.IsOn();
        extensionHelp.Text(supported?
            (zh?L"在加密（.bin）与分片（.part / .rclone_chunk.###）之后，对最终上传的文件名追加后缀；若 .bin / .part 等命中规则或开启无条件改写，将一并改写。目录不改写，本机名称不变，文件名已加密时自动跳过。其他设备也需设置相同规则。":L"Runs after encryption (.bin) and chunking (.part / .rclone_chunk.###) to append a suffix to final uploaded file names; matching .bin / .part outputs or rewrite-all will also be rewritten. Directories stay untouched, local names stay unchanged, and encrypted filenames are skipped. Use the same rules on other devices."):
            (zh?L"此连接由存储服务管理对象名称，无法单独更改扩展名。":L"This connection manages object names internally and cannot map file extensions."));
        extensionEnabled.Visibility(supported?Visibility::Visible:Visibility::Collapsed);
        extensionDefaultSuffix.Visibility(enabled?Visibility::Visible:Visibility::Collapsed);
        extensionRewriteAll.Visibility(enabled?Visibility::Visible:Visibility::Collapsed);
        extensionEditor.Visibility(enabled?Visibility::Visible:Visibility::Collapsed);
        extensionPreview.Visibility(enabled?Visibility::Visible:Visibility::Collapsed);
        if(!enabled)return;
        const auto defaultRaw=std::wstring(extensionDefaultSuffix.Text());
        const bool rewriteAll=extensionRewriteAll.IsOn();
        auto trim=[](std::wstring s){
            auto i=s.find_first_not_of(L" \t\r\n");
            return i==std::wstring::npos?std::wstring{}:s.substr(i,s.find_last_not_of(L" \t\r\n")-i+1);
        };
        auto shownDefault=trim(defaultRaw);
        if(!shownDefault.empty()&&shownDefault.front()==L'.')shownDefault.erase(0,1);
        if(shownDefault.empty()||shownDefault.size()>24||shownDefault.front()==L'-'||shownDefault.front()==L'_'||
            shownDefault.find_first_not_of(L"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_-")!=std::wstring::npos){
            shownDefault=default_extension_suffix;
        }else{
            for(auto& c:shownDefault)if(c>=L'A'&&c<=L'Z')c+=L'a'-L'A';
        }
        extensionEditor.Header(box_value(hstring(rewriteAll
            ?(zh?L"可选覆盖规则（每行一条 扩展名=后缀，留空则全部追加 ."+shownDefault+L"）"
                :L"Optional per-extension overrides (extension=suffix, leave blank to append ."+shownDefault+L" to all)")
            :(zh?L"每行一条，可直接写扩展名（默认追加 ."+shownDefault+L"）或 扩展名=后缀"
                :L"One rule per line: extension (appends ."+shownDefault+L") or extension=suffix"))));
        auto parsed=parse_extension_editor(std::wstring(extensionEditor.Text()),defaultRaw,rewriteAll,zh);
        extensionPreview.Text(hstring(parsed.error.empty()?parsed.preview:parsed.error));
    }
    void save_extension_settings(int selected){
        if(!accepts_extension_rules(selected)||!extensionEnabled)return;
        save_setting(L"ExtensionRules",std::wstring(extensionEditor.Text()));
        save_setting(L"ExtensionRulesEnabled",extensionEnabled.IsOn()?L"1":L"0");
        if(extensionDefaultSuffix)save_setting(L"ExtensionDefaultSuffix",std::wstring(extensionDefaultSuffix.Text()));
        if(extensionRewriteAll)save_setting(L"ExtensionRewriteAll",extensionRewriteAll.IsOn()?L"1":L"0");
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
        extensionDefaultSuffix=TextBox();
        extensionDefaultSuffix.MaxLength(25);
        extensionDefaultSuffix.Header(box_value(hstring(zh?L"默认追加后缀（留空默认 clsy）":L"Default suffix (defaults to clsy)")));
        extensionDefaultSuffix.PlaceholderText(L"clsy");
        extensionDefaultSuffix.Text(hstring(load_setting(L"ExtensionDefaultSuffix")));
        Automation::AutomationProperties::SetAutomationId(extensionDefaultSuffix,L"ExtensionDefaultSuffix");
        content.Children().Append(extensionDefaultSuffix);
        extensionRewriteAll=ToggleSwitch();
        extensionRewriteAll.Header(box_value(hstring(zh?L"无条件改写一切扩展名":L"Rewrite all extensions unconditionally")));
        extensionRewriteAll.IsOn(load_setting(L"ExtensionRewriteAll")==L"1");
        Automation::AutomationProperties::SetAutomationId(extensionRewriteAll,L"ExtensionRewriteAll");
        Automation::AutomationProperties::SetName(extensionRewriteAll,zh?L"无条件改写一切扩展名":L"Rewrite all extensions unconditionally");
        content.Children().Append(extensionRewriteAll);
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
        extensionEnabled.Toggled(update);extensionDefaultSuffix.TextChanged(update);
        extensionRewriteAll.Toggled(update);extensionEditor.TextChanged(update);
        refresh_extension_settings();
        auto result=setting_card(zh?L"更改扩展名":L"Change extensions",L"",content);
        Automation::AutomationProperties::SetAutomationId(result,L"ExtensionSettings");
        return result;
    }
