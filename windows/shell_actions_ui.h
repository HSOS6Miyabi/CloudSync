// Included inside App. The shell never has to start a client, read an index
// or wait for a server to decide which verbs to show.
cloudsync::shell_decisions::Publisher shellPublisher;
cloudsync::shell_decisions::Scope shellScope;
std::vector<std::wstring> shellManual;
std::wstring shellConflictKey,shellMissingKey;
bool shellScopeKnown=false;
bool shellFocusContentKey=false;
uint64_t shellGeneration=0,policySequence=0;

void clear_shell_scope(){
    ++shellGeneration;
    shellPublisher.clear();
    shellScope={};shellManual.clear();shellScopeKnown=false;
    shellFocusContentKey=false;
    shellConflictKey.clear();shellMissingKey.clear();
}
void publish_shell_scope(bool force=false) noexcept{
    if(!shellScopeKnown||!child)return;
    try{
        const bool review=fileReady&&can_review_files();
        const bool missing=!restoreOffer.items.empty()&&can_decide_missing();
        std::wstring conflictKey=review?fileOffer.token:L"";
        std::wstring missingKey=missing?restoreOffer.token:L"";
        if(!force&&conflictKey==shellConflictKey&&missingKey==shellMissingKey)return;
        std::vector<std::wstring> issues;
        if(review)for(auto const& item:fileOffer.items)issues.push_back(item.path);
        if(missing)for(auto const& item:restoreOffer.items)issues.push_back(item.path);
        if(shellPublisher.publish(profileId,activeRoot.wstring(),issues,shellManual,shellScope)){
            shellConflictKey=std::move(conflictKey);shellMissingKey=std::move(missingKey);
        }
    }catch(...){shellPublisher.clear();}
}

void receive_shell_scope(Windows::Data::Json::JsonObject const& payload){
    if(!child||!payload.GetNamedBoolean(L"valid",false)){clear_shell_scope();return;}
    cloudsync::shell_decisions::Scope next;
    std::vector<std::wstring> manual;
    next.epoch=payload.GetNamedString(L"epoch",L"");
    next.skipDot=payload.GetNamedBoolean(L"skip_dot",false);
    next.defaultInclude=payload.GetNamedBoolean(L"default_include",false);
    for(auto const& row:payload.GetNamedArray(L"roots")){
        auto pair=row.GetArray();
        next.roots.emplace_back(std::wstring(pair.GetStringAt(0)),pair.GetBooleanAt(1));
    }
    for(auto const& entry:payload.GetNamedArray(L"manual"))manual.emplace_back(entry.GetString());
    for(auto const& entry:payload.GetNamedArray(L"blocked"))next.blocked.emplace_back(entry.GetString());
    for(auto const& entry:payload.GetNamedArray(L"patterns"))next.patterns.emplace_back(entry.GetString());
    // A repeated scope event must not erase the policy or invalidate an in-flight click.
    if(shellScopeKnown&&!next.epoch.empty()&&next.epoch==shellScope.epoch&&
       next.skipDot==shellScope.skipDot&&next.defaultInclude==shellScope.defaultInclude&&
       next.roots==shellScope.roots&&next.blocked==shellScope.blocked&&
       next.patterns==shellScope.patterns&&manual==shellManual){
        load_shell_policy();return;
    }
    shellScope=std::move(next);shellManual=std::move(manual);shellScopeKnown=true;
    ++shellGeneration;
    publish_shell_scope(true);
    load_shell_policy();
}

static unsigned processor_bits(processor_policy_ui::EffectiveView const& e){
    using namespace cloudsync::shell_decisions;
    return (e.compression!=L"off"?Compression:0u)|(e.contentCrypt?Encryption:0u)|
           (e.splitMode!=L"off"?Split:0u)|(e.pack?Pack:0u)|(e.selfPreview?Preview:0u);
}
void publish_shell_policy(processor_policy_ui::PolicySnapshot const& p){
    using namespace cloudsync::shell_decisions;
    if(!shellScopeKnown||!child||!p.success||fold(p.workspaceRoot)!=fold(activeRoot.wstring()))return;
    shellScope.available=p.processorMask;
    shellScope.defaults=processor_bits(p.defaults);
    shellScope.processors.clear();
    for(auto const& rule:p.rules){
        ProcessorRule item{rule.path};
        auto apply=[&](unsigned flag,std::wstring const& value){
            if(value!=L"inherit"){item.mask|=flag;if(value!=L"off")item.enabled|=flag;}
        };
        apply(Compression,rule.compression);apply(Encryption,rule.contentCrypt);
        apply(Split,rule.splitMode);apply(Pack,rule.pack);apply(Preview,rule.selfPreview);
        shellScope.processors.push_back(std::move(item));
    }
    publish_shell_scope(true);
}

processor_policy_ui::CliRequest shell_policy_request(std::wstring target={}){
    processor_policy_ui::CliRequest request;
    request.workspace=activeRoot;request.state=activeState;
    request.storageConfig=activeProcessorConfig;request.target=std::move(target);
    return request;
}
winrt::fire_and_forget load_shell_policy(){
    if(!child||!shellScopeKnown||quitting)co_return;
    auto lifetime=get_strong();
    winrt::apartment_context ui;
    auto sequence=++policySequence;
    auto generation=shellGeneration;
    auto request=shell_policy_request();
    try{
        co_await winrt::resume_background();
        auto snapshot=processor_policy_ui::run_ipc(request);
        co_await ui;
        if(!quitting&&generation==shellGeneration&&sequence==policySequence)
            publish_shell_policy(snapshot);
    }catch(...){/* Menu visibility must never depend on a responsive policy service. */}
}
cloudsync::shell_decisions::State shell_target_state(std::wstring const& target) const{
    using namespace cloudsync::shell_decisions;
    if(!child||!shellScopeKnown||activeRoot.empty())return {};
    auto rootPath=fold(activeRoot.wstring()),path=fold(target);
    if(path!=rootPath&&!path.starts_with(rootPath+L"/"))return {};
    return query(profileId,activeRoot.wstring(),path==rootPath?L"":path.substr(rootPath.size()+1));
}
void open_shell_processor_settings(){
    if(quitting||rebuilding)return;
    open_preprocessors_tab();
    if(shellFocusContentKey&&preprocessorsPageHost)preprocessorsPageHost->focus_content_key();
}
void processor_result(std::wstring const& message,bool success,bool focusKey=false) noexcept{
    if(quitting)return;
    shellFocusContentKey=focusKey;
    try{add_log(message);}catch(...){}
    bool shown=false;
    try{
        const bool zh=ui::chinese();
        auto title=success?(zh?L"前处理规则已确认":L"Preprocessor rule confirmed"):
            (zh?L"请检查前处理器设置":L"Check preprocessor settings");
        shown=show_app_notification(title,message,cs_notice::Kind::processors);
    }catch(...){}
    // A suppressed or unavailable toast still needs a visible command result.
    if(!shown&&!smoke)try{open_shell_processor_settings();}catch(...){}
    if(!shown||settingsVisible)try{settings_message(message,success?1:2);}catch(...){}
}
void processor_prompt(std::wstring const& message,bool focusKey=false){
    processor_result(message,false,focusKey);
}
void shell_processor_failure(std::wstring const& failure){
    if(failure==L"wps-crypt-password-required"){
        processor_prompt(ui::chinese()?L"请先在前处理器中设置或恢复内容密钥。":
            L"Set up or restore the content key in Preprocessors first.",true);
    }else processor_prompt(processor_policy_ui::friendly_error(failure));
}

static void preserve_rule(processor_policy_ui::CliRequest& req,processor_policy_ui::PolicySnapshot const& before){
    // A single switch must not convert inherited values into explicit overrides.
    for(auto const& rule:before.rules){
        if(cloudsync::shell_decisions::fold(rule.path)!=cloudsync::shell_decisions::fold(req.path))continue;
        req.compression=rule.compression;req.contentCrypt=rule.contentCrypt;
        if(rule.compressionLevel>=0)req.compressionLevel=rule.compressionLevel;
        req.pack=rule.pack;req.selfPreview=rule.selfPreview;
        req.splitMode=rule.splitMode==L"rclone_simple_json"?L"rclone":
                      rule.splitMode==L"open_list_folder"?L"openlist":rule.splitMode;
        req.hasSplitSizing=req.splitMode==L"rclone"||req.splitMode==L"openlist";
        req.splitThresholdBytes=rule.splitThresholdBytes;
        req.splitPartBytes=rule.splitPartBytes;
        break;
    }
}
static std::wstring bound_format_explanation(){
    return ui::chinese()?L"这个工作区已经使用固定的存储格式。请在新工作区首次同步前设置压缩或加密，已有文件保持原样。":
        L"This workspace already uses a fixed storage format. Choose compression or encryption before syncing a new workspace. Existing files are unchanged.";
}
winrt::fire_and_forget quick_processor_toggle(std::wstring path,unsigned code){
    using namespace cloudsync::shell_decisions;
    auto lifetime=get_strong();
    winrt::apartment_context ui;
    const bool zh=ui::chinese();
    const auto bit=code&AllProcessors;
    const bool enable=(code&128u)!=0;
    if(quitting||!valid_processor_switch(code))co_return;
    auto invalid=zh?L"项目不在当前同步范围内或配置已改变。请检查工作区后再试。":
        L"The item is outside the active sync scope or its settings have changed. Check the workspace and try again.";
    auto uncertain=zh?L"无法确认规则是否已保存。请在前处理器中核对当前规则。":
        L"Couldn't confirm the saved rule. Check the current rule in Preprocessors.";
    try{
        auto req=shell_policy_request(path);
        const auto generation=shellGeneration;
        const auto pid=currentChildPid;
        auto current=[&]{
            return !rebuilding&&!connection_transition()&&pid&&pid==currentChildPid&&
                child&&WaitForSingleObject(child,0)==WAIT_TIMEOUT&&generation==shellGeneration&&
                activeRoot==req.workspace&&activeState==req.state&&activeProcessorConfig==req.storageConfig&&
                (shell_target_state(path).available&bit);
        };
        if(!current()){processor_prompt(invalid);co_return;}
        co_await winrt::resume_background();
        auto before=processor_policy_ui::run_ipc(req);
        const bool needsContentKey=before.success&&enable&&bit==Encryption&&
            before.executionScope==L"wps_storage_transforms";
        const auto key=needsContentKey?processor_keys::query(req.storageConfig):processor_keys::State::Unsupported;
        co_await ui;
        if(quitting)co_return;
        if(!current()){processor_prompt(invalid);co_return;}
        if(!before.success){shell_processor_failure(before.failure);co_return;}
        if(!(before.processorMask&bit)||!before.target.present||!before.target.existsLocally||
           before.target.isRoot||fold(before.workspaceRoot)!=fold(activeRoot.wstring())||
           fold(activeRoot.wstring()+L"/"+before.target.relativePath)!=fold(path)){
            processor_prompt(invalid);co_return;
        }
        if(needsContentKey&&key!=processor_keys::State::Ready){
            if(key==processor_keys::State::Missing)
                processor_prompt(zh?L"原内容密钥不可用。请在前处理器中恢复原密钥。":
                    L"The original content key is unavailable. Restore it in Preprocessors.",true);
            else if(key==processor_keys::State::Empty)
                processor_prompt(zh?L"请先在前处理器中设置或恢复内容密钥。已绑定的工作区不能更换存储格式。":
                    L"Set up or restore the content key in Preprocessors. Bound workspaces have a fixed storage format.",true);
            else processor_prompt(zh?L"无法核对内容密钥。请在前处理器中检查密钥配置。":
                L"Couldn't verify the content key. Check it in Preprocessors.",true);
            co_return;
        }
        if(bool(processor_bits(before.target.effective)&bit)==enable){
            load_shell_policy();
            processor_result(zh?L"当前规则已符合所选状态，无需更改。":
                L"The current rule already matches your choice. No changes were needed.",true);co_return;
        }
        if(enable&&(bit==Encryption||bit==Preview)&&!before.keyReady){
            processor_prompt(zh?L"请先在前处理器设置中配置密钥，文件没有改动。":
                L"Configure a key in Preprocessors first. No files were changed.",needsContentKey);co_return;
        }
        if(before.formatBound){processor_prompt(bound_format_explanation());co_return;}
        if(!before.formatEditable){
            shell_processor_failure(before.formatLimitReason==L"configuration-only"?
                L"ordinary-preview-only":before.formatLimitReason);co_return;
        }
        req.verb=processor_policy_ui::CliVerb::SetRule;
        req.expectedRevision=before.policyRevision;req.expectedSplitRevision=before.splitRevision;
        req.path=before.target.relativePath;req.kind=before.target.kind;
        preserve_rule(req,before);
        auto setting=enable?L"on":L"off";
        switch(bit){
            case Compression:
                req.compressionLevel.reset();
                req.compression=enable?(before.defaults.compression==L"off"?L"zstd":before.defaults.compression):L"off";break;
            case Encryption:req.contentCrypt=setting;break;
            case Split:
                req.splitMode=enable?(before.defaults.splitMode==L"open_list_folder"?L"openlist":L"rclone"):L"off";
                req.hasSplitSizing=enable;
                req.splitThresholdBytes=before.defaults.splitThresholdBytes;req.splitPartBytes=before.defaults.splitPartBytes;
                break;
            case Pack:req.pack=setting;break;
            case Preview:req.selfPreview=setting;break;
            default:co_return;
        }
        ++policySequence;
        co_await winrt::resume_background();
        auto saved=processor_policy_ui::run_ipc(req);
        co_await ui;
        if(quitting)co_return;
        if(!current()){processor_prompt(uncertain);co_return;}
        if(!saved.success){
            load_shell_policy();
            shell_processor_failure(saved.failure);co_return;
        }
        if(!saved.configurationSaved||!saved.processorWriteActive||saved.executionScope!=before.executionScope||
           fold(saved.workspaceRoot)!=fold(activeRoot.wstring())||!(saved.processorMask&bit)||
           !saved.target.present||saved.target.isRoot||!saved.target.existsLocally||
           saved.target.kind!=req.kind||fold(saved.target.relativePath)!=fold(req.path)||
           bool(processor_bits(saved.target.effective)&bit)!=enable){
            load_shell_policy();processor_prompt(uncertain);co_return;
        }
        ++policySequence;
        publish_shell_policy(saved);
        if(saved.target.kind==L"file"){
            processor_result(zh?L"前处理规则已保存，将在约 30 秒后自动重新处理并上传该文件（期间可继续调整或撤销）。":
                L"Rule saved. This file will be re-processed and uploaded in about 30 seconds unless you change it again.",true);
        }else{
            processor_result(zh?L"前处理规则已保存，已立即对新写入文件生效。如需重传已有文件，请右键目录选择「立即一致化目录前处理状态」。":
                L"Rule saved and active immediately for new files. Right-click the folder and choose 'Reconcile folder preprocessor state now' to re-upload existing files.",true);
        }
        refresh_preprocessors_page();
        co_return;
    }catch(...){}
    try{co_await ui;if(!quitting)processor_prompt(uncertain);}catch(...){}
}
winrt::fire_and_forget reconcile_directory_processors(std::wstring path){
    auto lifetime=get_strong();
    winrt::apartment_context ui;
    const bool zh=ui::chinese();
    auto failed=zh?L"无法启动目录前处理一致化。请检查工作区连接状态后重试。":
        L"Couldn't start folder preprocessor reconciliation. Check workspace connection and try again.";
    try{
        if(quitting||rebuilding||!child||WaitForSingleObject(child,0)!=WAIT_TIMEOUT){
            processor_prompt(failed);co_return;
        }
        auto req=shell_policy_request(path);
        req.verb=processor_policy_ui::CliVerb::ReconcileDirectory;
        co_await winrt::resume_background();
        std::string response;
        std::wstring error;
        auto json=processor_policy_ui::build_ipc_policy_request(req);
        bool ok=desktop_ipc::processor_policy_json(json,response,error,60000);
        co_await ui;
        if(quitting)co_return;
        if(!ok){
            processor_prompt(failed);co_return;
        }
        processor_result(zh?L"已开始一致化目录前处理状态，将仅重新处理并上传状态不一致的已有文件。":
            L"Started reconciling folder preprocessor state. Only existing files that differ from current rules will be re-processed and uploaded.",true);
        co_return;
    }catch(...){}
    try{co_await ui;if(!quitting)processor_prompt(failed);}catch(...){}
}
