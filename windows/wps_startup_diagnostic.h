#pragma once
#include <string>
#include <string_view>
#include <utility>
#include <array>

// Only fixed protocol names map to UI messages. No provider message, ID,
// path, HTTP response or arbitrary JSON field is displayed or logged here.
namespace wps_startup_ui {
enum class Kind{Stage,Error,Retry,Warning};
inline wchar_t const* stage_text(std::wstring_view key){
    static constexpr std::pair<std::wstring_view,wchar_t const*> stages[]={
        {L"environment",L"Preparing the local environment"},
        {L"configuration",L"Reading the WPS storage configuration"},
        {L"options",L"Validating WPS synchronization options"},
        {L"registration",L"Registering the synchronization workspace"},
        {L"workspace",L"Opening the local workspace"},
        {L"session-configuration",L"Preparing the WPS sign-in configuration"},
        {L"sign-in",L"Signing in to WPS 365"},
        {L"spaces",L"Listing authorized WPS spaces"},
        {L"scope",L"Verifying the selected WPS folders"},
        {L"binding",L"Checking the selected scope and account identity"},
        {L"index",L"Opening the WPS synchronization index"},
        {L"transforms",L"Checking workspace preprocessing settings"},
        {L"cloud-provider",L"Preparing Files On-Demand"},
        {L"synchronization",L"Starting synchronization"}
    };
    for(auto const& item:stages)if(key==item.first)return item.second;
    return nullptr;
}
inline wchar_t const* code_text(std::wstring_view key){
    static constexpr std::pair<std::wstring_view,wchar_t const*> codes[]={
        {L"environment-unavailable",L"The local environment could not be prepared."},
        {L"configuration-invalid",L"The WPS storage configuration is missing or invalid."},
        {L"options-invalid",L"The WPS synchronization options are invalid."},
        {L"registration-failed",L"The workspace could not be registered. Check for an existing workspace registration."},
        {L"workspace-unavailable",L"CloudSync could not open the local workspace or index directory."},
        {L"session-configuration-invalid",L"CloudSync could not prepare the saved WPS sign-in configuration."},
        {L"sign-in-failed",L"CloudSync could not verify the WPS sign-in."},
        {L"list-spaces-failed",L"CloudSync could not list the authorized WPS spaces."},
        {L"scope-unverified",L"CloudSync could not verify the selected WPS folder scope."},
        {L"binding-invalid",L"CloudSync could not verify the workspace identity."},
        {L"index-unavailable",L"CloudSync could not open or read the WPS synchronization index."},
        {L"transform-invalid",L"CloudSync could not verify preprocessing settings for the workspace."},
        {L"cloud-provider-unavailable",L"The Files On-Demand provider could not be prepared."},
        {L"synchronization-failed",L"The synchronization attempt failed."},
        {L"authentication-required",L"WPS sign-in needs to be renewed through the normal sign-in setup."},
        {L"access-denied",L"Access was denied. Check access permissions before retrying."},
        {L"network-unavailable",L"The WPS network request could not connect or timed out."},
        {L"request-failed",L"A WPS service request failed."},
        {L"metadata-invalid",L"WPS returned invalid or inconsistent file information."},
        {L"identity-invalid",L"WPS did not confirm the selected item's identity."},
        {L"selection-group-mismatch",L"The selected WPS folder belongs to a different group."},
        {L"selection-not-folder",L"The selected WPS item is not a folder."},
        {L"selection-type-unconfirmed",L"WPS could not confirm that the selected item is a folder."},
        {L"selection-parent-missing",L"WPS omitted the folder type and parent; the selected folder cannot be safely verified."},
        {L"scope-unavailable",L"The selected WPS scope is not accessible."},
        {L"reserved-root-name",L"A selected folder uses CloudSync's reserved local metadata name."},
        {L"state-binding-mismatch",L"This index belongs to a different account or selection. Use the original selection or a new index directory."},
        {L"transform-mismatch",L"This index uses different preprocessing settings. Restore its original settings or use a new index directory."}
    };
    for(auto const& item:codes)if(key==item.first)return item.second;
    return nullptr;
}
struct State {
    std::wstring stage,code;
    bool terminal=false,retrying=false,cloudFallback=false;
    void reset(){stage.clear();code.clear();terminal=retrying=cloudFallback=false;}
    bool accept(Kind kind,std::wstring_view backend,std::wstring_view next,std::wstring_view reason={}){
        if(backend!=L"wps"||!stage_text(next))return false;
        if(kind!=Kind::Stage&&!code_text(reason))return false;
        if(kind==Kind::Warning){
            if(next!=L"cloud-provider"||reason!=L"cloud-provider-unavailable")return false;
            cloudFallback=true;return true;
        }
        if(terminal)return false;
        stage=next;
        if(kind==Kind::Stage){code.clear();retrying=false;return true;}
        code=reason;
        terminal=kind==Kind::Error;retrying=kind==Kind::Retry;return true;
    }
    // A following retry attempt must never display the previous attempt's
    // error as if it were newly received.
    void next_attempt(){if(retrying&&!terminal){code.clear();retrying=false;}}
    void success(){stage.clear();code.clear();terminal=retrying=false;}
    wchar_t const* phase()const{return stage_text(stage);}
    wchar_t const* reason()const{return code_text(code);}
};
}
