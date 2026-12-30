#pragma once
// Independent selective-sync draft and directory browser. No product entry
// point is enabled here. The host must provide an already scoped directory
// source and revision-checked transaction service for the same binding.
#include <algorithm>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>
#include "transparent_name_crypt.h"

namespace selection_ui {
enum class Check { Unchecked, Mixed, Checked };
// Backend continuation streams are single-use. Do not queue a new search
// (or clear its loading state) while a prior page request is in flight.
inline constexpr bool search_change_allowed(bool loading,bool committing) { return !loading && !committing; }
static_assert(search_change_allowed(false,false));
static_assert(!search_change_allowed(true,false));
static_assert(!search_change_allowed(false,true));
static_assert(!search_change_allowed(true,true));
inline constexpr bool clear_search_allowed(bool loading,bool committing,bool has_input,bool has_search) {
    return search_change_allowed(loading,committing)&&(has_input||has_search);
}
static_assert(clear_search_allowed(false,false,true,false)); // typed or failed first query
static_assert(clear_search_allowed(false,false,false,true)); // active results, input erased
static_assert(!clear_search_allowed(false,false,false,false));
static_assert(!clear_search_allowed(true,false,true,true));
static_assert(!clear_search_allowed(false,true,true,true));
static_assert(!clear_search_allowed(true,true,true,true));

// A false/absent commit reply does not prove that persistence failed.
// Only a new dialog with a newly read policy may resume editing.
inline constexpr std::wstring_view uncertain_commit_message=L"Unable to confirm whether the selection was saved. Close and reopen to review the current selection.";
inline constexpr bool commit_uncertainty_after(bool already_uncertain,bool confirmed) noexcept {
    return already_uncertain||!confirmed;
}
inline constexpr bool selection_interaction_blocked(bool committing,bool uncertain) noexcept {
    return committing||uncertain;
}
inline constexpr bool selection_close_allowed(bool committing) noexcept {return !committing;}
static_assert(!commit_uncertainty_after(false,true));
static_assert(commit_uncertainty_after(false,false));
static_assert(commit_uncertainty_after(true,true)); // never clear uncertainty in-place
static_assert(!selection_interaction_blocked(false,false));
static_assert(selection_interaction_blocked(true,false));
static_assert(selection_interaction_blocked(false,true));
static_assert(selection_interaction_blocked(true,true));
static_assert(selection_close_allowed(false)&&!selection_close_allowed(true));
static_assert(!search_change_allowed(false,selection_interaction_blocked(false,true)));

inline bool relative_path(std::wstring_view p) {
    if (p.empty()) return true; // logical configured root
    if (p.front()==L'/' || p.back()==L'/' || p.size()>8192) return false;
    for (size_t i=0; i<p.size();) {
        auto j=p.find(L'/',i); if(j==p.npos) j=p.size();
        auto part=p.substr(i,j-i);
        if(part.empty()||part==L"."||part==L".."||part==L".cloudsync-work") return false;
        for(auto c:part) if(c<32||c==L'\\'||c==L':'||c==L'\0') return false;
        i=j+1;
    }
    return true;
}
inline bool subtree(std::wstring_view path,std::wstring_view parent) {
    return parent.empty()||path==parent||(path.size()>parent.size()&&path.starts_with(parent)&&path[parent.size()]==L'/');
}
struct Draft {
    bool default_include=true;
    // Canonical relative folder identity returned by the authorized source.
    // These are draft display decisions; the server validates the proposal.
    std::map<std::wstring,bool> overrides;
    bool effective(std::wstring_view path) const {
        bool included=default_include;size_t length=0;
        for(auto const& [prefix,value]:overrides)
            if(prefix.size()>=length&&subtree(path,prefix)){included=value;length=prefix.size();}
        return included;
    }
    Check check(std::wstring_view path) const {
        auto included=effective(path);
        for(auto const& [prefix,value]:overrides)
            if(prefix!=path&&subtree(prefix,path)&&value!=included)return Check::Mixed;
        return included?Check::Checked:Check::Unchecked;
    }
    void set_subtree(std::wstring const& path,bool include) {
        if(!relative_path(path))throw std::invalid_argument("Invalid folder identity");
        if(path.empty()){default_include=include;overrides.clear();return;}
        for(auto it=overrides.begin();it!=overrides.end();)
            if(subtree(it->first,path))it=overrides.erase(it);else++it;
        if(effective(path)!=include)overrides[path]=include;
    }
    bool operator==(Draft const&) const=default;
};
struct Binding {std::wstring backend,instance,root;bool operator==(Binding const&) const=default;};
struct Proposal {Binding binding;uint64_t expected_revision=0;Draft selection;};
struct Node {
    // cursor is an opaque, server-issued handle; never construct it from
    // the label/path or accept it from an arbitrary editable text control.
    std::wstring cursor,relative,label;
    bool has_children=false;
};
struct Query {std::wstring parent_cursor,continuation,search;};
struct Page {
    // Every response is bound to the same configured backend root AND query.
    Binding binding;
    std::wstring parent_cursor,search;
    std::vector<Node> entries;
    std::wstring continuation;
};
struct Preview {bool accepted=false;std::wstring message;};
struct Commit {bool committed=false;uint64_t revision=0;std::wstring message;};
struct Source {
    Binding binding;
    uint64_t revision=0;
    Node root;
    Draft initial;
    std::function<Page(Query const&)> load;
    std::function<Preview(Proposal const&)> preview;
    std::function<Commit(Proposal const&)> commit;
    std::function<std::wstring(std::wstring_view)> translate;
    std::function<void(std::wstring_view,std::wstring_view,transparent_name_crypt::Mode)> configure_name_cipher;
};
// Keep display order and membership separately; appending a page must not
// scan every folder already displayed. Roll back the index if append fails.
inline void append_unique_cursor(std::vector<std::wstring>& order,std::set<std::wstring>& membership,std::wstring const& cursor){
    auto [it,added]=membership.insert(cursor);if(!added)return;
    try{order.push_back(cursor);}catch(...){membership.erase(it);throw;}
}
struct FolderCache {
    std::map<std::wstring,Node> nodes;
    std::map<std::wstring,std::vector<std::wstring>> children;
    std::map<std::wstring,std::set<std::wstring>> child_membership;
    std::map<std::wstring,std::wstring> continuation;
    std::set<std::wstring> loaded,expanded;
    std::map<std::wstring,std::set<std::wstring>> seen_continuations;
    void add_root(Node const& node) {
        if(node.cursor.empty()||!node.relative.empty())throw std::invalid_argument("Invalid authorized root");
        nodes.emplace(node.cursor,node);
    }
    // Validate the complete page before mutating any cache. A failed or
    // stale page cannot affect the draft or lose existing selections.
    void append(Binding const& binding,Query const& query,Page const& page,bool search=false){
        if(page.binding!=binding||page.parent_cursor!=query.parent_cursor||page.search!=query.search)
            throw std::runtime_error("Folder page does not match the current scope");
        if(page.entries.size()>512)throw std::runtime_error("Folder page exceeds the agreed size");
        auto stream=query.parent_cursor+L"\n"+query.search;
        auto seen=seen_continuations.find(stream);
        if(!page.continuation.empty()&&(page.continuation==query.continuation||
            (!query.continuation.empty()&&seen!=seen_continuations.end()&&seen->second.contains(page.continuation))))
            throw std::runtime_error("Folder pagination did not advance");
        auto parent=nodes.find(query.parent_cursor);
        if(!search&&parent==nodes.end())throw std::runtime_error("Unknown folder cursor");
        std::set<std::wstring> page_keys;
        for(auto const& row:page.entries){
            if(row.cursor.empty()||row.label.empty()||!relative_path(row.relative)||row.relative.empty()||
                !page_keys.insert(row.cursor).second)
                throw std::runtime_error("Invalid or duplicate folder row");
            if(!search){
                auto const& base=parent->second.relative;
                auto prefix=base.empty()?std::wstring{}:base+L"/";
                if(!row.relative.starts_with(prefix)||row.relative.size()<=prefix.size()||
                    row.relative.substr(prefix.size()).find(L'/')!=std::wstring::npos)
                    throw std::runtime_error("Folder page is not a direct child of the authorized parent");
            }
            auto old=nodes.find(row.cursor);
            if(old!=nodes.end()&&old->second.relative!=row.relative)
                throw std::runtime_error("Folder identity changed");
        }
        for(auto const& row:page.entries)nodes.insert_or_assign(row.cursor,row);
        auto& seen_tokens=seen_continuations[stream];if(query.continuation.empty())seen_tokens.clear();
        if(!page.continuation.empty())seen_tokens.insert(page.continuation);
        if(!search){
            auto& list=children[query.parent_cursor];auto& membership=child_membership[query.parent_cursor];
            if(query.continuation.empty()){list.clear();membership.clear();}
            for(auto const& row:page.entries)append_unique_cursor(list,membership,row.cursor);
            continuation[query.parent_cursor]=page.continuation;loaded.insert(query.parent_cursor);
        }
    }
};
struct DisplayProjection {
    std::optional<transparent_name_crypt::NameCipher> cipher;
    bool active() const noexcept { return cipher.has_value(); }
    void clear() noexcept {
        if (cipher) {
            cipher->clear();
            cipher.reset();
        }
    }
    bool apply(
        std::wstring_view password,
        std::wstring_view salt = {},
        transparent_name_crypt::Mode mode = transparent_name_crypt::Mode::Auto)
    {
        clear();
        cipher = transparent_name_crypt::NameCipher::derive(password, salt, mode);
        return cipher.has_value();
    }
    std::wstring label(Node const& node) const {
        if (!cipher || node.relative.empty()) return node.label;
        return cipher->decrypt_segment_lossy(node.label);
    }
    std::wstring relative(Node const& node, FolderCache const& cache) const {
        if (node.relative.empty()) return {};
        if (!cipher) return node.relative;
        std::wstring out;
        size_t start = 0;
        while (start <= node.relative.size()) {
            auto slash = node.relative.find(L'/', start);
            if (slash == std::wstring::npos) slash = node.relative.size();
            auto prefix = node.relative.substr(0, slash);
            std::wstring rawSeg = node.relative.substr(start, slash - start);
            if (prefix == node.relative) {
                rawSeg = node.label;
            } else {
                for (auto const& [_, cached] : cache.nodes) {
                    if (cached.relative == prefix) {
                        rawSeg = cached.label;
                        break;
                    }
                }
            }
            if (!out.empty()) out.push_back(L'/');
            out += cipher->decrypt_segment_lossy(rawSeg);
            if (slash == node.relative.size()) break;
            start = slash + 1;
        }
        return out;
    }
};
} // namespace selection_ui

#ifndef CLOUDSYNC_SELECTION_MODEL_ONLY
// In the product this header is included inside an anonymous namespace.
// Reuse its global SDK projections; never instantiate generated SDK namespaces here.
#ifndef WINRT_Microsoft_UI_Xaml_H
#include <windows.h>
#ifdef GetCurrentTime
#undef GetCurrentTime
#endif
#ifdef GetClassName
#undef GetClassName
#endif
#include <microsoft.ui.xaml.window.h>
#include <winrt/Microsoft.UI.Windowing.h>
#include <winrt/Windows.Foundation.h>
#include <winrt/Microsoft.UI.Xaml.h>
#include <winrt/Microsoft.UI.Xaml.Controls.h>
#include <winrt/Microsoft.UI.Xaml.Controls.Primitives.h>
#include <winrt/Microsoft.UI.Xaml.Automation.h>
#include <winrt/Microsoft.UI.Xaml.Automation.Peers.h>
#include <winrt/Microsoft.UI.Xaml.Input.h>
#include <winrt/Microsoft.UI.Xaml.Markup.h>
#include <winrt/Microsoft.UI.Xaml.Media.h>
#include <winrt/Microsoft.UI.Dispatching.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.System.h>
#endif
namespace selection_ui {
namespace ux=winrt::Microsoft::UI::Xaml;
namespace controls=winrt::Microsoft::UI::Xaml::Controls;
namespace auto_ui=winrt::Microsoft::UI::Xaml::Automation;
using winrt::hstring;
using winrt::box_value;
struct VisibleRow {std::wstring cursor;size_t depth=0;std::optional<size_t> parent_index;};
class Dialog : public std::enable_shared_from_this<Dialog> {
    Source source_;
    Draft draft_;
    FolderCache cache_;
    DisplayProjection display_;
    std::vector<VisibleRow> visible_;
    std::vector<std::wstring> search_rows_;
    std::set<std::wstring> search_membership_;
    std::wstring search_,search_next_,selected_;
    bool restart_search_=false;
    std::set<std::wstring> restart_children_;
    bool loading_=false,committing_=false,commit_uncertain_=false,previewed_=false,closed_=false,refreshing_=false,updatingRows_=false;
    struct Realized {winrt::weak_ref<controls::Grid> grid;size_t depth;};
    std::map<std::wstring,Realized> realized_;
    uint64_t generation_=0;
    controls::TextBox searchBox_{nullptr};
    controls::Expander decryptExpander_{nullptr};
    controls::PasswordBox decryptPassword_{nullptr},decryptSalt_{nullptr};
    controls::ComboBox decryptMode_{nullptr};
    controls::Button applyDecrypt_{nullptr},clearDecrypt_{nullptr};
    controls::TextBlock decryptStatus_{nullptr};
    controls::ProgressBar progress_{nullptr};
    controls::TextBlock status_{nullptr},summary_{nullptr},focusStatus_{nullptr};
    controls::Button expand_{nullptr},collapse_{nullptr},more_{nullptr},include_{nullptr},exclude_{nullptr};
    controls::Button searchButton_{nullptr},clearSearch_{nullptr},all_{nullptr},none_{nullptr};
    controls::Button primary_{nullptr},cancel_{nullptr};
    ux::Window window_{nullptr};
    HWND owner_=nullptr,handle_=nullptr;
    bool owner_disabled_=false;
    winrt::handle finished_;
    static void apply_accent_style(controls::Button const& target) noexcept {
        try{
            if(auto app=ux::Application::Current()){
                if(auto found=app.Resources().TryLookup(box_value(L"AccentButtonStyle"))){
                    if(auto style=found.try_as<ux::Style>())target.Style(style);
                }
            }
        }catch(...){}
    }
    static void apply_secondary_foreground(controls::TextBlock const& target) noexcept {
        try{
            if(auto app=ux::Application::Current()){
                if(auto found=app.Resources().TryLookup(box_value(L"TextFillColorSecondaryBrush"))){
                    if(auto brushObj=found.try_as<ux::Media::Brush>()){target.Foreground(brushObj);return;}
                }
            }
        }catch(...){}
    }
    void release_owner() noexcept {
        if(owner_disabled_&&IsWindow(owner_))EnableWindow(owner_,TRUE);
        owner_disabled_=false;
    }
    static HWND native_handle(ux::Window const& w){
        HWND out{};winrt::check_hresult(w.as<::IWindowNative>()->get_WindowHandle(&out));return out;
    }
    static void apply_window_icon(HWND h) noexcept {
        if(!h)return;
        try{
            auto icon=LoadIconW(GetModuleHandleW(nullptr),MAKEINTRESOURCEW(101));
            if(icon){
                SendMessageW(h,WM_SETICON,ICON_SMALL,reinterpret_cast<LPARAM>(icon));
                SendMessageW(h,WM_SETICON,ICON_BIG,reinterpret_cast<LPARAM>(icon));
            }
        }catch(...){}
    }
    static void apply_title_theme(ux::Window const& w,HWND h,ux::ElementTheme theme) noexcept {
        try{
            using winrt::Microsoft::UI::Windowing::AppWindowTitleBar;
            using winrt::Microsoft::UI::Windowing::TitleBarTheme;
            if(w&&AppWindowTitleBar::IsCustomizationSupported()){
                w.AppWindow().TitleBar().PreferredTheme(theme==ux::ElementTheme::Dark?TitleBarTheme::Dark:TitleBarTheme::Light);
            }
            if(h){
                HMODULE dwm=GetModuleHandleW(L"dwmapi.dll");
                if(!dwm)dwm=LoadLibraryW(L"dwmapi.dll");
                if(dwm){
                    using DwmSetFn=HRESULT(WINAPI*)(HWND,DWORD,LPCVOID,DWORD);
                    if(auto fn=reinterpret_cast<DwmSetFn>(GetProcAddress(dwm,"DwmSetWindowAttribute"))){
                        BOOL dark=theme==ux::ElementTheme::Dark;
                        constexpr DWORD kImmersiveDarkMode=20;
                        fn(h,kImmersiveDarkMode,&dark,sizeof(dark));
                    }
                }
            }
        }catch(...){}
    }
    void set_primary(std::wstring_view text){
        primary_.Content(box_value(label(text)));auto_ui::AutomationProperties::SetName(primary_,label(text));
    }
    std::wstring tr(std::wstring_view s)const{return source_.translate?source_.translate(s):std::wstring(s);}
    hstring label(std::wstring_view s)const{return hstring(tr(s));}
    controls::Button button(std::wstring_view text,wchar_t const* id){
        controls::Button b;b.Content(box_value(label(text)));
        auto_ui::AutomationProperties::SetName(b,label(text));auto_ui::AutomationProperties::SetAutomationId(b,id);
        return b;
    }
    Proposal proposal()const{return {source_.binding,source_.revision,draft_};}
    void invalidate_preview(){
        previewed_=false;set_primary(L"Review changes");
        if(!commit_uncertain_&&status_)status(L"");
    }
    void status(std::wstring const& s){if(status_)status_.Text(hstring(s));}
    std::optional<Node> selected_node()const{
        auto it=cache_.nodes.find(selected_);return it==cache_.nodes.end()?std::nullopt:std::optional<Node>(it->second);
    }
    void append_visible(std::wstring const& key,size_t depth,std::optional<size_t> parent={}){
        auto current=visible_.size();
        visible_.push_back({key,depth,parent});
        if(!cache_.expanded.contains(key))return;
        auto it=cache_.children.find(key);if(it==cache_.children.end())return;
        for(auto const& child:it->second)append_visible(child,depth+1,current);
    }
    // A listing target is either the selected visible row itself or its
    // nearest visible ancestor with an unfinished listing. The parent links
    // come only from the validated FolderCache children used to render rows.
    // This never derives a cursor from editable path input or changes draft.
    std::optional<std::wstring> tree_listing_target() const{
        if(!search_.empty())return {};
        auto selectedIndex=list.SelectedIndex();
        if(selectedIndex<0||static_cast<size_t>(selectedIndex)>=visible_.size())return {};
        auto index=static_cast<size_t>(selectedIndex);
        if(visible_[index].cursor!=selected_)return {};
        for(;;){
            auto const& row=visible_[index];
            if(!cache_.nodes.contains(row.cursor))return {};
            auto next=cache_.continuation.find(row.cursor);
            if(restart_children_.contains(row.cursor)||(next!=cache_.continuation.end()&&!next->second.empty()))return row.cursor;
            if(!row.parent_index||*row.parent_index>=index)return {};
            index=*row.parent_index;
        }
    }
    std::wstring display_label(Node const& node)const{return display_.label(node);}
    std::wstring row_caption(Node const& node)const{
        auto shown=display_label(node);
        if(search_.empty()||node.relative.empty())return shown;
        return shown+L" — "+display_.relative(node,cache_);
    }
    void wipe_decrypt_inputs() noexcept {
        display_.clear();
        try{if(decryptPassword_)decryptPassword_.Password(L"");if(decryptSalt_)decryptSalt_.Password(L"");}catch(...){}
    }
    void refresh_decrypt_status(){
        if(!decryptStatus_||!display_.active())return;
        size_t total=0,decrypted=0;
        for(auto const& [_,n]:cache_.nodes){
            if(n.relative.empty())continue;
            ++total;
            if(display_.label(n)!=n.label)++decrypted;
        }
        decryptStatus_.Text(hstring(tr(L"Decryption key active: ")+std::to_wstring(decrypted)+L" / "+std::to_wstring(total)+tr(L" loaded folder(s) decrypted; unmatched folders shown as-is.")));
    }
    winrt::fire_and_forget apply_decrypt(){
        auto self=shared_from_this();
        winrt::apartment_context ui;
        if(self->closed_||self->loading_||self->interaction_blocked())co_return;
        std::wstring pw=self->decryptPassword_?std::wstring(self->decryptPassword_.Password()):std::wstring{};
        std::wstring salt=self->decryptSalt_?std::wstring(self->decryptSalt_.Password()):std::wstring{};
        struct Wipe{std::wstring& a;std::wstring& b;~Wipe(){transparent_name_crypt::wipe_wstring(a);transparent_name_crypt::wipe_wstring(b);}} wipe{pw,salt};
        if(pw.empty()){
            if(!salt.empty()){
                if(self->decryptStatus_)self->decryptStatus_.Text(self->label(L"Enter the decryption key to use with the salt."));
                co_return;
            }
            self->clear_decrypt();
            co_return;
        }
        auto mode=transparent_name_crypt::mode_from_index(self->decryptMode_?self->decryptMode_.SelectedIndex():0);
        auto gen=++self->generation_;
        self->loading_=true;
        if(self->decryptStatus_)self->decryptStatus_.Text(self->label(L"Applying decryption key…"));
        self->refresh_buttons();

        std::optional<transparent_name_crypt::NameCipher> derived;
        bool ok=false;
        co_await winrt::resume_background();
        try{
            derived=transparent_name_crypt::NameCipher::derive(pw,salt,mode);
            if(!derived)throw std::runtime_error("Key derivation failed");
            if(self->source_.configure_name_cipher)self->source_.configure_name_cipher(pw,salt,mode);
            ok=true;
        }catch(...){
            if(derived){derived->clear();derived.reset();}
            ok=false;
        }
        transparent_name_crypt::wipe_wstring(pw);
        transparent_name_crypt::wipe_wstring(salt);
        co_await ui;
        if(self->closed_||gen!=self->generation_){
            if(derived){derived->clear();derived.reset();}
            co_return;
        }
        self->loading_=false;
        if(ok&&derived){
            self->display_.clear();
            self->display_.cipher=std::move(derived);
            self->refresh_decrypt_status();
            if(!self->commit_uncertain_)self->status(L"");
        }else{
            self->display_.clear();
            if(self->decryptStatus_)self->decryptStatus_.Text(self->label(L"Could not apply decryption key. Showing raw folder names."));
            if(!self->commit_uncertain_)self->status(self->tr(L"Could not apply decryption key. Showing raw folder names."));
        }
        self->update_realized();
    }
    winrt::fire_and_forget clear_decrypt(){
        auto self=shared_from_this();
        winrt::apartment_context ui;
        if(self->closed_||self->loading_||self->interaction_blocked())co_return;
        if(self->decryptPassword_)self->decryptPassword_.Password(L"");
        if(self->decryptSalt_)self->decryptSalt_.Password(L"");
        auto gen=++self->generation_;
        self->loading_=true;
        if(self->decryptStatus_)self->decryptStatus_.Text(self->label(L"Clearing decryption key…"));
        self->refresh_buttons();

        bool ok=true;
        co_await winrt::resume_background();
        try{
            if(self->source_.configure_name_cipher)self->source_.configure_name_cipher(L"",L"",transparent_name_crypt::Mode::Auto);
        }catch(...){ok=false;}
        co_await ui;
        if(self->closed_||gen!=self->generation_)co_return;
        self->loading_=false;
        self->display_.clear();
        if(ok){
            if(self->decryptStatus_)self->decryptStatus_.Text(self->label(L"No decryption key applied. Folder names are shown as-is."));
        }else{
            if(self->decryptStatus_)self->decryptStatus_.Text(self->label(L"Cleared display key locally; helper did not confirm reset."));
            if(!self->commit_uncertain_)self->status(self->tr(L"Cleared display key locally; helper did not confirm reset."));
        }
        self->update_realized();
    }
    bool interaction_blocked()const noexcept{return selection_interaction_blocked(committing_,commit_uncertain_);}
    void refresh_clear_search(){
        clearSearch_.IsEnabled(clear_search_allowed(loading_,interaction_blocked(),!searchBox_.Text().empty(),!search_.empty()));
    }
    void refresh_buttons(){
        if(progress_)progress_.Visibility((loading_||committing_)?ux::Visibility::Visible:ux::Visibility::Collapsed);
        auto node=selected_node();bool available=bool(node)&&!loading_&&!interaction_blocked();
        expand_.IsEnabled(available&&node->has_children&&!cache_.expanded.contains(node->cursor)&&search_.empty());
        collapse_.IsEnabled(available&&cache_.expanded.contains(node->cursor)&&search_.empty());
        auto treeTarget=tree_listing_target();
        bool restart=search_.empty()?(treeTarget&&restart_children_.contains(*treeTarget)):restart_search_;
        bool next=search_.empty()?treeTarget.has_value():(restart||!search_next_.empty());
        auto moreLabel=label(restart?L"Restart listing":L"Load more");
        auto moreName=std::wstring(moreLabel);
        if(treeTarget){auto const& n=cache_.nodes.at(*treeTarget);
            auto shownTarget=display_label(n);
            moreName+=L" — "+(n.relative.empty()?shownTarget:display_.relative(n,cache_));
            if(*treeTarget!=selected_)moreLabel=hstring(std::wstring(moreLabel)+L" — "+shownTarget);
        }
        controls::TextBlock moreText;moreText.Text(moreLabel);moreText.TextTrimming(ux::TextTrimming::CharacterEllipsis);moreText.TextWrapping(ux::TextWrapping::NoWrap);moreText.MaxLines(1);
        more_.Content(moreText);auto_ui::AutomationProperties::SetName(more_,hstring(moreName));
        controls::ToolTipService::SetToolTip(more_,box_value(hstring(moreName)));
        more_.IsEnabled(!loading_&&!interaction_blocked()&&next);
        include_.IsEnabled(bool(node)&&!interaction_blocked());exclude_.IsEnabled(bool(node)&&!interaction_blocked());
        all_.IsEnabled(!interaction_blocked());none_.IsEnabled(!interaction_blocked());
        bool canCrypt=search_change_allowed(loading_,interaction_blocked());
        if(decryptPassword_)decryptPassword_.IsEnabled(canCrypt);
        if(decryptSalt_)decryptSalt_.IsEnabled(canCrypt);
        if(decryptMode_)decryptMode_.IsEnabled(canCrypt);
        if(applyDecrypt_)applyDecrypt_.IsEnabled(canCrypt);
        if(clearDecrypt_)clearDecrypt_.IsEnabled(canCrypt&&(display_.active()||(decryptPassword_&&!decryptPassword_.Password().empty())||(decryptSalt_&&!decryptSalt_.Password().empty())));
        searchBox_.IsEnabled(canCrypt);searchButton_.IsEnabled(canCrypt);refresh_clear_search();
        list.IsEnabled(!interaction_blocked());
        primary_.IsEnabled(!loading_&&!interaction_blocked());
        cancel_.IsEnabled(selection_close_allowed(committing_));
        if(node){
            auto state=draft_.check(node->relative);
            focusStatus_.Text(hstring(row_caption(*node)+L" — "+tr(state==Check::Checked?L"Included":state==Check::Mixed?L"Partially selected":L"Excluded")));
        }else if(!search_.empty()&&search_rows_.empty()&&!loading_&&status_&&status_.Text().empty()){
            focusStatus_.Text(label(search_next_.empty()?L"No matching folders.":L"No matches on this page. Choose Load more to continue."));
        }else focusStatus_.Text(label(L"Choose a folder"));
        summary_.Text(hstring(tr(draft_.default_include?L"Default: include all":L"Default: exclude all")+L" · "+std::to_wstring(draft_.overrides.size())+L" "+tr(L"explicit selections")+L" · "+tr(L"Search")+L": "+(search_.empty()?L"—":search_)));
    }
    void update_row(controls::Grid const& grid,Node const& node,size_t depth) {
        auto parts=grid.Children();
        auto indent=parts.GetAt(0).as<controls::Border>();auto expand=parts.GetAt(1).as<controls::Button>();
        auto check=parts.GetAt(2).as<controls::CheckBox>();auto text=parts.GetAt(3).as<controls::TextBlock>();
        indent.Width(search_.empty()?static_cast<double>(std::min<size_t>(depth,24)*14):0.0);
        bool canExpand=search_.empty()&&node.has_children;
        bool expanded=cache_.expanded.contains(node.cursor);
        expand.Content(box_value(hstring(expanded?L"▾":L"▸")));expand.Opacity(canExpand?1.0:0.0);
        expand.IsEnabled(canExpand&&!loading_&&!interaction_blocked());expand.IsTabStop(canExpand&&!commit_uncertain_);
        auto shownLabel=display_label(node);
        auto_ui::AutomationProperties::SetName(expand,hstring(tr(expanded?L"Collapse folder":L"Expand folder")+L" "+shownLabel));
        auto expected=draft_.check(node.relative);
        if(expected==Check::Mixed)check.IsChecked(nullptr);else check.IsChecked(expected==Check::Checked);
        check.IsEnabled(!interaction_blocked());
        auto state=tr(expected==Check::Checked?L"Included":expected==Check::Mixed?L"Partially selected":L"Excluded");
        auto caption=row_caption(node);
        auto_ui::AutomationProperties::SetName(check,hstring(caption+L" — "+state));
        text.Text(hstring(caption));
        bool wasDecrypted=display_.active()&&!node.relative.empty()&&shownLabel!=node.label;
        auto tip=wasDecrypted?hstring(caption+L"\n"+tr(L"Encrypted name: ")+node.label):hstring(caption);
        controls::ToolTipService::SetToolTip(text,box_value(tip));
        auto_ui::AutomationProperties::SetName(grid,hstring(caption+L" — "+state));
    }
    void update_realized(){
        updatingRows_=true;
        for(auto it=realized_.begin();it!=realized_.end();){
            auto grid=it->second.grid.get();auto const& key=it->first;
            if(!grid||!cache_.nodes.contains(key)){it=realized_.erase(it);continue;}
            update_row(grid,cache_.nodes.at(key),it->second.depth);++it;
        }
        updatingRows_=false;refresh_buttons();
    }
    void row_toggled(controls::CheckBox const& check){
        if(updatingRows_||refreshing_||closed_||!check.Tag())return;
        auto key=std::wstring(winrt::unbox_value<hstring>(check.Tag()));
        auto node=cache_.nodes.find(key);if(node==cache_.nodes.end())return;
        auto expected=draft_.check(node->second.relative);
        auto value=check.IsChecked();
        auto observed=value?(value.Value()?Check::Checked:Check::Unchecked):Check::Mixed;
        if(expected==observed)return;
        if(interaction_blocked()){update_realized();return;}
        // Native controls can cycle checked -> indeterminate; users need a
        // deterministic include/exclude toggle, not a third editable value.
        draft_.set_subtree(node->second.relative,expected!=Check::Checked);
        invalidate_preview();
        auto pos=std::find_if(visible_.begin(),visible_.end(),[&](auto const& row){return row.cursor==key;});
        if(pos!=visible_.end()){selected_=key;list.SelectedIndex(static_cast<int32_t>(pos-visible_.begin()));}
        update_realized(); // do NOT replace ItemsSource or lose scroll/focus
    }
    void row_expand(controls::Button const& button){
        if(loading_||interaction_blocked()||closed_||!button.Tag())return;
        auto key=std::wstring(winrt::unbox_value<hstring>(button.Tag()));
        auto pos=std::find_if(visible_.begin(),visible_.end(),[&](auto const& row){return row.cursor==key;});
        if(pos==visible_.end())return;
        selected_=key;list.SelectedIndex(static_cast<int32_t>(pos-visible_.begin()));
        if(cache_.expanded.contains(key))collapse_selected();else expand_selected();
    }
    void container_changing(controls::ContainerContentChangingEventArgs const& args){
        auto element=args.ItemContainer().ContentTemplateRoot().try_as<controls::Grid>();
        if(args.InRecycleQueue()){
            if(element&&element.Tag()){
                auto key=std::wstring(winrt::unbox_value<hstring>(element.Tag()));
                auto old=realized_.find(key);if(old!=realized_.end()&&old->second.grid.get()==element)realized_.erase(old);
            }
            return;
        }
        if(!element){
            if(args.Phase()==0){
                auto weak=weak_from_this();
                args.RegisterUpdateCallback(1,[weak](auto&&,auto&& next){if(auto self=weak.lock())self->container_changing(next);});
            }
            return;
        }
        auto index=args.ItemIndex();
        if(index<0||static_cast<size_t>(index)>=visible_.size())return;
        auto key=std::wstring(winrt::unbox_value<hstring>(args.Item()));
        if(visible_[static_cast<size_t>(index)].cursor!=key||!cache_.nodes.contains(key))return;
        auto parts=element.Children();
        if(parts.Size()!=4)return;
        auto expand=parts.GetAt(1).as<controls::Button>();auto check=parts.GetAt(2).as<controls::CheckBox>();
        if(!element.Tag()){
            auto weak=weak_from_this();
            expand.Click([weak](winrt::Windows::Foundation::IInspectable const& sender,auto&&){if(auto self=weak.lock())self->row_expand(sender.as<controls::Button>());});
            auto onToggle=[weak](winrt::Windows::Foundation::IInspectable const& sender,auto&&){if(auto self=weak.lock())self->row_toggled(sender.as<controls::CheckBox>());};
            check.Checked(onToggle);check.Unchecked(onToggle);check.Indeterminate(onToggle);
        }else{
            auto previous=std::wstring(winrt::unbox_value<hstring>(element.Tag()));
            auto old=realized_.find(previous);if(old!=realized_.end()&&old->second.grid.get()==element)realized_.erase(old);
        }
        auto tag=box_value(hstring(key));
        element.Tag(tag);expand.Tag(tag);check.Tag(tag);
        auto depth=visible_[static_cast<size_t>(index)].depth;
        realized_[key]={winrt::make_weak(element),depth};
        updatingRows_=true;update_row(element,cache_.nodes.at(key),depth);updatingRows_=false;
        args.Handled(true);
    }
    void render(bool preserveFocus=false){
        auto priorSelection=selected_;visible_.clear();
        if(search_.empty())append_visible(source_.root.cursor,0);
        else for(auto const& key:search_rows_)visible_.push_back({key,0});
        auto items=winrt::single_threaded_observable_vector<winrt::Windows::Foundation::IInspectable>();
        int32_t selectedIndex=-1;int32_t index=0;
        for(auto const& row:visible_){
            items.Append(box_value(hstring(row.cursor)));if(row.cursor==priorSelection)selectedIndex=index;++index;
        }
        refreshing_=true;realized_.clear();list.ItemsSource(items);
        if(selectedIndex<0&&!visible_.empty())selectedIndex=0;
        list.SelectedIndex(selectedIndex);selected_=selectedIndex>=0?visible_[static_cast<size_t>(selectedIndex)].cursor:L"";
        refreshing_=false;refresh_buttons();
        if(preserveFocus&&selectedIndex>=0){
            auto weak=weak_from_this();auto key=selected_;
            list.DispatcherQueue().TryEnqueue([weak,key]{if(auto self=weak.lock()){
                if(self->closed_||key!=self->selected_)return;
                auto index=self->list.SelectedIndex();if(index<0)return;
                auto item=self->list.Items().GetAt(static_cast<uint32_t>(index));
                self->list.ScrollIntoView(item);
                if(auto c=self->list.ContainerFromIndex(index).try_as<controls::Control>())c.Focus(ux::FocusState::Programmatic);
                else self->list.Focus(ux::FocusState::Programmatic);
            }});
        }
    }
    void edit(bool include){
        if(interaction_blocked())return;
        if(auto node=selected_node()){draft_.set_subtree(node->relative,include);invalidate_preview();update_realized();}
    }
    void set_all(bool include){if(interaction_blocked())return;draft_.set_subtree(L"",include);invalidate_preview();update_realized();}
    // The service consumes a continuation even if the page subsequently fails.
    // Keep displayed rows and draft; only a new first page can recover it.
    void mark_page_retry(Query const& query,bool search){
        if(search){
            if(!search_.empty()&&(!query.continuation.empty()||!search_next_.empty()))restart_search_=true;
        }else if(!query.continuation.empty())restart_children_.insert(query.parent_cursor);
    }
    winrt::fire_and_forget request(Query query,bool search,bool replace){
        auto self=shared_from_this();winrt::apartment_context ui;
        if(commit_uncertain_)co_return;
        auto gen=++generation_;loading_=true;status(tr(L"Loading folders…"));refresh_buttons();
        std::optional<Page> answer;
        try{co_await winrt::resume_background();answer=source_.load(query);}catch(...){}
        co_await ui;
        if(closed_||gen!=generation_)co_return;
        loading_=false;
        if(!answer){mark_page_retry(query,search);status(tr(L"Could not load folders. Existing selections were kept. Try again."));refresh_buttons();co_return;}
        try{
            cache_.append(source_.binding,query,*answer,search);
            refresh_decrypt_status();
            if(search){
                if(replace){search_rows_.clear();search_membership_.clear();}
                for(auto const& node:answer->entries)append_unique_cursor(search_rows_,search_membership_,node.cursor);
                search_=query.search;search_next_=answer->continuation;restart_search_=false;
            }else {cache_.expanded.insert(query.parent_cursor);restart_children_.erase(query.parent_cursor);}
            status(L"");render(!search);
        }catch(...){mark_page_retry(query,search);status(tr(L"Folder response did not match this workspace. Existing selections were kept."));refresh_buttons();}
    }
    void expand_selected(){
        if(interaction_blocked()||loading_||!search_.empty())return;
        if(auto node=selected_node();node&&node->has_children){
            if(cache_.loaded.contains(node->cursor)){cache_.expanded.insert(node->cursor);render(true);}
            else request({node->cursor,L"",L""},false,true);
        }
    }
    void collapse_selected(){if(closed_||loading_||interaction_blocked()||!search_.empty())return;cache_.expanded.erase(selected_);render(true);}
    void more(){
        if(interaction_blocked()||loading_)return;
        if(!search_.empty()){
            if(restart_search_)request({source_.root.cursor,L"",search_},true,true);
            else if(!search_next_.empty())request({source_.root.cursor,search_next_,search_},true,false);
        }else if(auto target=tree_listing_target()){
            if(restart_children_.contains(*target))request({*target,L"",L""},false,true);
            else if(cache_.continuation.contains(*target)&&!cache_.continuation.at(*target).empty())
                request({*target,cache_.continuation.at(*target),L""},false,false);
        }
    }
    void do_search(){
        if(!search_change_allowed(loading_,interaction_blocked()))return;
        auto text=std::wstring(searchBox_.Text());if(text.empty()){clear_search();return;}
        if(text.size()>256){status(tr(L"Search is too long."));return;}
        request({source_.root.cursor,L"",text},true,true);
    }
    void clear_search(){if(!search_change_allowed(loading_,interaction_blocked()))return;++generation_;loading_=false;search_.clear();search_next_.clear();search_rows_.clear();search_membership_.clear();restart_search_=false;searchBox_.Text(L"");status(L"");render();}
    winrt::fire_and_forget review(){
        auto self=shared_from_this();
        if(closed_||loading_||interaction_blocked())co_return;
        winrt::apartment_context ui;auto candidate=proposal();
        committing_=true;status(tr(previewed_?L"Saving folder selection…":L"Reviewing folder selection…"));refresh_buttons();
        if(!previewed_){
            std::optional<Preview> preview;
            try{co_await winrt::resume_background();preview=source_.preview(candidate);}catch(...){}
            co_await ui;committing_=false;
            if(!closed_&&preview&&preview->accepted){
                previewed_=true;status(preview->message);set_primary(L"Save selection");
            }else if(!closed_)status(preview&&!preview->message.empty()?preview->message:tr(L"Unable to review selection. No changes saved."));
        }else{
            std::optional<Commit> commit;
            try{co_await winrt::resume_background();commit=source_.commit(candidate);}catch(...){}
            co_await ui;committing_=false;
            if(!closed_&&commit&&commit->committed){saved=true;window_.Close();}
            else if(!closed_){
                // A negative/absent response has no typed proof of noncommit.
                // Retain the draft for inspection, but no more operations.
                commit_uncertain_=commit_uncertainty_after(commit_uncertain_,false);
                previewed_=false;
                status(tr(uncertain_commit_message));
                cancel_.Content(box_value(label(L"Close")));
                auto_ui::AutomationProperties::SetName(cancel_,label(L"Close"));
                update_realized();
            }
        }
        if(!closed_)refresh_buttons();
    }
public:
    controls::ListView list;
    bool saved=false;
    bool commit_outcome_uncertain()const noexcept{return commit_uncertain_;}
    explicit Dialog(Source source):source_(std::move(source)),draft_(source_.initial){
        if(!source_.load||!source_.preview||!source_.commit||source_.binding.backend.empty()||source_.binding.instance.empty()||source_.binding.root.empty())
            throw std::invalid_argument("Selective sync source is not configured");
        cache_.add_root(source_.root);
    }
    Draft const& draft() const{return draft_;}
    size_t visible_count()const{return visible_.size();}
    DisplayProjection const& display_projection()const noexcept{return display_;}
    ~Dialog(){wipe_decrypt_inputs();release_owner();}
    ux::Window window()const{return window_;}
    HWND window_handle()const noexcept{return handle_;}
    ux::DependencyObject content()const{return window_.Content().as<ux::DependencyObject>();}
    std::wstring primary_text()const{return std::wstring(winrt::unbox_value<hstring>(primary_.Content()));}
    void initialize(ux::Window const& owner){
        if(window_)throw std::invalid_argument("Selector window is already initialized");
        auto weak=weak_from_this();
        owner_=native_handle(owner);
        if(!owner_||!IsWindow(owner_))throw std::invalid_argument("Selector owner is unavailable");
        finished_.attach(CreateEventW(nullptr,TRUE,FALSE,nullptr));
        if(!finished_)winrt::throw_last_error();
        window_=ux::Window();handle_=native_handle(window_);
        if(!handle_||handle_==owner_)throw std::runtime_error("Selector requires a distinct HWND");
        SetLastError(ERROR_SUCCESS);
        if(!SetWindowLongPtrW(handle_,GWLP_HWNDPARENT,reinterpret_cast<LONG_PTR>(owner_))&&GetLastError()!=ERROR_SUCCESS)
            winrt::throw_last_error();
        auto aw=window_.AppWindow();
        auto dpi=GetDpiForWindow(owner_);if(!dpi)dpi=96;
        RECT parent{};
        MONITORINFO monitor{sizeof(monitor)};
        const bool hasMonitor=GetMonitorInfoW(MonitorFromWindow(owner_,MONITOR_DEFAULTTONEAREST),&monitor)!=0;
        const int workWidth=hasMonitor?std::max<int>(1,monitor.rcWork.right-monitor.rcWork.left):0;
        const int workHeight=hasMonitor?std::max<int>(1,monitor.rcWork.bottom-monitor.rcWork.top):0;
        if(auto presenter=aw.Presenter().try_as<winrt::Microsoft::UI::Windowing::OverlappedPresenter>()){
            presenter.IsResizable(true);presenter.IsMinimizable(false);
            int minW=MulDiv(520,static_cast<int>(dpi),96);
            int minH=MulDiv(480,static_cast<int>(dpi),96);
            if(workWidth>0)minW=std::min(minW,workWidth);
            if(workHeight>0)minH=std::min(minH,workHeight);
            presenter.PreferredMinimumWidth(box_value(static_cast<int32_t>(minW)).as<winrt::Windows::Foundation::IReference<int32_t>>());
            presenter.PreferredMinimumHeight(box_value(static_cast<int32_t>(minH)).as<winrt::Windows::Foundation::IReference<int32_t>>());
        }
        if(GetWindowRect(owner_,&parent)&&hasMonitor){
            auto const& work=monitor.rcWork;
            int w=std::min<int>(MulDiv(740,static_cast<int>(dpi),96),workWidth);
            int h=std::min<int>(MulDiv(700,static_cast<int>(dpi),96),workHeight);
            int x=std::clamp<int>(parent.left+(parent.right-parent.left-w)/2,work.left,work.right-w);
            int y=std::clamp<int>(parent.top+(parent.bottom-parent.top-h)/2,work.top,work.bottom-h);
            aw.MoveAndResize({x,y,w,h});
        }
        window_.Title(label(L"Choose folders to synchronize"));
        auto grid=controls::Grid();grid.RowSpacing(8);grid.Padding({16,12,16,12});
        if(auto ownerRoot=owner.Content().try_as<ux::FrameworkElement>()){
            grid.RequestedTheme(ownerRoot.ActualTheme());
        }
        apply_window_icon(handle_);
        apply_title_theme(window_,handle_,grid.ActualTheme());
        grid.ActualThemeChanged([weak](ux::FrameworkElement const& el,auto&&){
            if(auto self=weak.lock();self&&!self->closed_&&self->window_){
                apply_title_theme(self->window_,self->handle_,el.ActualTheme());
            }
        });
        for(auto type:{ux::GridUnitType::Auto,ux::GridUnitType::Auto,ux::GridUnitType::Star,ux::GridUnitType::Auto,ux::GridUnitType::Auto}){
            controls::RowDefinition row;row.Height({1,type});grid.RowDefinitions().Append(row);
        }
        controls::StackPanel searchBar;searchBar.Orientation(controls::Orientation::Vertical);searchBar.Spacing(6);
        auto searchLine=controls::Grid();searchLine.ColumnSpacing(6);
        {controls::ColumnDefinition c0;c0.Width({1,ux::GridUnitType::Star});searchLine.ColumnDefinitions().Append(c0);}
        {controls::ColumnDefinition c1;c1.Width({1,ux::GridUnitType::Auto});searchLine.ColumnDefinitions().Append(c1);}
        {controls::ColumnDefinition c2;c2.Width({1,ux::GridUnitType::Auto});searchLine.ColumnDefinitions().Append(c2);}
        searchBox_=controls::TextBox();searchBox_.PlaceholderText(label(L"Search authorized folders"));searchBox_.MaxLength(256);
        auto_ui::AutomationProperties::SetAutomationId(searchBox_,L"SelectiveFolderSearch");
        auto_ui::AutomationProperties::SetName(searchBox_,label(L"Search authorized folders"));
        searchButton_=button(L"Search",L"SelectiveSearch");
        clearSearch_=button(L"Clear search",L"SelectiveClearSearch");
        controls::Grid::SetColumn(searchBox_,0);controls::Grid::SetColumn(searchButton_,1);controls::Grid::SetColumn(clearSearch_,2);
        searchLine.Children().Append(searchBox_);searchLine.Children().Append(searchButton_);searchLine.Children().Append(clearSearch_);
        searchBar.Children().Append(searchLine);

        decryptExpander_=controls::Expander();
        decryptExpander_.Header(box_value(label(L"Optional: decrypt encrypted folder names")));
        decryptExpander_.HorizontalAlignment(ux::HorizontalAlignment::Stretch);
        decryptExpander_.HorizontalContentAlignment(ux::HorizontalAlignment::Stretch);
        decryptExpander_.IsExpanded(false);
        auto_ui::AutomationProperties::SetAutomationId(decryptExpander_,L"SelectiveDecryptExpander");
        controls::StackPanel decryptBody;decryptBody.Spacing(6);decryptBody.Padding({0,0,8,0});
        auto decryptNote=controls::TextBlock();decryptNote.TextWrapping(ux::TextWrapping::Wrap);decryptNote.FontSize(12);
        apply_secondary_foreground(decryptNote);
        decryptNote.Text(label(L"For rclone / OpenList transparent encryption: enter the key to display readable folder names. Leave empty to display raw names as-is; unencrypted folders stay unchanged."));
        decryptBody.Children().Append(decryptNote);
        auto keyInputs=controls::Grid();keyInputs.ColumnSpacing(6);
        for(int i=0;i<2;++i){controls::ColumnDefinition col;col.Width({1,ux::GridUnitType::Star});keyInputs.ColumnDefinitions().Append(col);}
        decryptPassword_=controls::PasswordBox();decryptPassword_.PlaceholderText(label(L"Decryption key (optional)"));
        decryptPassword_.PasswordRevealMode(controls::PasswordRevealMode::Peek);decryptPassword_.MaxLength(4096);
        auto_ui::AutomationProperties::SetAutomationId(decryptPassword_,L"SelectiveDecryptPassword");
        auto_ui::AutomationProperties::SetName(decryptPassword_,label(L"Decryption key (optional)"));
        decryptSalt_=controls::PasswordBox();decryptSalt_.PlaceholderText(label(L"Optional salt (password2)"));
        decryptSalt_.PasswordRevealMode(controls::PasswordRevealMode::Peek);decryptSalt_.MaxLength(4096);
        auto_ui::AutomationProperties::SetAutomationId(decryptSalt_,L"SelectiveDecryptSalt");
        auto_ui::AutomationProperties::SetName(decryptSalt_,label(L"Optional salt (password2)"));
        controls::Grid::SetColumn(decryptSalt_,1);
        keyInputs.Children().Append(decryptPassword_);keyInputs.Children().Append(decryptSalt_);
        decryptBody.Children().Append(keyInputs);
        auto keyActions=controls::Grid();keyActions.ColumnSpacing(6);
        controls::ColumnDefinition modeCol;modeCol.Width({2,ux::GridUnitType::Star});keyActions.ColumnDefinitions().Append(modeCol);
        for(int i=0;i<2;++i){controls::ColumnDefinition col;col.Width({1,ux::GridUnitType::Star});keyActions.ColumnDefinitions().Append(col);}
        decryptMode_=controls::ComboBox();decryptMode_.HorizontalAlignment(ux::HorizontalAlignment::Stretch);
        for(auto item:{L"Auto (rclone / OpenList)",L"Standard · Base32",L"Standard · Base64",L"Standard · Base32768",L"Obfuscate"})
            decryptMode_.Items().Append(box_value(label(item)));
        decryptMode_.SelectedIndex(0);
        auto_ui::AutomationProperties::SetAutomationId(decryptMode_,L"SelectiveDecryptMode");
        auto_ui::AutomationProperties::SetName(decryptMode_,label(L"Filename encryption format"));
        applyDecrypt_=button(L"Apply key",L"SelectiveApplyDecrypt");applyDecrypt_.HorizontalAlignment(ux::HorizontalAlignment::Stretch);
        clearDecrypt_=button(L"Clear key",L"SelectiveClearDecrypt");clearDecrypt_.HorizontalAlignment(ux::HorizontalAlignment::Stretch);
        controls::Grid::SetColumn(applyDecrypt_,1);controls::Grid::SetColumn(clearDecrypt_,2);
        keyActions.Children().Append(decryptMode_);keyActions.Children().Append(applyDecrypt_);keyActions.Children().Append(clearDecrypt_);
        decryptBody.Children().Append(keyActions);
        decryptStatus_=controls::TextBlock();decryptStatus_.TextWrapping(ux::TextWrapping::Wrap);decryptStatus_.FontSize(12);
        decryptStatus_.IsTextSelectionEnabled(true);
        decryptStatus_.Text(label(L"No decryption key applied. Folder names are shown as-is."));
        auto_ui::AutomationProperties::SetAutomationId(decryptStatus_,L"SelectiveDecryptStatus");
        auto_ui::AutomationProperties::SetLiveSetting(decryptStatus_,auto_ui::Peers::AutomationLiveSetting::Polite);
        decryptBody.Children().Append(decryptStatus_);
        controls::ScrollViewer decryptScroll;
        decryptScroll.MaxHeight(110);
        decryptScroll.VerticalScrollBarVisibility(controls::ScrollBarVisibility::Auto);
        decryptScroll.HorizontalScrollBarVisibility(controls::ScrollBarVisibility::Disabled);
        decryptScroll.Content(decryptBody);
        decryptExpander_.Content(decryptScroll);
        searchBar.Children().Append(decryptExpander_);
        grid.Children().Append(searchBar);

        controls::StackPanel actionStrip;actionStrip.Spacing(6);
        auto navRow=controls::Grid();navRow.ColumnSpacing(6);
        for(int i=0;i<3;++i){controls::ColumnDefinition column;column.Width({1,ux::GridUnitType::Star});navRow.ColumnDefinitions().Append(column);}
        expand_=button(L"Expand",L"SelectiveExpand");collapse_=button(L"Collapse",L"SelectiveCollapse");
        more_=button(L"Load more",L"SelectiveMore");
        int navIdx=0;for(auto const& b:{expand_,collapse_,more_}){b.HorizontalAlignment(ux::HorizontalAlignment::Stretch);controls::Grid::SetColumn(b,navIdx++);navRow.Children().Append(b);}
        actionStrip.Children().Append(navRow);

        auto selRow=controls::Grid();selRow.ColumnSpacing(6);
        for(int i=0;i<4;++i){controls::ColumnDefinition column;column.Width({1,ux::GridUnitType::Star});selRow.ColumnDefinitions().Append(column);}
        include_=button(L"Include",L"SelectiveInclude");exclude_=button(L"Exclude",L"SelectiveExclude");
        all_=button(L"Include all",L"SelectiveAll");none_=button(L"Exclude all",L"SelectiveNone");
        int selIdx=0;for(auto const& b:{include_,exclude_,all_,none_}){b.HorizontalAlignment(ux::HorizontalAlignment::Stretch);controls::Grid::SetColumn(b,selIdx++);selRow.Children().Append(b);}
        actionStrip.Children().Append(selRow);

        progress_=controls::ProgressBar();
        progress_.IsIndeterminate(true);
        progress_.Visibility(ux::Visibility::Collapsed);
        actionStrip.Children().Append(progress_);

        controls::Grid::SetRow(actionStrip,1);grid.Children().Append(actionStrip);
        // ListView's default ItemsStackPanel virtualizes within this bounded
        // viewport. Do not wrap it in an unbounded outer ScrollViewer.
        list.SelectionMode(controls::ListViewSelectionMode::Single);
        list.MinHeight(96);
        auto weakDecryptScroll=winrt::make_weak(decryptScroll);
        auto weakList=winrt::make_weak(list);
        grid.SizeChanged([weakDecryptScroll,weakList](auto&&,ux::SizeChangedEventArgs const& args){
            const double h=static_cast<double>(args.NewSize().Height);
            if(!(h>0.0))return;
            if(auto ds=weakDecryptScroll.get())ds.MaxHeight(std::clamp(h*0.20,72.0,110.0));
            if(auto lv=weakList.get())lv.MinHeight(std::clamp(h*0.18,72.0,96.0));
        });
        list.ItemTemplate(ux::Markup::XamlReader::Load(LR"xaml(
            <DataTemplate xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation">
              <Grid ColumnSpacing="4">
                <Grid.ColumnDefinitions><ColumnDefinition Width="Auto"/><ColumnDefinition Width="Auto"/><ColumnDefinition Width="Auto"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
                <Border Grid.Column="0"/>
                <Button Grid.Column="1" Width="34" Height="34" Padding="0" AutomationProperties.AutomationId="SelectiveRowExpand"/>
                <CheckBox Grid.Column="2" Width="36" MinWidth="36" IsThreeState="True" AutomationProperties.AutomationId="SelectiveRowCheck"/>
                <TextBlock Grid.Column="3" VerticalAlignment="Center" TextTrimming="CharacterEllipsis"/>
              </Grid>
            </DataTemplate>)xaml").as<ux::DataTemplate>());
        list.ContainerContentChanging([weak](auto&&,controls::ContainerContentChangingEventArgs const& args){if(auto self=weak.lock())self->container_changing(args);});
        auto_ui::AutomationProperties::SetAutomationId(list,L"SelectiveFolderList");
        auto_ui::AutomationProperties::SetName(list,label(L"Folder list"));
        controls::Grid::SetRow(list,2);grid.Children().Append(list);
        auto details=controls::StackPanel();details.Spacing(4);
        focusStatus_=controls::TextBlock();focusStatus_.TextWrapping(ux::TextWrapping::Wrap);focusStatus_.IsTextSelectionEnabled(true);
        auto_ui::AutomationProperties::SetLiveSetting(focusStatus_,auto_ui::Peers::AutomationLiveSetting::Polite);
        summary_=controls::TextBlock();summary_.TextWrapping(ux::TextWrapping::Wrap);summary_.FontSize(12);summary_.IsTextSelectionEnabled(true);
        apply_secondary_foreground(summary_);
        auto_ui::AutomationProperties::SetLiveSetting(summary_,auto_ui::Peers::AutomationLiveSetting::Polite);
        status_=controls::TextBlock();status_.TextWrapping(ux::TextWrapping::Wrap);status_.IsTextSelectionEnabled(true);
        auto_ui::AutomationProperties::SetLiveSetting(status_,auto_ui::Peers::AutomationLiveSetting::Polite);
        details.Children().Append(focusStatus_);details.Children().Append(summary_);details.Children().Append(status_);
        auto note=controls::TextBlock();note.TextWrapping(ux::TextWrapping::Wrap);note.FontSize(12);
        apply_secondary_foreground(note);
        note.Text(label(L"Changing selection does not delete files on either side. Existing manual exclusions remain in effect."));
        details.Children().Append(note);controls::Grid::SetRow(details,3);grid.Children().Append(details);
        auto footer=controls::StackPanel();footer.Orientation(controls::Orientation::Horizontal);
        footer.Spacing(8);footer.HorizontalAlignment(ux::HorizontalAlignment::Right);
        primary_=button(L"Review changes",L"SelectiveReviewSave");apply_accent_style(primary_);
        cancel_=button(L"Cancel",L"SelectiveCancel");
        footer.Children().Append(primary_);footer.Children().Append(cancel_);controls::Grid::SetRow(footer,4);grid.Children().Append(footer);
        window_.Content(grid);
        searchButton_.Click([weak](auto&&,auto&&){if(auto self=weak.lock())self->do_search();});
        clearSearch_.Click([weak](auto&&,auto&&){if(auto self=weak.lock())self->clear_search();});
        searchBox_.TextChanged([weak](auto&&,auto&&){if(auto self=weak.lock();self&&!self->closed_)self->refresh_clear_search();});
        applyDecrypt_.Click([weak](auto&&,auto&&){if(auto self=weak.lock())self->apply_decrypt();});
        clearDecrypt_.Click([weak](auto&&,auto&&){if(auto self=weak.lock())self->clear_decrypt();});
        auto onCryptInputChanged=[weak](auto&&,auto&&){if(auto self=weak.lock();self&&!self->closed_)self->refresh_buttons();};
        decryptPassword_.PasswordChanged(onCryptInputChanged);
        decryptSalt_.PasswordChanged(onCryptInputChanged);
        auto onCryptEnter=[weak](auto&&,ux::Input::KeyRoutedEventArgs const& e){
            if(e.Key()==winrt::Windows::System::VirtualKey::Enter){if(auto self=weak.lock())self->apply_decrypt();e.Handled(true);}
        };
        decryptPassword_.KeyDown(onCryptEnter);
        decryptSalt_.KeyDown(onCryptEnter);
        all_.Click([weak](auto&&,auto&&){if(auto self=weak.lock())self->set_all(true);});
        none_.Click([weak](auto&&,auto&&){if(auto self=weak.lock())self->set_all(false);});
        expand_.Click([weak](auto&&,auto&&){if(auto self=weak.lock())self->expand_selected();});
        collapse_.Click([weak](auto&&,auto&&){if(auto self=weak.lock())self->collapse_selected();});
        include_.Click([weak](auto&&,auto&&){if(auto self=weak.lock())self->edit(true);});
        exclude_.Click([weak](auto&&,auto&&){if(auto self=weak.lock())self->edit(false);});
        more_.Click([weak](auto&&,auto&&){if(auto self=weak.lock())self->more();});
        searchBox_.KeyDown([weak](auto&&,ux::Input::KeyRoutedEventArgs const& e){
            if(e.Key()==winrt::Windows::System::VirtualKey::Enter){if(auto self=weak.lock())self->do_search();e.Handled(true);}
        });
        list.SelectionChanged([weak](auto&&,auto&&){if(auto self=weak.lock()){
            if(self->refreshing_)return;auto i=self->list.SelectedIndex();
            self->selected_=i>=0&&static_cast<size_t>(i)<self->visible_.size()?self->visible_[static_cast<size_t>(i)].cursor:L"";
            self->refresh_buttons();
        }});
        list.KeyDown([weak](auto&&,ux::Input::KeyRoutedEventArgs const& e){if(auto self=weak.lock()){
            if(e.Handled()||(e.OriginalSource()&&(e.OriginalSource().try_as<controls::Button>()||e.OriginalSource().try_as<controls::CheckBox>())))return;
            using Key=winrt::Windows::System::VirtualKey;
            if(e.Key()==Key::Right||e.Key()==Key::Enter){self->expand_selected();e.Handled(true);}
            else if(e.Key()==Key::Left){self->collapse_selected();e.Handled(true);}
            else if(e.Key()==Key::Space){if(auto node=self->selected_node())self->edit(self->draft_.check(node->relative)!=Check::Checked);e.Handled(true);}
        }});
        primary_.Click([weak](auto&&,auto&&){if(auto self=weak.lock())self->review();});
        cancel_.Click([weak](auto&&,auto&&){if(auto self=weak.lock();self&&selection_close_allowed(self->committing_))self->window_.Close();});
        grid.KeyDown([weak](auto&&,ux::Input::KeyRoutedEventArgs const& e){if(auto self=weak.lock();self&&!e.Handled()&&e.Key()==winrt::Windows::System::VirtualKey::Escape){
            if(selection_close_allowed(self->committing_))self->window_.Close();e.Handled(true);
        }});
        aw.Closing([weak](auto&&,auto const& args){if(auto self=weak.lock();self&&!selection_close_allowed(self->committing_))args.Cancel(true);});
        window_.Closed([weak](auto&&,auto&&){if(auto self=weak.lock()){
            self->closed_=true;++self->generation_;self->wipe_decrypt_inputs();self->release_owner();SetEvent(self->finished_.get());
        }});
        render();
    }
    winrt::Windows::Foundation::IAsyncAction show(){
        auto self=shared_from_this();
        if(!window_||!finished_||closed_||owner_disabled_||!IsWindow(owner_))
            throw std::invalid_argument("Selector window cannot be opened");
        winrt::apartment_context ui;
        try{
            if(IsWindowEnabled(owner_)){EnableWindow(owner_,FALSE);owner_disabled_=true;}
            window_.Activate();
            auto weak=weak_from_this();
            window_.DispatcherQueue().TryEnqueue([weak](){if(auto self=weak.lock();self&&!self->closed_)
                self->searchBox_.Focus(ux::FocusState::Programmatic);});
            co_await winrt::resume_on_signal(finished_.get());
            co_await ui;
        }catch(...){release_owner();throw;}
    }
};
} // namespace selection_ui
#endif
