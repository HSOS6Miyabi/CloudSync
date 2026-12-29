#pragma once
// Prospective XAML panel renderer only. No window creation or registration.
// A real host must retain the profile-owned Model/Controller and supply
// exact qualified callbacks. This file has no caller in the desktop target.
#include "managed_workspace_picker_panel_model.h"
#include "managed_workspace_picker_panel_layout_spec.h"
#include <winrt/Microsoft.UI.Xaml.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Microsoft.UI.Xaml.Controls.h>
#include <winrt/Microsoft.UI.Xaml.Controls.Primitives.h>
#include <winrt/Microsoft.UI.Xaml.Automation.h>
#include <winrt/Microsoft.UI.Xaml.Automation.Peers.h>
#include <winrt/Microsoft.UI.Xaml.Input.h>
#include <winrt/Microsoft.UI.Xaml.Media.h>
#include <winrt/Windows.System.h>
#include <functional>
#ifdef CLOUDSYNC_MANAGED_PICKER_LAYOUT_FIXTURE
#include "managed_workspace_picker_panel_layout_fixture.h"
#endif
namespace managed_workspace_picker::panel::layout {
namespace ux=winrt::Microsoft::UI::Xaml;
namespace controls=ux::Controls;
namespace automation=ux::Automation;
struct Actions{
    std::function<void()> refresh,first,next,review,cancel,clear;
    std::function<void(std::size_t)> ancestor;
    std::function<void(std::wstring)> browse;
    // Accepted changes must rebuild from the current Model view; false keeps the prior checkbox.
    std::function<bool(std::wstring,bool)> check;
    std::function<void(std::wstring,std::wstring,transparent_name_crypt::Mode)> applyNameCipher;
    std::function<void()> clearNameCipher;
    bool complete()const{return refresh&&first&&next&&review&&cancel&&clear&&ancestor&&browse&&check;}
};
inline controls::TextBlock text(std::wstring_view s,double size=14){
    controls::TextBlock out;out.Text(winrt::hstring(s));out.TextWrapping(ux::TextWrapping::Wrap);out.FontSize(size);return out;
}
inline void apply_accent_style(controls::Button const& target) noexcept {
    try{
        if(auto app=ux::Application::Current()){
            if(auto found=app.Resources().TryLookup(winrt::box_value(L"AccentButtonStyle"))){
                if(auto style=found.try_as<ux::Style>())target.Style(style);
            }
        }
    }catch(...){}
}
inline void apply_secondary_foreground(controls::TextBlock const& target) noexcept {
    try{
        if(auto app=ux::Application::Current()){
            if(auto found=app.Resources().TryLookup(winrt::box_value(L"TextFillColorSecondaryBrush"))){
                if(auto brushObj=found.try_as<ux::Media::Brush>()){target.Foreground(brushObj);return;}
            }
        }
    }catch(...){}
}
inline controls::Button button(std::wstring_view label,std::wstring_view id,bool enabled,std::function<void()> click){
    controls::Button b;b.Content(text(label));b.HorizontalContentAlignment(ux::HorizontalAlignment::Stretch);b.IsEnabled(enabled);
    automation::AutomationProperties::SetAutomationId(b,winrt::hstring(id));automation::AutomationProperties::SetName(b,winrt::hstring(label));
    b.Click([click=std::move(click)](auto&&,auto&&){click();});return b;
}
inline std::wstring counts(Counts const& c,bool chinese){
    return (chinese?L"包含 ":L"Included ")+std::to_wstring(c.included)+(chinese?L"   仅经过 ":L"   Traverse ")+std::to_wstring(c.traverseOnly)+(chinese?L"   排除 ":L"   Excluded ")+std::to_wstring(c.excluded);
}
class Renderer {
static controls::Grid render_snapshot(View const& v,Actions actions,bool chinese,double viewportWidth,double viewportHeight,double textScale,bool synthetic){
    if(!v.visible||!actions.complete()||v.breadcrumbLabels.size()!=v.breadcrumbPaths.size())return nullptr;
    auto t=[chinese](wchar_t const* en,wchar_t const* zh){return chinese?zh:en;};
    auto spec=layout_spec(viewportWidth,viewportHeight,textScale);
    controls::Grid page;page.Padding({spec.horizontalPadding,16,spec.horizontalPadding,16});page.RowSpacing(12);
    controls::StackPanel compact;compact.Spacing(12);
    auto place=[&](ux::FrameworkElement const& element,int row){if(spec.wholeScroll)compact.Children().Append(element);else{controls::Grid::SetRow(element,row);page.Children().Append(element);}};
    for(auto type:{ux::GridUnitType::Auto,ux::GridUnitType::Auto,ux::GridUnitType::Star,ux::GridUnitType::Auto,ux::GridUnitType::Auto}){controls::RowDefinition row;row.Height({1,type});page.RowDefinitions().Append(row);}
    controls::StackPanel header;header.Spacing(4);header.Children().Append(text(v.title,24));
    auto noticeText=text(v.notice);apply_secondary_foreground(noticeText);header.Children().Append(noticeText);
    auto logicNote=text(t(L"Managed logical names; choosing folders does not change content encryption.",L"使用托管逻辑名称；选择文件夹不会改变内容加密。"),12);apply_secondary_foreground(logicNote);header.Children().Append(logicNote);
    auto status=text(v.status);status.IsTextSelectionEnabled(true);automation::AutomationProperties::SetLiveSetting(status,automation::Peers::AutomationLiveSetting::Polite);header.Children().Append(status);
    bool isBusy=v.state==ViewState::Loading||v.state==ViewState::Reviewing||v.state==ViewState::CancelPending;
    if(isBusy){
        controls::ProgressBar busyBar;busyBar.IsIndeterminate(true);header.Children().Append(busyBar);
    }
    auto selected=text(v.selectionLabel);automation::AutomationProperties::SetLiveSetting(selected,automation::Peers::AutomationLiveSetting::Polite);header.Children().Append(selected);
    if(!v.pageLabel.empty()){auto pageLabel=text(v.pageLabel,12);apply_secondary_foreground(pageLabel);automation::AutomationProperties::SetLiveSetting(pageLabel,automation::Peers::AutomationLiveSetting::Polite);header.Children().Append(pageLabel);}
    if(actions.applyNameCipher&&actions.clearNameCipher){
        controls::Expander cryptExp;cryptExp.Header(text(t(L"Optional: decrypt encrypted folder names",L"可选：解密透明加密的文件夹名称")));
        cryptExp.HorizontalAlignment(ux::HorizontalAlignment::Stretch);cryptExp.HorizontalContentAlignment(ux::HorizontalAlignment::Stretch);
        cryptExp.IsExpanded(v.nameCipherActive||v.nameCipherError);
        automation::AutomationProperties::SetAutomationId(cryptExp,L"ManagedReviewDecryptExpander");
        controls::StackPanel cryptBody;cryptBody.Spacing(6);
        auto cryptDesc=text(t(L"Decrypts rclone / OpenList encrypted folder names for display only without altering canonical sync paths. Leave empty to show raw names as-is.",L"仅用于解密显示透明加密（rclone / OpenList crypt）的文件夹可读原名，不改变规范化同步路径；留空则原样显示混乱名称。"),12);
        apply_secondary_foreground(cryptDesc);cryptBody.Children().Append(cryptDesc);
        controls::PasswordBox pwBox;pwBox.PlaceholderText(winrt::hstring(t(L"Decryption key (optional)",L"解密密钥（可选，留空原样显示）")));
        pwBox.PasswordRevealMode(controls::PasswordRevealMode::Peek);pwBox.MaxLength(4096);pwBox.IsEnabled(!synthetic&&v.canRefresh);
        automation::AutomationProperties::SetAutomationId(pwBox,L"ManagedReviewDecryptPassword");
        automation::AutomationProperties::SetName(pwBox,winrt::hstring(t(L"Decryption key (optional)",L"解密密钥（可选，留空原样显示）")));
        controls::PasswordBox saltBox;saltBox.PlaceholderText(winrt::hstring(t(L"Optional salt (password2)",L"可选盐值（password2 / salt）")));
        saltBox.PasswordRevealMode(controls::PasswordRevealMode::Peek);saltBox.MaxLength(4096);saltBox.IsEnabled(!synthetic&&v.canRefresh);
        automation::AutomationProperties::SetAutomationId(saltBox,L"ManagedReviewDecryptSalt");
        automation::AutomationProperties::SetName(saltBox,winrt::hstring(t(L"Optional salt (password2)",L"可选盐值（password2 / salt）")));
        controls::ComboBox modeBox;modeBox.HorizontalAlignment(ux::HorizontalAlignment::Stretch);modeBox.IsEnabled(!synthetic&&v.canRefresh);
        for(auto item:{t(L"Auto (rclone / OpenList)",L"自动识别（rclone / OpenList）"),t(L"Standard · Base32",L"Standard · Base32（rclone 默认）"),t(L"Standard · Base64",L"Standard · Base64（OpenList 默认）"),L"Standard · Base32768",t(L"Obfuscate",L"Obfuscate（名称混淆）")})
            modeBox.Items().Append(winrt::box_value(winrt::hstring(item)));
        modeBox.SelectedIndex(static_cast<int>(v.nameCipherMode));
        automation::AutomationProperties::SetAutomationId(modeBox,L"ManagedReviewDecryptMode");
        automation::AutomationProperties::SetName(modeBox,winrt::hstring(t(L"Filename encryption format",L"目录名称加密格式")));
        auto applyCb=actions.applyNameCipher;auto clearCb=actions.clearNameCipher;
        auto invokeApply=[pwBox,saltBox,modeBox,applyCb]{
            std::wstring pw(pwBox.Password()),salt(saltBox.Password());
            auto m=transparent_name_crypt::mode_from_index(modeBox.SelectedIndex());
            pwBox.Password(L"");saltBox.Password(L"");
            struct Wipe{std::wstring& a;std::wstring& b;~Wipe(){transparent_name_crypt::wipe_wstring(a);transparent_name_crypt::wipe_wstring(b);}} wipe{pw,salt};
            applyCb(pw,salt,m);
        };
        if(!synthetic&&v.canRefresh){
            auto onKey=[invokeApply](auto&&,ux::Input::KeyRoutedEventArgs const& e){
                if(e.Key()==winrt::Windows::System::VirtualKey::Enter){invokeApply();e.Handled(true);}
            };
            pwBox.KeyDown(onKey);
            saltBox.KeyDown(onKey);
        }
        auto applyBtn=button(t(L"Apply key",L"应用密钥"),L"ManagedReviewDecryptApply",!synthetic&&v.canRefresh,invokeApply);
        auto clearBtn=button(t(L"Clear key",L"清除密钥"),L"ManagedReviewDecryptClear",!synthetic&&v.canRefresh&&(v.nameCipherActive||v.nameCipherError),[pwBox,saltBox,clearCb]{
            pwBox.Password(L"");saltBox.Password(L"");clearCb();
        });
        controls::Grid cryptBtns;cryptBtns.ColumnSpacing(6);
        for(int i=0;i<2;++i){controls::ColumnDefinition col;col.Width({1,ux::GridUnitType::Star});cryptBtns.ColumnDefinitions().Append(col);}
        applyBtn.HorizontalAlignment(ux::HorizontalAlignment::Stretch);clearBtn.HorizontalAlignment(ux::HorizontalAlignment::Stretch);
        controls::Grid::SetColumn(clearBtn,1);cryptBtns.Children().Append(applyBtn);cryptBtns.Children().Append(clearBtn);
        cryptBody.Children().Append(pwBox);cryptBody.Children().Append(saltBox);cryptBody.Children().Append(modeBox);cryptBody.Children().Append(cryptBtns);
        if(!v.nameCipherStatus.empty()){
            auto st=text(v.nameCipherStatus,12);
            st.IsTextSelectionEnabled(true);
            automation::AutomationProperties::SetAutomationId(st,L"ManagedReviewDecryptStatus");
            automation::AutomationProperties::SetLiveSetting(st,automation::Peers::AutomationLiveSetting::Polite);
            cryptBody.Children().Append(st);
        }
        cryptExp.Content(cryptBody);header.Children().Append(cryptExp);
    }
    place(header,0);
    // Breadcrumb text is wrapped in a bounded vertical scroll viewport.
    controls::ScrollViewer trail;trail.MaxHeight(100);controls::StackPanel crumbs;crumbs.Spacing(4);
    std::wstring decryptedTrail;
    for(std::size_t i=0;i<v.breadcrumbLabels.size();++i){
        if(i==1)decryptedTrail=v.breadcrumbLabels[i];
        else if(i>1)decryptedTrail+=L"/"+v.breadcrumbLabels[i];
        auto label=(i?L"›  ":L"")+v.breadcrumbLabels[i];
        auto navigate=actions.ancestor;auto id=action_path_id(L"ManagedReviewBreadcrumb",v.breadcrumbPaths[i]);auto b=button(label,id.value_or(L""),id.has_value()&&!synthetic&&v.state==ViewState::Ready,[navigate,i]{navigate(i);});
        auto accessibleTarget=i==0?v.breadcrumbLabels[0]:decryptedTrail;
        automation::AutomationProperties::SetName(b,winrt::hstring(std::wstring(t(L"Browse ",L"浏览 "))+accessibleTarget));
        b.HorizontalAlignment(ux::HorizontalAlignment::Stretch);crumbs.Children().Append(b);
    }
    if(spec.wholeScroll)place(crumbs,1);else{trail.Content(crumbs);place(trail,1);}
    controls::ScrollViewer scroll;scroll.VerticalScrollBarVisibility(controls::ScrollBarVisibility::Auto);
    controls::StackPanel rows;rows.Spacing(6);
    automation::AutomationProperties::SetName(rows,t(L"Logical file and folder list",L"逻辑文件和文件夹列表"));
    for(auto const& r:v.rows){
        controls::Grid row;row.ColumnSpacing(8);row.Padding({6,4,6,4});
        for(auto type:{ux::GridUnitType::Auto,ux::GridUnitType::Star}){controls::ColumnDefinition col;col.Width({1,type});row.ColumnDefinitions().Append(col);}
        if(spec.rowActionBelow){for(int i=0;i<2;++i){controls::RowDefinition rd;rd.Height({1,ux::GridUnitType::Auto});row.RowDefinitions().Append(rd);}row.RowSpacing(4);}
        else{controls::ColumnDefinition col;col.Width({1,ux::GridUnitType::Auto});row.ColumnDefinitions().Append(col);}
        if(r.directory){
            controls::CheckBox check;auto id=action_path_id(L"ManagedReviewIncludeFolder",r.path);check.MinWidth(36);check.IsChecked(r.checked);check.IsEnabled(r.checkEnabled&&id.has_value());
            if(id)automation::AutomationProperties::SetAutomationId(check,winrt::hstring(*id));
            automation::AutomationProperties::SetName(check,winrt::hstring(std::wstring(t(L"Include folder in draft: ",L"草稿包含文件夹："))+r.accessibleName));
            auto toggle=actions.check;auto path=r.path;auto prior=r.checked;
            check.Click([toggle,path,prior](auto const& sender,auto&&){auto box=sender.template as<controls::CheckBox>();auto selected=box.IsChecked();bool accepted=false;try{accepted=selected&&toggle(path,selected.Value());}catch(...){accepted=false;}if(!accepted)box.IsChecked(prior);else box.IsEnabled(false);});
            row.Children().Append(check);
        }
        controls::StackPanel description;description.Spacing(2);description.Children().Append(text(r.label,15));
        auto presenceText=text(r.presence,12);apply_secondary_foreground(presenceText);description.Children().Append(presenceText);
        automation::AutomationProperties::SetName(description,winrt::hstring(r.accessibleName));
        controls::Grid::SetColumn(description,1);row.Children().Append(description);
        if(r.directory){auto browse=actions.browse;auto path=r.path;auto id=action_path_id(L"ManagedReviewOpenFolder",r.path);auto open=button(t(L"Open",L"打开"),id.value_or(L""),r.browseEnabled&&id.has_value(),[browse,path]{browse(path);});
            automation::AutomationProperties::SetName(open,winrt::hstring(std::wstring(t(L"Open folder: ",L"打开文件夹："))+r.accessibleName));
            if(spec.rowActionBelow){controls::Grid::SetColumn(open,1);controls::Grid::SetRow(open,1);open.HorizontalAlignment(ux::HorizontalAlignment::Stretch);}else controls::Grid::SetColumn(open,2);row.Children().Append(open);}
        rows.Children().Append(row);
    }
    if(spec.wholeScroll)place(rows,2);else{scroll.Content(rows);place(scroll,2);}
    controls::StackPanel summary;summary.Spacing(3);
    if(!v.selectedPaths.empty()){summary.Children().Append(text(t(L"Draft folder paths",L"草稿所选文件夹路径"),16));for(auto const& p:v.selectedPaths)summary.Children().Append(text(p));if(!v.selectionMore.empty())summary.Children().Append(text(v.selectionMore));}
    if(v.summary){
        summary.Children().Append(text(t(L"Preview results",L"预览结果"),18));
        auto const& s=*v.summary;
        for(auto const& [label,p]:std::initializer_list<std::pair<wchar_t const*,PresenceCounts const*>>{{t(L"Files",L"文件"),&s.files},{t(L"Explicit folders",L"显式文件夹"),&s.directories}}){
            summary.Children().Append(text(label,15));
            summary.Children().Append(text(std::wstring(t(L"Local: ",L"本地："))+counts(p->local,chinese)));
            summary.Children().Append(text(std::wstring(t(L"Remote: ",L"远端："))+counts(p->remote,chinese)));
            summary.Children().Append(text(std::wstring(t(L"Both: ",L"两端："))+counts(p->both,chinese)));
        }
    }
    if(spec.wholeScroll)place(summary,3);else{controls::ScrollViewer summaryScroll;summaryScroll.MaxHeight(150);summaryScroll.Content(summary);place(summaryScroll,3);}
    // Always keep footer pinned outside the scroll viewport (Row 4).
    controls::Grid footer;footer.ColumnSpacing(8);footer.RowSpacing(6);
    auto previewBtn=button(t(L"Preview",L"预览"),L"ManagedReviewPreview",v.canPreview,actions.review);
    apply_accent_style(previewBtn);
    std::vector<controls::Button> buttons{
        button(t(L"Refresh (clear draft)",L"刷新（清除草稿）"),L"ManagedReviewRefresh",v.canRefresh,actions.refresh),
        button(t(L"First page",L"首页"),L"ManagedReviewFirst",v.canFirst,actions.first),
        button(t(L"Next page",L"下一页"),L"ManagedReviewMore",v.canNext,actions.next),
        button(t(L"Clear draft choices",L"清除草稿选择"),L"ManagedReviewClear",v.canClear,actions.clear),
        previewBtn,
        button(t(L"Cancel query",L"取消查询"),L"ManagedReviewCancel",v.canCancel,actions.cancel)};
    for(std::uint32_t i=0;i<spec.footerColumns;++i){controls::ColumnDefinition col;col.Width({1,ux::GridUnitType::Star});footer.ColumnDefinitions().Append(col);}
    for(std::uint32_t i=0;i<(static_cast<std::uint32_t>(buttons.size())+spec.footerColumns-1)/spec.footerColumns;++i){controls::RowDefinition row;row.Height({1,ux::GridUnitType::Auto});footer.RowDefinitions().Append(row);}
    for(std::size_t i=0;i<buttons.size();++i){auto const& b=buttons[i];b.HorizontalAlignment(ux::HorizontalAlignment::Stretch);controls::Grid::SetColumn(b,static_cast<int>(i%spec.footerColumns));controls::Grid::SetRow(b,static_cast<int>(i/spec.footerColumns));footer.Children().Append(b);}
    if(spec.wholeScroll){
        controls::ScrollViewer all;all.Content(compact);all.VerticalScrollBarVisibility(controls::ScrollBarVisibility::Auto);all.HorizontalScrollBarVisibility(controls::ScrollBarVisibility::Disabled);
        controls::Grid::SetRow(all,0);controls::Grid::SetRowSpan(all,4);
        page.Children().Append(all);
    }
    controls::Grid::SetRow(footer,4);
    page.Children().Append(footer);
    return page;
}
public:
    // Future host invokes only after this exact panel is loaded, on its UI
    // thread. No global window/focus search, no click, and no fallback to a
    // stale or duplicated AutomationId. Missing/ambiguous controls HOLD.
    static bool restore_focus(controls::Grid const& panel,Model const& model,FocusAnchor const& anchor){
        if(!panel)return false;auto id=focus_target_id(model.view(),anchor);if(!id)return false;
        try{
            std::vector<ux::DependencyObject> pending{panel};controls::Control found{nullptr};std::size_t visited=0;
            while(!pending.empty()){
                if(++visited>8192)return false;auto item=pending.back();pending.pop_back();
                if(automation::AutomationProperties::GetAutomationId(item)==winrt::hstring(*id)){
                    auto control=item.try_as<controls::Control>();if(found||!control||!control.IsEnabled()||!control.IsTabStop()||control.Visibility()!=ux::Visibility::Visible)return false;found=control;
                }
                auto count=ux::Media::VisualTreeHelper::GetChildrenCount(item);
                if(count<0||static_cast<std::size_t>(count)>8192-pending.size())return false;
                for(int i=0;i<count;++i)pending.push_back(ux::Media::VisualTreeHelper::GetChild(item,i));
            }
            return found&&found.Focus(ux::FocusState::Programmatic);
        }catch(...){return false;}
    }
    static controls::Grid render(Model const& model,Actions actions,bool chinese,double width,double height,double scale){
        return render_snapshot(model.view(),std::move(actions),chinese,width,height,scale,false);
    }
#ifdef CLOUDSYNC_MANAGED_PICKER_LAYOUT_FIXTURE
    // Fixed synthetic disabled controls only. This overload is absent from
    // production and does not use or construct any transport admission.
    static controls::Grid render_fixture(bool chinese,bool large,bool pending,double width,double height,double scale){
        Actions disabled;disabled.refresh=disabled.first=disabled.next=disabled.review=disabled.cancel=disabled.clear=[]{};
        disabled.ancestor=[](std::size_t){};disabled.browse=[](std::wstring){};disabled.check=[](std::wstring,bool){return false;};
        return render_snapshot(layout_fixture::snapshot(chinese,large,pending),std::move(disabled),chinese,width,height,scale,true);
    }
#endif
};
}
