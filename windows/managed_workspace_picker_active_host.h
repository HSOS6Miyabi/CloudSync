#pragma once
// Dedicated real settings view/controller source. No admission minting here.
// App retains the owner and serializes both controllers for the exact profile.
#include "managed_workspace_picker_panel_view.h"
#include "managed_workspace_picker_active_view.h"
#include <microsoft.ui.xaml.window.h>
#include <winrt/Microsoft.UI.Dispatching.h>
#include <winrt/Microsoft.UI.Windowing.h>
#include <winrt/Microsoft.UI.Xaml.Input.h>
#include <winrt/Windows.System.h>
#include <winrt/Windows.UI.ViewManagement.h>
#include <algorithm>
#include <cmath>
#include <chrono>
namespace managed_workspace_picker::active::host {
namespace ux=winrt::Microsoft::UI::Xaml;namespace controls=ux::Controls;namespace dispatch=winrt::Microsoft::UI::Dispatching;
class Host : public std::enable_shared_from_this<Host>{
    ux::Window window_{nullptr};controls::Grid root_{nullptr},body_{nullptr};controls::StackPanel tabs_{nullptr};dispatch::DispatcherQueueTimer timer_{nullptr};
    tr::Binding binding_;std::shared_ptr<tr::InheritanceGate> gate_;std::shared_ptr<tr::CompanionAdmission> pair_;std::function<std::optional<std::wstring>()> secret_;
    panel::Model picker_;active::Model settings_;tr::Controller browse_;active::Controller active_;
    bool chinese_{},showSettings_{},held_{},closed_{};std::uint64_t generation_{};double width_{},height_{},scale_{1.0};
    bool hasRenderedSpec_{};panel::layout::LayoutSpec lastSpec_{};bool lastNarrowTabs_{};
    Host(ux::Window window,tr::Binding binding,std::shared_ptr<tr::InheritanceGate> gate,std::shared_ptr<tr::CompanionAdmission> pair,std::function<std::optional<std::wstring>()> secret,bool chinese):
        window_(std::move(window)),binding_(std::move(binding)),gate_(std::move(gate)),pair_(std::move(pair)),secret_(std::move(secret)),picker_(gate_,pair_,chinese),settings_(gate_,pair_),chinese_(chinese){}
    bool usable()const noexcept{return !held_&&!closed_&&window_&&gate_&&pair_&&gate_->qualified()&&pair_->qualified();}
    bool idle()const noexcept{return !browse_.busy()&&!picker_.pending()&&!active_.pending()&&!settings_.pending();}
    void sync_timer()noexcept{
        try{
            if(!timer_)return;
            if(idle())timer_.Stop();
            else if(!timer_.IsRunning())timer_.Start();
        }catch(...){}
    }
    static bool same_spec(panel::layout::LayoutSpec const& a,panel::layout::LayoutSpec const& b)noexcept{
        return a.footerColumns==b.footerColumns&&a.wholeScroll==b.wholeScroll&&a.rowActionBelow==b.rowActionBelow&&a.horizontalPadding==b.horizontalPadding;
    }
    void hold()noexcept{
        held_=true;
        try{
            if(tabs_)tabs_.Children().Clear();
            if(body_){
                body_.Children().Clear();
                controls::StackPanel box;box.Spacing(12);box.Padding({20,16,20,16});
                auto msg=ui::text(ui::t(chinese_,L"Selection settings state is uncertain. Wait for any owned operation to finish; no new operation will start.",L"选择同步设置状态不明。请等待当前操作自然结束，不会启动新的操作。"),14);
                msg.IsTextSelectionEnabled(true);
                box.Children().Append(msg);
                auto weak=weak_from_this();
                auto closeBtn=ui::action(ui::t(chinese_,L"Close",L"关闭"),L"ManagedActiveHoldClose",true,[weak]{
                    if(auto h=weak.lock();h&&h->idle()&&h->window_)h->window_.Close();
                });
                box.Children().Append(closeBtn);
                body_.Children().Append(box);
            }
        }catch(...){}
        sync_timer();
    }
    void redraw(std::optional<panel::FocusAnchor> focus={})noexcept{
        if(!usable()||width_<=0||height_<=0||scale_<=0)return;
        try{if(generation_==UINT64_MAX){hold();return;}auto current=++generation_;auto weak=weak_from_this();
            auto owner=[weak,current]()->std::shared_ptr<Host>{auto h=weak.lock();return h&&h->usable()&&h->generation_==current?h:nullptr;};
            bool narrowTabs=width_<640.0;
            lastNarrowTabs_=narrowTabs;
            lastSpec_=panel::layout::layout_spec(width_,height_,scale_);
            hasRenderedSpec_=true;
            tabs_.Orientation(narrowTabs?controls::Orientation::Vertical:controls::Orientation::Horizontal);
            tabs_.Children().Clear();
            auto tabFolders=ui::action(ui::t(chinese_,L"Choose folders",L"选择文件夹"),L"ManagedActiveTabFolders",idle()||!showSettings_,[owner]{if(auto h=owner();h&&h->idle()){h->showSettings_=false;h->redraw();}});
            auto tabSettings=ui::action(ui::t(chinese_,L"Active settings and confirmation",L"当前范围与确认"),L"ManagedActiveTabSettings",idle()||showSettings_,[owner]{if(auto h=owner();h&&h->idle()){h->showSettings_=true;h->redraw();}});
            if(!showSettings_){
                ui::apply_accent_style(tabFolders);
                ux::Automation::AutomationProperties::SetItemStatus(tabFolders,winrt::hstring(ui::t(chinese_,L"Selected",L"已选中")));
            }else{
                ui::apply_accent_style(tabSettings);
                ux::Automation::AutomationProperties::SetItemStatus(tabSettings,winrt::hstring(ui::t(chinese_,L"Selected",L"已选中")));
            }
            tabs_.Children().Append(tabFolders);
            tabs_.Children().Append(tabSettings);
            body_.Children().Clear();
            if(showSettings_){active::ui::Actions a;
                a.status=[owner]{if(auto h=owner();h&&h->idle())h->launch_active(h->settings_.status());};
                a.reviewSelected=[owner]{if(auto h=owner();h&&h->idle())if(auto draft=h->picker_.active_draft())h->launch_active(h->settings_.review_selected(*draft));};
                a.reviewRestore=[owner]{if(auto h=owner();h&&h->idle())if(auto context=h->picker_.view().observation)h->launch_active(h->settings_.review_restore(*context));};
                a.confirm=[owner]{if(auto h=owner();h&&h->idle())h->launch_active(h->settings_.confirm(true));};
                a.batch=[owner]{if(auto h=owner();h&&h->idle())h->launch_active(h->settings_.batch(true));};
                a.cancel=[owner]{if(auto h=owner()){h->active_.cancel_observation();h->redraw();}};
                std::function<std::wstring(std::wstring_view)> displayFn;
                if(picker_.name_cipher_active())displayFn=[this](std::wstring_view p){return picker_.decrypt_display_path(p);};
                body_.Children().Append(active::ui::render(settings_,picker_.active_draft().has_value(),picker_.view().observation.has_value(),chinese_,std::move(a),std::move(displayFn)));return;
            }
            panel::layout::Actions actions;
            actions.refresh=[owner]{if(auto h=owner();h&&h->idle()){h->settings_.invalidate_review();h->launch_picker(h->picker_.refresh());}};
            actions.first=[owner]{if(auto h=owner();h&&h->idle()){h->settings_.invalidate_review();h->launch_picker(h->picker_.first());}};
            actions.next=[owner]{if(auto h=owner();h&&h->idle()){h->settings_.invalidate_review();h->launch_picker(h->picker_.next());}};
            actions.review=[owner]{if(auto h=owner();h&&h->idle())h->launch_picker(h->picker_.review());};
            actions.cancel=[owner]{if(auto h=owner()){if(h->picker_.cancel())h->browse_.cancel();h->redraw();}};
            actions.clear=[owner]{if(auto h=owner();h&&h->idle()&&h->picker_.clear()){h->settings_.invalidate_review();h->redraw(panel::FocusAnchor{panel::FocusKind::Clear});}};
            actions.ancestor=[owner](std::size_t index){if(auto h=owner();h&&h->idle()){h->settings_.invalidate_review();h->launch_picker(h->picker_.ancestor(index));}};
            actions.browse=[owner](std::wstring path){if(auto h=owner();h&&h->idle()){h->settings_.invalidate_review();h->launch_picker(h->picker_.child(path));}};
            actions.check=[owner](std::wstring path,bool checked){auto h=owner();if(!h||!h->idle())return false;auto context=h->picker_.view().observation;if(!h->picker_.choose(path,checked))return false;h->settings_.invalidate_review();h->redraw(panel::FocusAnchor{panel::FocusKind::IncludeFolder,std::move(path),context});return true;};
            actions.applyNameCipher=[owner](std::wstring pw,std::wstring salt,transparent_name_crypt::Mode mode){
                struct Wipe{std::wstring& a;std::wstring& b;~Wipe(){transparent_name_crypt::wipe_wstring(a);transparent_name_crypt::wipe_wstring(b);}} wipe{pw,salt};
                if(auto h=owner();h&&h->idle()){
                    try{h->picker_.set_name_cipher(pw,salt,mode);}
                    catch(...){h->picker_.set_name_cipher_error();}
                    h->redraw();
                }
            };
            actions.clearNameCipher=[owner]{if(auto h=owner();h&&h->idle()){h->picker_.clear_name_cipher();h->redraw();}};
            auto content=panel::layout::Renderer::render(picker_,std::move(actions),chinese_,width_,height_,scale_);if(!content){hold();return;}
            if(focus)content.Loaded([weak,current,focus=*focus](auto const& sender,auto&&){if(auto h=weak.lock();h&&h->usable()&&h->generation_==current&&!h->showSettings_){auto actual=sender.template try_as<controls::Grid>();if(actual&&h->body_.Children().Size()==1&&h->body_.Children().GetAt(0)==actual)panel::layout::Renderer::restore_focus(actual,h->picker_,focus);}});
            body_.Children().Append(content);
        }catch(...){hold();}
    }
    void launch_picker(std::optional<panel::Pending> pending)noexcept{
        if(!usable()||!pending||active_.pending()||settings_.pending())return;bool started=false;
        try{auto key=secret_?secret_():std::nullopt;if(key){tr::WipeString wipe{*key};started=browse_.launch(pair_->pair().companion,binding_,pending->request,std::move(*key),gate_,pair_);}}catch(...){}
        if(!started){if(browse_.busy()||browse_.uncertain()){hold();return;}try{tr::TransactionResult failure;picker_.observe(pending->token,failure);}catch(...){hold();return;}}
        sync_timer();redraw();
    }
    void launch_active(std::optional<active::Pending> pending)noexcept{
        if(!usable()||!pending||browse_.busy()||picker_.pending())return;bool started=false;
        try{auto key=secret_?secret_():std::nullopt;if(key){tr::WipeString wipe{*key};started=active_.launch(pair_->pair().companion,binding_,pending->request,std::move(*key),gate_,pair_);}}catch(...){}
        if(!started){if(active_.pending()||active_.uncertain()){hold();return;}try{active::Result failure;settings_.observe(pending->token,failure);}catch(...){hold();return;}}
        sync_timer();redraw();
    }
    void poll()noexcept{try{
        bool changed=false;
        if(!browse_.busy())if(auto result=browse_.take()){auto pending=picker_.pending();if(!pending||!picker_.observe(pending->token,*result)){hold();return;}changed=true;}
        if(!active_.busy())if(auto result=active_.take()){auto pending=settings_.pending();if(!pending||!settings_.observe(pending->token,*result)){hold();return;}
            if(pending->request.operation==Operation::Batch&&!picker_.invalidate_after_content_operation()){hold();return;}changed=true;}
        sync_timer();
        if(changed&&!closed_)redraw();
    }catch(...){hold();}}
    void measure()noexcept{try{
        if(!body_||!body_.XamlRoot())return;
        auto w=body_.ActualWidth(),h=body_.ActualHeight();
        double s=1.0;
        try{s=std::clamp(winrt::Windows::UI::ViewManagement::UISettings().TextScaleFactor(),1.0,4.0);}catch(...){s=1.0;}
        if(!std::isfinite(w)||!std::isfinite(h)||!std::isfinite(s)||w<=0||h<=0||s<=0)return;
        auto nextSpec=panel::layout::layout_spec(w,h,s);
        bool nextNarrowTabs=w<640.0;
        width_=w;height_=h;scale_=s;
        if(!hasRenderedSpec_||nextNarrowTabs!=lastNarrowTabs_||(!showSettings_&&!same_spec(nextSpec,lastSpec_))){
            redraw();
        }
    }catch(...){hold();}}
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
    void wire(){
        auto weak=weak_from_this();
        HWND nativeHwnd{};
        try{
            if(SUCCEEDED(window_.as<::IWindowNative>()->get_WindowHandle(&nativeHwnd))&&nativeHwnd){
                auto dpi=GetDpiForWindow(nativeHwnd);if(!dpi)dpi=96;
                MONITORINFO monitor{sizeof(monitor)};
                const bool hasMonitor=GetMonitorInfoW(MonitorFromWindow(nativeHwnd,MONITOR_DEFAULTTONEAREST),&monitor)!=0;
                const int workWidth=hasMonitor?std::max<int>(1,monitor.rcWork.right-monitor.rcWork.left):0;
                const int workHeight=hasMonitor?std::max<int>(1,monitor.rcWork.bottom-monitor.rcWork.top):0;
                if(auto presenter=window_.AppWindow().Presenter().try_as<winrt::Microsoft::UI::Windowing::OverlappedPresenter>()){
                    int minW=MulDiv(520,static_cast<int>(dpi),96);
                    int minH=MulDiv(480,static_cast<int>(dpi),96);
                    if(workWidth>0)minW=std::min(minW,workWidth);
                    if(workHeight>0)minH=std::min(minH,workHeight);
                    presenter.PreferredMinimumWidth(winrt::box_value(static_cast<int32_t>(minW)).as<winrt::Windows::Foundation::IReference<int32_t>>());
                    presenter.PreferredMinimumHeight(winrt::box_value(static_cast<int32_t>(minH)).as<winrt::Windows::Foundation::IReference<int32_t>>());
                }
                apply_window_icon(nativeHwnd);
            }
        }catch(...){}
        root_=controls::Grid();
        tabs_=controls::StackPanel();tabs_.Orientation(controls::Orientation::Horizontal);tabs_.Spacing(8);tabs_.Padding({16,12,16,4});
        body_=controls::Grid();
        controls::RowDefinition top;top.Height(ux::GridLength{1,ux::GridUnitType::Auto});controls::RowDefinition lower;lower.Height(ux::GridLength{1,ux::GridUnitType::Star});root_.RowDefinitions().Append(top);root_.RowDefinitions().Append(lower);controls::Grid::SetRow(tabs_,0);controls::Grid::SetRow(body_,1);root_.Children().Append(tabs_);root_.Children().Append(body_);
        root_.KeyDown([weak](auto&&,ux::Input::KeyRoutedEventArgs const& e){
            if(auto h=weak.lock();h&&!e.Handled()&&e.Key()==winrt::Windows::System::VirtualKey::Escape){
                if(h->idle()&&h->window_){h->window_.Close();e.Handled(true);}
            }
        });
        // Real measured viewport. No synthetic screenshot or dimensions used.
        body_.Loaded([weak](auto&&,auto&&){if(auto h=weak.lock())h->measure();});body_.SizeChanged([weak](auto&&,auto&&){if(auto h=weak.lock())h->measure();});
        window_.AppWindow().Closing([weak](auto&&,auto const& args){if(auto h=weak.lock();h&&!h->idle()){args.Cancel(true);if(h->picker_.cancel())h->browse_.cancel();h->active_.cancel_observation();h->redraw();}});
        window_.Closed([weak](auto&&,auto&&){if(auto h=weak.lock()){h->closed_=true;h->picker_.clear_name_cipher();h->sync_timer();}});
        timer_=window_.DispatcherQueue().CreateTimer();timer_.Interval(std::chrono::milliseconds(100));timer_.Tick([weak](auto&&,auto&&){if(auto h=weak.lock())h->poll();});
        window_.Content(root_);
        apply_title_theme(window_,nativeHwnd,root_.ActualTheme());
        root_.ActualThemeChanged([weak,nativeHwnd](ux::FrameworkElement const& el,auto&&){
            if(auto h=weak.lock();h&&!h->closed_&&h->window_){
                apply_title_theme(h->window_,nativeHwnd,el.ActualTheme());
            }
        });
    }
 public:
    static std::shared_ptr<Host> attach(ux::Window window,tr::Binding binding,std::shared_ptr<tr::InheritanceGate> gate,std::shared_ptr<tr::CompanionAdmission> pair,std::function<std::optional<std::wstring>()> secret,bool chinese){
        if(!window||!gate||!pair||!gate->qualified()||!pair->qualified()||!secret||!digest(binding.repositoryId)||!tr::safe_absolute(binding.workspace)||!tr::safe_absolute(binding.repository)||!tr::safe_absolute(binding.state)||!tr::safe_absolute(binding.storage)||!managed_master_cache::valid_profile(binding.profileId))return {};
        auto owner=std::shared_ptr<Host>(new Host(std::move(window),std::move(binding),std::move(gate),std::move(pair),std::move(secret),chinese));owner->wire();return owner;
    }
    bool safe_to_release()const noexcept{return idle();}
    bool terminal_and_closed()const noexcept{return closed_&&idle();}
    bool request_close()noexcept{try{if(!idle())return false;window_.Close();return true;}catch(...){return false;}}
};
}