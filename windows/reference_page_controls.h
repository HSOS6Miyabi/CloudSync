#pragma once
#include "reference_page_ui.h"
#include <winrt/Microsoft.UI.Xaml.Controls.h>
#include <winrt/Microsoft.UI.Xaml.Automation.h>
#include <memory>
#include <functional>

namespace reference_page_ui {
namespace X=winrt::Microsoft::UI::Xaml;
namespace C=winrt::Microsoft::UI::Xaml::Controls;
using winrt::hstring;
using winrt::box_value;

// Independent readonly list surface. Never shares selection with the
// ordinary history/recycle controls, and never stores a mutation token.
struct View:std::enable_shared_from_this<View>{
    C::StackPanel root{nullptr};
    C::TextBlock status{nullptr};
    C::ListView rows{nullptr};
    C::Button load{nullptr},next{nullptr},details{nullptr},back{nullptr};
    Summary summary;
    Binding binding;
    Query current;
    std::optional<Page> page;
    uint64_t serial=0;
    bool zh=false,historySurface=false,busy=false,outerBusy=false;
    std::function<void(Query,Binding,Summary,uint64_t)> requestPage;

    static std::shared_ptr<View> create(bool zh,bool historySurface,std::wstring const& prefix){
        auto self=std::make_shared<View>();self->zh=zh;self->historySurface=historySurface;
        self->root=C::StackPanel();self->root.Spacing(7);
        auto id=[&](auto const& control,wchar_t const* suffix){
            X::Automation::AutomationProperties::SetAutomationId(control,hstring(prefix+suffix));
        };
        id(self->root,L"PackedReferenceList");
        self->status=C::TextBlock();self->status.TextWrapping(X::TextWrapping::Wrap);self->status.FontSize(12);
        id(self->status,L"PackedReferencePageStatus");self->root.Children().Append(self->status);
        self->rows=C::ListView();self->rows.MinHeight(90);self->rows.MaxHeight(260);self->rows.SelectionMode(C::ListViewSelectionMode::Single);
        id(self->rows,L"PackedReferenceRows");self->root.Children().Append(self->rows);
        auto action=[&](C::Button& b,wchar_t const* suffix,wchar_t const* en,wchar_t const* cn){
            b=C::Button();b.Content(box_value(hstring(zh?cn:en)));b.HorizontalAlignment(X::HorizontalAlignment::Stretch);
            id(b,suffix);self->root.Children().Append(b);
        };
        action(self->load,L"PackedReferenceLoad",historySurface?L"List packed history versions":L"List packed recycle groups",
            historySurface?L"列出打包历史版本":L"列出打包回收组");
        action(self->next,L"PackedReferenceNext",L"Next metadata page",L"下一页元数据");
        action(self->details,L"PackedReferenceDetails",historySurface?L"Selected version metadata":L"List selected group members",
            historySurface?L"所选版本元数据":L"列出所选回收组成员");
        action(self->back,L"PackedReferenceBack",L"Back to the first list page",L"返回清单第一页");
        std::weak_ptr<View> weak=self;
        self->load.Click([weak](auto&&,auto&&){if(auto live=weak.lock())live->dispatch(live->root_query());});
        self->next.Click([weak](auto&&,auto&&){if(auto live=weak.lock();live&&live->page&&!live->page->nextCursor.empty()){
            auto q=live->current;q.cursor=live->page->nextCursor;live->dispatch(std::move(q));
        }});
        self->details.Click([weak](auto&&,auto&&){if(auto live=weak.lock();live&&live->page){
            auto i=live->rows.SelectedIndex();
            if(i<0||size_t(i)>=live->page->rows.size())return;
            auto const& r=live->page->rows[size_t(i)];
            if(live->current.kind==Kind::HistoryList)live->dispatch({Kind::HistoryVersion,r.logicalId,r.token,{}});
            else if(live->current.kind==Kind::TrashGroups)live->dispatch({Kind::TrashMembers,{},r.token,{}});
        }});
        self->back.Click([weak](auto&&,auto&&){if(auto live=weak.lock())live->dispatch(live->root_query());});
        self->rows.SelectionChanged([weak](auto&&,auto&&){if(auto live=weak.lock())live->refresh_controls();});
        self->bind({},{});return self;
    }
    Query root_query() const{return {historySurface?Kind::HistoryList:Kind::TrashGroups};}
    bool available() const{return ready(summary,binding,root_query().kind);}
    void clear_rows(){
        page.reset();rows.Items().Clear();rows.SelectedIndex(-1);
    }
    void bind(Summary const& observed,Binding const& scope){
        ++serial;busy=false;summary=observed;binding=scope;current=root_query();clear_rows();
        root.Visibility(reference_inventory_ui::reported(summary)?X::Visibility::Visible:X::Visibility::Collapsed);
        status.Text(hstring(summary.state!=reference_inventory_ui::State::VerifiedReadonly?
            (zh?L"列表未核验，数量未知；请刷新能力。":L"List unverified, count unknown. Refresh capability."):
            available()?(zh?L"已核验范围，可按需列出只读元数据。":L"Verified scope. List read-only metadata on demand."):
            (zh?L"当前 Owner 尚未报告列表接口可用。":L"The current owner has not reported a list interface available.")));
        refresh_controls();
    }
    void set_outer_busy(bool value){outerBusy=value;refresh_controls();}
    void refresh_controls(){
        const bool usable=available()&&!busy&&!outerBusy&&bool(requestPage);
        load.IsEnabled(usable);
        next.IsEnabled(usable&&page&&!page->nextCursor.empty());
        details.IsEnabled(usable&&page&&rows.SelectedIndex()>=0&&size_t(rows.SelectedIndex())<page->rows.size()&&
            (current.kind==Kind::HistoryList||current.kind==Kind::TrashGroups));
        back.IsEnabled(usable&&(current.kind!=root_query().kind||!current.cursor.empty()));
        rows.IsEnabled(usable&&bool(page));
    }
    void dispatch(Query q){
        if(!available()||busy||outerBusy||!requestPage||!valid_query(q)||history(q.kind)!=historySurface)return;
        current=std::move(q);const auto attempt=++serial;busy=true;clear_rows();
        status.Text(hstring(zh?L"正在核验并读取元数据…":L"Checking and reading metadata…"));
        refresh_controls();
        requestPage(current,binding,summary,attempt);
    }
    // Commit only the exact still-current request. A held/stale result clears
    // the page and requires another real owner observation before any click.
    void finish(uint64_t attempt,std::optional<Page> result){
        if(attempt!=serial||!busy)return;
        busy=false;clear_rows();
        if(!result){
            summary=reference_inventory_ui::held();binding={};current=root_query();
            status.Text(hstring(zh?L"列表未核验，数量未知；请刷新能力。":L"List unverified, count unknown. Refresh capability."));
            refresh_controls();return;
        }
        page=std::move(result);
        for(auto const& r:page->rows){
            C::TextBlock text;text.Text(hstring(display(r,current.kind,zh)));text.TextWrapping(X::TextWrapping::Wrap);
            rows.Items().Append(text);
        }
        if(page->rows.empty())status.Text(hstring(zh?L"已核验的选定范围内没有此类引用。":L"No matching references in the verified selected scope."));
        else status.Text(hstring((zh?L"已核验，只读：本页 ":L"Verified, read-only: this page has ")+
            std::to_wstring(page->rows.size())+(zh?L" 项元数据。":L" metadata items.")));
        refresh_controls();
    }
};
} // namespace reference_page_ui
