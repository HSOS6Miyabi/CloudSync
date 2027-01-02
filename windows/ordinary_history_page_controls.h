#pragma once
#include "ordinary_history_page_ui.h"
#include <winrt/Microsoft.UI.Xaml.Controls.h>
#include <winrt/Microsoft.UI.Xaml.Automation.h>
#include <memory>
#include <functional>

namespace ordinary_history_page_ui {
namespace X=winrt::Microsoft::UI::Xaml;
namespace C=winrt::Microsoft::UI::Xaml::Controls;
using winrt::hstring;
using winrt::box_value;

// Real Fluent read-only ordinary archive list. It owns no cleanup/restore
// or policy callbacks and never transfers ordinary tokens to packed pages.
struct View:std::enable_shared_from_this<View>{
    C::StackPanel root{nullptr};C::TextBlock status{nullptr};C::ListView rows{nullptr};
    C::Button load{nullptr},next{nullptr},details{nullptr},filter{nullptr},back{nullptr};
    Scope scope;Query current;std::optional<Page> page;
    uint64_t serial=0;bool zh=false,busy=false,outerBusy=false;
    std::function<void(Query,Scope,uint64_t)> requestPage;
    static std::shared_ptr<View> create(bool zh){
        auto self=std::make_shared<View>();self->zh=zh;self->root=C::StackPanel();self->root.Spacing(7);
        auto id=[](auto const& control,wchar_t const* v){X::Automation::AutomationProperties::SetAutomationId(control,v);};
        id(self->root,L"HistoryOrdinaryArchiveList");
        self->status=C::TextBlock();self->status.TextWrapping(X::TextWrapping::Wrap);self->status.FontSize(12);
        id(self->status,L"HistoryOrdinaryPageStatus");self->root.Children().Append(self->status);
        self->rows=C::ListView();self->rows.MinHeight(90);self->rows.MaxHeight(260);self->rows.SelectionMode(C::ListViewSelectionMode::Single);
        id(self->rows,L"HistoryOrdinaryRows");self->root.Children().Append(self->rows);
        auto action=[&](C::Button& b,wchar_t const* name,wchar_t const* en,wchar_t const* cn){
            b=C::Button();b.Content(box_value(hstring(zh?cn:en)));b.HorizontalAlignment(X::HorizontalAlignment::Stretch);
            id(b,name);self->root.Children().Append(b);
        };
        action(self->load,L"HistoryOrdinaryLoad",L"List CloudSync archived versions",L"列出 CloudSync 归档旧版本");
        action(self->next,L"HistoryOrdinaryNext",L"Next metadata page",L"下一页元数据");
        action(self->details,L"HistoryOrdinaryDetails",L"Selected version metadata",L"所选版本元数据");
        action(self->filter,L"HistoryOrdinaryFilter",L"Only versions of the selected file",L"仅查看所选文件的历史");
        action(self->back,L"HistoryOrdinaryBack",L"Back to the first list page",L"返回清单第一页");
        std::weak_ptr<View> weak=self;
        self->load.Click([weak](auto&&,auto&&){if(auto live=weak.lock())live->dispatch({});});
        self->next.Click([weak](auto&&,auto&&){if(auto live=weak.lock();live&&live->page&&!live->page->nextCursor.empty()){
            auto q=live->current;q.cursor=live->page->nextCursor;q.inventoryDigest=live->page->inventoryDigest;live->dispatch(std::move(q));
        }});
        self->details.Click([weak](auto&&,auto&&){if(auto live=weak.lock())live->select(false);});
        self->filter.Click([weak](auto&&,auto&&){if(auto live=weak.lock())live->select(true);});
        self->back.Click([weak](auto&&,auto&&){if(auto live=weak.lock())live->dispatch({});});
        self->rows.SelectionChanged([weak](auto&&,auto&&){if(auto live=weak.lock())live->refresh_controls();});
        self->bind({});return self;
    }
    bool available()const{return ready(scope);}
    void clear_rows(){page.reset();rows.Items().Clear();rows.SelectedIndex(-1);}
    void bind(Scope const& observed){
        ++serial;scope=observed;busy=false;current={};clear_rows();
        status.Text(hstring(available()?
            (zh?L"已核验普通归档读取范围；按需读取只读元数据，不代表已获得清理权限。":L"Verified ordinary archive read scope. Read metadata on demand; this grants no cleanup permission."):
            (zh?L"普通历史清单尚未核验，数量未知。请刷新历史能力。":L"Ordinary history inventory unverified, count unknown. Refresh history capability.")));
        refresh_controls();
    }
    void set_outer_busy(bool value){outerBusy=value;refresh_controls();}
    void refresh_controls(){
        const bool usable=available()&&!busy&&!outerBusy&&bool(requestPage);
        const bool selected=usable&&page&&rows.SelectedIndex()>=0&&size_t(rows.SelectedIndex())<page->rows.size()&&current.kind==Kind::List;
        load.IsEnabled(usable);next.IsEnabled(usable&&page&&!page->nextCursor.empty());
        details.IsEnabled(selected);filter.IsEnabled(selected);
        back.IsEnabled(usable&&(current.kind!=Kind::List||!current.cursor.empty()||!current.logicalId.empty()));
        rows.IsEnabled(usable&&bool(page));
    }
    void select(bool filterOnly){
        if(!page||current.kind!=Kind::List||rows.SelectedIndex()<0||size_t(rows.SelectedIndex())>=page->rows.size())return;
        auto const& row=page->rows[size_t(rows.SelectedIndex())];
        Query q{filterOnly?Kind::List:Kind::Version,row.logicalId,filterOnly?std::wstring{}:row.versionToken,{},page->inventoryDigest};
        dispatch(std::move(q));
    }
    void dispatch(Query q){
        if(!available()||busy||outerBusy||!requestPage||!valid_query(q))return;
        current=std::move(q);const auto attempt=++serial;busy=true;clear_rows();
        status.Text(hstring(zh?L"正在核验并读取元数据…":L"Checking and reading metadata…"));
        refresh_controls();requestPage(current,scope,attempt);
    }
    void finish(uint64_t attempt,std::optional<Page> result){
        if(attempt!=serial||!busy)return;
        busy=false;clear_rows();
        if(!result){
            scope={};current={};status.Text(hstring(zh?L"普通历史清单已失效或未核验，数量未知；请刷新历史能力。":
                L"Ordinary inventory changed or is unverified, count unknown. Refresh history capability."));refresh_controls();return;
        }
        page=std::move(result);
        for(auto const& row:page->rows){
            C::TextBlock text;text.Text(hstring(display(row,zh)));text.TextWrapping(X::TextWrapping::Wrap);rows.Items().Append(text);
        }
        if(page->rows.empty())status.Text(hstring(zh?L"已核验的普通归档清单没有旧版本。":L"No old versions in the verified ordinary archive inventory."));
        else if(current.kind==Kind::Version)status.Text(hstring(zh?L"所选旧版本的元数据（不读取文件内容）。":L"Selected archived version metadata (no file content read)."));
        else status.Text(hstring((zh?L"已核验，只读：本页 ":L"Verified read-only: this page has ")+std::to_wstring(page->rows.size())+(zh?L" 条旧版本。":L" old versions.")));
        refresh_controls();
    }
};
} // namespace ordinary_history_page_ui
