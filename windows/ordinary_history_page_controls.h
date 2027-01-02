#pragma once
#include "ordinary_history_page_ui.h"
#include <winrt/Microsoft.UI.Xaml.Controls.h>
#include <winrt/Microsoft.UI.Xaml.Automation.h>
#include <winrt/Microsoft.UI.Xaml.Media.h>
#include <memory>
#include <functional>

namespace ordinary_history_page_ui {
namespace X=winrt::Microsoft::UI::Xaml;
namespace C=winrt::Microsoft::UI::Xaml::Controls;
using winrt::hstring;
using winrt::box_value;

inline void apply_secondary_theme_brush(C::TextBlock const& target) noexcept{
    try{
        auto app=X::Application::Current();
        if(!app)return;
        if(auto found=app.Resources().TryLookup(box_value(L"TextFillColorSecondaryBrush"))){
            if(auto brush=found.try_as<X::Media::Brush>())target.Foreground(brush);
        }
    }catch(...){}
}

// Real Fluent read-only ordinary archive list. It owns no cleanup/restore
// or policy callbacks and never transfers ordinary tokens to packed pages.
// Async request generations and cancellation tokens guarantee stale in-flight
// responses from workspace switches, rapid paging, refresh, or UI close are
// discarded and never written into the UI.
struct View:std::enable_shared_from_this<View>{
    C::StackPanel root{nullptr};C::TextBlock status{nullptr},snapshotInfo{nullptr};
    C::ProgressBar loadingBar{nullptr};C::ListView rows{nullptr};
    C::Button load{nullptr},refresh{nullptr},next{nullptr},details{nullptr},filter{nullptr},back{nullptr};
    Scope scope;Query current;std::optional<Page> page;
    uint64_t serial=0,highestSnapshotEpoch=0;bool zh=false,busy=false,outerBusy=false,closed=false;
    CancelToken activeToken;
    std::function<void(Query,RequestTicket)> requestPage;
    static std::shared_ptr<View> create(bool zh){
        auto self=std::make_shared<View>();self->zh=zh;self->root=C::StackPanel();self->root.Spacing(7);
        auto id=[](auto const& control,wchar_t const* v){X::Automation::AutomationProperties::SetAutomationId(control,v);};
        id(self->root,L"HistoryOrdinaryArchiveList");
        self->status=C::TextBlock();self->status.TextWrapping(X::TextWrapping::Wrap);self->status.FontSize(12);
        id(self->status,L"HistoryOrdinaryPageStatus");self->root.Children().Append(self->status);
        self->snapshotInfo=C::TextBlock();self->snapshotInfo.TextWrapping(X::TextWrapping::Wrap);self->snapshotInfo.FontSize(12);
        self->snapshotInfo.Visibility(X::Visibility::Collapsed);apply_secondary_theme_brush(self->snapshotInfo);
        id(self->snapshotInfo,L"HistoryOrdinarySnapshotInfo");self->root.Children().Append(self->snapshotInfo);
        self->loadingBar=C::ProgressBar();self->loadingBar.IsIndeterminate(false);self->loadingBar.Visibility(X::Visibility::Collapsed);
        id(self->loadingBar,L"HistoryOrdinaryLoading");self->root.Children().Append(self->loadingBar);
        self->rows=C::ListView();self->rows.MinHeight(90);self->rows.MaxHeight(260);self->rows.SelectionMode(C::ListViewSelectionMode::Single);
        id(self->rows,L"HistoryOrdinaryRows");self->root.Children().Append(self->rows);
        auto action=[&](C::Button& b,wchar_t const* name,wchar_t const* en,wchar_t const* cn){
            b=C::Button();b.Content(box_value(hstring(zh?cn:en)));b.HorizontalAlignment(X::HorizontalAlignment::Stretch);
            id(b,name);self->root.Children().Append(b);
        };
        action(self->load,L"HistoryOrdinaryLoad",L"List CloudSync archived versions",L"列出 CloudSync 归档旧版本");
        action(self->refresh,L"HistoryOrdinaryRefresh",L"Refresh snapshot",L"刷新快照");
        action(self->next,L"HistoryOrdinaryNext",L"Next metadata page",L"下一页元数据");
        action(self->details,L"HistoryOrdinaryDetails",L"Selected version metadata",L"所选版本元数据");
        action(self->filter,L"HistoryOrdinaryFilter",L"Only versions of the selected file",L"仅查看所选文件的历史");
        action(self->back,L"HistoryOrdinaryBack",L"Back to the first list page",L"返回清单第一页");
        std::weak_ptr<View> weak=self;
        self->load.Click([weak](auto&&,auto&&){if(auto live=weak.lock())live->dispatch({});});
        self->refresh.Click([weak](auto&&,auto&&){if(auto live=weak.lock())live->refresh_snapshot();});
        self->next.Click([weak](auto&&,auto&&){if(auto live=weak.lock();live&&live->page&&!live->page->nextCursor.empty()){
            auto q=live->current;q.cursor=live->page->nextCursor;q.inventoryDigest=live->page->inventoryDigest;q.refresh=false;live->dispatch(std::move(q));
        }});
        self->details.Click([weak](auto&&,auto&&){if(auto live=weak.lock())live->select(false);});
        self->filter.Click([weak](auto&&,auto&&){if(auto live=weak.lock())live->select(true);});
        self->back.Click([weak](auto&&,auto&&){if(auto live=weak.lock())live->dispatch({});});
        self->rows.SelectionChanged([weak](auto&&,auto&&){if(auto live=weak.lock())live->refresh_controls();});
        self->bind({});return self;
    }
    bool available()const{return !closed&&ready(scope);}
    RequestTicket current_ticket()const{return RequestTicket{serial,scope,activeToken};}
    void clear_rows(){
        page.reset();rows.Items().Clear();rows.SelectedIndex(-1);
        if(snapshotInfo){snapshotInfo.Text(L"");snapshotInfo.Visibility(X::Visibility::Collapsed);}
    }
    void cancel_inflight(){
        const bool wasBusy=busy;
        activeToken.cancel();
        activeToken=CancelToken{};
        ++serial;
        busy=false;
        if(wasBusy)status.Text(hstring(zh?L"已取消本次只读元数据读取；可重新加载。":L"Read-only metadata request cancelled. You can load again."));
        refresh_controls();
    }
    void close(){
        closed=true;
        activeToken.cancel();
        ++serial;
        highestSnapshotEpoch=0;
        busy=false;scope={};current={};
        clear_rows();
        refresh_controls();
    }
    void bind(Scope const& observed){
        activeToken.cancel();
        activeToken=CancelToken{};
        ++serial;highestSnapshotEpoch=0;scope=observed;busy=false;current={};clear_rows();
        status.Text(hstring(available()?
            (zh?L"已核验普通归档读取范围；按需读取只读元数据，不代表已获得清理权限。":L"Verified ordinary archive read scope. Read metadata on demand; this grants no cleanup permission."):
            (zh?L"普通历史清单尚未核验，数量未知。请刷新历史能力。":L"Ordinary history inventory unverified, count unknown. Refresh history capability.")));
        refresh_controls();
    }
    void set_outer_busy(bool value){outerBusy=value;refresh_controls();}
    void refresh_controls(){
        const bool usable=available()&&!busy&&!outerBusy&&bool(requestPage);
        const bool canRefresh=available()&&!outerBusy&&bool(requestPage);
        const bool selected=usable&&page&&rows.SelectedIndex()>=0&&size_t(rows.SelectedIndex())<page->rows.size()&&current.kind==Kind::List;
        load.IsEnabled(usable);
        if(refresh)refresh.IsEnabled(canRefresh);
        next.IsEnabled(usable&&page&&!page->nextCursor.empty());
        details.IsEnabled(selected);filter.IsEnabled(selected);
        back.IsEnabled(usable&&(current.kind!=Kind::List||!current.cursor.empty()||!current.logicalId.empty()));
        rows.IsEnabled(usable&&bool(page));
        if(loadingBar){
            loadingBar.IsIndeterminate(busy);
            loadingBar.Visibility(busy?X::Visibility::Visible:X::Visibility::Collapsed);
        }
    }
    void refresh_snapshot(){
        Query q;q.kind=Kind::List;q.refresh=true;
        dispatch(std::move(q));
    }
    void select(bool filterOnly){
        if(!page||current.kind!=Kind::List||rows.SelectedIndex()<0||size_t(rows.SelectedIndex())>=page->rows.size())return;
        auto const& row=page->rows[size_t(rows.SelectedIndex())];
        Query q{filterOnly?Kind::List:Kind::Version,row.logicalId,filterOnly?std::wstring{}:row.versionToken,{},page->inventoryDigest,false};
        dispatch(std::move(q));
    }
    void dispatch(Query q){
        if(!available()||outerBusy||(busy&&!q.refresh)||!requestPage||!valid_query(q))return;
        if(scope.browseWorkspaceGeneration&&q.kind==Kind::List){
            // Keep pagination/filtering on the same epoch. A fresh load or
            // explicit refresh obtains a new monotonic UI epoch.
            q.snapshotEpoch=q.refresh||!highestSnapshotEpoch?browse_observe_ui::next_epoch(highestSnapshotEpoch):highestSnapshotEpoch;
        }
        // Cancel any superseded in-flight request before issuing the new generation.
        activeToken.cancel();
        activeToken=CancelToken{};
        current=std::move(q);++serial;busy=true;clear_rows();
        status.Text(hstring(current.refresh?
            (zh?L"正在刷新只读快照…":L"Refreshing read-only snapshot…"):
            (zh?L"正在核验并读取元数据…":L"Checking and reading metadata…")));
        refresh_controls();requestPage(current,current_ticket());
    }
    void finish(RequestTicket const& ticket,std::optional<Page> result){
        if(!ticket.active(serial,scope)||ticket.token.cancelled!=activeToken.cancelled)return;
        finish(ticket.generation,std::move(result));
    }
    void finish(uint64_t attempt,std::optional<Page> result){
        if(closed||attempt!=serial||!busy||activeToken.is_cancelled())return;
        // Never overwrite UI with an older-epoch snapshot after a newer epoch was observed.
        if(result&&!epoch_accepted(result->snapshotEpoch,highestSnapshotEpoch))result.reset();
        busy=false;clear_rows();
        if(!result){
            scope={};current={};status.Text(hstring(zh?L"普通历史清单已失效或未核验，数量未知；请刷新历史能力。":
                L"Ordinary inventory changed or is unverified, count unknown. Refresh history capability."));refresh_controls();return;
        }
        if(result->snapshotEpoch&&*result->snapshotEpoch>highestSnapshotEpoch)highestSnapshotEpoch=*result->snapshotEpoch;
        page=std::move(result);
        for(auto const& row:page->rows){
            C::TextBlock text;text.Text(hstring(display(row,zh)));text.TextWrapping(X::TextWrapping::Wrap);rows.Items().Append(text);
        }
        auto metaText=snapshot_summary(*page,zh);
        if(snapshotInfo&&!metaText.empty()){
            snapshotInfo.Text(hstring(metaText));
            snapshotInfo.Visibility(X::Visibility::Visible);
        }
        if(page->rows.empty())status.Text(hstring(zh?L"已核验的普通归档清单没有旧版本。":L"No old versions in the verified ordinary archive inventory."));
        else if(current.kind==Kind::Version)status.Text(hstring(zh?L"所选旧版本的元数据（不读取文件内容）。":L"Selected archived version metadata (no file content read)."));
        else if(page->truncated)status.Text(hstring((zh?L"已核验，只读（有界截断）：本页 ":L"Verified read-only (bounded): this page has ")+std::to_wstring(page->rows.size())+(zh?L" 条旧版本。":L" old versions.")));
        else status.Text(hstring((zh?L"已核验，只读：本页 ":L"Verified read-only: this page has ")+std::to_wstring(page->rows.size())+(zh?L" 条旧版本。":L" old versions.")));
        refresh_controls();
    }
};
} // namespace ordinary_history_page_ui
