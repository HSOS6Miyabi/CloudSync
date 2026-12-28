#pragma once
#include "managed_workspace_picker_active_model.h"
#include <winrt/Microsoft.UI.Xaml.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Microsoft.UI.Xaml.Controls.h>
#include <winrt/Microsoft.UI.Xaml.Controls.Primitives.h>
#include <winrt/Microsoft.UI.Xaml.Automation.h>
#include <winrt/Microsoft.UI.Xaml.Automation.Peers.h>
#include <winrt/Microsoft.UI.Xaml.Media.h>
#include <winrt/Microsoft.UI.Text.h>
#include <functional>
namespace managed_workspace_picker::active::ui {
namespace ux=winrt::Microsoft::UI::Xaml;namespace controls=ux::Controls;namespace automation=ux::Automation;
struct Actions{std::function<void()> status,reviewSelected,reviewRestore,confirm,cancel,batch;};
inline std::wstring t(bool zh,wchar_t const* en,wchar_t const* cn){return zh?cn:en;}
inline std::wstring localize_compression(std::wstring const& raw,bool zh){
    if(raw==L"raw"||raw==L"off")return t(zh,L"None (raw)",L"不压缩（原始）");
    if(raw==L"gzip")return L"Gzip";
    if(raw==L"zstd")return L"Zstandard";
    return raw;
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
inline controls::Border fluent_card(ux::UIElement const& child){
    controls::Border b;b.CornerRadius({8,8,8,8});b.Padding({16,16,16,16});b.BorderThickness({1,1,1,1});
    try{
        if(auto app=ux::Application::Current()){
            auto res=app.Resources();
            if(auto bg=res.TryLookup(winrt::box_value(L"CardBackgroundFillColorDefaultBrush"))){
                if(auto brushObj=bg.try_as<ux::Media::Brush>())b.Background(brushObj);
            }
            if(auto stroke=res.TryLookup(winrt::box_value(L"CardStrokeColorDefaultBrush"))){
                if(auto brushObj=stroke.try_as<ux::Media::Brush>())b.BorderBrush(brushObj);
            }
        }
    }catch(...){}
    b.Child(child);return b;
}
inline controls::TextBlock text(std::wstring const& value,double size=14,bool bold=false){
    controls::TextBlock b;b.Text(winrt::hstring(value));b.TextWrapping(ux::TextWrapping::Wrap);b.FontSize(size);
    if(bold)b.FontWeight(winrt::Microsoft::UI::Text::FontWeights::SemiBold());
    return b;
}
inline controls::Button action(std::wstring const& label,wchar_t const* id,bool enabled,std::function<void()> callback){
    controls::Button b;auto tb=text(label);b.Content(tb);b.IsEnabled(enabled&&!!callback);
    automation::AutomationProperties::SetAutomationId(b,id);automation::AutomationProperties::SetName(b,winrt::hstring(label));
    b.Click([callback=std::move(callback)](auto&&,auto&&){if(callback)callback();});return b;
}
inline controls::TextBox complete_roots(Selection const& selection,bool zh){
    controls::TextBox box;box.IsReadOnly(true);box.AcceptsReturn(true);box.TextWrapping(ux::TextWrapping::Wrap);box.MaxHeight(180);box.MinHeight(48);controls::ScrollViewer::SetVerticalScrollBarVisibility(box,controls::ScrollBarVisibility::Auto);std::wstring value;
    if(selection.all)value=t(zh,L"All folders (ordinary scope)",L"全部文件夹（普通同步范围）");else for(auto const& root:selection.roots){if(!value.empty())value+=L"\r\n";value+=root;}
    box.Text(winrt::hstring(value));automation::AutomationProperties::SetName(box,winrt::hstring(t(zh,L"Complete canonical scope roots",L"完整规范化同步范围目录")));return box;
}
inline std::wstring counts(Counts const& c,bool zh){return t(zh,L"Included ",L"纳入 ")+std::to_wstring(c.included)+t(zh,L"; transit ",L"；仅通行 ")+std::to_wstring(c.traverseOnly)+t(zh,L"; excluded ",L"；排除 ")+std::to_wstring(c.excluded);}
inline void presence(controls::StackPanel const& p,PresenceCounts const& c,bool zh){p.Children().Append(text(t(zh,L"Local only: ",L"仅本地：")+counts(c.local,zh)));p.Children().Append(text(t(zh,L"Remote only: ",L"仅远端：")+counts(c.remote,zh)));p.Children().Append(text(t(zh,L"Both: ",L"两端都有：")+counts(c.both,zh)));}
inline controls::Grid render(Model const& model,bool hasDraft,bool hasContext,bool chinese,Actions actions,std::function<std::wstring(std::wstring_view)> displayPath={}){
    auto v=model.view();
    controls::Grid outer;
    {controls::RowDefinition r0;r0.Height({1,ux::GridUnitType::Auto});outer.RowDefinitions().Append(r0);}
    {controls::RowDefinition r1;r1.Height({1,ux::GridUnitType::Star});outer.RowDefinitions().Append(r1);}

    // Pinned top feedback area: InfoBar + ProgressBar + Cancel button immediately visible without scrolling.
    controls::StackPanel topFeedback;topFeedback.Spacing(8);topFeedback.Padding({16,8,16,4});
    std::wstring bannerMsg;
    controls::InfoBarSeverity bannerSev=controls::InfoBarSeverity::Informational;
    if(v.state==ModelState::Busy){
        bannerMsg=t(chinese,L"Waiting for the owned operation to finish. A confirmation or content batch cannot be canceled or retried while its outcome is unresolved.",L"正在等待操作自然结束。确认或批量内容操作的结果未明确前，不能取消或重试。");
        bannerSev=controls::InfoBarSeverity::Informational;
    }else if(v.state==ModelState::Unavailable){
        bannerMsg=t(chinese,L"Unavailable: a verified matching app/companion and launch gate are required.",L"暂不可用：需要已验证的匹配应用、命令行组件及进程启动授权。");
        bannerSev=controls::InfoBarSeverity::Error;
    }else if(v.state==ModelState::Unknown||(v.status&&v.status->uncertain)){
        bannerMsg=(v.status&&v.status->uncertain)
            ?t(chinese,L"Publication is uncertain. Inspect current status; no further confirmation is allowed.",L"上次范围写入状态不明确。请检查当前状态；暂不允许再次确认。")
            :t(chinese,L"Previous scope or content operation is uncertain. Refresh verified status before a new explicit request; never assume rollback.",L"上次范围或内容操作状态不明。请刷新已验证状态后再明确发起新请求，不能假定已回滚。");
        bannerSev=controls::InfoBarSeverity::Warning;
    }else if(v.state==ModelState::Failed){
        bannerMsg=t(chinese,L"Could not verify the current sync scope. Refresh active status to try again.",L"无法核验当前同步范围，请刷新当前范围后重试。");
        bannerSev=controls::InfoBarSeverity::Error;
    }else if(v.lastConfirmed){
        bannerMsg=t(chinese,L"Scope confirmed and independently read back. No synchronization was started.",L"范围已确认，并已独立读取核验。未启动同步。");
        bannerSev=controls::InfoBarSeverity::Success;
    }
    if(v.state==ModelState::Busy){
        controls::ProgressBar busyBar;busyBar.IsIndeterminate(true);topFeedback.Children().Append(busyBar);
    }
    if(!bannerMsg.empty()){
        controls::InfoBar bar;bar.IsClosable(false);bar.IsOpen(true);bar.Severity(bannerSev);
        auto msgText=text(bannerMsg,13);msgText.IsTextSelectionEnabled(true);
        automation::AutomationProperties::SetLiveSetting(msgText,automation::Peers::AutomationLiveSetting::Polite);
        bar.Content(msgText);
        if(v.canCancel){
            bar.ActionButton(action(t(chinese,L"Cancel review/status observation",L"取消审核或状态查询"),L"ManagedActiveCancelObservation",true,std::move(actions.cancel)));
        }
        topFeedback.Children().Append(bar);
    }else if(v.canCancel){
        topFeedback.Children().Append(action(t(chinese,L"Cancel review/status observation",L"取消审核或状态查询"),L"ManagedActiveCancelObservation",true,std::move(actions.cancel)));
    }
    controls::Grid::SetRow(topFeedback,0);
    outer.Children().Append(topFeedback);

    controls::StackPanel body;body.Spacing(12);body.Padding({16,8,16,16});

    // Card 1: Active Scope Status
    controls::StackPanel statusCard;statusCard.Spacing(8);
    statusCard.Children().Append(text(t(chinese,L"Active sync scope",L"当前同步范围"),18,true));
    auto intro=text(t(chinese,L"Reviewing does not change settings. Confirming changes only the local scope record; it does not start sync, download excluded files or delete anything.",L"预览不会修改设置。确认只修改本地同步范围记录，不会立即同步、下载排除的文件或删除文件。"),13);
    apply_secondary_foreground(intro);statusCard.Children().Append(intro);
    auto nameNote=text(t(chinese,L"Folder selection commits canonical logical names from the authenticated managed catalog without changing content encryption or compression. If an optional display decryption key is active on the folder tab, decrypted names are shown as a read-only preview while raw names remain unchanged when no key is applied.",L"选择文件夹提交已验证托管目录中的规范化名称，不改变内容加密或压缩配置。若在“选择文件夹”页应用了可选解密密钥，仅用于只读解密显示可读名称；未提供密钥时原样显示。"),12);
    apply_secondary_foreground(nameNote);statusCard.Children().Append(nameNote);
    if(v.status){
        auto const& s=*v.status;
        if(s.selection){
            statusCard.Children().Append(text(s.selection->all?t(chinese,L"Ordinary All scope",L"普通全部同步范围"):t(chinese,L"Selected folders (canonical roots)",L"已选文件夹（规范化目录）")+L" ("+std::to_wstring(s.selection->roots.size())+L")",14,true));
            statusCard.Children().Append(complete_roots(*s.selection,chinese));
            if(displayPath&&!s.selection->all&&!s.selection->roots.empty()){
                std::wstring dec;bool diff=false;
                for(auto const& r:s.selection->roots){auto d=displayPath(r);if(d!=r)diff=true;if(!dec.empty())dec+=L"\r\n";dec+=d;}
                if(diff){
                    statusCard.Children().Append(text(t(chinese,L"Decrypted folder names preview:",L"解密后可读目录名预览："),13));
                    controls::TextBox pb;pb.IsReadOnly(true);pb.AcceptsReturn(true);pb.TextWrapping(ux::TextWrapping::Wrap);pb.MaxHeight(140);
                    controls::ScrollViewer::SetVerticalScrollBarVisibility(pb,controls::ScrollBarVisibility::Auto);
                    pb.Text(winrt::hstring(dec));
                    automation::AutomationProperties::SetAutomationId(pb,L"ManagedActiveDecryptedPreview");
                    automation::AutomationProperties::SetName(pb,winrt::hstring(t(chinese,L"Decrypted folder names preview",L"解密后可读目录名预览")));
                    statusCard.Children().Append(pb);
                }
            }
        }
        if(!s.uncertain&&s.ordinaryHeld){
            auto heldNote=text(t(chinese,L"Ordinary unrestricted sync is held. The separate fresh-only action handles at most 128 currently qualified new files under selected existing typed directories; continuous sync, replacements, moves, deletions and preview publication are not enabled.",L"普通全量同步已暂停。独立的新增文件操作最多处理所选实际目录下当前已核验的 128 个新文件；不启用持续同步、替换、移动、删除或预览发布。"),12);
            heldNote.IsTextSelectionEnabled(true);apply_secondary_foreground(heldNote);statusCard.Children().Append(heldNote);
        }
    }else if(v.state!=ModelState::Unavailable&&v.state!=ModelState::Unknown){
        statusCard.Children().Append(text(t(chinese,L"Load current verified scope before reviewing changes.",L"请先读取当前已验证的同步范围。"),13));
    }
    if(v.status||v.generation||v.contentConfiguration){
        controls::Expander techExp;
        techExp.Header(text(t(chinese,L"Technical details (revision, generation, configuration)",L"技术详情（版本、目录代数与存储配置）"),13));
        techExp.HorizontalAlignment(ux::HorizontalAlignment::Stretch);
        techExp.HorizontalContentAlignment(ux::HorizontalAlignment::Stretch);
        techExp.IsExpanded(false);
        controls::StackPanel techBody;techBody.Spacing(4);
        if(v.status){
            auto revText=text(t(chinese,L"Verified active revision: ",L"已验证当前版本：")+std::to_wstring(v.status->revision),12);
            revText.IsTextSelectionEnabled(true);techBody.Children().Append(revText);
        }
        if(v.generation){
            auto genText=text(t(chinese,L"Verified catalog generation: ",L"已验证目录代数：")+std::to_wstring(*v.generation),12);
            genText.IsTextSelectionEnabled(true);techBody.Children().Append(genText);
        }
        if(v.contentConfiguration){
            auto const& c=*v.contentConfiguration;
            auto cfgText=text(t(chinese,L"Verified configured content encryption: ",L"已验证的内容加密配置：")+(c.contentCrypt?t(chinese,L"enabled",L"开启"):t(chinese,L"disabled",L"关闭"))+t(chinese,L"; compression: ",L"；压缩：")+localize_compression(c.compression,chinese),12);
            cfgText.IsTextSelectionEnabled(true);techBody.Children().Append(cfgText);
            auto cfgNote=text(t(chinese,L"This is the profile configuration, not a claim that every existing file uses the same format.",L"此为配置，不表示每个历史文件均使用同一格式。"),12);
            apply_secondary_foreground(cfgNote);techBody.Children().Append(cfgNote);
        }
        techExp.Content(techBody);
        statusCard.Children().Append(techExp);
    }
    statusCard.Children().Append(action(t(chinese,L"Refresh active status",L"刷新当前范围"),L"ManagedActiveRefresh",v.canStatus,std::move(actions.status)));
    body.Children().Append(fluent_card(statusCard));

    // Card 2: One-Time Fresh Sync
    controls::StackPanel freshCard;freshCard.Spacing(8);
    freshCard.Children().Append(text(t(chinese,L"One-time fresh file sync",L"单次新增文件同步"),16,true));
    auto freshDesc=text(t(chinese,L"Explicit one-time action for the confirmed active roots above, not an unconfirmed draft. Existing files and excluded files are not transferred; unsupported changes stop the batch. A held operation may have completed some files; inspect the result rather than retry automatically.",L"仅在明确点击后执行一次，使用上方已确认生效的目录，不使用尚未确认的草稿。已有文件与排除文件不传输；遇到不支持的变化即停止批次。若中止，部分文件可能已处理；请检查结果，不会自动重试。"),12);
    apply_secondary_foreground(freshDesc);freshCard.Children().Append(freshDesc);
    freshCard.Children().Append(action(t(chinese,L"Sync new files in currently active selected folders",L"同步当前生效的已选目录中的新增文件"),L"ManagedActiveSyncFreshBatch",v.canBatch,std::move(actions.batch)));
    if(v.batch){
        auto const& b=*v.batch;auto complete=b.status==BatchStatus::CompleteFreshOnly&&v.batchReadbackVerified;
        auto batchHead=text(complete?t(chinese,L"Initial fresh files completed (not a full sync).",L"初始新增文件已完成（非完整同步）。"):
            v.batchReadbackVerified?t(chinese,L"Held: partial/uncertain content; current scope and catalog independently read back.",L"已暂停：部分完成或状态不明；已独立读取当前范围与目录。"):
            t(chinese,L"Historical child report; independent current readback not qualified. Do not assume success or rollback.",L"子进程历史报告；当前独立读取未通过。不能假定成功或回滚。"),15,true);
        batchHead.IsTextSelectionEnabled(true);freshCard.Children().Append(batchHead);
        auto batchCounts=text(t(chinese,L"Reported completed: ",L"报告已完成：")+std::to_wstring(b.completed.size())+L"/"+std::to_wstring(b.initialCount)+t(chinese,L"; uploaded ",L"；上传 ")+std::to_wstring(b.uploaded)+t(chinese,L"; downloaded ",L"；下载 ")+std::to_wstring(b.downloaded),13);
        batchCounts.IsTextSelectionEnabled(true);freshCard.Children().Append(batchCounts);
        auto lastGen=text(t(chinese,L"Reported last verified generation: ",L"报告最后已验证代数：")+std::to_wstring(b.lastVerifiedGeneration),12);
        lastGen.IsTextSelectionEnabled(true);freshCard.Children().Append(lastGen);
        if(v.batchObservedGeneration){
            auto postGen=text(t(chinese,L"Independent post-operation generation: ",L"操作后独立读取代数：")+std::to_wstring(*v.batchObservedGeneration),12);
            postGen.IsTextSelectionEnabled(true);freshCard.Children().Append(postGen);
        }
        if(!b.completed.empty()){
            controls::TextBox paths;paths.IsReadOnly(true);paths.AcceptsReturn(true);paths.TextWrapping(ux::TextWrapping::Wrap);paths.MaxHeight(180);controls::ScrollViewer::SetVerticalScrollBarVisibility(paths,controls::ScrollBarVisibility::Auto);
            std::wstring display;for(auto const& item:b.completed){if(!display.empty())display+=L"\r\n";display+=item.display;}paths.Text(winrt::hstring(display));
            automation::AutomationProperties::SetAutomationId(paths,L"ManagedActiveBatchCompleted");automation::AutomationProperties::SetName(paths,winrt::hstring(t(chinese,L"Reported completed file paths",L"报告已完成文件路径")));
            freshCard.Children().Append(paths);
        }
        if(b.uncertain){
            auto uncText=text(t(chinese,L"Uncertain target (inspect, no automatic replay): ",L"状态不明的目标（请检查，不自动重放）：")+b.uncertain->display,13);
            uncText.IsTextSelectionEnabled(true);freshCard.Children().Append(uncText);
        }
    }
    body.Children().Append(fluent_card(freshCard));

    // Card 3: Draft Review & Confirmation
    controls::StackPanel reviewCard;reviewCard.Spacing(8);
    reviewCard.Children().Append(text(t(chinese,L"Draft review and confirmation",L"草稿审核与确认"),16,true));
    if(!hasContext){
        auto ctxHint=text(t(chinese,L"Refresh the folder tree before reviewing a draft or restoring All.",L"请先刷新文件夹树，再审核草稿或恢复全部范围。"),13);
        apply_secondary_foreground(ctxHint);reviewCard.Children().Append(ctxHint);
    }
    controls::StackPanel reviewActions;reviewActions.Orientation(controls::Orientation::Horizontal);reviewActions.Spacing(8);
    reviewActions.Children().Append(action(t(chinese,L"Review selected-folder draft",L"审核所选文件夹草稿"),L"ManagedActiveReviewSelected",v.canReview&&hasDraft,std::move(actions.reviewSelected)));
    reviewActions.Children().Append(action(t(chinese,L"Review restoring All",L"审核恢复全部范围"),L"ManagedActiveReviewRestore",v.canRestore&&hasContext,std::move(actions.reviewRestore)));
    reviewCard.Children().Append(reviewActions);
    if(v.review){
        auto const& r=*v.review;
        reviewCard.Children().Append(text(r.draft.selection.all?t(chinese,L"Restore All — reviewed, not applied",L"恢复全部范围——已审核，尚未生效"):t(chinese,L"Selected folders — reviewed, not applied",L"选择的文件夹——已审核，尚未生效"),16,true));
        reviewCard.Children().Append(complete_roots(r.draft.selection,chinese));
        reviewCard.Children().Append(text(t(chinese,L"Files",L"文件"),14,true));presence(reviewCard,r.files,chinese);
        reviewCard.Children().Append(text(t(chinese,L"Explicit directories",L"实际目录"),14,true));presence(reviewCard,r.directories,chinese);
        auto reviewDesc=text(r.draft.selection.all?t(chinese,L"Restoring All does not retrieve or delete files now. A later explicitly requested ordinary sync may reconcile previously excluded files.",L"恢复全部范围不会立即下载或删除文件；之后明确执行普通同步时，可能处理此前排除的文件。"):t(chinese,L"Only the listed canonical folders will become active. Excluded content remains in place. This does not start a synchronization.",L"仅列表中的规范化目录会成为有效范围。排除内容原样保留，此操作不会启动同步。"),12);
        apply_secondary_foreground(reviewDesc);reviewCard.Children().Append(reviewDesc);
        if(!r.typedDirsReady){
            auto notReady=text(t(chinese,L"This draft cannot be confirmed in the first version: selected directories must already exist as typed directories on both sides.",L"此草稿暂不能确认：首版要求选中的目录已在本地和远端作为实际目录存在。"),13);
            notReady.IsTextSelectionEnabled(true);reviewCard.Children().Append(notReady);
        }
        auto confirmBtn=action(r.draft.selection.all?t(chinese,L"Confirm restore All (no sync)",L"确认恢复全部范围（不立即同步）"):t(chinese,L"Confirm selected folders (no sync)",L"确认所选文件夹（不立即同步）"),L"ManagedActiveConfirm",v.canConfirm,std::move(actions.confirm));
        apply_accent_style(confirmBtn);
        reviewCard.Children().Append(confirmBtn);
    }
    body.Children().Append(fluent_card(reviewCard));

    controls::ScrollViewer scroll;scroll.Content(body);scroll.VerticalScrollBarVisibility(controls::ScrollBarVisibility::Auto);scroll.HorizontalScrollBarVisibility(controls::ScrollBarVisibility::Disabled);
    controls::Grid::SetRow(scroll,1);
    outer.Children().Append(scroll);
    return outer;
}
}