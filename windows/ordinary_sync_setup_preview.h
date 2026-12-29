#pragma once
// Standalone UX proposal: never linked to product. No I/O or save route.
#include <array>
#include <string>
#include <stdexcept>
#include <winrt/Microsoft.UI.Xaml.h>
#include <winrt/Microsoft.UI.Xaml.Controls.h>
#include <winrt/Microsoft.UI.Xaml.Automation.h>
#include <winrt/Microsoft.UI.Xaml.Controls.Primitives.h>
#include <winrt/Microsoft.UI.Xaml.Data.h>
#include <winrt/Microsoft.UI.Xaml.Input.h>
#include <winrt/Microsoft.UI.Xaml.Markup.h>
#include <winrt/Microsoft.UI.Dispatching.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.System.h>
namespace ordinary_setup_preview {
using namespace winrt;
using namespace winrt::Microsoft::UI::Xaml;
using namespace winrt::Microsoft::UI::Xaml::Controls;
using namespace winrt::Microsoft::UI::Xaml::Automation;
enum class Direction { LegacyOneWay, TwoWayPreview, ManagedPreview };
enum class Scope { AuthorizedRoot, SelectedFolders };
struct Draft {
 Direction direction=Direction::LegacyOneWay;int backend=0;Scope scope=Scope::AuthorizedRoot;
 bool localDeletesRemote=false,remoteDeletesLocal=false;
 void set_direction(Direction value){direction=value;if(value==Direction::LegacyOneWay){localDeletesRemote=false;remoteDeletesLocal=false;}}
 bool can_connect() const noexcept{return false;}
};
inline constexpr std::array<wchar_t const*,6> names{L"Local storage",L"S3 / S3-compatible",L"WebDAV",L"SFTP",L"FTP",L"FTPS"};
inline constexpr std::array<wchar_t const*,6> names_zh{L"本地存储",L"S3 / S3 兼容存储",L"WebDAV",L"SFTP",L"FTP",L"FTPS"};
inline std::wstring l(bool zh,wchar_t const* en,wchar_t const* cn){return zh?cn:en;}
inline std::wstring summary(Draft const& d,bool zh){
 if(d.backend<0||d.backend>=6)throw std::invalid_argument("invalid provider");
 std::wstring out=l(zh,L"Storage: ",L"存储：");out+=(zh?names_zh:names)[d.backend];out+=L"\n";
 if(d.direction==Direction::LegacyOneWay)return out+l(zh,L"Existing one-way mirror (local → destination). Existing configuration stays unchanged; no migration or connection.",L"原有单向镜像（本地 → 目标）。原有配置保持不变，不执行迁移或连接。");
 out+=d.direction==Direction::TwoWayPreview?l(zh,L"Direction: ordinary two-way visible file tree (proposal only).\n",L"方向：普通双向可见文件树（仅预览）。\n"):l(zh,L"Direction: CS-managed coordinated two-way (proposal only). Uses immutable objects and an authenticated manifest; the provider representation differs from a normal visible file tree. Explicit selection is required. Use a newly created empty Local profile first; migration of existing data requires separate confirmation. A shared master key is required before enabling encryption or self-hosted previews.\n",L"方向：CS 受管理协调双向（仅预览）。采用不可变对象和认证清单，底层表示与普通可见文件树不同，须明确选择。先独立创建全新空的本地配置；已有数据迁移须单独确认。启用加密或自托管预览前须设置共享密钥。\n");
 out+=d.scope==Scope::AuthorizedRoot?l(zh,L"Scope: explicitly authorized root.\n",L"范围：明确授权的根目录。\n"):l(zh,L"Scope: choose folders within the authorized root before connecting.\n",L"范围：连接前在授权根目录内选择文件夹。\n");
 out+=l(zh,L"First sync: independently inspect both sides and confirm the baseline. Missing or unobserved items are not automatically deletions.\n",L"首次同步：独立确认两端文件及基线。缺失或未观察的文件不自动视为删除。\n");
 out+=d.direction==Direction::TwoWayPreview?l(zh,L"Conflicts: retain both existing versions in place for review; neither side is silently overwritten.\n",L"冲突：双方现有版本原位保留，标记待人工处理；不静默覆盖。\n"):l(zh,L"Managed conflicts: retain both confirmed object revisions; participants use the authenticated manifest and verified conditional updates. No silent overwrite.\n",L"受管理冲突：保留双方已确认的对象版本；参与客户端通过认证清单及已验证的条件更新协调，不静默覆盖。\n");
 out+=l(zh,L"Local deletion → remote: ",L"本地删除 → 远端：");out+=d.localDeletesRemote?l(zh,L"requested; requires confirmed baseline and safe preconditions.\n",L"请求启用，须基线确认且满足安全前提。\n"):l(zh,L"off; retain remote copy.\n",L"关闭，保留远端副本。\n");
 out+=l(zh,L"Remote deletion → local: ",L"远端删除 → 本地：");out+=d.remoteDeletesLocal?l(zh,L"requested; requires confirmed baseline and safe preconditions.\n",L"请求启用，须基线确认且满足安全前提。\n"):l(zh,L"off; retain local copy.\n",L"关闭，保留本地副本。\n");
 out+=l(zh,L"Changing scope cannot delete excluded data. Rename/move requires independently verified source and destination.\nThis preview cannot connect, save, migrate or modify data.",L"改变选择范围不能删除未选数据。移动或重命名须独立确认来源和目标。\n该预览不可连接、保存、迁移或改动数据。");
 return out;
}
inline TextBlock label(std::wstring const& s,double size=14){TextBlock x;x.Text(hstring(s));x.FontSize(size);x.TextWrapping(TextWrapping::Wrap);return x;}
template<class T> T id(T const& c,wchar_t const* s){AutomationProperties::SetAutomationId(c,hstring(s));return c;}
inline ListView make_list_view(wchar_t const* automationId,std::wstring const& accessibleName,double maxHeight){
 ListView lv=id(ListView(),automationId);
 lv.SelectionMode(ListViewSelectionMode::Single);
 lv.MaxHeight(maxHeight);
 lv.Padding({0,2,0,2});
 lv.CornerRadius({8,8,8,8});
 lv.HorizontalAlignment(HorizontalAlignment::Stretch);
 lv.HorizontalContentAlignment(HorizontalAlignment::Stretch);
 AutomationProperties::SetName(lv,hstring(accessibleName));
 return lv;
}
inline ListViewItem make_list_item(std::wstring const& text){
 ListViewItem item;
 auto content=label(text,14);
 content.Margin({0,2,0,2});
 item.Content(content);
 item.MinHeight(38);
 item.Padding({10,4,10,4});
 item.Margin({0,2,0,2});
 item.CornerRadius({6,6,6,6});
 item.HorizontalContentAlignment(HorizontalAlignment::Stretch);
 AutomationProperties::SetName(item,hstring(text));
 return item;
}
inline void apply_accent_style(Button const& target) noexcept{
 try{
  if(auto app=Application::Current()){
   if(auto found=app.Resources().TryLookup(box_value(L"AccentButtonStyle"))){
    if(auto style=found.try_as<Style>())target.Style(style);
   }
  }
 }catch(...){}
}
struct Dialog{
 bool zh;Draft draft;ScrollViewer view;ListView backend,scope;RadioButton legacy,twoWay,managed;StackPanel twoWayOptions;
 CheckBox localDeletion,remoteDeletion;TextBlock review,explanation;Button reviewButton,connectDisabled,cancelButton;unsigned reviews=0;bool updating=false,cancelled=false;
 explicit Dialog(bool cn):zh(cn){
  // Native standalone scrollable page; no modal acrylic resource dependency.
  StackPanel body;body.Spacing(12);body.Padding({22,18,22,22});body.MaxWidth(760);body.HorizontalAlignment(HorizontalAlignment::Center);body.Children().Append(label(l(zh,L"Synchronization direction — proposal",L"同步方向 · 设计预览"),24));
  body.Children().Append(label(l(zh,L"Existing configurations stay one-way. This separate mode does not automatically upgrade or migrate them.",L"原有配置继续单向同步。新双向模式是独立方案，不自动升级或迁移。"),13));
  auto backendHeading=l(zh,L"Storage provider (preview)",L"存储类型（预览）");
  body.Children().Append(label(backendHeading,16));backend=make_list_view(L"OrdinaryPreviewBackend",backendHeading,220);
  for(auto name:zh?names_zh:names)backend.Items().Append(make_list_item(name));backend.SelectedIndex(0);body.Children().Append(backend);
  legacy=id(RadioButton(),L"OrdinaryPreviewLegacy");legacy.GroupName(L"OrdinaryDirection");legacy.IsChecked(true);
  legacy.Content(box_value(hstring(l(zh,L"Existing one-way mirror (local → destination)",L"原有单向镜像（本地 → 目标）"))));body.Children().Append(legacy);
  twoWay=id(RadioButton(),L"OrdinaryPreviewTwoWay");twoWay.GroupName(L"OrdinaryDirection");
  twoWay.Content(box_value(hstring(l(zh,L"Ordinary two-way — visible files (preview only)",L"普通双向同步 · 可见文件（仅预览）"))));body.Children().Append(twoWay);
  managed=id(RadioButton(),L"OrdinaryPreviewManaged");managed.GroupName(L"OrdinaryDirection");managed.Content(box_value(hstring(l(zh,L"CS-managed coordinated two-way (preview only)",L"CS 受管理协调双向（仅预览）"))));body.Children().Append(managed);
  twoWayOptions=StackPanel();twoWayOptions.Spacing(9);
  twoWayOptions.Children().Append(label(l(zh,L"Initial scan and conflicts",L"首次扫描与冲突处理"),16));
  explanation=label(L"",13);twoWayOptions.Children().Append(explanation);
  auto scopeHeading=l(zh,L"Selective sync scope",L"选择性同步范围");
  twoWayOptions.Children().Append(label(scopeHeading,16));scope=make_list_view(L"OrdinaryPreviewScope",scopeHeading,110);
  scope.Items().Append(make_list_item(l(zh,L"Entire explicitly authorized root",L"整个明确授权的根目录")));
  scope.Items().Append(make_list_item(l(zh,L"Choose folders before connecting",L"连接前选择目录")));scope.SelectedIndex(0);twoWayOptions.Children().Append(scope);
  twoWayOptions.Children().Append(label(l(zh,L"Deletion protection (both off by default)",L"删除保护（两个方向默认关闭）"),16));
  localDeletion=id(CheckBox(),L"OrdinaryPreviewLocalDelete");localDeletion.IsChecked(false);localDeletion.Content(box_value(hstring(l(zh,L"Local deletion may remove the destination copy",L"本地删除后可删除远端副本"))));twoWayOptions.Children().Append(localDeletion);
  remoteDeletion=id(CheckBox(),L"OrdinaryPreviewRemoteDelete");remoteDeletion.IsChecked(false);remoteDeletion.Content(box_value(hstring(l(zh,L"Destination deletion may remove the local copy",L"远端删除后可删除本地副本"))));twoWayOptions.Children().Append(remoteDeletion);
  twoWayOptions.Children().Append(label(l(zh,L"Deletion requires confirmed baseline and safe preconditions. Scope changes never delete excluded data.",L"删除须确认基线和安全条件。改变同步范围不会删除未选数据。"),13));body.Children().Append(twoWayOptions);
  reviewButton=id(Button(),L"OrdinaryPreviewReview");reviewButton.Content(box_value(hstring(l(zh,L"Review proposed settings",L"核对方案"))));apply_accent_style(reviewButton);body.Children().Append(reviewButton);
  review=id(label(L"",13),L"OrdinaryPreviewSummary");body.Children().Append(review);
  connectDisabled=id(Button(),L"OrdinaryPreviewUnavailableConnect");connectDisabled.Content(box_value(hstring(l(zh,L"Connect (not available in this preview)",L"连接（能力尚未验证）"))));connectDisabled.IsEnabled(false);body.Children().Append(connectDisabled);
  cancelButton=id(Button(),L"OrdinaryPreviewCancel");cancelButton.Content(box_value(hstring(l(zh,L"Cancel proposal",L"取消方案"))));body.Children().Append(cancelButton);view.VerticalScrollBarVisibility(ScrollBarVisibility::Auto);view.HorizontalScrollBarVisibility(ScrollBarVisibility::Disabled);view.Content(body);
  auto changed=[this](auto&&,auto&&){if(!updating)capture();};
  legacy.Checked(changed);legacy.Unchecked(changed);twoWay.Checked(changed);twoWay.Unchecked(changed);managed.Checked(changed);managed.Unchecked(changed);backend.SelectionChanged(changed);scope.SelectionChanged(changed);localDeletion.Checked(changed);localDeletion.Unchecked(changed);remoteDeletion.Checked(changed);remoteDeletion.Unchecked(changed);
  reviewButton.Click([this](auto&&,auto&&){capture();review.Text(hstring(summary(draft,zh)));review.Visibility(Visibility::Visible);++reviews;});
  cancelButton.Click([this](auto&&,auto&&){updating=true;legacy.IsChecked(true);backend.SelectedIndex(0);scope.SelectedIndex(0);localDeletion.IsChecked(false);remoteDeletion.IsChecked(false);draft=Draft{};updating=false;capture();cancelled=true;});capture();
 }
 void capture(){
  updating=true;draft.set_direction(managed.IsChecked()&&managed.IsChecked().Value()?Direction::ManagedPreview:twoWay.IsChecked()&&twoWay.IsChecked().Value()?Direction::TwoWayPreview:Direction::LegacyOneWay);
  int selectedBackend=backend.SelectedIndex();draft.backend=(selectedBackend>=0&&selectedBackend<6)?selectedBackend:0;draft.scope=scope.SelectedIndex()==1?Scope::SelectedFolders:Scope::AuthorizedRoot;
  bool selected=draft.direction!=Direction::LegacyOneWay;twoWayOptions.Visibility(selected?Visibility::Visible:Visibility::Collapsed);
  explanation.Text(hstring(draft.direction==Direction::ManagedPreview?l(zh,L"CS-managed coordination stores immutable objects and an authenticated manifest. It differs from the ordinary visible file tree and requires explicit selection. New empty Local profiles are the first planned target; existing data migration requires separate confirmation. Encryption and self-hosted previews require a shared master key. Both confirmed conflict revisions are retained.",L"CS 受管理协调保存不可变对象和认证清单，底层表示区别于普通可见文件树，须明确选择。全新空本地配置优先；已有数据迁移须单独确认。加密与自托管预览须有共享密钥。保留双方已确认的冲突版本。"):l(zh,L"Verify both sides independently. Unobserved items are not deletions. If both sides changed, retain both existing versions in place for review.",L"独立确认两端。未观察的对象不视为删除。两端均有修改时，双方版本原位保留并标记待处理。")));
  localDeletion.IsEnabled(selected);remoteDeletion.IsEnabled(selected);
  if(selected){draft.localDeletesRemote=localDeletion.IsChecked()&&localDeletion.IsChecked().Value();draft.remoteDeletesLocal=remoteDeletion.IsChecked()&&remoteDeletion.IsChecked().Value();}
  else{localDeletion.IsChecked(false);remoteDeletion.IsChecked(false);}
  review.Visibility(Visibility::Collapsed);updating=false;
 }
};
}