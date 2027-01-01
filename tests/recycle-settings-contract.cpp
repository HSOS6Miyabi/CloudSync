#include "../windows/recycle_settings_contract.h"
#include "../windows/recycle_settings_request.h"
#include <cstdlib>
#include <iostream>
using namespace recycle_settings_ui;
int main(){
 unsigned n=0;auto check=[&](bool v){++n;if(!v){std::cerr<<"FAIL recycle settings "<<n<<"\n";std::exit(1);}};
 Snapshot s;check(!s.policy.requested&&!s.policy.retentionDays&&!s.policy.retentionMaxBytes&&s.policy.deleteDelaySeconds==4&&s.policy.historyRecentSeconds==3600);
 check(!access(s,true).browse&&!access(s,true).toggleOn);
 s.observed=s.ownerQualified=true;s.native=Presence::Present;s.route=Route::NativeRequired;s.strategyLockedNative=true;s.effectiveEnabled=true;
 check(!access(s,true).toggleOff&&!access(s,true).toggleOn);
 s.canToggleOff=true;check(access(s,true).toggleOff);
 s.native=Presence::Absent;s.route=Route::ManagedOff;s.effectiveEnabled=false;s.canToggleOn=false;
 check(!access(s,true).toggleOn);
 s.canToggleOn=true;check(access(s,true).toggleOn);
 s.view=View::ManagedScopedInventory;s.operations.list=Evidence::Advertised;check(!access(s,true).browse);
 s.operations.list=Evidence::Qualified;s.operations.restore=Evidence::Qualified;s.operations.permanentDelete=Evidence::Qualified;s.operations.purge=Evidence::Qualified;
 check(access(s,true).restore&&!access(s,true).purge&&!access(s,true).preview);
 s.completeInventory=true;check(access(s,false).purge&&!access(s,false).restore);
 s.view=View::OwnedNativeReceiptIndex;s.operations.list=Evidence::Unsupported;
 check(access(s,true).browse&&access(s,true).purge);
 s.route=Route::ResticQualificationHold;check(!access(s,true).purge);
 s.route=Route::NativeDisabled;s.policy.strategyKnown=false;check(!access(s,true).restore);
 check(valid_policy(Policy{}));Policy p;p.deleteDelaySeconds=0;check(!valid_policy(p));p.deleteDelaySeconds=4;p.historyRecentSeconds=604801;check(!valid_policy(p));p.historyRecentSeconds=3600;p.retentionDays=0;check(!valid_policy(p));
 DestructivePreview preview{true,2,{},L"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"};
 check(!confirmed_preview(preview,false)&&confirmed_preview(preview,true));preview.count=0;check(!confirmed_preview(preview,true));
 check(alternate_leaf(L"Recovered (2).txt")&&!alternate_leaf(L"../other")&&!alternate_leaf(L"file."));
 check(positive_decimal(L"4",300)==4&&!positive_decimal(L"301",300)&&!positive_decimal(L"18446744073709551616",UINT64_MAX));
 s.policy.strategyKnown=true;s.policyEditable=true;s.native=Presence::Absent;s.route=Route::ManagedEnabled;s.effectiveEnabled=true;
 check(access(s,false).policy&&!access(s,false).historyWindow);
 s.recentReactivation=RecentReactivation::Active;s.selectedStrategy=Strategy::MoveToOwnedTrash;
 s.operations.send=s.operations.restore=Evidence::Qualified;check(access(s,false).historyWindow);
 s.native=Presence::Present;s.route=Route::NativeRequired;check(access(s,false).policy&&!access(s,false).historyWindow);
 s.route=Route::ManagedEnabled;check(access(s,false).historyWindow); // explicit CS-owned route on native-capable provider
 s.selectedStrategy=Strategy::NativeProvider;check(!access(s,false).historyWindow);s.selectedStrategy=Strategy::MoveToOwnedTrash;
 s.canSelectManaged=true;s.canSelectNative=false;check(strategy_selectable(s,Strategy::MoveToOwnedTrash)&&!strategy_selectable(s,Strategy::NativeProvider));
 check(parse_strategy(L"provider_default")==Strategy::ProviderDefault&&!parse_strategy(L"unknown_strategy"));
 s.native=Presence::Absent;s.route=Route::ManagedOff;s.effectiveEnabled=false;check(!access(s,false).historyWindow);
 check(parse_recent_status(L"not_applicable_native")==RecentReactivation::NotApplicableNative);
 check(parse_recent_status(L"not_applicable_disabled")==RecentReactivation::NotApplicableDisabled);
 check(parse_recent_status(L"unrecognized")==RecentReactivation::Unqualified);
 Binding binding{L"C:\\fixture",L"C:\\fixture-index",L"C:\\fixture-config.json",{1,2,3},true};
 Request request;request.binding=binding;request.operation=Operation::PreviewPermanentDelete;request.origin=Origin::Native;
 request.groupToken=std::wstring(64,L'a');check(request_valid(request,true)&&!request_valid(request,false));
 Request erase=request;erase.operation=Operation::PermanentDelete;
 PreviewReceipt receipt{request,std::wstring(64,L'b'),true,true,2,64};
 check(!confirmed_request(receipt,erase,binding,false,true));
 check(!confirmed_request(receipt,erase,binding,true,false));
 auto actual=confirmed_request(receipt,erase,binding,true,true);check(actual&&actual->confirmIrreversible&&actual->previewToken==receipt.token);
 erase.origin=Origin::Managed;check(!confirmed_request(receipt,erase,binding,true,true));
 erase.origin=Origin::Native;auto changed=binding;changed.revision.control++;
 check(!confirmed_request(receipt,erase,changed,true,true));
 receipt.count=0;check(!confirmed_request(receipt,erase,binding,true,true));
 Request list;list.binding=binding;list.operation=Operation::List;check(!request_valid(list,true));list.origin=Origin::Managed;check(request_valid(list,true));
 list.cursor=std::wstring(16,L'0')+L":"+std::wstring(64,L'd');check(request_valid(list,true));list.cursor=std::wstring(64,L'd');check(!request_valid(list,true));
 Request restore;restore.binding=binding;restore.operation=Operation::PreviewRestore;restore.origin=Origin::Native;restore.groupToken=std::wstring(64,L'c');
 restore.alternateRelative=L"../escape";check(!request_valid(restore,true));restore.alternateRelative=L"Recovered (2).txt";check(request_valid(restore,true));
 std::cout<<"PASS recycle settings "<<n<<"\n";
}
