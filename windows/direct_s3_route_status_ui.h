#pragma once
#include "workspace_name_syntax.h"
#include <filesystem>
#include <optional>
#include <string>

namespace direct_s3_route_status_ui {
// Desktop snapshot only: Rust still verifies the actual registered owner,
// immutable family and native root/state identities before reading receipts.
struct Scope {
    std::wstring profile, root, state, storage, mode, family, epoch;
    bool operator==(Scope const&) const = default;
};
inline bool absolute_argument(std::wstring const& value) noexcept {
    try{return !value.empty() && value.find_first_of(L"\"\r\n")==std::wstring::npos &&
        value.find(L'\0')==std::wstring::npos && std::filesystem::path(value).is_absolute();}catch(...){return false;}
}
template<class Quote>
std::optional<std::wstring> status_command(Scope const& scope, Quote quote) {
    if(!workspace_name_ui::valid_syntax(scope.profile)||scope.epoch.empty()||
       scope.mode!=L"1"||scope.family!=L"cloudsync"||
       !absolute_argument(scope.root)||!absolute_argument(scope.state)||!absolute_argument(scope.storage))
        return std::nullopt;
    // A live S3 qualification probe performs writes; status is offline only.
    return L"--desktop-profile "+quote(scope.profile)+L" --processor-family cloudsync direct-s3-route --root "+
        quote(scope.root)+L" --state "+quote(scope.state)+L" --storage "+quote(scope.storage)+L" status --offline";
}
} // namespace direct_s3_route_status_ui
