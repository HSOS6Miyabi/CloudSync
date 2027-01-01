#pragma once
#include <optional>
#include <string_view>
// Storage backend and preprocessor family are separate persisted dimensions.
// No legacy/default-on-read. Only a fresh draft starts CloudSync.
namespace processor_family_ui {
enum class Family { CloudSync, Restic };
constexpr std::wstring_view key(Family f) noexcept {return f==Family::Restic?L"restic":L"cloudsync";}
constexpr std::optional<Family> parse(std::wstring_view v) noexcept {
    if(v==L"cloudsync")return Family::CloudSync;
    if(v==L"restic")return Family::Restic;
    return {};
}
constexpr bool same_existing(std::wstring_view old,std::wstring_view next) noexcept {
    auto a=parse(old),b=parse(next);return a&&b&&*a==*b;
}
constexpr bool restic_driver_qualified(int driver) noexcept {return driver==1;} // Direct already-owned Store variants; no other backend admission inferred.
constexpr bool permitted(Family family,int driver) noexcept {
    if(family==Family::Restic)return restic_driver_qualified(driver);
    return driver==0||driver==1||driver==3||driver==5||driver==6;
}
constexpr int runtime_mode(Family family,int driver) noexcept {return permitted(family,driver)?(family==Family::Restic?2:driver):-1;}
constexpr bool password_matches(std::wstring_view password,std::wstring_view confirm,bool needs_confirmation) noexcept {
    return !password.empty()&&(!needs_confirmation||password==confirm);
}
}
