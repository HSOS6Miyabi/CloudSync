#pragma once
// Developer-only wrapper around the actual current-user managed key cache.
#include "managed_master_cache.h"
#include <cstring>
namespace managed_master_fixture {
inline bool valid_repository_id(std::wstring const& id){return managed_master_cache::valid_repository(id);}
inline std::vector<BYTE> protect(std::wstring& master,std::wstring const& profile,std::wstring const& repositoryId){
    if(!profile.starts_with(L"dot-first-use-test-managed-"))throw std::runtime_error("invalid isolated managed key binding");
    return managed_master_cache::protect(master,profile,repositoryId);
}
inline bool matches(std::vector<BYTE>& encrypted,std::wstring const& profile,std::wstring const& repositoryId,std::wstring const& expected){
    if(!profile.starts_with(L"dot-first-use-test-managed-"))return false;
    auto actual=managed_master_cache::unprotect(encrypted,profile,repositoryId);if(!actual)return false;
    managed_master_cache::Wipe wipe{*actual};return *actual==expected;
}
}