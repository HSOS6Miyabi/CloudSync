#pragma once
// Fixed v1 read-only machine renderer status. The current CLI never claims
// native readiness; do not infer it from a signed executable being present.
#include <string_view>
namespace managed_native_preview_readiness {
enum class Status { Unknown, NotCompiled, Portable, Missing, Unverified, SignedNeedsOwner };
constexpr Status classify(double schema,bool images,bool ready,bool needsOwner,std::wstring_view code) noexcept {
    if(schema!=1||!images||ready||!needsOwner)return Status::Unknown;
    if(code==L"native_worker_not_compiled")return Status::NotCompiled;
    if(code==L"portable_install")return Status::Portable;
    if(code==L"worker_not_installed")return Status::Missing;
    if(code==L"worker_verification_unavailable")return Status::Unverified;
    if(code==L"signed_worker_present_owner_policy_required")return Status::SignedNeedsOwner;
    return Status::Unknown;
}
static_assert(classify(1,true,false,true,L"native_worker_not_compiled")==Status::NotCompiled);
static_assert(classify(1,true,false,true,L"portable_install")==Status::Portable);
static_assert(classify(1,true,false,true,L"worker_not_installed")==Status::Missing);
static_assert(classify(1,true,false,true,L"worker_verification_unavailable")==Status::Unverified);
static_assert(classify(1,true,false,true,L"signed_worker_present_owner_policy_required")==Status::SignedNeedsOwner);
static_assert(classify(1,true,true,true,L"signed_worker_present_owner_policy_required")==Status::Unknown);
static_assert(classify(1,true,false,false,L"worker_not_installed")==Status::Unknown);
static_assert(classify(2,true,false,true,L"worker_not_installed")==Status::Unknown);
static_assert(classify(1,false,false,true,L"worker_not_installed")==Status::Unknown);
static_assert(classify(1,true,false,true,L"unknown")==Status::Unknown);
}
