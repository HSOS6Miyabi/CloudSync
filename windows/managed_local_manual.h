#pragma once
// Explicit manual managed Local commands only. The master is passed only in
// this dedicated child environment and is never part of argv, JSON, activity
// logs, ordinary storage credentials, IPC, or the ordinary sync engine.
#include "managed_master_cache.h"
#include "managed_native_preview_readiness.h"
namespace managed_local_manual {
using Json=winrt::Windows::Data::Json::JsonObject;
using Value=winrt::Windows::Data::Json::JsonValue;
enum class Action { Init, Attach, List, SyncOnce, SyncOnceWithPreviews, NativePreviewStatus };
constexpr bool is_sync_action(Action action){return action==Action::SyncOnce||action==Action::SyncOnceWithPreviews;}
struct Record {std::wstring repositoryId;fs::path workspace,repository,state;std::wstring compression=L"raw";bool contentCrypt=false;uint64_t generation=0;std::wstring profileId;fs::path storage;};
struct Result {bool success=false;std::wstring failure=L"not-run";Record record;uint64_t files=0,directories=0,uploaded=0,downloaded=0,localUpdates=0,adopted=0,localDirectories=0,remoteDirectories=0,conflicts=0,deferred=0,previewsPublished=0,previewsHits=0,previewsDeferred=0;bool previewReceiptAvailable=false,previewScanComplete=false;managed_native_preview_readiness::Status nativePreviewStatus=managed_native_preview_readiness::Status::Unknown;};
inline bool valid_compression(std::wstring const& value){return value==L"raw"||value==L"gzip"||value==L"zstd";}
inline bool valid_path_text(fs::path const& p){auto s=p.wstring();return p.is_absolute()&&!s.empty()&&s.size()<32750&&s.find(L'\0')==std::wstring::npos&&s.find(L'"')==std::wstring::npos;}
inline uint64_t count(Json const& value,wchar_t const* field){double n=value.GetNamedNumber(field);if(!std::isfinite(n)||n<0||n>9007199254740991.0||std::floor(n)!=n)throw std::runtime_error("Invalid managed receipt count");return static_cast<uint64_t>(n);}
inline bool same_existing(fs::path const& a,fs::path const& b){std::error_code ec;auto same=fs::equivalent(a,b,ec);return same&&!ec;}
inline bool owner_config_matches(Record const& r,bool fresh){
    if(!managed_master_cache::valid_profile(r.profileId)||!valid_path_text(r.storage))return false;
    try{auto json=read_storage_json(r.storage);if(required_storage_family(json)!=processor_family_ui::Family::CloudSync||json.GetNamedString(L"backend")!=L"local")return false;
        auto opts=storage_map(json,L"options");if(!opts.contains(L"root"))return false;
        auto repo=fs::path(opts.at(L"root"));return fresh?_wcsicmp(repo.lexically_normal().c_str(),r.repository.lexically_normal().c_str())==0:same_existing(repo,r.repository);
    }catch(...){return false;}
}
inline fs::path fresh_owner_config(std::wstring const& profile,fs::path const& repository){
    if(!managed_master_cache::valid_profile(profile)||!valid_path_text(repository))throw std::runtime_error("Invalid explicitly selected managed owner");
    StorageJson json;json.Insert(L"backend",StorageValue::CreateStringValue(L"local"));json.Insert(L"processor_family",StorageValue::CreateStringValue(L"cloudsync"));
    json.Insert(L"options",storage_object({{L"root",repository.wstring()}}));json.Insert(L"credentials",StorageJson{});StorageMap secrets;
    return fs::path(save_storage_configuration(json,secrets));
}
inline std::wstring record_json(Record const& value){
    Json json;json.Insert(L"schema",Value::CreateNumberValue(1));json.Insert(L"mode",Value::CreateStringValue(L"managed_local_manual_v1"));json.Insert(L"repository_id",Value::CreateStringValue(winrt::hstring(value.repositoryId)));
    json.Insert(L"workspace",Value::CreateStringValue(winrt::hstring(value.workspace.wstring())));json.Insert(L"repository",Value::CreateStringValue(winrt::hstring(value.repository.wstring())));json.Insert(L"state",Value::CreateStringValue(winrt::hstring(value.state.wstring())));
    json.Insert(L"profile",Value::CreateStringValue(winrt::hstring(value.profileId)));json.Insert(L"storage",Value::CreateStringValue(winrt::hstring(value.storage.wstring())));json.Insert(L"processor_family",Value::CreateStringValue(L"cloudsync"));
    json.Insert(L"compression",Value::CreateStringValue(winrt::hstring(value.compression)));json.Insert(L"content_crypt",Value::CreateBooleanValue(value.contentCrypt));json.Insert(L"generation",Value::CreateNumberValue(static_cast<double>(value.generation)));return std::wstring(json.Stringify());
}
inline Record parse_record(std::wstring const& raw){
    auto json=Json::Parse(winrt::hstring(raw));if(json.GetNamedNumber(L"schema")!=1||json.GetNamedString(L"mode")!=L"managed_local_manual_v1")throw std::runtime_error("Invalid managed local configuration");
    if(json.GetNamedString(L"processor_family")!=L"cloudsync")throw std::runtime_error("Invalid managed processor family");
    Record record;record.profileId=std::wstring(json.GetNamedString(L"profile"));record.storage=std::wstring(json.GetNamedString(L"storage"));record.repositoryId=std::wstring(json.GetNamedString(L"repository_id"));record.workspace=std::wstring(json.GetNamedString(L"workspace"));record.repository=std::wstring(json.GetNamedString(L"repository"));record.state=std::wstring(json.GetNamedString(L"state"));record.compression=std::wstring(json.GetNamedString(L"compression"));record.contentCrypt=json.GetNamedBoolean(L"content_crypt");record.generation=count(json,L"generation");
    if(!managed_master_cache::valid_repository(record.repositoryId)||!valid_path_text(record.workspace)||!valid_path_text(record.repository)||!valid_path_text(record.state)||!valid_compression(record.compression)||!record.generation||!owner_config_matches(record,false))throw std::runtime_error("Invalid managed local configuration");return record;
}
inline Result failure(std::wstring code){Result r;r.failure=std::move(code);return r;}
inline std::wstring safe_failure(std::string const& raw,DWORD code){
    // Only fixed backend diagnostics are mapped. Unknown output is not
    // rendered or treated as an authentication, conflict or success signal.
    if(raw.find("could not be read from the repository")!=std::string::npos)return L"files-unreadable";
    if(raw.find("new managed workspace must be empty")!=std::string::npos)return L"workspace-not-empty";
    if(raw.find("managed profile shared master required")!=std::string::npos)return L"master-required";
    if(raw.find("repository identity mismatch")!=std::string::npos||raw.find("managed profile root replaced")!=std::string::npos||raw.find("managed profile identity mismatch")!=std::string::npos||raw.find("workspace identity changed")!=std::string::npos)return L"binding-mismatch";
    if(raw.find("reparse point")!=std::string::npos||raw.find("local NTFS")!=std::string::npos||raw.find("private directory")!=std::string::npos)return L"filesystem-not-supported";
    return L"agent-exit-"+std::to_wstring(code);
}
inline Result run(Action action,Record const& requested,std::wstring master,
                  std::atomic<bool> const* cancel=nullptr){
    managed_master_cache::Wipe masterWipe{master};
    if(master.empty()||master.size()>1024||master.find(L'\0')!=std::wstring::npos)return failure(L"master-required");
    if(!valid_path_text(requested.state)||!valid_path_text(requested.workspace)||!valid_path_text(requested.repository))return failure(L"invalid-local-path");
    if(action==Action::Init&&!valid_compression(requested.compression))return failure(L"invalid-processing-format");
    if(action!=Action::Init&&action!=Action::Attach&&!managed_master_cache::valid_repository(requested.repositoryId))return failure(L"binding-mismatch");
    if(action==Action::Init||action==Action::Attach){
        // This is only a preliminary check. The authenticated backend also
        // checks canonical identity, private ACLs, NTFS, reparse, emptiness,
        // disjoint roots and the expected repository format.
        if(setup_ui::path_within(requested.workspace.wstring(),requested.repository.wstring())||setup_ui::path_within(requested.repository.wstring(),requested.workspace.wstring())||
           setup_ui::path_within(requested.state.wstring(),requested.workspace.wstring())||setup_ui::path_within(requested.workspace.wstring(),requested.state.wstring())||
           setup_ui::path_within(requested.state.wstring(),requested.repository.wstring())||setup_ui::path_within(requested.repository.wstring(),requested.state.wstring()))return failure(L"paths-overlap");
    }
    auto executable=executable_dir()/L"cloudsync.exe";if(!fs::is_regular_file(executable))return failure(L"companion-unavailable");
    const bool fresh=action==Action::Init||action==Action::Attach;
    if(!owner_config_matches(requested,fresh))return failure(L"binding-mismatch");
    auto command=L"--desktop-profile "+quote(requested.profileId)+L" --processor-family cloudsync"+(fresh?std::wstring(L" --enroll-processor-family"):L"")+
        L" managed-local --root "+quote(requested.workspace.wstring())+L" --state "+quote(requested.state.wstring())+L" --storage "+quote(requested.storage.wstring());
    if(action==Action::Init){command+=L" init --workspace "+quote(requested.workspace.wstring())+L" --repository "+quote(requested.repository.wstring())+L" --compression "+requested.compression;if(requested.contentCrypt)command+=L" --content-crypt";}
    else if(action==Action::Attach)command+=L" attach --workspace "+quote(requested.workspace.wstring())+L" --repository "+quote(requested.repository.wstring());
    else if(action==Action::List)command+=L" list";else if(action==Action::NativePreviewStatus)command+=L" native-preview-deployment-status";else {command+=L" sync-once";if(action==Action::SyncOnceWithPreviews)command+=L" --publish-previews";}
    decision_process::Environment env(child_environment(requested.storage.wstring()), {}, master);
    SecureZeroMemory(master.data(), master.size() * sizeof(wchar_t));
    const bool readOnly = action == Action::List || action == Action::NativePreviewStatus;
    decision_process::Capture capture(executable, command, env,
        is_sync_action(action) ? 1800000u : 120000u, 4u * 1024u * 1024u, readOnly, cancel);
    auto const& child = capture.result;
    if (child.launch_failed) {
        if (child.input_setup_failed) return failure(L"child-input-failed");
        if (child.handle_restriction_failed) return failure(L"child-handle-restriction-failed");
        if (child.pipe_setup_failed) return failure(L"child-pipe-failed");
        return failure(L"child-start-" + std::to_wstring(child.win32_error));
    }
    if (!readOnly && (child.cancelled || child.timed_out || child.win32_error || child.truncated))
        return failure(L"mutation-uncertain");
    if (child.cancelled || child.timed_out) return failure(L"operation-interrupted");
    if (child.win32_error) return failure(L"child-read-failed");
    if (child.truncated) return failure(L"result-too-large");
    auto const& raw = child.stdout_bytes;
    if (child.exit_code) {
        auto code = safe_failure(child.stderr_bytes, child.exit_code);
        if (code.starts_with(L"agent-exit-")) code = safe_failure(raw, child.exit_code);
        return failure(std::move(code));
    }
    try{
        auto json=Json::Parse(winrt::to_hstring(raw));Result result;result.record=requested;result.success=true;result.failure.clear();
        if(is_sync_action(action)){result.uploaded=count(json,L"uploaded");result.downloaded=count(json,L"downloaded");result.localUpdates=count(json,L"local_updates");result.adopted=count(json,L"adopted");result.localDirectories=count(json,L"local_directories");result.remoteDirectories=count(json,L"remote_directories");result.conflicts=json.GetNamedArray(L"conflicts").Size();result.deferred=json.GetNamedArray(L"deferred").Size();(void)json.GetNamedObject(L"conflict_proposals");if(action==Action::SyncOnceWithPreviews){try{auto preview=json.GetNamedObject(L"previews");result.previewsPublished=count(preview,L"published");result.previewsHits=count(preview,L"hits");result.previewsDeferred=count(preview,L"deferred");result.previewScanComplete=preview.GetNamedBoolean(L"scan_complete");result.previewReceiptAvailable=true;}catch(...){/* Content sync has already committed. Do not report its failure for a missing preview receipt. */}}return result;}
        if(action==Action::NativePreviewStatus){
            auto code=std::wstring(json.GetNamedString(L"native_worker_status"));
            result.nativePreviewStatus=managed_native_preview_readiness::classify(json.GetNamedNumber(L"schema"),json.GetNamedBoolean(L"image_previews_available"),json.GetNamedBoolean(L"native_worker_ready"),json.GetNamedBoolean(L"independent_owner_policy_required"),code);
            if(result.nativePreviewStatus==managed_native_preview_readiness::Status::Unknown)return failure(L"invalid-receipt");
            return result;
        }
        auto info=action==Action::List?json.GetNamedObject(L"profile"):json;if(info.GetNamedString(L"mode")!=L"managed_local_v1")return failure(L"invalid-receipt");
        auto id=std::wstring(info.GetNamedString(L"repository_id"));if(!managed_master_cache::valid_repository(id)||(!requested.repositoryId.empty()&&requested.repositoryId!=id))return failure(L"binding-mismatch");
        auto workspace=fs::path(std::wstring(info.GetNamedString(L"workspace"))),repository=fs::path(std::wstring(info.GetNamedString(L"repository")));
        if(!same_existing(workspace,requested.workspace)||!same_existing(repository,requested.repository))return failure(L"binding-mismatch");
        auto compression=std::wstring(info.GetNamedString(L"compression"));bool contentCrypt=info.GetNamedBoolean(L"content_crypt");
        if(!valid_compression(compression)||(action==Action::Init&&(compression!=requested.compression||contentCrypt!=requested.contentCrypt)))return failure(L"invalid-receipt");
        auto generation=count(info,L"generation");if(!generation||(action==Action::List&&requested.generation>generation))return failure(L"binding-mismatch");
        result.record={id,workspace,repository,requested.state,compression,contentCrypt,generation,requested.profileId,requested.storage};
        if(action==Action::List){result.files=json.GetNamedArray(L"files").Size();result.directories=json.GetNamedArray(L"directories").Size();}return result;
    }catch(...){return failure(L"invalid-receipt");}
}
}