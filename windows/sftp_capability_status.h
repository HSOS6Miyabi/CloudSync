#pragma once
#include <cstddef>
#include <cstdint>
#include <cmath>
// Only negotiated capabilities emitted by an active authenticated SFTP agent.
namespace sftp_status {
// The agent includes up to five ordinary mapping/canonical path strings.
// A 64 KiB frame covers typical long paths and JSON escaping while remaining
// bounded before UTF-8 conversion or JSON allocation. No paths are retained
// by Actual or rendered in text().
inline constexpr std::size_t max_event_bytes=64u*1024u;
struct Volume {std::uint64_t total=0,available=0;};
struct Actual {
    std::optional<bool> nativeSession;
    bool copyData=false,fsync=false,statvfs=false,posixRename=false;
    std::optional<Volume> volume;
};
// A capability receipt is a connection-time observation, not a quota or
// periodic usage query. Fence it with the active child and generation.
struct VolumeSnapshot {
    struct Sample {Volume volume;std::uint64_t generation,child,observedAt;};
    std::optional<Sample> value;
    void clear() noexcept {value.reset();}
    void record(std::optional<Volume> v,std::uint64_t generation,std::uint64_t child,std::uint64_t observedAt){
        clear();if(v&&v->available<=v->total&&child&&observedAt)value=Sample{*v,generation,child,observedAt};
    }
    std::optional<Sample> current(std::uint64_t generation,std::uint64_t child) const noexcept {
        return value&&child&&value->generation==generation&&value->child==child?value:std::nullopt;
    }
};
inline std::optional<Actual> parse(std::string const& line){
    constexpr std::string_view prefix="SYNC SFTP CAPABILITIES ";
    if(!line.starts_with(prefix)||line.size()>max_event_bytes)return {};
    try{
        auto value=winrt::Windows::Data::Json::JsonObject::Parse(winrt::to_hstring(line.substr(prefix.size())));
        Actual actual;
        actual.copyData=value.GetNamedBoolean(L"copy_data");actual.fsync=value.GetNamedBoolean(L"fsync");
        actual.statvfs=value.GetNamedBoolean(L"statvfs");actual.posixRename=value.GetNamedBoolean(L"posix_rename");
        if(value.HasKey(L"native_session"))actual.nativeSession=value.GetNamedBoolean(L"native_session");
        if(actual.nativeSession==false&&(actual.copyData||actual.fsync||actual.statvfs||actual.posixRename))return {};
        // Optional statvfs fields are independent of the capability flags.
        // Windows JSON numbers are doubles; refuse unrepresentable integers.
        if(actual.nativeSession==true&&actual.statvfs){
            auto exact=[&](wchar_t const* key)->std::optional<std::uint64_t>{
                if(!value.HasKey(key))return {};
                auto field=value.GetNamedValue(key);
                if(field.ValueType()!=winrt::Windows::Data::Json::JsonValueType::Number)return {};
                auto n=field.GetNumber();if(!std::isfinite(n)||n<0||n>9007199254740991.0||std::floor(n)!=n)return {};
                return static_cast<std::uint64_t>(n);
            };
            auto total=exact(L"capacity_bytes"),available=exact(L"available_bytes");
            if(total&&available&&*available<=*total)actual.volume=Volume{*total,*available};
        }
        return actual;
    }catch(...){return {};}
}
inline std::wstring text(Actual const& value,bool zh){
    auto localized=[zh](wchar_t const* en,wchar_t const* cn){return std::wstring(zh?cn:en);};
    std::wstring result=value.nativeSession==true?localized(L"SFTP server capabilities",L"SFTP 服务器报告能力"):
        value.nativeSession==false?localized(L"Standard SFTP fallback",L"标准 SFTP 兼容回退"):
        localized(L"SFTP reported capabilities (older agent)",L"SFTP 报告能力（旧版代理）");
    if(value.nativeSession==false)return result+localized(L"; extension status not confirmed",L"；扩展能力未确认");
    result+=L": ";bool any=false;
    auto add=[&](bool present,wchar_t const* label){if(present){if(any)result+=L", ";result+=label;any=true;}};
    add(value.copyData,L"copy-data");add(value.fsync,L"fsync");add(value.statvfs,L"statvfs");add(value.posixRename,L"posix-rename");
    if(!any)result+=localized(L"none reported",L"未报告扩展");
    result+=localized(L". Reported support does not guarantee every operation succeeds.",L"。报告支持并不保证每次操作成功。");
    return result;
}
}