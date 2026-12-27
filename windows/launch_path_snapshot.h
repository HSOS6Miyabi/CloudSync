#pragma once
#include <filesystem>
#include <optional>
#include <stdexcept>
#include <string>
namespace launch_path_snapshot {
namespace fs=std::filesystem;
struct Paths {std::wstring root,index,config;};
// Resolve ordinary relative paths against one caller-directory snapshot. Do
// not canonicalize, dereference aliases, create directories, or alter CWD.
inline fs::path in_caller(fs::path const& input,fs::path const& cwd){
    if(input.empty()||input.is_absolute())return input;
    if(!cwd.is_absolute())throw std::runtime_error("Launch working directory is not absolute");
    if(!input.has_root_name()&&!input.has_root_directory())return cwd/input;
    // Windows drive-relative/rooted paths use the live process/per-drive CWD.
    // Retain their native resolution only when the caller snapshot still holds.
    if(fs::current_path()!=cwd)throw std::runtime_error("Launch working directory changed");
    auto result=fs::absolute(input);
    if(!result.is_absolute()||fs::current_path()!=cwd)throw std::runtime_error("Launch working directory changed");
    return result;
}
// The older storage command used the executable directory, not the GUI CWD.
// Do not guess another drive's per-drive CWD for nonordinary relative paths.
inline std::optional<fs::path> legacy_child_config(fs::path const& input,fs::path const& caller,fs::path const& child){
    if(input.empty()||input.is_absolute())return input;
    if(!child.is_absolute())return std::nullopt;
    if(!input.has_root_name()&&!input.has_root_directory())return child/input;
    if(child==caller)return in_caller(input,caller);
    return std::nullopt;
}
}
