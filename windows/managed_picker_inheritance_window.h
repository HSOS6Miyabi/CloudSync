#pragma once
// Process-local launch-window inventory. Direct Desktop pipe launches use explicit handle lists.
// External components are not qualified by this static inventory.
// All broad inheriting calls must share the same window as child-end
// duplication/closure. HANDLE_LIST protects only the particular child.
#include <array>
#include <cstdint>
#include <cstddef>
#include <mutex>
namespace managed_picker_inheritance {
enum class Mode{BroadInherit,ExplicitHandleList,NoInherit,ShellDispatchUnknown};
enum class Site{
    CommandCapture,OneShotCommand,WorkspaceHelper,SyncRestricted,SyncFallback,UpdateCheck,CloudMedia,Server,
    DirectSelection,ManagedManual,SeedSupervisor,DesktopIpc,
    OpenWorkspaceProfile,OpenNewNamedWorkspace,OpenPendingRecovery,OpenWorkspaceChooser,
    OpenFolder,OpenEndpoint,OpenFreshSetup,OpenInstaller,OpenMount,OpenWpsSignIn,OpenProject,OpenRelease,QuickAccess,
    // Separate executables/test-only targets are not production Desktop
    // coverage, but are classified so they cannot be mistaken for in-process.
    FirstUseMasterFixture,IpcSmoke,ShellCommand,ShellHost,ResidentWorkerSupervisor
};
struct Entry{Site site;Mode mode;bool productionDesktop;};
inline constexpr std::array inventory={
    Entry{Site::CommandCapture,Mode::ExplicitHandleList,true},
    Entry{Site::OneShotCommand,Mode::ExplicitHandleList,true},
    Entry{Site::WorkspaceHelper,Mode::ExplicitHandleList,true},
    Entry{Site::SyncRestricted,Mode::ExplicitHandleList,true},
    Entry{Site::SyncFallback,Mode::ExplicitHandleList,true},
    Entry{Site::UpdateCheck,Mode::ExplicitHandleList,true},
    Entry{Site::CloudMedia,Mode::ExplicitHandleList,true},
    Entry{Site::Server,Mode::NoInherit,true},
    Entry{Site::DirectSelection,Mode::ExplicitHandleList,true},
    Entry{Site::ManagedManual,Mode::ExplicitHandleList,true},
    Entry{Site::SeedSupervisor,Mode::ExplicitHandleList,true},
    Entry{Site::DesktopIpc,Mode::NoInherit,true},
    Entry{Site::OpenWorkspaceProfile,Mode::ShellDispatchUnknown,true},
    Entry{Site::OpenNewNamedWorkspace,Mode::ShellDispatchUnknown,true},
    Entry{Site::OpenPendingRecovery,Mode::ShellDispatchUnknown,true},
    Entry{Site::OpenWorkspaceChooser,Mode::ShellDispatchUnknown,true},
    Entry{Site::OpenFolder,Mode::ShellDispatchUnknown,true},
    Entry{Site::OpenEndpoint,Mode::ShellDispatchUnknown,true},
    Entry{Site::OpenFreshSetup,Mode::ShellDispatchUnknown,true},
    Entry{Site::OpenInstaller,Mode::ShellDispatchUnknown,true},
    Entry{Site::OpenMount,Mode::ShellDispatchUnknown,true},
    Entry{Site::OpenWpsSignIn,Mode::ShellDispatchUnknown,true},
    Entry{Site::OpenProject,Mode::ShellDispatchUnknown,true},
    Entry{Site::OpenRelease,Mode::ShellDispatchUnknown,true},
    Entry{Site::QuickAccess,Mode::ShellDispatchUnknown,true},
    Entry{Site::FirstUseMasterFixture,Mode::ExplicitHandleList,false},
    Entry{Site::IpcSmoke,Mode::BroadInherit,false},
    Entry{Site::ShellCommand,Mode::NoInherit,false},
    Entry{Site::ShellHost,Mode::NoInherit,false},
    Entry{Site::ResidentWorkerSupervisor,Mode::ExplicitHandleList,false}
};
constexpr std::uint64_t bit(Site site){return std::uint64_t{1}<<static_cast<unsigned>(site);}
constexpr std::uint64_t required_known_windows(){
    std::uint64_t mask=0;for(auto e:inventory)if(e.productionDesktop&&(e.mode==Mode::BroadInherit||e.mode==Mode::ShellDispatchUnknown))mask|=bit(e.site);return mask;
}
struct CoverageEvidence{
    std::uint64_t coordinatedKnownWindows{};
    // A separate actual qualification is required for WebView/WinUI/other
    // in-process library/shell launches not proved noninheriting by source.
    // Source grep alone must never set this true.
    bool externalLaunchIsolationVerified{};
};
constexpr bool complete(CoverageEvidence const& e){
    auto required=required_known_windows();
    return (e.coordinatedKnownWindows&required)==required&&e.externalLaunchIsolationVerified;
}
constexpr std::size_t count(Mode mode,bool desktop){
    std::size_t n=0;for(auto e:inventory)if(e.productionDesktop==desktop&&e.mode==mode)++n;return n;
}
static_assert(count(Mode::BroadInherit,true)==0);
static_assert(count(Mode::ExplicitHandleList,true)==10);
static_assert(count(Mode::NoInherit,true)==2);
static_assert(count(Mode::ShellDispatchUnknown,true)==13);
static_assert(!complete({required_known_windows(),false}));
inline std::mutex& process_window(){static std::mutex mutex;return mutex;}
inline std::unique_lock<std::mutex> enter(){return std::unique_lock<std::mutex>(process_window());}
}