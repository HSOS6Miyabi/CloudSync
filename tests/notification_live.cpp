// Opt-in Windows App Notifications integration using only test-owned messages.
#include <windows.h>
#include <objbase.h>
#include <appmodel.h>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Data.Xml.Dom.h>
#include <winrt/Windows.Foundation.Collections.h>
#include "../windows/desktop_notifications.h"
#include <iostream>
#include <optional>
#include <string>

extern "C" {
HRESULT __stdcall MddBootstrapInitialize2(UINT32,PCWSTR,PACKAGE_VERSION,UINT32) noexcept;
void __stdcall MddBootstrapShutdown() noexcept;
}

static WPARAM received;
static LPARAM received_token;
static LRESULT CALLBACK host_proc(HWND h, UINT msg, WPARAM w, LPARAM l) {
    if (msg == cs_notice::action_message && l) {
        const auto action = static_cast<cs_notice::Action>(w);
        const auto property = cs_notice::is_conflict_action(action) ? cs_notice::conflict_property :
            cs_notice::is_missing_action(action) ? cs_notice::decision_property :
            cs_notice::is_recovery_action(action) ? cs_notice::verify_property : cs_notice::owner_property;
        if (GetPropW(h, property) == reinterpret_cast<HANDLE>(l)) {
            received = w;
            received_token = l;
            return 0;
        }
    }
    return DefWindowProcW(h,msg,w,l);
}

static void pump() {
    MSG msg{};
    while (PeekMessageW(&msg,nullptr,0,0,PM_REMOVE)) DispatchMessageW(&msg);
    Sleep(20);
}

static std::wstring receipt_name(std::wstring const& argument) {
    return L"Local\\CloudSync.NotificationLiveTest." + argument;
}

static std::optional<std::wstring> history_payload(
    cs_notice::sdk::AppNotificationManager const& manager,
    std::wstring const& group, std::wstring const& tag) {
    const auto until = GetTickCount64() + 5000;
    do {
        for (auto const& item : manager.GetAllAsync().get())
            if (item.Group() == group && item.Tag() == tag) return std::wstring(item.Payload());
        pump();
    } while (GetTickCount64() < until);
    return {};
}

// The desktop host is single-threaded. Keep this path on its STA and pump the
// dispatcher while WinRT operations complete instead of blocking with .get().
static std::optional<std::wstring> history_payload_sta(
    cs_notice::sdk::AppNotificationManager const& manager,
    std::wstring const& group, std::wstring const& tag) {
    const auto until=GetTickCount64()+5000;
    do {
        auto operation=manager.GetAllAsync();
        const auto operationUntil=GetTickCount64()+1500;
        while(operation.Status()==winrt::Windows::Foundation::AsyncStatus::Started&&
              GetTickCount64()<operationUntil) pump();
        if(operation.Status()==winrt::Windows::Foundation::AsyncStatus::Completed) {
            for(auto const& item:operation.GetResults())
                if(item.Group()==group&&item.Tag()==tag)return std::wstring(item.Payload());
        } else if(operation.Status()==winrt::Windows::Foundation::AsyncStatus::Error) {
            operation.GetResults();
        }
        pump();
    } while(GetTickCount64()<until);
    return {};
}

static void complete_sta(winrt::Windows::Foundation::IAsyncAction const& operation) {
    const auto until=GetTickCount64()+5000;
    while(operation.Status()==winrt::Windows::Foundation::AsyncStatus::Started&&
          GetTickCount64()<until) pump();
    if(operation.Status()==winrt::Windows::Foundation::AsyncStatus::Started)
        throw std::runtime_error("STA async cleanup timed out");
    operation.GetResults();
}

static std::wstring action_argument(
    winrt::Windows::Data::Xml::Dom::XmlDocument const& xml,
    std::wstring const& label) {
    auto actions = xml.SelectNodes(L"/toast/actions/action");
    for (auto const& node : actions) {
        auto action = node.as<winrt::Windows::Data::Xml::Dom::XmlElement>();
        if (action.GetAttribute(L"content") == label &&
            action.GetAttribute(L"activationType") == L"foreground")
            return std::wstring(action.GetAttribute(L"arguments"));
    }
    return {};
}

static bool has_conflict_choices(
    winrt::Windows::Data::Xml::Dom::XmlDocument const& xml) {
    auto selections = xml.SelectNodes(L"/toast/actions/input/selection");
    std::wstring found;
    for (auto const& node : selections) {
        auto item = node.as<winrt::Windows::Data::Xml::Dom::XmlElement>();
        if (!found.empty()) found += L",";
        found += item.GetAttribute(L"id");
    }
    return found == L"details,both,latest,remote,local";
}

static bool routes(HWND host, std::wstring const& argument, cs_notice::Action expected,
                   const wchar_t* property, std::wstring_view selection = {}) {
    const auto token = reinterpret_cast<LPARAM>(GetPropW(host, property));
    if (!token) return false;
    received = 0;
    received_token = 0;
    cs_notice::dispatch(argument, selection);
    pump();
    return received == static_cast<WPARAM>(expected) && received_token == token;
}

static bool rejects(std::wstring const& argument, std::wstring_view selection = {}) {
    received = 0;
    received_token = 0;
    cs_notice::dispatch(argument, selection);
    pump();
    return received == 0 && received_token == 0;
}

static void require(bool condition, char const* message, cs_notice::Notices const* notices = nullptr) {
    if (condition) return;
    std::cerr << message;
    if (notices) std::cerr << " HRESULT 0x" << std::hex << std::uppercase
                           << static_cast<unsigned long>(notices->failure);
    std::cerr << std::endl;
    throw std::runtime_error(message);
}

// Only a separately launched SDK activation process may signal this receipt.
static int relay() {
    if (!cs_notice::handle_activation_launch()) return 1;
    namespace lifecycle = winrt::Microsoft::Windows::AppLifecycle;
    auto activation = lifecycle::AppInstance::GetCurrent().GetActivatedEventArgs();
    if (!activation || activation.Kind()!=lifecycle::ExtendedActivationKind::AppNotification) return 1;
    auto data = activation.Data().try_as<cs_notice::sdk::AppNotificationActivatedEventArgs>();
    if (!data) return 1;
    const std::wstring arg(data.Argument());
    if (arg.size()<23 || arg.substr(0,16).find_first_not_of(L"0123456789abcdef")!=std::wstring::npos ||
        (arg.substr(16)!=L".activity" && arg.substr(16)!=L".folder")) return 1;
    if (HANDLE ack = OpenEventW(EVENT_MODIFY_STATE,FALSE,receipt_name(arg).c_str())) {
        SetEvent(ack);
        CloseHandle(ack);
    }
    return 0;
}

static int run(WPARAM expected, bool requireRelay, bool silent) {
    using namespace cs_notice;
    WNDCLASSW cls{};
    cls.hInstance = GetModuleHandleW(nullptr);
    cls.lpfnWndProc = host_proc;
    cls.lpszClassName = L"CloudSync.NotificationHost";
    if (!RegisterClassW(&cls)) throw std::runtime_error("Cannot register isolated notification test host");
    HWND window = CreateWindowW(cls.lpszClassName,L"",WS_OVERLAPPED,0,0,0,0,
                                nullptr,nullptr,cls.hInstance,nullptr);
    winrt::check_bool(window);
    struct Window { HWND h; ~Window(){DestroyWindow(h);} } owner{window};

    Notices notices;
    if (!notices.start(window)) {
        std::cout << "SKIP AppNotificationManager unsupported" << std::endl;
        return 77;
    }
    auto manager = notices.manager;
    struct Cleanup {
        Notices& notices;
        ~Cleanup() {
            try { notices.stop(); } catch (...) {}
        }
    } cleanup{notices};
    if (forward_launch_activation()) throw std::runtime_error("Ordinary launch reported as a notification");
    const auto setting = manager.Setting();
    if (setting != sdk::AppNotificationSetting::Enabled) {
        std::cout << "SKIP notification setting " << int(setting) << std::endl;
        return 77;
    }

    require(notices.show(window,Kind::missing_many,false,
        L"CloudSync notification test - mixed missing batch",
        L"Test only: three removable items in a four-item review; no workspace is accessed.",{},3,4,true),
        "Show mixed missing notification failed",&notices);
    auto missing = history_payload(manager,notices.key,L"missing");
    require(bool(missing),"Windows history lacks mixed missing notification",&notices);
    winrt::Windows::Data::Xml::Dom::XmlDocument missingXml;
    missingXml.LoadXml(*missing);
    const auto removeArg = action_argument(missingXml,L"Delete 3");
    const auto restoreArg = action_argument(missingXml,L"Restore 4");
    const auto reviewArg = action_argument(missingXml,L"View details");
    require(removeArg.ends_with(L".remove")&&restoreArg.ends_with(L".restore")&&
        reviewArg.ends_with(L".review"),"Mixed missing actions/counts are wrong",&notices);
    require(routes(window,removeArg,Action::remove,decision_property)&&
        routes(window,restoreArg,Action::restore,decision_property)&&
        routes(window,reviewArg,Action::review,decision_property),
        "Mixed missing actions did not reach the independent host",&notices);

    require(notices.show(window,Kind::missing_protected,false,
        L"CloudSync notification test - protected items",
        L"Test only: protected items cannot be removed.",{},0,4,true),
        "Show protected missing notification failed",&notices);
    auto protectedItems = history_payload(manager,notices.key,L"missing");
    require(bool(protectedItems),"Windows history lacks protected missing notification",&notices);
    winrt::Windows::Data::Xml::Dom::XmlDocument protectedXml;
    protectedXml.LoadXml(*protectedItems);
    require(action_argument(protectedXml,L"Delete 4").empty()&&
        action_argument(protectedXml,L"View details").ends_with(L".review"),
        "Protected history offered removal",&notices);
    require(rejects(removeArg)&&rejects(restoreArg)&&rejects(reviewArg),
        "Expired missing action reached the host",&notices);

    require(notices.show(window,Kind::conflict_choice,false,
        L"CloudSync notification test - conflict",L"Test only: no file operation will run.",{},0,0,true),
        "Show conflict notification failed",&notices);
    auto conflict = history_payload(manager,notices.key,L"file-conflict");
    require(bool(conflict),"Windows history lacks conflict notification",&notices);
    winrt::Windows::Data::Xml::Dom::XmlDocument conflictXml;
    conflictXml.LoadXml(*conflict);
    const auto applyArg = action_argument(conflictXml,L"Apply");
    require(applyArg.ends_with(L".resolve")&&has_conflict_choices(conflictXml),
        "Conflict history dropdown differs from supported choices",&notices);
    require(routes(window,applyArg,Action::conflict_details,conflict_property,L"details")&&
        routes(window,applyArg,Action::keep_latest,conflict_property,L"latest"),
        "Conflict dropdown actions did not reach the independent host",&notices);

    require(notices.show(window,Kind::upload_check,false,
        L"CloudSync notification test - upload check",
        L"Test only: no upload or workspace operation will run.",{},0,0,true),
        "Show upload-check notification failed",&notices);
    auto upload = history_payload(manager,notices.key,L"recovery");
    require(bool(upload),"Windows history lacks upload-check notification",&notices);
    winrt::Windows::Data::Xml::Dom::XmlDocument uploadXml;
    uploadXml.LoadXml(*upload);
    const auto oldVerify = action_argument(uploadXml,L"Verify uploads");
    const auto oldDetails = action_argument(uploadXml,L"View details");
    require(oldVerify.ends_with(L".verify")&&oldDetails.ends_with(L".details")&&
        routes(window,oldVerify,Action::verify,verify_property)&&
        routes(window,oldDetails,Action::details,verify_property),
        "Upload-check history/actions failed",&notices);

    require(notices.show(window,Kind::upload_check,false,
        L"CloudSync notification test - newer upload check",
        L"Test only: replacement notification; no upload will run.",{},0,0,true),
        "Show replacement upload-check notification failed",&notices);
    auto replacement = history_payload(manager,notices.key,L"recovery");
    require(bool(replacement),"Windows history lacks replacement recovery notification",&notices);
    winrt::Windows::Data::Xml::Dom::XmlDocument replacementXml;
    replacementXml.LoadXml(*replacement);
    const auto newVerify = action_argument(replacementXml,L"Verify uploads");
    const auto newDetails = action_argument(replacementXml,L"View details");
    require(newVerify.ends_with(L".verify")&&newDetails.ends_with(L".details")&&
        rejects(oldVerify)&&rejects(oldDetails)&&
        routes(window,newVerify,Action::verify,verify_property)&&
        routes(window,newDetails,Action::details,verify_property),
        "Same-kind stale recovery action was not rejected",&notices);

    require(notices.show(window,Kind::retry_sync,false,
        L"CloudSync notification test - retry",L"Test only: no retry will run.",{},0,0,true),
        "Show retry notification failed",&notices);
    auto retry = history_payload(manager,notices.key,L"recovery");
    require(bool(retry),"Windows history lacks retry notification",&notices);
    winrt::Windows::Data::Xml::Dom::XmlDocument retryXml;
    retryXml.LoadXml(*retry);
    const auto retryArg = action_argument(retryXml,L"Retry now");
    const auto retryDetails = action_argument(retryXml,L"View details");
    require(retryArg.ends_with(L".retry")&&retryDetails.ends_with(L".details")&&
        rejects(newVerify)&&rejects(newDetails)&&
        routes(window,retryArg,Action::retry,verify_property)&&
        routes(window,retryDetails,Action::details,verify_property),
        "Retry history/actions or shared recovery-property expiry failed",&notices);

    const auto testTitle = std::wstring(L"CloudSync 通知测试 ") + notices.key;
    const auto testBody = L"仅测试交互按钮，不会打开文件或修改同步设置。";
    require(notices.show(window,Kind::test,true,testTitle,testBody,{},0,0,silent),
        "Show dedicated test notification failed",&notices);
    auto test = history_payload(manager,notices.key,L"test");
    require(bool(test),"Windows history lacks dedicated test notification",&notices);
    winrt::Windows::Data::Xml::Dom::XmlDocument testXml;
    testXml.LoadXml(*test);
    const auto activityArg = action_argument(testXml,L"查看活动");
    const auto folderArg = action_argument(testXml,L"打开文件夹");
    require(activityArg==notices.key+L".activity"&&folderArg==notices.key+L".folder",
        "Dedicated test history has wrong action arguments",&notices);
    require(routes(window,activityArg,Action::activity,owner_property)&&
        routes(window,folderArg,Action::folder,owner_property),
        "Dedicated test actions did not reach the independent host",&notices);

    std::cout << "PASS Windows history contains both actions" << std::endl;
    std::cout << "PASS mixed missing, conflict dropdown, upload-check, retry, and stale same-kind actions" << std::endl;
    if (expected) {
        std::cout << "TEST GROUP " << winrt::to_string(notices.key) << std::endl;
        struct Receipt { HANDLE value{}; ~Receipt(){if(value)CloseHandle(value);} } receipt;
        if (requireRelay) {
            const auto arg = expected==static_cast<WPARAM>(Action::activity) ? activityArg : folderArg;
            receipt.value = CreateEventW(nullptr,TRUE,FALSE,receipt_name(arg).c_str());
            if (!receipt.value || GetLastError()==ERROR_ALREADY_EXISTS)
                throw std::runtime_error("Cannot create independent activation receipt");
            manager.Unregister();
        }
        const auto until = GetTickCount64()+30000;
        while (!received && GetTickCount64()<until) pump();
        if (requireRelay) {
            const bool confirmed = received && WaitForSingleObject(receipt.value,5000)==WAIT_OBJECT_0;
            manager.Register();
            if (!confirmed) throw std::runtime_error("No independent Windows activation receipt");
            std::cout << "PASS separate SDK activation process" << std::endl;
        }
        if (received != expected) throw std::runtime_error("Expected notification action was not received");
        std::cout << "PASS Windows delivered " <<
            (expected==static_cast<WPARAM>(Action::activity) ? "activity" : "folder") << std::endl;
    } else {
        std::cout << "PASS all stored test actions routed to the independent host" << std::endl;
    }
    manager.RemoveByGroupAsync(notices.key).get();
    for (auto const& item : manager.GetAllAsync().get())
        if (item.Group()==notices.key) throw std::runtime_error("Test notification group remains after cleanup");
    notices.stop();
    std::cout << "Test notification group cleared; current manager event registration unregistered" << std::endl;
    return 0;
}

static int run_sta(bool silent) {
    using namespace cs_notice;
    WNDCLASSW cls{};
    cls.hInstance=GetModuleHandleW(nullptr);
    cls.lpfnWndProc=host_proc;
    cls.lpszClassName=L"CloudSync.NotificationHost.STA";
    if(!RegisterClassW(&cls))throw std::runtime_error("Cannot register STA notification test host");
    HWND window=CreateWindowW(cls.lpszClassName,L"",WS_OVERLAPPED,0,0,0,0,
                              nullptr,nullptr,cls.hInstance,nullptr);
    winrt::check_bool(window);
    struct Window { HWND h; ~Window(){DestroyWindow(h);} } owner{window};
    Notices notices;
    if(!notices.start(window)) { std::cout<<"SKIP STA AppNotificationManager unsupported\n"; return 77; }
    auto manager=notices.manager;
    struct Cleanup { Notices& notices; ~Cleanup(){try{notices.stop();}catch(...){}} } cleanup{notices};
    if(manager.Setting()!=sdk::AppNotificationSetting::Enabled) {
        std::cout<<"SKIP STA notification setting "<<int(manager.Setting())<<"\n";
        return 77;
    }
    std::cout<<"STA_SETTING=Enabled\n";
    require(notices.show(window,Kind::missing_many,false,
        L"CloudSync notification test - STA mixed missing batch",
        L"Test only: three removable items in a four-item review; no workspace is accessed.",{},3,4,silent),
        "STA mixed-missing Show failed; inspect HRESULT",&notices);
    std::cout<<"STA_SHOW=PASS HRESULT=0x"<<std::hex<<std::uppercase
             <<static_cast<unsigned long>(notices.failure)<<std::dec<<"\n";
    auto history=history_payload_sta(manager,notices.key,L"missing");
    require(bool(history),"STA GetAllAsync did not find mixed-missing history",&notices);
    winrt::Windows::Data::Xml::Dom::XmlDocument xml;
    xml.LoadXml(*history);
    const auto remove=action_argument(xml,L"Delete 3");
    const auto restore=action_argument(xml,L"Restore 4");
    const auto review=action_argument(xml,L"View details");
    require(remove.ends_with(L".remove")&&restore.ends_with(L".restore")&&review.ends_with(L".review"),
        "STA history actions/counts were incorrect",&notices);
    std::cout<<"STA_HISTORY=PASS mixed missing Delete 3 / Restore 4 / View details\n";
    complete_sta(manager.RemoveByGroupAsync(notices.key));
    require(!history_payload_sta(manager,notices.key,L"missing"),
        "STA cleanup left notification history behind",&notices);
    notices.stop();
    std::cout<<"STA_CLEANUP=PASS test group cleared; manager event registration unregistered\n";
    return 0;
}

int wmain(int argc, wchar_t** argv) {
    const bool activation = cs_notice::is_activation_launch({argv+1,argv+argc});
    if (argc != 2 && !activation) return 2;
    std::wstring_view arg(argv[1]);
    WPARAM expected = 0;
    const bool requireRelay = arg == L"--relay-click" || arg == L"--relay-click-folder";
    if (arg == L"--click" || arg == L"--relay-click") expected = static_cast<WPARAM>(cs_notice::Action::activity);
    else if (arg == L"--click-folder" || arg == L"--relay-click-folder") expected = static_cast<WPARAM>(cs_notice::Action::folder);
    else if (arg != L"--live" && arg != L"--live-silent" &&
             arg != L"--live-sta" && arg != L"--live-sta-silent" && !activation) return 2;
    try {
        const bool sta=(arg==L"--live-sta"||arg==L"--live-sta-silent")&&!activation;
        const bool silent=arg==L"--live-silent"||arg==L"--live-sta-silent";
        winrt::init_apartment(sta?winrt::apartment_type::single_threaded:winrt::apartment_type::multi_threaded);
        winrt::check_hresult(MddBootstrapInitialize2(0x00010008,L"",PACKAGE_VERSION{},0x0010));
        struct Bootstrap { ~Bootstrap(){ MddBootstrapShutdown(); } } runtime;
        if (activation) return relay();
        if (sta) return run_sta(silent);
        return run(expected,requireRelay,silent);
    } catch (winrt::hresult_error const& e) {
        std::cerr << "Windows error 0x" << std::hex << e.code().value << ": " << winrt::to_string(e.message()) << std::endl;
    } catch (std::exception const& e) {
        std::cerr << e.what() << std::endl;
    }
    return 1;
}
