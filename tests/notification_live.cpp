// Opt-in integration using a separate test executable and a synthetic toast.
#include <windows.h>
#include <objbase.h>
#include <appmodel.h>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Data.Xml.Dom.h>
#include <winrt/Windows.Foundation.Collections.h>
#include "../windows/desktop_notifications.h"
#include <iostream>

extern "C" {
HRESULT __stdcall MddBootstrapInitialize2(UINT32,PCWSTR,PACKAGE_VERSION,UINT32) noexcept;
void __stdcall MddBootstrapShutdown() noexcept;
}

static WPARAM received;
static LRESULT CALLBACK host_proc(HWND h, UINT msg, WPARAM w, LPARAM l) {
    if (msg == cs_notice::action_message && l &&
        GetPropW(h, cs_notice::owner_property) == reinterpret_cast<HANDLE>(l)) {
        received = w;
        return 0;
    }
    return DefWindowProcW(h,msg,w,l);
}

static void pump() {
    MSG msg{};
    while (PeekMessageW(&msg,nullptr,0,0,PM_REMOVE)) DispatchMessageW(&msg);
    Sleep(50);
}

static int run(WPARAM expected) {
    using namespace cs_notice;
    WNDCLASSW cls{};
    cls.hInstance = GetModuleHandleW(nullptr);
    cls.lpfnWndProc = host_proc;
    cls.lpszClassName = L"CloudSync.NotificationHost";
    winrt::check_bool(RegisterClassW(&cls));
    HWND window = CreateWindowW(cls.lpszClassName,L"",WS_OVERLAPPED,0,0,0,0,
                                nullptr,nullptr,cls.hInstance,nullptr);
    winrt::check_bool(window);
    struct Window { HWND h; ~Window(){DestroyWindow(h);} } owner{window};
    Notices notices;
    if (!notices.start(window)) {
        std::cout << "SKIP AppNotificationManager unsupported\n";
        return 77;
    }
    auto manager = notices.manager;
    struct Cleanup {
        Notices& notices;
        ~Cleanup() {
            if (!notices.manager) return;
            auto registered=notices.manager;
            notices.stop();
            try { registered.UnregisterAll(); } catch (...) {}
        }
    } cleanup{notices};
    if (forward_launch_activation()) throw std::runtime_error("Ordinary launch reported as a toast");
    auto setting = manager.Setting();
    if (setting != sdk::AppNotificationSetting::Enabled) {
        std::cout << "SKIP notification setting " << int(setting) << std::endl;
        return 77;
    }
    auto title = std::wstring(L"CloudSync 通知测试 ") + notices.key;
    if (!notices.show(window,Kind::complete,true,title,L"仅测试交互按钮，不会打开文件或修改同步设置。"))
        throw std::runtime_error("Show failed");
    bool verified = false;
    std::wstring activityArg, folderArg;
    auto until = GetTickCount64() + 5000;
    do {
        for (auto const& n : manager.GetAllAsync().get()) {
            if (n.Group() != notices.key || n.Tag() != L"complete") continue;
            winrt::Windows::Data::Xml::Dom::XmlDocument xml;
            xml.LoadXml(n.Payload());
            auto buttons = xml.SelectNodes(L"/toast/actions/action");
            if (buttons.Size() != 2) continue;
            for (auto const& node : buttons) {
                auto button = node.as<winrt::Windows::Data::Xml::Dom::XmlElement>();
                if (button.GetAttribute(L"activationType") != L"foreground") continue;
                auto label = button.GetAttribute(L"content");
                auto argument = std::wstring(button.GetAttribute(L"arguments"));
                if (label == L"查看活动") activityArg = argument;
                if (label == L"打开文件夹") folderArg = argument;
            }
            verified = activityArg == notices.key + L".activity" && folderArg == notices.key + L".folder";
        }
        if (!verified) pump();
    } while (!verified && GetTickCount64() < until);
    if (!verified) throw std::runtime_error("No matching interactive toast in Windows history");
    std::cout << "PASS Windows history contains both actions" << std::endl;
    if (!expected) {
        // Verify the exact argument pairs Windows persisted. This tests our
        // dispatch path only. The click modes require a real shell activation.
        auto verifyAction = [&](const std::wstring& argument, Action action) {
            received = 0;
            dispatch(argument);
            pump();
            if (received != static_cast<WPARAM>(action))
                throw std::runtime_error("Stored button did not reach its host");
        };
        verifyAction(activityArg, Action::activity);
        verifyAction(folderArg, Action::folder);
        std::cout << "PASS both stored actions routed to the test host" << std::endl;
    }
    if (expected) {
        std::cout << "TEST GROUP " << winrt::to_string(notices.key) << std::endl;
        until = GetTickCount64()+30000;
        while (!received && GetTickCount64()<until) pump();
        if (received != expected)
            throw std::runtime_error("Expected activation not received");
        std::cout << "PASS Windows delivered " <<
            (expected == static_cast<WPARAM>(Action::activity) ? "activity" : "folder") << std::endl;
    }
    manager.RemoveByGroupAsync(notices.key).get();
    for (auto const& n : manager.GetAllAsync().get())
        if (n.Group()==notices.key) throw std::runtime_error("Test group remains");
    notices.stop();
    manager.UnregisterAll();
    std::cout << "Test registration removed" << std::endl;
    return 0;
}

int wmain(int argc, wchar_t** argv) {
    if (argc != 2) return 2;
    std::wstring_view arg(argv[1]);
    WPARAM expected = 0;
    if (arg == L"--click") expected = static_cast<WPARAM>(cs_notice::Action::activity);
    else if (arg == L"--click-folder") expected = static_cast<WPARAM>(cs_notice::Action::folder);
    else if (arg != L"--live" && arg != cs_notice::activation_switch) return 2;
    try {
        winrt::init_apartment(winrt::apartment_type::multi_threaded);
        winrt::check_hresult(MddBootstrapInitialize2(0x00010008,L"",PACKAGE_VERSION{},0x0010));
        struct Bootstrap { ~Bootstrap(){ MddBootstrapShutdown(); } } runtime;
        // A new process launched by the shell relays activation, never shows
        // a second test notification or opens a real working directory.
        if (arg == cs_notice::activation_switch) return cs_notice::handle_activation_launch() ? 0 : 1;
        return run(expected);
    } catch (winrt::hresult_error const& e) {
        std::cerr << "Windows error " << std::hex << e.code().value << ": " << winrt::to_string(e.message()) << std::endl;
    } catch (std::exception const& e) {
        std::cerr << e.what() << std::endl;
    }
    return 1;
}
