#include <windows.h>
#include <objidl.h>
#include <gdiplus.h>
#include <appmodel.h>
#include <shellapi.h>
#ifdef GetCurrentTime
#undef GetCurrentTime
#endif
#ifdef GetClassName
#undef GetClassName
#endif
#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <variant>
#include <vector>

#include <microsoft.ui.xaml.window.h>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.System.h>
#include <winrt/Windows.UI.Xaml.Interop.h>
#include <winrt/Microsoft.UI.Dispatching.h>
#include <winrt/Microsoft.UI.Windowing.h>
#include <winrt/Microsoft.UI.Xaml.h>
#include <winrt/Microsoft.UI.Xaml.Automation.h>
#include <winrt/Microsoft.UI.Xaml.Automation.Peers.h>
#include <winrt/Microsoft.UI.Xaml.Automation.Provider.h>
#include <winrt/Microsoft.UI.Xaml.Controls.h>
#include <winrt/Microsoft.UI.Xaml.Controls.Primitives.h>
#include <winrt/Microsoft.UI.Xaml.Input.h>
#include <winrt/Microsoft.UI.Xaml.Markup.h>
#include <winrt/Microsoft.UI.Xaml.Media.h>
#include <winrt/Microsoft.UI.Xaml.XamlTypeInfo.h>

using winrt::hstring;
#include "ui_language.h"
#include "selection_dialog.h"
#include "managed_workspace_picker_panel_model.h"

extern "C" HRESULT __stdcall MddBootstrapInitialize2(UINT32, PCWSTR, PACKAGE_VERSION, UINT32) noexcept;
extern "C" void __stdcall MddBootstrapShutdown() noexcept;

namespace {
namespace ux = winrt::Microsoft::UI::Xaml;
namespace controls = ux::Controls;
namespace peers = ux::Automation::Peers;
namespace media = ux::Media;
namespace fs = std::filesystem;

void require_true(bool cond, char const* msg) {
    if (!cond) {
        throw std::runtime_error(msg);
    }
}

void run_all_surface_model_contracts() {
    using transparent_name_crypt::Mode;
    using transparent_name_crypt::NameCipher;

    // 1. Direct selection_ui::DisplayProjection contract
    selection_ui::DisplayProjection proj;
    require_true(!proj.active(), "DisplayProjection must start inactive");

    selection_ui::Node nB32En{L"c1", L"8td6i5qkrgo4n0qfl2iv5gj4uc", L"8td6i5qkrgo4n0qfl2iv5gj4uc", false};
    selection_ui::Node nB32Zh{L"c2", L"b7aj3sgo13h86boudtasgfeamvas1qlao2ptr4qe85furnqbnprg", L"b7aj3sgo13h86boudtasgfeamvas1qlao2ptr4qe85furnqbnprg", false};
    selection_ui::Node nObf{L"c3", L"74.kMJEzxON", L"74.kMJEzxON", false};
    selection_ui::Node nPlain{L"c4", L"公共未加密文档", L"公共未加密文档", false};
    selection_ui::Node nOtherKey{L"c5", L"异密钥目录_x9z8q7", L"异密钥目录_x9z8q7", false};

    require_true(proj.label(nB32Zh) == nB32Zh.label, "No key must display raw scrambled folder name verbatim");
    require_true(proj.label(nPlain) == L"公共未加密文档", "No key must preserve plaintext folder");

    require_true(proj.apply(L"my-secret-key-2026", L"", Mode::Auto), "DisplayProjection::apply must succeed");
    require_true(proj.active(), "DisplayProjection must report active");
    require_true(proj.label(nB32En) == L"Projects", "Standard Base32 folder must decrypt to Projects");
    require_true(proj.label(nB32Zh) == L"科研财务2026", "Standard Base32 UTF-8 folder must decrypt to 科研财务2026");
    require_true(proj.label(nObf) == L"Projects", "Obfuscate folder must decrypt to Projects");
    require_true(proj.label(nPlain) == L"公共未加密文档", "Plaintext sibling folder must remain unchanged");
    require_true(proj.label(nOtherKey) == L"异密钥目录_x9z8q7", "Unmatched/other-key folder must remain unchanged");

    proj.clear();
    require_true(!proj.active(), "DisplayProjection::clear must deactivate");
    require_true(proj.label(nB32Zh) == nB32Zh.label, "Cleared key must revert to raw scrambled name");

    // OpenList default Base64 + custom salt check
    require_true(proj.apply(L"my-secret-key-2026", L"my-optional-salt", Mode::Auto), "OpenList Base64+salt apply must succeed");
    selection_ui::Node nB64Zh{L"c6", L"cqz0I-Ruq6HsutzYndslgSQZtx9_qbq4cSAljaJJil4", L"cqz0I-Ruq6HsutzYndslgSQZtx9_qbq4cSAljaJJil4", false};
    require_true(proj.label(nB64Zh) == L"科研财务2026", "OpenList Standard Base64+salt must decrypt to 科研财务2026");
    require_true(proj.label(nPlain) == L"公共未加密文档", "OpenList Base64+salt must preserve plaintext folder");

    // 2. WPS 365 setup partial-sync space prefix + nested encrypted path contract
    auto wpsCipher = NameCipher::derive(L"my-secret-key-2026", L"", Mode::Auto);
    require_true(wpsCipher.has_value(), "WPS NameCipher derive must succeed");
    std::wstring wpsRawPath = L"团队空间/8td6i5qkrgo4n0qfl2iv5gj4uc/b7aj3sgo13h86boudtasgfeamvas1qlao2ptr4qe85furnqbnprg";
    auto slash = wpsRawPath.find(L'/');
    std::wstring wpsProjected = wpsRawPath.substr(0, slash + 1) + wpsCipher->decrypt_path_lossy(std::wstring_view(wpsRawPath).substr(slash + 1));
    require_true(wpsProjected == L"团队空间/Projects/科研财务2026", "WPS leading space prefix must stay verbatim while nested folders decrypt");

    // 3. Managed dedicated selection window Model::set_name_cipher contract
    managed_workspace_picker::panel::Model managedModel(nullptr, nullptr, true);
    std::wstring mixedManagedPath = L"8td6i5qkrgo4n0qfl2iv5gj4uc/公共未加密文档/b7aj3sgo13h86boudtasgfeamvas1qlao2ptr4qe85furnqbnprg";
    require_true(!managedModel.name_cipher_active(), "Managed Model must start without active cipher");
    require_true(managedModel.decrypt_display_path(mixedManagedPath) == mixedManagedPath, "Managed Model without key must preserve raw path");
    require_true(managedModel.set_name_cipher(L"my-secret-key-2026", L"", Mode::Auto), "Managed Model::set_name_cipher must succeed");
    require_true(managedModel.name_cipher_active(), "Managed Model must report active cipher");
    require_true(managedModel.decrypt_display_path(mixedManagedPath) == L"Projects/公共未加密文档/科研财务2026", "Managed Model must decrypt mixed path accurately");
    managedModel.clear_name_cipher();
    require_true(!managedModel.name_cipher_active(), "Managed Model::clear_name_cipher must deactivate");
    require_true(managedModel.decrypt_display_path(mixedManagedPath) == mixedManagedPath, "Managed Model after clear must revert to raw path");
}

ux::DependencyObject find_by_automation_id(ux::DependencyObject const& root, std::wstring_view targetId) {
    if (!root) return nullptr;
    std::vector<ux::DependencyObject> stack{root};
    while (!stack.empty()) {
        auto cur = stack.back();
        stack.pop_back();
        if (ux::Automation::AutomationProperties::GetAutomationId(cur) == std::wstring(targetId)) {
            return cur;
        }
        int n = media::VisualTreeHelper::GetChildrenCount(cur);
        for (int i = n - 1; i >= 0; --i) {
            stack.push_back(media::VisualTreeHelper::GetChild(cur, i));
        }
    }
    return nullptr;
}

struct RealizedRowInfo {
    controls::CheckBox check{nullptr};
    std::wstring caption;
};

std::vector<RealizedRowInfo> inspect_realized_rows(controls::ListView const& lv) {
    lv.UpdateLayout();
    std::vector<RealizedRowInfo> rows;
    uint32_t count = lv.Items().Size();
    for (uint32_t i = 0; i < count; ++i) {
        auto lvi = lv.ContainerFromIndex(static_cast<int32_t>(i)).try_as<controls::ListViewItem>();
        if (!lvi) continue;
        auto grid = lvi.ContentTemplateRoot().try_as<controls::Grid>();
        if (!grid || grid.Children().Size() != 4) continue;
        auto cb = grid.Children().GetAt(2).try_as<controls::CheckBox>();
        auto tb = grid.Children().GetAt(3).try_as<controls::TextBlock>();
        if (!cb || !tb) continue;
        auto text = std::wstring(tb.Text());
        if (!text.empty()) {
            rows.push_back({cb, std::move(text)});
        }
    }
    return rows;
}

struct CaptureMetrics {
    int width = 0;
    int height = 0;
    uint64_t non_black_pixels = 0;
    uint64_t pixel_fnv1a = 0;
};

int get_png_clsid(CLSID* outClsid) {
    UINT num = 0, size = 0;
    Gdiplus::GetImageEncodersSize(&num, &size);
    if (size == 0) return -1;
    std::vector<uint8_t> buf(size);
    auto* info = reinterpret_cast<Gdiplus::ImageCodecInfo*>(buf.data());
    Gdiplus::GetImageEncoders(num, size, info);
    for (UINT i = 0; i < num; ++i) {
        if (std::wstring_view(info[i].MimeType) == L"image/png") {
            *outClsid = info[i].Clsid;
            return static_cast<int>(i);
        }
    }
    return -1;
}

CaptureMetrics capture_window_png(HWND hwnd, fs::path const& outPath) {
    RECT rc{};
    require_true(GetWindowRect(hwnd, &rc) != FALSE, "GetWindowRect failed");
    int w = rc.right - rc.left;
    int h = rc.bottom - rc.top;
    require_true(w > 200 && h > 200, "Window dimensions too small");

    HDC screenDc = GetDC(nullptr);
    HDC memDc = CreateCompatibleDC(screenDc);
    BITMAPINFO bmi{};
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = w;
    bmi.bmiHeader.biHeight = -h;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;

    void* bits = nullptr;
    HBITMAP dib = CreateDIBSection(screenDc, &bmi, DIB_RGB_COLORS, &bits, nullptr, 0);
    ReleaseDC(nullptr, screenDc);
    require_true(dib != nullptr && bits != nullptr, "CreateDIBSection failed");

    HGDIOBJ oldObj = SelectObject(memDc, dib);
    BOOL printed = PrintWindow(hwnd, memDc, 2 /*PW_RENDERFULLCONTENT*/);
    if (!printed) {
        printed = PrintWindow(hwnd, memDc, 0);
    }
    GdiFlush();

    CaptureMetrics m{};
    m.width = w;
    m.height = h;
    uint64_t hash = 14695981039346656037ull;
    auto const* px = static_cast<uint8_t const*>(bits);
    size_t totalPixels = static_cast<size_t>(w) * static_cast<size_t>(h);
    for (size_t i = 0; i < totalPixels; ++i) {
        uint8_t b = px[i * 4 + 0];
        uint8_t g = px[i * 4 + 1];
        uint8_t r = px[i * 4 + 2];
        if (r > 16 || g > 16 || b > 16) {
            ++m.non_black_pixels;
        }
        hash ^= r; hash *= 1099511628211ull;
        hash ^= g; hash *= 1099511628211ull;
        hash ^= b; hash *= 1099511628211ull;
    }
    m.pixel_fnv1a = hash;

    fs::create_directories(outPath.parent_path());
    CLSID pngClsid{};
    require_true(get_png_clsid(&pngClsid) >= 0, "PNG encoder unavailable");
    {
        Gdiplus::Bitmap bmp(w, h, w * 4, PixelFormat32bppRGB, static_cast<BYTE*>(bits));
        require_true(bmp.Save(outPath.c_str(), &pngClsid, nullptr) == Gdiplus::Ok, "GDI+ PNG save failed");
    }

    SelectObject(memDc, oldObj);
    DeleteObject(dib);
    DeleteDC(memDc);
    require_true(printed != FALSE, "PrintWindow returned FALSE");
    require_true(m.non_black_pixels > (totalPixels / 10), "Captured PNG appears blank/black");
    return m;
}

fs::path g_outDir;
int g_exitCode = 1;
std::string g_errorMsg;
CaptureMetrics g_shot1{}, g_shot2{}, g_shot3{};
bool g_backendCipherNotified = false;
bool g_backendCipherCleared = false;

struct LiveTestApp : ux::ApplicationT<LiveTestApp, ux::Markup::IXamlMetadataProvider> {
    ux::XamlTypeInfo::XamlControlsXamlMetaDataProvider metadata;
    ux::Window ownerWindow{nullptr};
    std::shared_ptr<selection_ui::Dialog> dialog;
    winrt::Microsoft::UI::Dispatching::DispatcherQueueTimer timer{nullptr};
    int phase = 0;
    int waitTicks = 0;

    ux::Markup::IXamlType GetXamlType(winrt::Windows::UI::Xaml::Interop::TypeName const& name) { return metadata.GetXamlType(name); }
    ux::Markup::IXamlType GetXamlType(winrt::hstring const& name) { return metadata.GetXamlType(name); }
    winrt::com_array<ux::Markup::XmlnsDefinition> GetXmlnsDefinitions() { return metadata.GetXmlnsDefinitions(); }

    void OnLaunched(ux::LaunchActivatedEventArgs const&) {
        try {
            ui::set_language(L"zh-CN");
            Resources().MergedDictionaries().Append(controls::XamlControlsResources());

            ownerWindow = ux::Window();
            ownerWindow.Title(L"CloudSync Owner Host");
            ownerWindow.AppWindow().MoveAndResize({40, 40, 920, 820});
            ownerWindow.Activate();

            selection_ui::Binding binding{L"webdav", L"openlist-crypt-vault", L"/encrypted-vault"};
            selection_ui::Source src;
            src.binding = binding;
            src.revision = 7;
            src.root = selection_ui::Node{L"cursor-root", L"", L"远端根目录 (/encrypted-vault)", true};
            src.initial = selection_ui::Draft{true, {}};
            src.translate = [](std::wstring_view s) { return ui::tr(std::wstring(s)); };
            src.configure_name_cipher = [](std::wstring_view pw, std::wstring_view, transparent_name_crypt::Mode mode) {
                if (!pw.empty() && pw == L"my-secret-key-2026" && mode == transparent_name_crypt::Mode::Auto) {
                    g_backendCipherNotified = true;
                } else if (pw.empty()) {
                    g_backendCipherCleared = true;
                }
            };
            src.load = [binding](selection_ui::Query const& q) {
                selection_ui::Page page;
                page.binding = binding;
                page.parent_cursor = q.parent_cursor;
                page.search = q.search;
                if (q.parent_cursor == L"cursor-root") {
                    page.entries = {
                        {L"cur-b32-proj", L"8td6i5qkrgo4n0qfl2iv5gj4uc", L"8td6i5qkrgo4n0qfl2iv5gj4uc", true},
                        {L"cur-b32-fin",  L"b7aj3sgo13h86boudtasgfeamvas1qlao2ptr4qe85furnqbnprg", L"b7aj3sgo13h86boudtasgfeamvas1qlao2ptr4qe85furnqbnprg", false},
                        {L"cur-obf-proj", L"74.kMJEzxON", L"74.kMJEzxON", false},
                        {L"cur-plain",    L"公共未加密文档", L"公共未加密文档", true},
                        {L"cur-otherkey", L"异密钥目录_x9z8q7", L"异密钥目录_x9z8q7", false},
                    };
                }
                return page;
            };
            src.preview = [](selection_ui::Proposal const&) {
                return selection_ui::Preview{true, L"预览通过"};
            };
            src.commit = [](selection_ui::Proposal const&) {
                return selection_ui::Commit{true, 8, L"已保存"};
            };

            dialog = std::make_shared<selection_ui::Dialog>(std::move(src));
            dialog->initialize(ownerWindow);
            int dpi = static_cast<int>(GetDpiForWindow(dialog->window_handle()));
            if (dpi <= 0) dpi = 96;
            int physW = MulDiv(880, dpi, 96);
            int physH = MulDiv(900, dpi, 96);
            dialog->window().AppWindow().MoveAndResize({60, 40, physW, physH});
            dialog->window().Activate();
            SetWindowPos(dialog->window_handle(), HWND_TOP, 60, 40, physW, physH, SWP_SHOWWINDOW);

            timer = dialog->window().DispatcherQueue().CreateTimer();
            timer.Interval(std::chrono::milliseconds(350));
            timer.Tick([this](auto&&, auto&&) { step(); });
            timer.Start();
        } catch (std::exception const& ex) {
            g_errorMsg = ex.what();
            g_exitCode = 2;
            ux::Application::Current().Exit();
        }
    }

    void step() {
        try {
            auto root = dialog->content();
            HWND hwnd = dialog->window_handle();
            if (phase == 0) {
                dialog->list.SelectedIndex(0);
                auto expandBtn = find_by_automation_id(root, L"SelectiveExpand").as<controls::Button>();
                peers::ButtonAutomationPeer(expandBtn).Invoke();
                auto exp = find_by_automation_id(root, L"SelectiveDecryptExpander").as<controls::Expander>();
                exp.IsExpanded(true);
                phase = 1;
                waitTicks = 0;
                return;
            }
            if (phase == 1) {
                auto rows = inspect_realized_rows(dialog->list);
                if ((rows.size() < 6 || waitTicks < 2) && ++waitTicks < 12) {
                    return; // Wait for ContainerContentChanging Phase 1 virtualization callback
                }
                require_true(dialog->visible_count() == 6, "Expected root + 5 child folders visible");
                require_true(rows.size() == 6, "Expected all 6 ListView rows realized");
                require_true(!dialog->display_projection().active(), "No key must remain inactive");

                auto hasRow = [&](std::wstring_view needle) {
                    return std::any_of(rows.begin(), rows.end(), [&](auto const& r) { return r.caption.find(needle) != std::wstring::npos; });
                };
                require_true(hasRow(L"8td6i5qkrgo4n0qfl2iv5gj4uc"), "Raw Base32 folder #1 must appear verbatim before key");
                require_true(hasRow(L"b7aj3sgo13h86boudtasgfeamvas1qlao2ptr4qe85furnqbnprg"), "Raw Base32 folder #2 must appear verbatim before key");
                require_true(hasRow(L"74.kMJEzxON"), "Raw Obfuscate folder must appear verbatim before key");
                require_true(hasRow(L"公共未加密文档"), "Plaintext folder must appear verbatim before key");
                require_true(hasRow(L"异密钥目录_x9z8q7"), "Other-key folder must appear verbatim before key");

                g_shot1 = capture_window_png(hwnd, g_outDir / L"01-no-key-raw-scrambled-folders.png");

                auto pwBox = find_by_automation_id(root, L"SelectiveDecryptPassword").as<controls::PasswordBox>();
                auto applyBtn = find_by_automation_id(root, L"SelectiveApplyDecrypt").as<controls::Button>();
                pwBox.Password(L"my-secret-key-2026");
                require_true(applyBtn.IsEnabled(), "SelectiveApplyDecrypt must enable once password is entered");
                peers::ButtonAutomationPeer(applyBtn).Invoke();
                phase = 2;
                return;
            }
            if (phase == 2) {
                require_true(dialog->display_projection().active(), "DisplayProjection must be active after Apply key");
                require_true(g_backendCipherNotified, "Backend configure_name_cipher callback must receive optional key");

                auto rows = inspect_realized_rows(dialog->list);
                auto findRow = [&](std::wstring_view needle) -> RealizedRowInfo const* {
                    for (auto const& r : rows) {
                        if (r.caption.find(needle) != std::wstring::npos) return &r;
                    }
                    return nullptr;
                };
                require_true(findRow(L"Projects") != nullptr, "Encrypted folder must display decrypted readable name Projects");
                auto const* finRow = findRow(L"科研财务2026");
                require_true(finRow != nullptr, "Encrypted UTF-8 folder must display decrypted readable name 科研财务2026");
                require_true(findRow(L"公共未加密文档") != nullptr, "Unencrypted folder must remain 公共未加密文档");
                require_true(findRow(L"异密钥目录_x9z8q7") != nullptr, "Other-key folder must remain 异密钥目录_x9z8q7");

                // Toggle checkbox on decrypted row "科研财务2026" via UIA ToggleButtonAutomationPeer
                peers::ToggleButtonAutomationPeer(finRow->check).Toggle();

                auto const& ov = dialog->draft().overrides;
                auto itCanon = ov.find(L"b7aj3sgo13h86boudtasgfeamvas1qlao2ptr4qe85furnqbnprg");
                require_true(itCanon != ov.end() && itCanon->second == false,
                    "Toggling decrypted folder must record canonical encrypted path in Draft::overrides");
                require_true(ov.find(L"科研财务2026") == ov.end(),
                    "Decrypted display label must NEVER pollute canonical Draft::overrides");

                phase = 3; // Give XAML 1 frame to repaint unchecked CheckBox state before Screenshot 2
                return;
            }
            if (phase == 3) {
                g_shot2 = capture_window_png(hwnd, g_outDir / L"02-optional-key-decrypted-mixed-folders.png");
                require_true(g_shot2.pixel_fnv1a != g_shot1.pixel_fnv1a, "Screenshot 2 must visually differ from Screenshot 1");

                auto clearBtn = find_by_automation_id(root, L"SelectiveClearDecrypt").as<controls::Button>();
                require_true(clearBtn.IsEnabled(), "SelectiveClearDecrypt must be enabled when cipher active");
                peers::ButtonAutomationPeer(clearBtn).Invoke();
                phase = 4;
                return;
            }
            if (phase == 4) {
                require_true(!dialog->display_projection().active(), "DisplayProjection must deactivate after Clear key");
                require_true(g_backendCipherCleared, "Backend configure_name_cipher must receive empty clear notification");

                auto rows = inspect_realized_rows(dialog->list);
                auto hasRow = [&](std::wstring_view needle) {
                    return std::any_of(rows.begin(), rows.end(), [&](auto const& r) { return r.caption.find(needle) != std::wstring::npos; });
                };
                require_true(hasRow(L"b7aj3sgo13h86boudtasgfeamvas1qlao2ptr4qe85furnqbnprg"),
                    "Clearing key must revert row caption back to raw scrambled name");
                require_true(dialog->draft().overrides.contains(L"b7aj3sgo13h86boudtasgfeamvas1qlao2ptr4qe85furnqbnprg"),
                    "Clearing display key must preserve canonical folder selection state");

                g_shot3 = capture_window_png(hwnd, g_outDir / L"03-cleared-key-reverted-raw-folders.png");
                require_true(g_shot3.pixel_fnv1a != g_shot2.pixel_fnv1a, "Screenshot 3 must visually differ from Screenshot 2");

                timer.Stop();
                g_exitCode = 0;
                dialog->window().Close();
                ownerWindow.Close();
                ux::Application::Current().Exit();
            }
        } catch (std::exception const& ex) {
            timer.Stop();
            g_errorMsg = ex.what();
            g_exitCode = 3;
            try { if (dialog && dialog->window()) dialog->window().Close(); } catch (...) {}
            try { if (ownerWindow) ownerWindow.Close(); } catch (...) {}
            ux::Application::Current().Exit();
        }
    }
};
} // namespace

int wmain(int argc, wchar_t** argv) {
    try {
        run_all_surface_model_contracts();
        std::cout << "MODEL_CONTRACTS_ALL_3_SURFACES_PASS\n";

        bool live = false;
        g_outDir = fs::current_path() / L"decrypt-ui-shots";
        for (int i = 1; i < argc; ++i) {
            std::wstring_view arg(argv[i]);
            if (arg == L"--live") live = true;
            else if (arg == L"--out-dir" && i + 1 < argc) g_outDir = argv[++i];
        }
        if (!live) {
            return 0;
        }

        ULONG_PTR gdipToken = 0;
        Gdiplus::GdiplusStartupInput gdipInput;
        require_true(Gdiplus::GdiplusStartup(&gdipToken, &gdipInput, nullptr) == Gdiplus::Ok, "GdiplusStartup failed");

        winrt::init_apartment(winrt::apartment_type::single_threaded);
        winrt::check_hresult(MddBootstrapInitialize2(0x00010008, L"", PACKAGE_VERSION{}, 0x0010));
        {
            ux::Application::Start([](auto&&) { winrt::make<LiveTestApp>(); });
        }
        MddBootstrapShutdown();
        Gdiplus::GdiplusShutdown(gdipToken);

        if (g_exitCode != 0) {
            std::cerr << "LIVE_WINUI_DECRYPT_TEST_FAILED: " << g_errorMsg << "\n";
            return g_exitCode;
        }
        std::cout << "LIVE_WINUI_DECRYPT_TEST_PASS"
                  << " shot1=" << g_shot1.width << "x" << g_shot1.height << ":nonblack=" << g_shot1.non_black_pixels << ":fnv=" << std::hex << g_shot1.pixel_fnv1a
                  << " shot2=" << std::dec << g_shot2.width << "x" << g_shot2.height << ":nonblack=" << g_shot2.non_black_pixels << ":fnv=" << std::hex << g_shot2.pixel_fnv1a
                  << " shot3=" << std::dec << g_shot3.width << "x" << g_shot3.height << ":nonblack=" << g_shot3.non_black_pixels << ":fnv=" << std::hex << g_shot3.pixel_fnv1a
                  << std::dec << "\n";
        return 0;
    } catch (std::exception const& ex) {
        std::cerr << "SELECTIVE_DECRYPT_TEST_EXCEPTION: " << ex.what() << "\n";
        return 1;
    }
}