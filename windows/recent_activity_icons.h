#pragma once

#include <shlobj.h>
#include <wincodec.h>
#include <winrt/Microsoft.UI.Dispatching.h>
#include <winrt/Microsoft.UI.Xaml.Controls.h>
#include <winrt/Microsoft.UI.Xaml.Media.Imaging.h>
#include <winrt/Windows.Storage.Streams.h>
#include <algorithm>
#include <cstring>
#include <deque>
#include <memory>
#include <string>
#include <vector>

#pragma comment(lib, "windowscodecs.lib")

#ifdef CLOUDSYNC_RECOVERY_UI_TEST
namespace { void trace(std::string const&) noexcept; }
#endif
namespace recent_activity_icons {
using Tile = winrt::Microsoft::UI::Xaml::Controls::Border;
using Bitmap = winrt::Microsoft::UI::Xaml::Media::Imaging::WriteableBitmap;
using Dispatcher = winrt::Microsoft::UI::Dispatching::DispatcherQueue;

inline void diagnostic(char const* stage, HRESULT result = S_OK) noexcept {
#ifdef CLOUDSYNC_RECOVERY_UI_TEST
    try { trace(std::string("recent-icons ") + stage + " hr=" + std::to_string(result)); } catch (...) {}
#else
    (void)stage; (void)result;
#endif
}

struct Key {
    bool folder;
    std::wstring extension;
    UINT pixels;
    bool operator==(Key const&) const = default;
};

// Only a simple suffix may reach Shell. In particular never pass a path, ADS,
// executable name, or the actual leaf of an on-demand or removed item.
inline std::wstring suffix(std::wstring ext) {
    if (ext.size() < 2 || ext.size() > 33 || ext.front() != L'.') return {};
    for (size_t i = 1; i < ext.size(); ++i) {
        auto& c = ext[i];
        if (c >= L'A' && c <= L'Z') c += L'a' - L'A';
        if (!(c >= L'a' && c <= L'z') && !(c >= L'0' && c <= L'9') &&
            c != L'_' && c != L'-' && c != L'+') return {};
    }
    return ext;
}

struct Pixels {
    UINT width{}, height{};
    std::vector<BYTE> bytes;
};

inline Pixels load(Key const& key) noexcept {
    char const* stage = "com";
    try {
        winrt::check_hresult(CoInitializeEx(nullptr, COINIT_MULTITHREADED));
        struct Apartment { ~Apartment() { CoUninitialize(); } } apartment;
        auto name = L"item" + key.extension;
        struct Icon {
            SHFILEINFOW info{};
            ~Icon() { if (info.hIcon) DestroyIcon(info.hIcon); }
        } icon;
        stage = "shell";
        if (!SHGetFileInfoW(name.c_str(), key.folder ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_NORMAL,
                            &icon.info, sizeof(icon.info), SHGFI_USEFILEATTRIBUTES | SHGFI_ICON | SHGFI_LARGEICON)
            || !icon.info.hIcon) { diagnostic(stage, E_FAIL); return {}; }

        // WIC handles the classic AND mask as well as alpha-bearing Shell icons.
        stage = "wic";
        auto factory = winrt::create_instance<IWICImagingFactory>(CLSID_WICImagingFactory, CLSCTX_INPROC_SERVER);
        winrt::com_ptr<IWICBitmap> source;
        winrt::check_hresult(factory->CreateBitmapFromHICON(icon.info.hIcon, source.put()));
        winrt::com_ptr<IWICBitmapSource> converted;
        winrt::check_hresult(WICConvertBitmapSource(GUID_WICPixelFormat32bppPBGRA, source.get(), converted.put()));
        Pixels pixels;
        winrt::check_hresult(converted->GetSize(&pixels.width, &pixels.height));
        if (!pixels.width || !pixels.height || pixels.width > 256 || pixels.height > 256) return {};
        if (pixels.width == pixels.height && pixels.width > key.pixels) {
            winrt::com_ptr<IWICBitmapScaler> scaler;
            winrt::check_hresult(factory->CreateBitmapScaler(scaler.put()));
            winrt::check_hresult(scaler->Initialize(converted.get(), key.pixels, key.pixels, WICBitmapInterpolationModeFant));
            converted = scaler.as<IWICBitmapSource>();
            pixels.width = pixels.height = key.pixels;
        }
        const UINT stride = pixels.width * 4;
        pixels.bytes.resize(stride * pixels.height);
        winrt::check_hresult(converted->CopyPixels(nullptr, stride, stride * pixels.height, pixels.bytes.data()));
        return pixels;
    } catch (...) { diagnostic(stage, winrt::to_hresult()); return {}; }
}

class Cache {
    struct Job {
        Key key;
        std::deque<std::shared_ptr<Tile>> tiles;
    };
    struct State {
        std::deque<Job> pending;
        std::deque<std::pair<Key, Bitmap>> ready;
        bool running = false;
    };
    std::shared_ptr<State> state = std::make_shared<State>();
    static constexpr size_t limit = 96;

    static void show(Tile const& tile, Bitmap const& bitmap) noexcept {
        try {
            winrt::Microsoft::UI::Xaml::Controls::Image image;
            image.Width(24);
            image.Height(24);
            image.Source(bitmap);
            tile.Child(image);
            tile.Background(nullptr);
        } catch (...) { diagnostic("tile", winrt::to_hresult()); }
    }

    // Keep a peer only in the UI-owned job, until completion or unload.
    // Workers and unload handlers must never extend a row's lifetime.
    static std::shared_ptr<Tile> watch(Tile const& tile) {
        auto peer = std::make_shared<Tile>(tile);
        tile.Unloaded([weak = std::weak_ptr<Tile>(peer)](auto const&, auto const&) {
            if (auto target = weak.lock()) *target = nullptr;
        });
        return peer;
    }

    static void complete(std::weak_ptr<State> weak, Dispatcher const& ui, Pixels const& pixels) noexcept {
        auto current = weak.lock();
        if (!current || current->pending.empty()) return;
        auto job = std::move(current->pending.front());
        current->pending.pop_front();
        try {
            if (!pixels.bytes.empty()) {
                Bitmap bitmap(static_cast<int>(pixels.width), static_cast<int>(pixels.height));
                auto buffer = bitmap.PixelBuffer();
                if (buffer.Capacity() < pixels.bytes.size()) winrt::throw_hresult(E_BOUNDS);
                auto data = buffer.data();
                if (!data) winrt::throw_hresult(E_POINTER);
                std::memcpy(data, pixels.bytes.data(), pixels.bytes.size());
                bitmap.Invalidate();
                if (current->ready.size() >= limit) current->ready.pop_front();
                current->ready.emplace_back(std::move(job.key), bitmap);
                for (auto const& target : job.tiles) {
                    if (*target) show(*target, bitmap);
                }
                diagnostic("bitmap-ready");
            }
        } catch (...) { diagnostic("bitmap", winrt::to_hresult()); }
        current->running = false;
        start(current, ui);
    }

    // Only the owning dispatcher may resolve weak state and update waiting rows.
    static winrt::fire_and_forget resolve(std::weak_ptr<State> weak, Dispatcher ui, Key key) {
        try {
            co_await winrt::resume_background();
            auto pixels = load(key);
            if (!ui.TryEnqueue([weak, ui, pixels = std::move(pixels)] {
                complete(weak, ui, pixels);
            })) diagnostic("dispatcher-closed", E_ABORT);
        } catch (...) { diagnostic("dispatch", winrt::to_hresult()); }
    }

    static void start(std::shared_ptr<State> const& current, Dispatcher const& ui) noexcept {
        if (current->running || current->pending.empty()) return;
        try {
            current->running = true;
            resolve(current, ui, current->pending.front().key);
        } catch (...) {
            current->running = false;
            diagnostic("start", winrt::to_hresult());
        }
    }
public:
    void bind(Tile const& tile, bool folder, std::wstring extension, UINT dpi) noexcept {
        try {
            Key key{folder, folder ? std::wstring{} : suffix(std::move(extension)),
                    std::clamp((dpi + 2) / 4, 24u, 96u)};
            for (auto const& entry : state->ready) {
                if (entry.first == key) return show(tile, entry.second);
            }
            auto& queue = state->pending;
            for (auto& job : queue) {
                if (job.key == key) {
                    if (job.tiles.size() >= limit) job.tiles.pop_front();
                    job.tiles.push_back(watch(tile));
                    return;
                }
            }
            if (queue.size() >= limit) return;
            queue.push_back({std::move(key), {watch(tile)}});
            start(state, tile.DispatcherQueue());
        } catch (...) { diagnostic("tile", winrt::to_hresult()); }
    }
};
}
