#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <thumbcache.h>
#include <wincodec.h>
#include <wrl/client.h>
#include <cstdio>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>

using Microsoft::WRL::ComPtr;
namespace fs = std::filesystem;

namespace {
constexpr CLSID kThumbnailClsid{0xc41ee697,0xc171,0x4b53,{0xbc,0x66,0xd4,0x88,0x30,0x89,0x7a,0x50}};

std::string utf8(const std::wstring& value) {
    if (value.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    std::string out(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), out.data(), n, nullptr, nullptr);
    return out;
}

std::string json_escape(const std::wstring& value) {
    auto bytes = utf8(value);
    std::string out;
    for (unsigned char c : bytes) {
        if (c == '\\' || c == '"') { out.push_back('\\'); out.push_back(static_cast<char>(c)); }
        else out.push_back(static_cast<char>(c));
    }
    return out;
}

uint64_t get_on_disk_bytes(const std::wstring& path) {
    DWORD high = 0;
    DWORD low = GetCompressedFileSizeW(path.c_str(), &high);
    if (low == INVALID_FILE_SIZE && GetLastError() != NO_ERROR) return UINT64_MAX;
    return (static_cast<uint64_t>(high) << 32) | low;
}

uint64_t get_logical_bytes(const std::wstring& path) {
    WIN32_FILE_ATTRIBUTE_DATA data{};
    if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &data)) return UINT64_MAX;
    return (static_cast<uint64_t>(data.nFileSizeHigh) << 32) | data.nFileSizeLow;
}

HRESULT save_hbitmap_png(HBITMAP bitmap, const std::wstring& out_path) {
    ComPtr<IWICImagingFactory> factory;
    HRESULT hr = CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&factory));
    if (FAILED(hr)) return hr;
    ComPtr<IWICBitmap> wic_bmp;
    hr = factory->CreateBitmapFromHBITMAP(bitmap, nullptr, WICBitmapUsePremultipliedAlpha, &wic_bmp);
    if (FAILED(hr)) return hr;
    ComPtr<IWICStream> stream;
    hr = factory->CreateStream(&stream);
    if (FAILED(hr)) return hr;
    hr = stream->InitializeFromFilename(out_path.c_str(), GENERIC_WRITE);
    if (FAILED(hr)) return hr;
    ComPtr<IWICBitmapEncoder> encoder;
    hr = factory->CreateEncoder(GUID_ContainerFormatPng, nullptr, &encoder);
    if (FAILED(hr)) return hr;
    hr = encoder->Initialize(stream.Get(), WICBitmapEncoderNoCache);
    if (FAILED(hr)) return hr;
    ComPtr<IWICBitmapFrameEncode> frame;
    ComPtr<IPropertyBag2> props;
    hr = encoder->CreateNewFrame(&frame, &props);
    if (FAILED(hr)) return hr;
    hr = frame->Initialize(props.Get());
    if (FAILED(hr)) return hr;
    UINT w = 0, h = 0;
    wic_bmp->GetSize(&w, &h);
    hr = frame->SetSize(w, h);
    if (FAILED(hr)) return hr;
    WICPixelFormatGUID fmt = GUID_WICPixelFormat32bppBGRA;
    hr = frame->SetPixelFormat(&fmt);
    if (FAILED(hr)) return hr;
    hr = frame->WriteSource(wic_bmp.Get(), nullptr);
    if (FAILED(hr)) return hr;
    hr = frame->Commit();
    if (FAILED(hr)) return hr;
    return encoder->Commit();
}
} // namespace

int wmain(int argc, wchar_t** argv) {
    if (argc < 5) {
        std::wcerr << L"usage: thumb_shell_probe <CloudSyncThumbnail.dll> <direct|shell> <target_file> <out_png>\n";
        return 3;
    }
    std::wstring dll_path = argv[1];
    std::wstring mode = argv[2];
    std::wstring target = argv[3];
    std::wstring out_png = argv[4];

    HRESULT hr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    if (FAILED(hr)) return 4;

    HMODULE mod = nullptr;
    HBITMAP bitmap = nullptr;
    HRESULT thumb_hr = E_FAIL;

    ComPtr<IShellItem> item;
    thumb_hr = SHCreateItemFromParsingName(target.c_str(), nullptr, IID_PPV_ARGS(&item));
    if (SUCCEEDED(thumb_hr)) {
        if (mode == L"direct") {
            mod = LoadLibraryW(dll_path.c_str());
            if (!mod) {
                thumb_hr = HRESULT_FROM_WIN32(GetLastError());
            } else {
                using GetClassObject = HRESULT(STDAPICALLTYPE*)(REFCLSID, REFIID, void**);
                auto get_class = reinterpret_cast<GetClassObject>(GetProcAddress(mod, "DllGetClassObject"));
                if (!get_class) {
                    thumb_hr = E_NOINTERFACE;
                } else {
                    ComPtr<IClassFactory> cf;
                    thumb_hr = get_class(kThumbnailClsid, IID_PPV_ARGS(&cf));
                    if (SUCCEEDED(thumb_hr)) {
                        ComPtr<IThumbnailProvider> prov;
                        thumb_hr = cf->CreateInstance(nullptr, IID_PPV_ARGS(&prov));
                        if (SUCCEEDED(thumb_hr)) {
                            ComPtr<IInitializeWithItem> init;
                            thumb_hr = prov.As(&init);
                            if (SUCCEEDED(thumb_hr)) {
                                thumb_hr = init->Initialize(item.Get(), STGM_READ);
                                if (SUCCEEDED(thumb_hr)) {
                                    WTS_ALPHATYPE alpha = WTSAT_UNKNOWN;
                                    thumb_hr = prov->GetThumbnail(256, &bitmap, &alpha);
                                }
                            }
                        }
                    }
                }
            }
        } else if (mode == L"shell") {
            ComPtr<IShellItemImageFactory> factory;
            thumb_hr = item.As(&factory);
            if (SUCCEEDED(thumb_hr)) {
                thumb_hr = factory->GetImage(SIZE{256, 256}, SIIGBF_THUMBNAILONLY | SIIGBF_BIGGERSIZEOK, &bitmap);
            }
        } else {
            thumb_hr = E_INVALIDARG;
        }
    }

    DWORD attrs = GetFileAttributesW(target.c_str());
    bool offline = (attrs != INVALID_FILE_ATTRIBUTES) && ((attrs & FILE_ATTRIBUTE_OFFLINE) != 0);
    uint64_t on_disk = get_on_disk_bytes(target);
    uint64_t logical = get_logical_bytes(target);

    char hr_hex[20]{};
    sprintf_s(hr_hex, "0x%08lx", static_cast<unsigned long>(thumb_hr));

    int exit_code = 2;
    if (SUCCEEDED(thumb_hr) && bitmap != nullptr) {
        BITMAP info{};
        GetObjectW(bitmap, sizeof(info), &info);
        fs::create_directories(fs::path(out_png).parent_path());
        HRESULT save_hr = save_hbitmap_png(bitmap, out_png);
        DeleteObject(bitmap);
        if (SUCCEEDED(save_hr)) {
            std::cout << "{\"ok\":true,\"mode\":\"" << utf8(mode) << "\",\"hr\":\"" << hr_hex
                      << "\",\"width\":" << info.bmWidth << ",\"height\":" << info.bmHeight
                      << ",\"offline\":" << (offline ? "true" : "false")
                      << ",\"on_disk_bytes\":" << on_disk
                      << ",\"logical_bytes\":" << logical
                      << ",\"out_png\":\"" << json_escape(out_png) << "\"}\n";
            exit_code = 0;
        } else {
            std::cout << "{\"ok\":false,\"mode\":\"" << utf8(mode) << "\",\"hr\":\"save_png_failed\"}\n";
            exit_code = 2;
        }
    } else {
        if (bitmap) DeleteObject(bitmap);
        std::cout << "{\"ok\":false,\"mode\":\"" << utf8(mode) << "\",\"hr\":\"" << hr_hex
                  << "\",\"offline\":" << (offline ? "true" : "false")
                  << ",\"on_disk_bytes\":" << on_disk
                  << ",\"logical_bytes\":" << logical << "}\n";
        exit_code = 2;
    }

    if (mod) FreeLibrary(mod);
    CoUninitialize();
    return exit_code;
}
