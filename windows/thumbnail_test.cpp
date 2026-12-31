// Tests for CloudSyncThumbnail.dll.
//
// Usage: CloudSyncThumbnailTest.exe <CloudSyncThumbnail.dll> <cloud_thumbnail_test.png> [--live]
//
// The default run exercises the COM class directly against a loopback mock of
// the Desktop cloud-media server (snapshot + authenticated thumbnail fetch),
// plus local WIC fallback. --live additionally asks the Shell
// (IShellItemImageFactory) to thumbnail a placeholder through the registered
// per-extension handler, proving the real Explorer thumbnail handler path.
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <shellapi.h>
#include <commoncontrols.h>
#include <thumbcache.h>
#include <wincodec.h>
#include <wrl/client.h>
#include <wincrypt.h>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

using Microsoft::WRL::ComPtr;
namespace fs = std::filesystem;

namespace {
constexpr CLSID kThumbnailClsid{0xc41ee697,0xc171,0x4b53,{0xbc,0x66,0xd4,0x88,0x30,0x89,0x7a,0x50}};
const wchar_t* kInterfaceKey = L"{e357fccd-a995-4576-b01f-234630154e96}";
const wchar_t* kToken = L"0123456789abcdef0123456789abcdef";
const wchar_t* kHash = L"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

void check(HRESULT hr) {
    if (FAILED(hr)) throw std::runtime_error("COM operation failed: " + std::to_string(static_cast<unsigned long>(hr)));
}
void require(bool value, const char* message) {
    if (!value) throw std::runtime_error(message);
}
std::string utf8(std::wstring const& value) {
    int n = WideCharToMultiByte(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    std::string out(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), out.data(), n, nullptr, nullptr);
    return out;
}
std::string json_escape(std::wstring const& value) {
    auto bytes = utf8(value);
    std::string out;
    for (unsigned char c : bytes) {
        if (c == '\\' || c == '"') { out.push_back('\\'); out.push_back(static_cast<char>(c)); }
        else out.push_back(static_cast<char>(c));
    }
    return out;
}
std::wstring read_reg(const std::wstring& key, const wchar_t* name) {
    DWORD bytes = 0;
    if (RegGetValueW(HKEY_CURRENT_USER, key.c_str(), name, RRF_RT_REG_SZ, nullptr, nullptr, &bytes) != ERROR_SUCCESS || !bytes) return {};
    std::vector<wchar_t> buffer(bytes / sizeof(wchar_t) + 1);
    if (RegGetValueW(HKEY_CURRENT_USER, key.c_str(), name, RRF_RT_REG_SZ, nullptr, buffer.data(), &bytes) != ERROR_SUCCESS) return {};
    return std::wstring(buffer.data());
}
void set_reg(const std::wstring& key, const wchar_t* name, const std::wstring& value) {
    HKEY handle{};
    if (RegCreateKeyExW(HKEY_CURRENT_USER, key.c_str(), 0, nullptr, 0, KEY_SET_VALUE, nullptr, &handle, nullptr) != ERROR_SUCCESS) throw std::runtime_error("registry create failed");
    auto error = RegSetValueExW(handle, name, 0, REG_SZ, reinterpret_cast<const BYTE*>(value.c_str()), static_cast<DWORD>((value.size() + 1) * sizeof(wchar_t)));
    RegCloseKey(handle);
    if (error != ERROR_SUCCESS) throw std::runtime_error("registry write failed");
}
void set_reg_binary(const std::wstring& key, const wchar_t* name, const std::vector<BYTE>& value) {
    HKEY handle{};
    if (RegCreateKeyExW(HKEY_CURRENT_USER, key.c_str(), 0, nullptr, 0, KEY_SET_VALUE, nullptr, &handle, nullptr) != ERROR_SUCCESS) throw std::runtime_error("registry create failed");
    auto error = RegSetValueExW(handle, name, 0, REG_BINARY, value.data(), static_cast<DWORD>(value.size()));
    RegCloseKey(handle);
    if (error != ERROR_SUCCESS) throw std::runtime_error("registry binary write failed");
}
void delete_reg_value(const std::wstring& key, const wchar_t* name) {
    RegDeleteKeyValueW(HKEY_CURRENT_USER, key.c_str(), name);
}
void delete_reg_tree(const std::wstring& key) {
    RegDeleteTreeW(HKEY_CURRENT_USER, key.c_str());
}

struct MockCloudMedia {
    std::atomic<bool> stop{false};
    SOCKET listener = INVALID_SOCKET;
    unsigned short port = 0;
    std::thread worker;
    std::vector<BYTE> png;
    std::vector<BYTE> mp4_authentic_png;
    std::vector<BYTE> mp4_default_icon_png;
    std::vector<BYTE> mp4_black_png;
    std::atomic<int> snapshot_hits{0};
    std::atomic<int> thumbnail_hits{0};
    std::atomic<int> auth_failures{0};
    // Owned synthetic framing fault modes, never external network.
    std::atomic<int> body_mode{0};
    std::mutex mutex;
    std::string last_query;

    bool start(const std::wstring& fixture) {
        std::ifstream input(fixture, std::ios::binary);
        if (!input) return false;
        png.assign(std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>());
        if (png.empty()) return false;
        WSADATA data{};
        if (WSAStartup(MAKEWORD(2, 2), &data) != 0) return false;
        listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (listener == INVALID_SOCKET) return false;
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        address.sin_port = 0;
        if (bind(listener, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) return false;
        int length = sizeof(address);
        if (getsockname(listener, reinterpret_cast<sockaddr*>(&address), &length) != 0) return false;
        port = ntohs(address.sin_port);
        if (listen(listener, 8) != 0) return false;
        worker = std::thread([this] { serve(); });
        return true;
    }
    void serve() {
        while (!stop.load()) {
            SOCKET client = accept(listener, nullptr, nullptr);
            if (client == INVALID_SOCKET) break;
            handle(client);
            closesocket(client);
        }
    }
    static void send_all(SOCKET socket, const char* data, size_t size) {
        size_t sent = 0;
        while (sent < size) {
            auto n = send(socket, data + sent, static_cast<int>(size - sent), 0);
            if (n <= 0) break;
            sent += static_cast<size_t>(n);
        }
    }
    void respond(SOCKET client, int status, const char* reason, const std::string& content_type, const std::string& body, const char* source = nullptr) {
        std::string head = "HTTP/1.1 " + std::to_string(status) + " " + reason + "\r\nContent-Type: " + content_type + "\r\nContent-Length: " + std::to_string(body.size()) + "\r\n";
        if (source) head += std::string("x-cloudsync-thumbnail-source: ") + source + "\r\n";
        head += "Connection: close\r\n\r\n";
        send_all(client, head.data(), head.size());
        if (!body.empty()) send_all(client, body.data(), body.size());
    }
    void respond_framed(SOCKET client, const std::string& content_type, const std::string& body, const char* source, int mode) {
        std::string head = "HTTP/1.1 200 OK\r\nContent-Type: " + content_type + "\r\n";
        if (source) head += std::string("x-cloudsync-thumbnail-source: ") + source + "\r\n";
        bool chunked=mode==3||mode==4||mode==9;
        if(chunked) head += "Transfer-Encoding: chunked\r\n";
        else if(mode==6) head += "Content-Length: " + std::to_string(body.size()) + "\r\nContent-Length: " + std::to_string(body.size()+17) + "\r\n";
        else if(mode==7) head += "Content-Length: " + std::to_string(body.size()) + "x\r\n";
        else if(mode==8) head += "Content-Length: 0\r\n";
        else head += "Content-Length: " + std::to_string(mode==5?8u*1024u*1024u+1:body.size()+17) + "\r\n";
        head += "Connection: close\r\n\r\n";
        send_all(client,head.data(),head.size());
        // Except the empty-body case, these replies contain a complete
        // parseable JSON/PNG prefix. Only valid framing permits its use.
        if(!chunked){if(mode!=8)send_all(client,body.data(),body.size());return;}
        auto send_chunk=[&](const char* data,size_t size){
            char length[32]{};sprintf_s(length,"%zx\r\n",size);send_all(client,length,strlen(length));send_all(client,data,size);send_all(client,"\r\n",2);
        };
        const size_t first=body.size()/2;
        send_chunk(body.data(),first);send_chunk(body.data()+first,body.size()-first);
        if(mode==9){
            // Offer a complete PNG prefix followed by bounded repeated
            // chunks past the real client limit, with no Content-Length.
            // Only one 64 KiB fixture buffer is allocated. The client must
            // reject the response instead of decoding its valid PNG prefix.
            const std::string padding(64u*1024u,'\0');
            for(size_t offered=body.size();offered<=8u*1024u*1024u;offered+=padding.size())
                send_chunk(padding.data(),padding.size());
        }
        if(mode==3||mode==9)send_all(client,"0\r\n\r\n",5);
    }
    std::string snapshot_body() const {
        std::string hash(64, 'a');
        auto file_entry = [&](int size) {
            return std::string("{\"kind\":\"file\",\"hash\":\"") + hash + "\",\"size\":" + std::to_string(size) + ",\"revision\":1,\"modified\":1700000000000000000}";
        };
        return std::string("{\"epoch\":\"test\",\"seq\":1,\"entries\":{") +
            "\"photo.jpg\":" + file_entry(123) + "," +
            "\"broken.jpg\":" + file_entry(124) + "," +
            "\"localonly.jpg\":" + file_entry(125) + "," +
            "\"clip.mp4\":" + file_entry(2048) + "," +
            "\"forged-icon.mp4\":" + file_entry(2049) + "," +
            "\"forged-black.mp4\":" + file_entry(2050) + "," +
            "\"forged-fallback.mp4\":" + file_entry(2051) + "," +
            "\"notes.txt\":" + file_entry(64) + "}}";
    }
    void handle(SOCKET client) {
        std::string request;
        char buffer[4096];
        while (request.find("\r\n\r\n") == std::string::npos && request.size() < 65536) {
            auto n = recv(client, buffer, sizeof(buffer), 0);
            if (n <= 0) break;
            request.append(buffer, static_cast<size_t>(n));
        }
        if (request.empty()) return;
        auto first_end = request.find("\r\n");
        auto first = request.substr(0, first_end);
        auto first_space = first.find(' ');
        auto last_space = first.rfind(' ');
        if (first_space == std::string::npos || last_space == std::string::npos || last_space <= first_space) return;
        auto path = first.substr(first_space + 1, last_space - first_space - 1);
        auto authorized = request.find("Authorization: Bearer " + utf8(kToken)) != std::string::npos;
        if (!authorized) {
            ++auth_failures;
            respond(client, 401, "Unauthorized", "text/plain", "Unauthorized");
            return;
        }
        if (path.rfind("/v1/thumbnail/version?", 0) == 0) {
            // This historical mock is intentionally the old router: exact
            // missing route has no representation or Content-Type.
            const std::string absent = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            send_all(client, absent.data(), absent.size());
            return;
        }
        if (path == "/v1/snapshot") {
            ++snapshot_hits;
            int mode=body_mode.load();
            if(mode==1||mode==3) respond_framed(client,"application/json",snapshot_body(),nullptr,mode);
            else respond(client, 200, "OK", "application/json", snapshot_body());
            return;
        }
        if (path.rfind("/v1/thumbnail?", 0) == 0) {
            ++thumbnail_hits;
            {
                std::lock_guard<std::mutex> lock(mutex);
                last_query = path;
            }
            if (path.find("path=photo.jpg") != std::string::npos) {
                auto image=std::string(reinterpret_cast<const char*>(png.data()),png.size());int mode=body_mode.load();
                if(mode>=2&&mode<=9)respond_framed(client,"image/png",image,"cloud",mode);
                else respond(client, 200, "OK", "image/png", image, "cloud");
            } else if (path.find("path=clip.mp4") != std::string::npos && !mp4_authentic_png.empty()) {
                auto image = std::string(reinterpret_cast<const char*>(mp4_authentic_png.data()), mp4_authentic_png.size());
                respond(client, 200, "OK", "image/png", image, "managed");
            } else if (path.find("path=forged-icon.mp4") != std::string::npos && !mp4_default_icon_png.empty()) {
                auto image = std::string(reinterpret_cast<const char*>(mp4_default_icon_png.data()), mp4_default_icon_png.size());
                respond(client, 200, "OK", "image/png", image, "cloud");
            } else if (path.find("path=forged-black.mp4") != std::string::npos && !mp4_black_png.empty()) {
                auto image = std::string(reinterpret_cast<const char*>(mp4_black_png.data()), mp4_black_png.size());
                respond(client, 200, "OK", "image/png", image, "cloud");
            } else if (path.find("path=forged-fallback.mp4") != std::string::npos && !mp4_authentic_png.empty()) {
                auto image = std::string(reinterpret_cast<const char*>(mp4_authentic_png.data()), mp4_authentic_png.size());
                respond(client, 200, "OK", "image/png", image, "default_icon");
            } else if (path.find("path=notes.txt") != std::string::npos && !mp4_authentic_png.empty()) {
                auto image = std::string(reinterpret_cast<const char*>(mp4_authentic_png.data()), mp4_authentic_png.size());
                respond(client, 200, "OK", "image/png", image, "cloud");
            } else {
                respond(client, 404, "Not Found", "text/plain", "no local or cloud thumbnail");
            }
            return;
        }
        respond(client, 404, "Not Found", "text/plain", "not found");
    }
    void shutdown() {
        stop.store(true);
        if (listener != INVALID_SOCKET) { closesocket(listener); listener = INVALID_SOCKET; }
        if (worker.joinable()) worker.join();
        WSACleanup();
    }
    ~MockCloudMedia() { shutdown(); }
};

struct MockNamedPipeCloudMedia {
    std::atomic<bool> stop{false};
    std::wstring pipe_name;
    std::thread worker;
    std::vector<BYTE> png;
    std::atomic<int> version_hits{0};
    std::atomic<int> thumbnail_hits{0};
    std::atomic<int> auth_failures{0};
    std::atomic<int> body_mode{0};

    bool start(const std::wstring& name, const std::vector<BYTE>& png_bytes) {
        pipe_name = name;
        png = png_bytes;
        if (pipe_name.empty() || png.empty()) return false;
        worker = std::thread([this] { serve(); });
        // Wait briefly until first pipe instance is created.
        for (int i = 0; i < 50; ++i) {
            if (WaitNamedPipeW(pipe_name.c_str(), 20)) break;
            Sleep(10);
        }
        return true;
    }
    static void write_all(HANDLE pipe, const char* data, size_t size) {
        size_t sent = 0;
        while (sent < size) {
            DWORD written = 0;
            const DWORD chunk = static_cast<DWORD>(std::min<size_t>(size - sent, 65536u));
            if (!WriteFile(pipe, data + sent, chunk, &written, nullptr) || written == 0) break;
            sent += written;
        }
    }
    void respond(HANDLE pipe, int status, const char* reason, const std::string& content_type, const std::string& body, const char* source = nullptr) {
        std::string head = "HTTP/1.1 " + std::to_string(status) + " " + reason + "\r\nContent-Type: " + content_type + "\r\nContent-Length: " + std::to_string(body.size()) + "\r\n";
        if (source) head += std::string("x-cloudsync-thumbnail-source: ") + source + "\r\n";
        head += "Connection: close\r\n\r\n";
        write_all(pipe, head.data(), head.size());
        if (!body.empty()) write_all(pipe, body.data(), body.size());
    }
    void respond_framed(HANDLE pipe, const std::string& content_type, const std::string& body, const char* source, int mode) {
        std::string head = "HTTP/1.1 200 OK\r\nContent-Type: " + content_type + "\r\n";
        if (source) head += std::string("x-cloudsync-thumbnail-source: ") + source + "\r\n";
        const bool chunked = mode == 3 || mode == 4 || mode == 9;
        if (chunked) head += "Transfer-Encoding: chunked\r\n";
        else if (mode == 6) head += "Content-Length: " + std::to_string(body.size()) + "\r\nContent-Length: " + std::to_string(body.size() + 17) + "\r\n";
        else if (mode == 7) head += "Content-Length: " + std::to_string(body.size()) + "x\r\n";
        else if (mode == 8) head += "Content-Length: 0\r\n";
        else head += "Content-Length: " + std::to_string(mode == 5 ? 8u * 1024u * 1024u + 1 : body.size() + 17) + "\r\n";
        head += "Connection: close\r\n\r\n";
        write_all(pipe, head.data(), head.size());
        if (!chunked) { if (mode != 8) write_all(pipe, body.data(), body.size()); return; }
        auto send_chunk = [&](const char* data, size_t size) {
            char length[32]{};
            sprintf_s(length, "%zx\r\n", size);
            write_all(pipe, length, strlen(length));
            write_all(pipe, data, size);
            write_all(pipe, "\r\n", 2);
        };
        const size_t first = body.size() / 2;
        send_chunk(body.data(), first);
        send_chunk(body.data() + first, body.size() - first);
        if (mode == 9) {
            const std::string padding(64u * 1024u, '\0');
            for (size_t offered = body.size(); offered <= 8u * 1024u * 1024u; offered += padding.size())
                send_chunk(padding.data(), padding.size());
        }
        if (mode == 3 || mode == 9) write_all(pipe, "0\r\n\r\n", 5);
    }
    void handle(HANDLE pipe) {
        std::string request;
        char buffer[4096];
        while (request.find("\r\n\r\n") == std::string::npos && request.size() < 65536) {
            DWORD n = 0;
            if (!ReadFile(pipe, buffer, sizeof(buffer), &n, nullptr) || n == 0) break;
            request.append(buffer, static_cast<size_t>(n));
        }
        if (request.empty()) return;
        auto first_end = request.find("\r\n");
        auto first = request.substr(0, first_end);
        auto first_space = first.find(' ');
        auto last_space = first.rfind(' ');
        if (first_space == std::string::npos || last_space == std::string::npos || last_space <= first_space) return;
        auto path = first.substr(first_space + 1, last_space - first_space - 1);
        auto authorized = request.find("Authorization: Bearer " + utf8(kToken)) != std::string::npos;
        if (!authorized) {
            ++auth_failures;
            respond(pipe, 401, "Unauthorized", "text/plain", "Unauthorized");
            return;
        }
        if (path.rfind("/v1/thumbnail/version?", 0) == 0) {
            ++version_hits;
            std::string body = std::string(64, 'a') + "\n1700000000000000000\n123\n";
            respond(pipe, 200, "OK", "application/vnd.cloudsync.thumbnail-version.v1", body);
            return;
        }
        if (path.rfind("/v1/thumbnail?", 0) == 0) {
            ++thumbnail_hits;
            auto image = std::string(reinterpret_cast<const char*>(png.data()), png.size());
            int mode = body_mode.load();
            if (mode >= 2 && mode <= 9) respond_framed(pipe, "image/png", image, "cloud", mode);
            else respond(pipe, 200, "OK", "image/png", image, "cloud");
            return;
        }
        respond(pipe, 404, "Not Found", "text/plain", "not found");
    }
    void serve() {
        HANDLE pipe = CreateNamedPipeW(
            pipe_name.c_str(),
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            16, 65536, 65536, 0, nullptr);
        if (pipe == INVALID_HANDLE_VALUE) return;
        while (!stop.load()) {
            BOOL connected = ConnectNamedPipe(pipe, nullptr) ? TRUE : (GetLastError() == ERROR_PIPE_CONNECTED);
            if (connected && !stop.load()) {
                handle(pipe);
                FlushFileBuffers(pipe);
            }
            DisconnectNamedPipe(pipe);
        }
        CloseHandle(pipe);
    }
    void shutdown() {
        stop.store(true);
        if (!pipe_name.empty()) {
            HANDLE wake = CreateFileW(pipe_name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
            if (wake != INVALID_HANDLE_VALUE) CloseHandle(wake);
        }
        if (worker.joinable()) worker.join();
    }
    ~MockNamedPipeCloudMedia() { shutdown(); }
};

std::vector<BYTE> protect_secret(const std::wstring& secret) {
    DATA_BLOB input{static_cast<DWORD>(secret.size() * sizeof(wchar_t)), reinterpret_cast<BYTE*>(const_cast<wchar_t*>(secret.data()))}, output{};
    if (!CryptProtectData(&input, L"CloudSyncThumbnailTest", nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &output)) throw std::runtime_error("CryptProtectData failed");
    std::vector<BYTE> result(output.pbData, output.pbData + output.cbData);
    LocalFree(output.pbData);
    return result;
}

void check_bitmap(HBITMAP bitmap, int expected_width, int expected_height) {
    require(bitmap != nullptr, "thumbnail HBITMAP is null");
    BITMAP info{};
    require(GetObjectW(bitmap, sizeof(info), &info) == sizeof(info), "GetObject on thumbnail failed");
    if (expected_width > 0) {
        require(info.bmWidth == expected_width && info.bmHeight == expected_height, "thumbnail dimensions are wrong");
        BITMAPINFO dib{};
        dib.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        dib.bmiHeader.biWidth = info.bmWidth;
        dib.bmiHeader.biHeight = -info.bmHeight;
        dib.bmiHeader.biPlanes = 1;
        dib.bmiHeader.biBitCount = 32;
        dib.bmiHeader.biCompression = BI_RGB;
        std::vector<BYTE> pixels(static_cast<size_t>(info.bmWidth) * info.bmHeight * 4);
        HDC dc = GetDC(nullptr);
        auto lines = GetDIBits(dc, bitmap, 0, static_cast<UINT>(info.bmHeight), pixels.data(), &dib, DIB_RGB_COLORS);
        ReleaseDC(nullptr, dc);
        require(lines == info.bmHeight, "GetDIBits failed");
        auto x = info.bmWidth / 2, y = info.bmHeight / 2;
        auto* p = pixels.data() + (static_cast<size_t>(y) * info.bmWidth + x) * 4;
        require(p[2] == 200 && p[1] == 30 && p[0] == 30, "fallback/thumbnail pixel colour is wrong");
    }
}

struct ProviderHandle {
    ComPtr<IThumbnailProvider> provider;
    HRESULT initialize(IShellItem* item) {
        ComPtr<IInitializeWithItem> init;
        auto hr = provider.As(&init);
        if (FAILED(hr)) return hr;
        return init->Initialize(item, STGM_READ);
    }
    HRESULT initialize_file(const std::wstring& path) {
        ComPtr<IInitializeWithFile> init;
        auto hr = provider.As(&init);
        if (FAILED(hr)) return hr;
        return init->Initialize(path.c_str(), STGM_READ);
    }
};

std::vector<BYTE> encode_test_png(const std::vector<BYTE>& bgra, UINT w, UINT h) {
    ComPtr<IWICImagingFactory> factory;
    check(CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&factory)));
    ComPtr<IStream> mem;
    check(CreateStreamOnHGlobal(nullptr, TRUE, &mem));
    ComPtr<IWICBitmapEncoder> encoder;
    check(factory->CreateEncoder(GUID_ContainerFormatPng, nullptr, &encoder));
    check(encoder->Initialize(mem.Get(), WICBitmapEncoderNoCache));
    ComPtr<IWICBitmapFrameEncode> frame;
    ComPtr<IPropertyBag2> props;
    check(encoder->CreateNewFrame(&frame, &props));
    check(frame->Initialize(props.Get()));
    check(frame->SetSize(w, h));
    WICPixelFormatGUID fmt = GUID_WICPixelFormat32bppBGRA;
    check(frame->SetPixelFormat(&fmt));
    check(frame->WritePixels(h, w * 4u, static_cast<UINT>(bgra.size()), const_cast<BYTE*>(bgra.data())));
    check(frame->Commit());
    check(encoder->Commit());
    HGLOBAL hg = nullptr;
    check(GetHGlobalFromStream(mem.Get(), &hg));
    STATSTG st{};
    check(mem->Stat(&st, STATFLAG_NONAME));
    auto* ptr = static_cast<const BYTE*>(GlobalLock(hg));
    require(ptr != nullptr, "GlobalLock failed");
    std::vector<BYTE> out(ptr, ptr + static_cast<size_t>(st.cbSize.QuadPart));
    GlobalUnlock(hg);
    return out;
}

std::vector<BYTE> capture_os_default_mp4_icon_png() {
    SHFILEINFOW sfi{};
    require(SHGetFileInfoW(L"probe.mp4", FILE_ATTRIBUTE_NORMAL, &sfi, sizeof(sfi),
                           SHGFI_ICON | SHGFI_LARGEICON | SHGFI_USEFILEATTRIBUTES) && sfi.hIcon,
            "failed to fetch default OS .mp4 icon");
    BITMAPINFO info{};
    info.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    info.bmiHeader.biWidth = 32;
    info.bmiHeader.biHeight = -32;
    info.bmiHeader.biPlanes = 1;
    info.bmiHeader.biBitCount = 32;
    info.bmiHeader.biCompression = BI_RGB;
    void* bits = nullptr;
    HBITMAP dib = CreateDIBSection(nullptr, &info, DIB_RGB_COLORS, &bits, nullptr, 0);
    require(dib && bits, "CreateDIBSection failed");
    std::memset(bits, 0, 32u * 32u * 4u);
    HDC screen = GetDC(nullptr);
    HDC mem = CreateCompatibleDC(screen);
    ReleaseDC(nullptr, screen);
    HGDIOBJ old = SelectObject(mem, dib);
    DrawIconEx(mem, 0, 0, sfi.hIcon, 32, 32, 0, nullptr, DI_NORMAL);
    SelectObject(mem, old);
    DeleteDC(mem);
    DestroyIcon(sfi.hIcon);
    std::vector<BYTE> bgra(static_cast<const BYTE*>(bits), static_cast<const BYTE*>(bits) + 32u * 32u * 4u);
    DeleteObject(dib);
    return encode_test_png(bgra, 32, 32);
}

ProviderHandle make_provider(void* factory) {
    using GetClassObject = HRESULT(STDAPICALLTYPE*)(REFCLSID, REFIID, void**);
    auto get_class = reinterpret_cast<GetClassObject>(factory);
    ComPtr<IClassFactory> class_factory;
    check(get_class(kThumbnailClsid, IID_PPV_ARGS(&class_factory)));
    ProviderHandle handle;
    check(class_factory->CreateInstance(nullptr, IID_PPV_ARGS(&handle.provider)));
    return handle;
}
}  // namespace

int wmain(int argc, wchar_t** argv) {
    if (argc < 3) {
        std::wcerr << L"usage: CloudSyncThumbnailTest <CloudSyncThumbnail.dll> <cloud_thumbnail_test.png> [--live]\n";
        return 2;
    }
    bool live = argc > 3 && std::wstring(argv[3]) == L"--live";
    check(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED));
    int result = 0;
    HMODULE module = nullptr;
    std::error_code ec;
    auto base = std::filesystem::temp_directory_path() / (L"cloudsync-thumbnail-test-" + std::to_wstring(GetCurrentProcessId()));
    auto root = base / L"workspace";
    auto state = base / L"state";
    auto profile = L"thumb-test-" + std::to_wstring(GetCurrentProcessId());
    auto profile_key = std::wstring(L"Software\\CloudSync\\Desktop\\Profiles\\") + profile;
    MockCloudMedia mock;
    try {
        require(fs::create_directories(root / L"sub", ec) && !ec, "cannot create test root");
        require(fs::create_directories(state, ec) && !ec, "cannot create test state dir");
        std::ofstream(root / L"photo.jpg", std::ios::binary).put('\0');
        // A cloud-only file might still contain stale/valid bytes locally; the
        // offline attribute makes the provider refuse local fallback after a
        // cloud failure so Explorer cannot trigger hydration.
        fs::copy_file(argv[2], root / L"broken.jpg", fs::copy_options::overwrite_existing);
        fs::copy_file(argv[2], root / L"localonly.jpg", fs::copy_options::overwrite_existing);
        auto outside = base / L"outside.png";
        fs::copy_file(argv[2], outside, fs::copy_options::overwrite_existing);
        auto photo = fs::canonical(root / L"photo.jpg");
        auto broken = fs::canonical(root / L"broken.jpg");
        auto localonly = fs::canonical(root / L"localonly.jpg");
        auto canonical_root = fs::canonical(root);
        SetFileAttributesW(photo.c_str(), GetFileAttributesW(photo.c_str()) | FILE_ATTRIBUTE_OFFLINE);
        require((GetFileAttributesW(photo.c_str())&FILE_ATTRIBUTE_OFFLINE)!=0,"cloud-only fixture attribute missing");
        SetFileAttributesW(broken.c_str(), GetFileAttributesW(broken.c_str()) | FILE_ATTRIBUTE_OFFLINE);
        auto offline_supported = (GetFileAttributesW(broken.c_str()) & FILE_ATTRIBUTE_OFFLINE) != 0;
        require(offline_supported, "the test volume does not support FILE_ATTRIBUTE_OFFLINE");
        std::cerr << "offline placeholder attribute: set on broken.jpg (valid image bytes present locally)\n";

        require(mock.start(argv[2]), "mock cloud media server could not start");
        // A live mock: a cloud-media endpoint published by the Desktop in the
        // profile state directory, token protected under the profile key.
        set_reg_binary(profile_key, L"CloudMediaToken", protect_secret(kToken));
        set_reg(profile_key, L"Mode", L"3");
        set_reg(profile_key, L"Root", canonical_root.wstring());
        set_reg(profile_key, L"ShellRoot", canonical_root.wstring());
        set_reg(profile_key, L"State", state.wstring());
        {
            std::ofstream endpoint(state / L"cloud-media.endpoint.json", std::ios::binary | std::ios::trunc);
            endpoint << "{\"version\":1,\"port\":" << mock.port << ",\"pid\":" << GetCurrentProcessId() << ",\"profile\":\"" << utf8(profile)
                     << "\",\"root\":\"" << json_escape(canonical_root.wstring()) << "\"}\n";
        }
        module = LoadLibraryW(argv[1]);
        require(module != nullptr, "CloudSyncThumbnail.dll could not load");
        auto get_class = reinterpret_cast<void*>(GetProcAddress(module, "DllGetClassObject"));
        require(get_class != nullptr, "DllGetClassObject export missing");

        // 1. Cloud-only placeholder inside the WPS root -> WPS cloud thumbnail.
        {
            auto provider = make_provider(get_class);
            ComPtr<IShellItem> item;
            check(SHCreateItemFromParsingName(photo.c_str(), nullptr, IID_PPV_ARGS(&item)));
            check(provider.initialize(item.Get()));
            HBITMAP bitmap = nullptr;
            WTS_ALPHATYPE alpha = WTSAT_UNKNOWN;
            auto hr = provider.provider->GetThumbnail(256, &bitmap, &alpha);
            check(hr);
            check_bitmap(bitmap, 64, 32);
            require(alpha == WTSAT_RGB || alpha == WTSAT_ARGB, "alpha type was not set");
            DeleteObject(bitmap);
            require(mock.snapshot_hits.load() == 1, "cloud path did not read /v1/snapshot");
            require(mock.thumbnail_hits.load() == 1, "cloud path did not request /v1/thumbnail");
            require(mock.auth_failures.load() == 0, "cloud request used the wrong bearer token");
            std::lock_guard<std::mutex> lock(mock.mutex);
            require(mock.last_query.find("path=photo.jpg") != std::string::npos, "thumbnail query has wrong path");
            require(mock.last_query.find("max_edge=256") != std::string::npos, "thumbnail query is not limited to 256px");
            require(mock.last_query.find("hash=" + utf8(kHash)) != std::string::npos, "thumbnail query is not version-bound");
        }

        // 2. Cloud failure + offline placeholder -> failure even though valid
        // image bytes are present locally (no local open that could hydrate
        // the placeholder); cloud request was attempted.
        {
            auto provider = make_provider(get_class);
            ComPtr<IShellItem> item;
            check(SHCreateItemFromParsingName(broken.c_str(), nullptr, IID_PPV_ARGS(&item)));
            check(provider.initialize(item.Get()));
            HBITMAP bitmap = nullptr;
            WTS_ALPHATYPE alpha = WTSAT_UNKNOWN;
            auto hr = provider.provider->GetThumbnail(256, &bitmap, &alpha);
            require(FAILED(hr) && bitmap == nullptr, "offline placeholder fell back to local content after cloud failure");
            require(mock.thumbnail_hits.load() == 2, "broken file did not attempt the cloud request");
            require(mock.auth_failures.load() == 0, "broken file request auth failed");
        }

        // 3. Non-cloud local image -> previous/default local thumbnail path
        // (no cloud request; WIC fallback when no previous handler is saved).
        {
            auto before = mock.thumbnail_hits.load();
            auto provider = make_provider(get_class);
            ComPtr<IShellItem> item;
            auto outside_path = fs::canonical(outside);
            check(SHCreateItemFromParsingName(outside_path.c_str(), nullptr, IID_PPV_ARGS(&item)));
            check(provider.initialize(item.Get()));
            HBITMAP bitmap = nullptr;
            WTS_ALPHATYPE alpha = WTSAT_UNKNOWN;
            auto hr = provider.provider->GetThumbnail(256, &bitmap, &alpha);
            check(hr);
            check_bitmap(bitmap, 64, 32);
            DeleteObject(bitmap);
            require(mock.thumbnail_hits.load() == before, "non-cloud file hit the cloud-media server");
        }

        // 4. Local file inside the WPS root: its actual image wins without
        // any query to the cloud-media endpoint.
        {
            auto before = mock.thumbnail_hits.load();
            auto provider = make_provider(get_class);
            ComPtr<IShellItem> item;
            check(SHCreateItemFromParsingName(localonly.c_str(), nullptr, IID_PPV_ARGS(&item)));
            check(provider.initialize(item.Get()));
            HBITMAP bitmap = nullptr;
            WTS_ALPHATYPE alpha = WTSAT_UNKNOWN;
            auto hr = provider.provider->GetThumbnail(256, &bitmap, &alpha);
            check(hr);
            check_bitmap(bitmap, 64, 32);
            DeleteObject(bitmap);
            require(mock.thumbnail_hits.load() == before, "local file inside root unexpectedly requested a cloud thumbnail");
        }
        // 4b. Real private transport body framing: matching JSON/PNG bytes
        // alone do not authorize use of a truncated HTTP response. Complete
        // chunked responses must remain compatible with the same route.
        for(int mode:{1,2,3,4,5,6,7,8,9}){
            auto before_snapshot=mock.snapshot_hits.load(),before_thumb=mock.thumbnail_hits.load();mock.body_mode.store(mode);
            auto provider=make_provider(get_class);ComPtr<IShellItem> item;
            check(SHCreateItemFromParsingName(photo.c_str(),nullptr,IID_PPV_ARGS(&item)));check(provider.initialize(item.Get()));
            HBITMAP bitmap=nullptr;WTS_ALPHATYPE alpha=WTSAT_UNKNOWN;
            auto hr=provider.provider->GetThumbnail(256,&bitmap,&alpha);
            mock.body_mode.store(0);
            if(mode==3){check(hr);check_bitmap(bitmap,64,32);DeleteObject(bitmap);}
            else{require(FAILED(hr)&&bitmap==nullptr,"invalid, incomplete, empty or overlimit cloud response returned a bitmap");}
            require(mock.snapshot_hits.load()==before_snapshot+1,"unexpected framing snapshot count");
            require(mock.thumbnail_hits.load()==before_thumb+(mode==1?0:1),"incomplete snapshot triggered thumbnail request or unexpected count");
            require(mock.auth_failures.load()==0,"framing fixture authorization changed");
        }
        std::cout << "THUMBNAIL_HTTP_COMPLETION_PASS bad_snapshot=1 denied_thumbnail=7 valid_chunked=1 denied_no_bitmap=8 duplicate_conflicting_length=1 malformed_length=1 empty_length=1 overcap_chunked=1\n";

        // 4c. R2-6 anti-default-icon & media authenticity tests for MP4 & TXT:
        // authentic multi-color managed MP4 passes; OS default MP4 icon,
        // uniform black frame, fallback source header, and unsupported .txt fail.
        {
            std::vector<BYTE> real_mp4_bgra(64u * 36u * 4u, 0);
            for (UINT y = 0; y < 36; ++y) {
                for (UINT x = 0; x < 64; ++x) {
                    auto* p = real_mp4_bgra.data() + (size_t(y) * 64u + x) * 4u;
                    p[0] = (x < 32) ? 40 : 210; p[1] = (y < 18) ? 200 : 50; p[2] = (x < 32) ? 220 : 30; p[3] = 255;
                }
            }
            mock.mp4_authentic_png = encode_test_png(real_mp4_bgra, 64, 36);
            mock.mp4_default_icon_png = capture_os_default_mp4_icon_png();
            std::vector<BYTE> black_bgra(64u * 36u * 4u, 0);
            for (size_t i = 3; i < black_bgra.size(); i += 4) black_bgra[i] = 255;
            mock.mp4_black_png = encode_test_png(black_bgra, 64, 36);

            auto make_offline = [&](const wchar_t* leaf) {
                auto p = canonical_root / leaf;
                std::ofstream(p, std::ios::binary | std::ios::trunc).put('\0');
                SetFileAttributesW(p.c_str(), FILE_ATTRIBUTE_OFFLINE);
                return p;
            };
            {
                auto clip = make_offline(L"clip.mp4");
                auto provider = make_provider(get_class);
                ComPtr<IShellItem> item;
                check(SHCreateItemFromParsingName(clip.c_str(), nullptr, IID_PPV_ARGS(&item)));
                check(provider.initialize(item.Get()));
                HBITMAP bmp = nullptr; WTS_ALPHATYPE alpha = WTSAT_UNKNOWN;
                check(provider.provider->GetThumbnail(256, &bmp, &alpha));
                require(bmp != nullptr, "authentic managed MP4 thumbnail missing");
                DeleteObject(bmp);
            }
            for (const wchar_t* bad : {L"forged-icon.mp4", L"forged-black.mp4", L"forged-fallback.mp4", L"notes.txt"}) {
                auto p = make_offline(bad);
                auto provider = make_provider(get_class);
                ComPtr<IShellItem> item;
                check(SHCreateItemFromParsingName(p.c_str(), nullptr, IID_PPV_ARGS(&item)));
                check(provider.initialize(item.Get()));
                HBITMAP bmp = nullptr; WTS_ALPHATYPE alpha = WTSAT_UNKNOWN;
                auto hr = provider.provider->GetThumbnail(256, &bmp, &alpha);
                if (bmp) DeleteObject(bmp);
                require(FAILED(hr) && bmp == nullptr, "default-icon/uniform/fallback/unsupported media was not rejected");
            }
            std::cout << "THUMBNAIL_MEDIA_AUTHENTICITY_PASS authentic_managed_mp4=1 rejected_default_icon=1 rejected_uniform_black=1 rejected_fallback_header=1 rejected_unsupported_txt=1\n";
        }

        // 4d. Named-pipe transport: when "pipe" is present in cloud-media.endpoint.json,
        // CloudSyncThumbnail.dll uses the Windows named pipe exclusively (verifying
        // GetNamedPipeServerProcessId == endpoint.pid), handles Content-Length & chunked
        // framing, and fails closed without falling back to TCP on invalid pipe or dead PID.
        {
            const std::wstring pipe_name = L"\\\\.\\pipe\\cloudsync-media-test-" + std::to_wstring(GetCurrentProcessId());
            MockNamedPipeCloudMedia pipe_mock;
            require(pipe_mock.start(pipe_name, mock.png), "mock named-pipe cloud media server could not start");
            auto write_endpoint = [&](const std::wstring& pipe_val, DWORD pid_val) {
                std::ofstream endpoint(state / L"cloud-media.endpoint.json", std::ios::binary | std::ios::trunc);
                endpoint << "{\"version\":1,\"port\":" << mock.port << ",\"pid\":" << pid_val
                         << ",\"pipe\":\"" << json_escape(pipe_val)
                         << "\",\"profile\":\"" << utf8(profile)
                         << "\",\"root\":\"" << json_escape(canonical_root.wstring()) << "\"}\n";
            };
            write_endpoint(pipe_name, GetCurrentProcessId());
            const int tcp_before = mock.thumbnail_hits.load();
            {
                auto provider = make_provider(get_class);
                ComPtr<IShellItem> item;
                check(SHCreateItemFromParsingName(photo.c_str(), nullptr, IID_PPV_ARGS(&item)));
                check(provider.initialize(item.Get()));
                HBITMAP bitmap = nullptr;
                WTS_ALPHATYPE alpha = WTSAT_UNKNOWN;
                check(provider.provider->GetThumbnail(256, &bitmap, &alpha));
                check_bitmap(bitmap, 64, 32);
                DeleteObject(bitmap);
                require(pipe_mock.version_hits.load() == 1, "named pipe path did not request /v1/thumbnail/version");
                require(pipe_mock.thumbnail_hits.load() == 1, "named pipe path did not request /v1/thumbnail");
                require(pipe_mock.auth_failures.load() == 0, "named pipe auth failed");
                require(mock.thumbnail_hits.load() == tcp_before, "named pipe endpoint unexpectedly hit TCP");
            }
            for (int mode : {2, 3, 4, 5, 6, 7, 8, 9}) {
                pipe_mock.body_mode.store(mode);
                auto provider = make_provider(get_class);
                ComPtr<IShellItem> item;
                check(SHCreateItemFromParsingName(photo.c_str(), nullptr, IID_PPV_ARGS(&item)));
                check(provider.initialize(item.Get()));
                HBITMAP bitmap = nullptr;
                WTS_ALPHATYPE alpha = WTSAT_UNKNOWN;
                auto hr = provider.provider->GetThumbnail(256, &bitmap, &alpha);
                pipe_mock.body_mode.store(0);
                if (mode == 3) { check(hr); check_bitmap(bitmap, 64, 32); DeleteObject(bitmap); }
                else { require(FAILED(hr) && bitmap == nullptr, "named pipe framing fault returned a bitmap"); }
            }
            // Invalid pipe prefix, empty pipe field, and unreachable valid pipe must ALL fail closed
            // and NEVER silently fall back to TCP.
            for (const std::wstring& bad_pipe : {
                     std::wstring(L"\\\\.\\pipe\\untrusted-other-1234"),
                     std::wstring(L""),
                     std::wstring(L"\\\\.\\pipe\\cloudsync-media-nonexistent-") + std::to_wstring(GetCurrentProcessId())}) {
                write_endpoint(bad_pipe, GetCurrentProcessId());
                auto provider = make_provider(get_class);
                ComPtr<IShellItem> item;
                check(SHCreateItemFromParsingName(photo.c_str(), nullptr, IID_PPV_ARGS(&item)));
                check(provider.initialize(item.Get()));
                HBITMAP bitmap = nullptr;
                WTS_ALPHATYPE alpha = WTSAT_UNKNOWN;
                auto hr = provider.provider->GetThumbnail(256, &bitmap, &alpha);
                if (bitmap) DeleteObject(bitmap);
                require(FAILED(hr) && bitmap == nullptr, "invalid/empty/unreachable pipe did not fail closed");
                require(mock.thumbnail_hits.load() == tcp_before, "pipe failure fell back to TCP");
            }
            // A mismatched live PID (e.g. parent GUI PID instead of the pipe server child PID)
            // and pid=0 must fail closed via GetNamedPipeServerProcessId verification.
            {
                write_endpoint(pipe_name, 0);
                auto provider = make_provider(get_class);
                ComPtr<IShellItem> item;
                check(SHCreateItemFromParsingName(photo.c_str(), nullptr, IID_PPV_ARGS(&item)));
                check(provider.initialize(item.Get()));
                HBITMAP bitmap = nullptr;
                WTS_ALPHATYPE alpha = WTSAT_UNKNOWN;
                auto hr = provider.provider->GetThumbnail(256, &bitmap, &alpha);
                if (bitmap) DeleteObject(bitmap);
                require(FAILED(hr) && bitmap == nullptr, "pipe with pid=0 did not fail closed");
            }
            {
                STARTUPINFOW si{};
                si.cb = sizeof(si);
                si.dwFlags = STARTF_FORCEOFFFEEDBACK;
                PROCESS_INFORMATION pi{};
                wchar_t cmd[] = L"cmd.exe /d /c pause";
                if (CreateProcessW(nullptr, cmd, nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
                    write_endpoint(pipe_name, pi.dwProcessId);
                    auto provider = make_provider(get_class);
                    ComPtr<IShellItem> item;
                    check(SHCreateItemFromParsingName(photo.c_str(), nullptr, IID_PPV_ARGS(&item)));
                    check(provider.initialize(item.Get()));
                    HBITMAP bitmap = nullptr;
                    WTS_ALPHATYPE alpha = WTSAT_UNKNOWN;
                    auto hr = provider.provider->GetThumbnail(256, &bitmap, &alpha);
                    TerminateProcess(pi.hProcess, 0);
                    WaitForSingleObject(pi.hProcess, 5000);
                    CloseHandle(pi.hThread);
                    CloseHandle(pi.hProcess);
                    if (bitmap) DeleteObject(bitmap);
                    require(FAILED(hr) && bitmap == nullptr, "pipe with mismatched live PID did not fail closed");
                    require(mock.thumbnail_hits.load() == tcp_before, "mismatched PID pipe fell back to TCP");
                }
            }
            pipe_mock.shutdown();
            // Restore TCP-only endpoint for optional --live test.
            {
                std::ofstream endpoint(state / L"cloud-media.endpoint.json", std::ios::binary | std::ios::trunc);
                endpoint << "{\"version\":1,\"port\":" << mock.port << ",\"pid\":" << GetCurrentProcessId() << ",\"profile\":\"" << utf8(profile)
                         << "\",\"root\":\"" << json_escape(canonical_root.wstring()) << "\"}\n";
            }
            std::cout << "THUMBNAIL_NAMED_PIPE_PASS pipe_version=1 pipe_chunked=1 pipe_framing_denied=7 pipe_fail_closed=3\n";
        }
        std::cout << "PASS: cloud thumbnail fetch (snapshot + version-bound 256px request), bearer auth, offline-placeholder no-hydration failure, local WIC fallback, local-first inside WPS root, anti-default-icon media authenticity\n";

        // 5. Live Shell path: IShellItemImageFactory resolves the registered
        // per-extension thumbnail handler for the same placeholder.
        if (live) {
            auto handler = read_reg(std::wstring(L"Software\\Classes\\.jpg\\ShellEx\\") + kInterfaceKey, L"");
            require(!handler.empty() && _wcsicmp(handler.c_str(), L"{c41ee697-c171-4b53-bc66-d48830897a50}") == 0, "--live requires the thumbnail handler to be registered for .jpg");
            {
                // Probe whether the registered handler is selected for an
                // ordinary local image at all (diagnostic only).
                auto probe = fs::canonical(outside);
                ComPtr<IShellItem> probe_item;
                ComPtr<IShellItemImageFactory> probe_factory;
                HBITMAP probe_bitmap = nullptr;
                if (SUCCEEDED(SHCreateItemFromParsingName(probe.c_str(), nullptr, IID_PPV_ARGS(&probe_item))) && SUCCEEDED(probe_item.As(&probe_factory))) {
                    auto probe_hr = probe_factory->GetImage(SIZE{256, 256}, SIIGBF_THUMBNAILONLY | SIIGBF_BIGGERSIZEOK, &probe_bitmap);
                    std::cerr << "live probe local png GetImage hr=0x" << std::hex << static_cast<unsigned long>(probe_hr) << std::dec << "\n";
                    if (probe_bitmap) DeleteObject(probe_bitmap);
                }
            }
            for (auto name : {L"probe.pptx", L"probe.pdf", L"probe.png"}) {
                auto probe = base / name;
                std::ofstream(probe, std::ios::binary).put('\0');
                ComPtr<IShellItem> probe_item;
                ComPtr<IShellItemImageFactory> probe_factory;
                HBITMAP probe_bitmap = nullptr;
                if (SUCCEEDED(SHCreateItemFromParsingName(probe.c_str(), nullptr, IID_PPV_ARGS(&probe_item))) && SUCCEEDED(probe_item.As(&probe_factory))) {
                    auto probe_hr = probe_factory->GetImage(SIZE{256, 256}, SIIGBF_THUMBNAILONLY | SIIGBF_BIGGERSIZEOK, &probe_bitmap);
                    std::wcerr << L"live probe " << name << L" GetImage hr=0x" << std::hex << static_cast<unsigned long>(probe_hr) << std::dec << L"\n";
                    if (probe_bitmap) DeleteObject(probe_bitmap);
                }
            }
            auto before_thumb = mock.thumbnail_hits.load();
            auto before_snapshot = mock.snapshot_hits.load();
            auto hex = [](HRESULT hr) { char text[16]{}; sprintf_s(text, "0x%08lx", static_cast<unsigned long>(hr)); return std::string(text); };
            ComPtr<IShellItem> item;
            auto hr = SHCreateItemFromParsingName(photo.c_str(), nullptr, IID_PPV_ARGS(&item));
            if (FAILED(hr)) throw std::runtime_error("live SHCreateItemFromParsingName failed: " + hex(hr));
            ComPtr<IShellItemImageFactory> image_factory;
            hr = item.As(&image_factory);
            if (FAILED(hr)) throw std::runtime_error("live IShellItemImageFactory QI failed: " + hex(hr));
            HBITMAP bitmap = nullptr;
            hr = image_factory->GetImage(SIZE{256, 256}, SIIGBF_THUMBNAILONLY | SIIGBF_BIGGERSIZEOK, &bitmap);
            if (FAILED(hr)) throw std::runtime_error("live IShellItemImageFactory::GetImage failed: " + hex(hr));
            require(bitmap != nullptr, "Shell IShellItemImageFactory returned no bitmap");
            BITMAP info{};
            GetObjectW(bitmap, sizeof(info), &info);
            DeleteObject(bitmap);
            require(mock.thumbnail_hits.load() > before_thumb, "Shell did not call the CloudSync thumbnail handler");
            require(mock.snapshot_hits.load() > before_snapshot, "Shell thumbnail path did not read the synced index");
            std::cout << "PASS: live IShellItemImageFactory used the registered CloudSync thumbnail handler for a cloud-only placeholder (" << info.bmWidth << "x" << info.bmHeight << " bitmap from mock WPS cloud)\n";
        }
    } catch (std::exception const& error) {
        std::cerr << "FAIL: " << error.what() << "\n";
        result = 1;
    }
    if (module) FreeLibrary(module);
    mock.shutdown();
    delete_reg_tree(profile_key);
    fs::remove_all(base, ec);
    CoUninitialize();
    return result;
}
