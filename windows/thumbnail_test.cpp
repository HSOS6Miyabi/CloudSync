// Tests for CloudSyncThumbnail.dll.
//
// Usage: CloudSyncThumbnailTest.exe <CloudSyncThumbnail.dll> <cloud_thumbnail_test.png> [--live | --isolated-hkcu]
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
#include <thumbcache.h>
#include <wrl/client.h>
#include <wincrypt.h>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cwctype>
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

std::wstring unique_fixture_id(){
    GUID g{};check(CoCreateGuid(&g));wchar_t text[40]{};
    require(StringFromGUID2(g,text,40)>0,"fixture GUID unavailable");
    std::wstring id;for(wchar_t ch:text)if(iswxdigit(ch))id+=ch;
    require(id.size()==32,"fixture GUID invalid");return id;
}
// Optional in-process test isolation. Never load the DLL, enumerate a normal
// CloudSync profile, or run the --live registered-handler path in this mode.
// RegOverridePredefKey affects this process only. Its exact newly created key
// is not a user profile and is retained on unknown keys/values or failed undo.
class IsolatedCurrentUser {
    HKEY held_{};bool owned_=false,overridden_=false;
    std::wstring name_,marker_,profile_;
    static constexpr const wchar_t* marker_name=L"FixtureOwnerMarker";
    static void require_registry_status(LSTATUS rc,const char* stage){
        if(rc!=ERROR_SUCCESS)throw std::runtime_error(std::string(stage)+" win32_lstatus="+std::to_string(rc));
    }
    static void report_registry_status(LSTATUS rc,const char* stage){
        std::cerr<<"fixture registry "<<stage<<" win32_lstatus="<<rc<<"\n";
    }
    bool marker_matches(HKEY key) const{
        wchar_t value[64]{};DWORD type=0,bytes=sizeof(value);
        return RegQueryValueExW(key,marker_name,nullptr,&type,reinterpret_cast<BYTE*>(value),&bytes)==ERROR_SUCCESS&&
            type==REG_SZ&&bytes==(marker_.size()+1)*sizeof(wchar_t)&&value[63]==L'\0'&&std::wstring(value)==marker_;
    }
    bool known_tree(HKEY key,size_t depth) const{
        // Enumerate names only within the held exact fixture tree. Never read
        // other profiles, tokens, or unknown registry data.
        const wchar_t* chain[]={L"Software",L"CloudSync",L"Desktop",L"Profiles",profile_.c_str()};
        if(depth==0&&!marker_matches(key))return false;
        for(DWORD i=0;;++i){
            wchar_t value[256]{};DWORD n=256;auto rc=RegEnumValueW(key,i,value,&n,nullptr,nullptr,nullptr,nullptr);
            if(rc==ERROR_NO_MORE_ITEMS)break;if(rc!=ERROR_SUCCESS)return false;
            bool known=depth==0&&_wcsicmp(value,marker_name)==0;
            if(depth==5){for(auto name:{L"CloudMediaToken",L"Mode",L"Root",L"ShellRoot",L"State"})if(_wcsicmp(value,name)==0)known=true;}
            if(!known)return false;
        }
        wchar_t child[256]{};DWORD n=256;auto rc=RegEnumKeyExW(key,0,child,&n,nullptr,nullptr,nullptr,nullptr);
        if(rc==ERROR_NO_MORE_ITEMS)return true;
        if(rc!=ERROR_SUCCESS||depth>=5||_wcsicmp(child,chain[depth])!=0)return false;
        wchar_t extra[256]{};n=256;if(RegEnumKeyExW(key,1,extra,&n,nullptr,nullptr,nullptr,nullptr)!=ERROR_NO_MORE_ITEMS)return false;
        HKEY next{};if(RegOpenKeyExW(key,child,0,KEY_READ,&next)!=ERROR_SUCCESS)return false;
        bool ok=known_tree(next,depth+1);RegCloseKey(next);return ok;
    }
    bool undo(){
        if(!overridden_)return true;
        auto rc=RegOverridePredefKey(HKEY_CURRENT_USER,nullptr);
        if(rc!=ERROR_SUCCESS){report_registry_status(rc,"undo override");return false;}
        overridden_=false;return true;
    }
    bool no_children(HKEY key) const{
        wchar_t name[256]{};DWORD n=256;return RegEnumKeyExW(key,0,name,&n,nullptr,nullptr,nullptr,nullptr)==ERROR_NO_MORE_ITEMS;
    }
public:
    IsolatedCurrentUser()=default;IsolatedCurrentUser(const IsolatedCurrentUser&)=delete;IsolatedCurrentUser& operator=(const IsolatedCurrentUser&)=delete;
    ~IsolatedCurrentUser(){(void)undo();if(held_)RegCloseKey(held_);}
    void begin(const std::wstring& id,const std::wstring& profile){
        name_=L"CloudSyncThumbnailTest-Isolated-"+id;marker_=unique_fixture_id();profile_=profile;
        // Disable cached predefined handles before any in-process HKCU use.
        require_registry_status(RegDisablePredefinedCacheEx(),"fixture predefined-key cache unavailable");
        DWORD disposition=0;HKEY candidate{};
        auto rc=RegCreateKeyExW(HKEY_CURRENT_USER,name_.c_str(),0,nullptr,0,KEY_ALL_ACCESS,nullptr,&candidate,&disposition);
        require_registry_status(rc,"fixture isolated key creation failed");
        if(disposition!=REG_CREATED_NEW_KEY){RegCloseKey(candidate);throw std::runtime_error("fixture isolated registry key already exists");}
        held_=candidate;owned_=true;
        // Exact own name only, before marker/override or product use, so an
        // independent runner can verify this one key and corresponding temp leaf.
        std::cout<<"THUMBNAIL_ISOLATED_HKCU_SCOPE key="<<utf8(name_)<<std::endl;
        require_registry_status(RegSetValueExW(held_,marker_name,0,REG_SZ,reinterpret_cast<const BYTE*>(marker_.c_str()),static_cast<DWORD>((marker_.size()+1)*sizeof(wchar_t))),"fixture registry ownership marker failed");
        require(marker_matches(held_)&&no_children(held_),"fixture registry key not fresh");
        require_registry_status(RegOverridePredefKey(HKEY_CURRENT_USER,held_),"fixture HKCU override failed");overridden_=true;
        require(marker_matches(HKEY_CURRENT_USER)&&known_tree(HKEY_CURRENT_USER,0),"fixture HKCU override not observed");
    }
    bool cleanup(){
        if(!undo())return false; // no real-HKCU path deletion while override uncertain
        if(!owned_)return true;
        HKEY reopened{};auto open_rc=RegOpenKeyExW(HKEY_CURRENT_USER,name_.c_str(),0,KEY_READ|KEY_WRITE,&reopened);
        if(open_rc!=ERROR_SUCCESS){report_registry_status(open_rc,"cleanup reopen");return false;}
        bool ok=marker_matches(held_)&&marker_matches(reopened)&&known_tree(held_,0)&&known_tree(reopened,0);
        // Non-recursive removal, deepest first, only exact known branches. A
        // new unexpected child prevents deletion, not an invitation to erase it.
        const std::wstring levels[]={L"Software\\CloudSync\\Desktop\\Profiles\\"+profile_,L"Software\\CloudSync\\Desktop\\Profiles",L"Software\\CloudSync\\Desktop",L"Software\\CloudSync",L"Software"};
        for(auto const& path:levels){
            if(!ok||!known_tree(held_,0)||!known_tree(reopened,0)){ok=false;break;}
            auto rc=RegDeleteKeyW(held_,path.c_str());if(rc!=ERROR_SUCCESS&&rc!=ERROR_FILE_NOT_FOUND&&rc!=ERROR_PATH_NOT_FOUND){report_registry_status(rc,"cleanup known branch");ok=false;break;}
        }
        ok=ok&&marker_matches(held_)&&marker_matches(reopened)&&known_tree(held_,0)&&known_tree(reopened,0)&&no_children(held_)&&no_children(reopened);
        RegCloseKey(reopened);
        if(!ok)return false;
        auto delete_rc=RegDeleteKeyW(HKEY_CURRENT_USER,name_.c_str());
        if(delete_rc!=ERROR_SUCCESS){report_registry_status(delete_rc,"cleanup owned root");return false;}
        RegCloseKey(held_);held_=nullptr;owned_=false;
        HKEY after{};auto rc=RegOpenKeyExW(HKEY_CURRENT_USER,name_.c_str(),0,KEY_READ,&after);
        if(rc==ERROR_SUCCESS){RegCloseKey(after);return false;}
        if(rc!=ERROR_FILE_NOT_FOUND&&rc!=ERROR_PATH_NOT_FOUND){report_registry_status(rc,"cleanup absence check");return false;}
        return true;
    }
};

struct MockCloudMedia {
    std::atomic<bool> stop{false};
    SOCKET listener = INVALID_SOCKET;
    unsigned short port = 0;
    std::thread worker;
    std::vector<BYTE> png;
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
            "\"localonly.jpg\":" + file_entry(125) + "}}";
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
        std::wcerr << L"usage: CloudSyncThumbnailTest <CloudSyncThumbnail.dll> <cloud_thumbnail_test.png> [--live | --isolated-hkcu]\n";
        return 2;
    }
    bool live = argc > 3 && std::wstring(argv[3]) == L"--live";
    bool isolated = argc > 3 && std::wstring(argv[3]) == L"--isolated-hkcu";
    if(argc>4||(argc==4&&!live&&!isolated)){std::cerr<<"choose at most one of --live or --isolated-hkcu\n";return 2;}
    int result = 0;
    HMODULE module = nullptr;
    std::error_code ec;
    IsolatedCurrentUser isolated_hive;
    std::wstring suffix=std::to_wstring(GetCurrentProcessId());
    if(isolated){
        try{suffix=unique_fixture_id();isolated_hive.begin(suffix,L"thumb-test-"+suffix);}
        catch(std::exception const& e){std::cerr<<"FAIL isolated HKCU: "<<e.what()<<"\n";if(!isolated_hive.cleanup())std::cerr<<"fixture registry key retained\n";return 1;}
    }
    auto hr_co=CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    if(FAILED(hr_co)){if(isolated&&!isolated_hive.cleanup())std::cerr<<"fixture registry key retained\n";return 1;}
    auto base = std::filesystem::temp_directory_path() / (L"cloudsync-thumbnail-test-" + suffix);
    auto root = base / L"workspace";
    auto state = base / L"state";
    auto profile = L"thumb-test-" + suffix;
    auto profile_key = std::wstring(L"Software\\CloudSync\\Desktop\\Profiles\\") + profile;
    MockCloudMedia mock;
    bool owned_base=false;
    try {
        if(isolated){require(fs::create_directory(base,ec)&&!ec,"isolated test root already exists or unavailable");owned_base=true;}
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
        std::cout << "PASS: cloud thumbnail fetch (snapshot + version-bound 256px request), bearer auth, offline-placeholder no-hydration failure, local WIC fallback, local-first inside WPS root\n";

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
    if(!isolated){delete_reg_tree(profile_key);fs::remove_all(base,ec);}
    CoUninitialize();
    if(isolated){
        if(!isolated_hive.cleanup()){std::cerr<<"FAIL: isolated HKCU ownership/cleanup unconfirmed; retain fixture\n";result=1;}
        else if(owned_base){fs::remove_all(base,ec);if(ec){std::cerr<<"FAIL: isolated fixture directory cleanup\n";result=1;}}
        if(result==0)std::cout<<"THUMBNAIL_ISOLATED_HKCU_PASS unique_key=1 override_undone=1 exact_cleanup=1 live_registration=0\n";
    }
    return result;
}
