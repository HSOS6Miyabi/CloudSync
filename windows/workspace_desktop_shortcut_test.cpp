#include "workspace_desktop_shortcut.h"
#include "workspace_entry_route.h"
#include <iostream>
#include <stdexcept>
#include <fstream>

namespace ws = workspace_desktop_shortcut;
namespace route = cloudsync::workspace_entry_route;
namespace fs = std::filesystem;
void require(bool v, char const* message) { if (!v) throw std::runtime_error(message); }

int wmain() {
    ws::com_apartment com;
    require(com.usable(), "COM");
    GUID g{}; require(SUCCEEDED(CoCreateGuid(&g)), "GUID");
    const auto id = L"cs-shortcut-test-" + std::to_wstring(g.Data1);
    const auto settings = L"Software\\CloudSyncShortcutSynthetic-" + id;
    const auto profile = settings + L"\\Profiles\\" + id;
    const auto dir = ws::desktop();
    require(!dir.empty(), "current-user known Desktop");
    wchar_t raw[MAX_PATH]{};
    require(GetModuleFileNameW(nullptr, raw, MAX_PATH) > 0, "fixture exe");
    fs::path exe(raw);
    const auto colliding = dir / (L"CloudSync - " + id + L".lnk");
    const auto created = dir / (L"CloudSync - " + id + L" [" + id + L"].lnk");
    const auto renamed = dir / (L"CloudSync - renamed-" + id + L".lnk");
    // Test owns only these unique synthetic files; never deletes user data.
    require(!fs::exists(created) && !fs::exists(renamed), "fixture collision");
    {
        ws::handle sentinel;
        sentinel.value = CreateFileW(colliding.c_str(), GENERIC_WRITE, 0, nullptr,
            CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
        require(sentinel.value != INVALID_HANDLE_VALUE, "unique collision sentinel");
        DWORD n{}; require(WriteFile(sentinel.value, "user-owned", 10, &n, nullptr) && n == 10, "sentinel write");
    }
    struct cleanup {
        fs::path a,b,c; std::wstring key;
        ~cleanup() {
            std::error_code ec;
            fs::remove(a, ec);ec.clear();fs::remove(b, ec);ec.clear();fs::remove(c,ec);
            RegDeleteTreeW(HKEY_CURRENT_USER,key.c_str());
        }
    } guard{colliding,created,renamed,settings};
    auto create_fixture_profile = [&] {
        ws::regkey key; DWORD disposition{};
        require(RegCreateKeyExW(HKEY_CURRENT_USER,profile.c_str(),0,nullptr,0,KEY_SET_VALUE,
                               nullptr,&key.value,&disposition)==ERROR_SUCCESS && disposition==REG_CREATED_NEW_KEY,
                "create only own synthetic workspace metadata");
    };
    create_fixture_profile();
    auto first = route::ensure_generation(profile);
    require(first.has_value(),"real entry generation");
    const auto generation=*first;
    ws::create_best_effort(settings,id,id,exe,generation);
    require(fs::is_regular_file(created), "real Desktop .lnk created with suffix");
    auto sentinel = [&] {
        std::ifstream f(colliding,std::ios::binary);
        return std::string(std::istreambuf_iterator<char>(f),{}) == "user-owned";
    };
    require(sentinel(), "non-owned collision unchanged");
    {
        ws::ComPtr<IShellLinkW> link;
        require(SUCCEEDED(CoCreateInstance(__uuidof(ShellLink),nullptr,CLSCTX_INPROC_SERVER,IID_PPV_ARGS(link.GetAddressOf()))),"ShellLink");
        ws::ComPtr<IPersistFile> persist;
        require(SUCCEEDED(link.As(&persist)) && SUCCEEDED(persist->Load(created.c_str(),STGM_READ)),"real shell persisted link");
        wchar_t args[1024]{}, target[MAX_PATH]{};
        require(SUCCEEDED(link->GetArguments(args,1024)) && std::wstring(args)==ws::arguments(id,generation),"launch args");
        int argc=0;auto full=L"fixture.exe "+std::wstring(args);
        auto argv=CommandLineToArgvW(full.c_str(),&argc);
        require(argv&&argc==5,"actual Windows argv");
        std::vector<std::wstring> tokens;for(int i=1;i<argc;++i)tokens.emplace_back(argv[i]);
        LocalFree(argv);
        auto parsed=route::parse(tokens);
        require(parsed.kind==route::Kind::workspace && parsed.id==id && parsed.generation==generation &&
                route::matches_generation(profile,parsed.generation,false),"actual launch contract and metadata match");
        require(SUCCEEDED(link->GetPath(target,MAX_PATH,nullptr,SLGP_RAWPATH)) && _wcsicmp(raw,target)==0,"target path");
        ws::ComPtr<IPropertyStore> store;PROPVARIANT pv{};
        require(SUCCEEDED(link.As(&store)) && SUCCEEDED(store->GetValue(PKEY_AppUserModel_ID,&pv)) &&
            pv.vt==VT_LPWSTR && std::wstring(pv.pwszVal)==ws::app_id,"product AUMID");
        PropVariantClear(&pv);
    }
    fs::rename(created,renamed);
    ws::create_best_effort(settings,id,id,exe,generation);
    require(!fs::exists(created),"no duplicate on repeated creation after rename");
    {
        ws::handle blocked;
        blocked.value = CreateFileW(renamed.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,
                                    OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr);
        require(blocked.value != INVALID_HANDLE_VALUE,"simulate security software denial");
        ws::remove_best_effort(settings,id,generation);
        require(fs::exists(renamed)&&sentinel(),"share-denied remove is silent and preserves ownership");
    }
    require(RegDeleteTreeW(HKEY_CURRENT_USER,profile.c_str())==ERROR_SUCCESS,"remove own synthetic metadata");
    create_fixture_profile();
    auto second=route::ensure_generation(profile);
    require(second&&*second!=generation&&!route::matches_generation(profile,generation,false),"old workspace link cannot reopen recreated ID");
    const auto nextGeneration=*second;
    ws::remove_best_effort(settings,id,nextGeneration);
    require(fs::exists(renamed),"new generation cannot remove old generation link");
    ws::remove_best_effort(settings,id,generation);
    require(!fs::exists(renamed)&&sentinel(),"remove own renamed link only");
    ws::remove_best_effort(settings,id,generation); require(sentinel(),"idempotent removal");
    ws::create_best_effort(settings,id,id,exe,nextGeneration);
    require(fs::is_regular_file(created),"new generation fixture");
    {
        std::ofstream f(created,std::ios::binary|std::ios::app);
        f << "user edit";
    }
    ws::remove_best_effort(settings,id,nextGeneration);
    require(fs::is_regular_file(created)&&sentinel(),"same identity but user edited link retained");
    require(!fs::exists(renamed),"no unrelated renamed link created");
    std::wcout << L"PASS actual current-user Desktop Shell Link creation/reading/renaming/removal; conflict+edited sentinel preserved; no workspace modified\n";
}
