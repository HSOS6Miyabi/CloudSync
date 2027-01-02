// Pure C++ unit tests for Microsoft OneDrive & Google Drive JSON configuration
// builder, strict credential env-var validation, path overlap rejection,
// persisted mode mapping, and live environment variable presence checking.
//
// Build & run (Developer Command Prompt / vcvars64.bat):
//   cl.exe /std:c++20 /EHsc /W4 /WX /utf-8 ^
//     /DCLOUDSYNC_CLOUD_DRIVE_CONFIG_PURE_TEST /DCLOUDSYNC_FIRST_USE_TESTS ^
//     windows\cloud_drive_config_test.cpp /Fe:cloud_drive_config_test.exe
//   .\cloud_drive_config_test.exe

#include "cloud_drive_config_ui.h"
#include "setup_wizard.h"
#include "wps_existing_edit_contract.h"

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

int g_passed = 0;
int g_failed = 0;

void check(bool condition, char const* name, int line) {
    if (condition) {
        ++g_passed;
    } else {
        ++g_failed;
        std::cerr << "[FAIL] line " << line << ": " << name << "\n";
    }
}

#define TEST_CHECK(cond) check((cond), #cond, __LINE__)

struct ScopedEnvVar {
    std::wstring name;
    explicit ScopedEnvVar(std::wstring n, wchar_t const* value) : name(std::move(n)) {
        ::SetEnvironmentVariableW(name.c_str(), value);
    }
    ~ScopedEnvVar() {
        ::SetEnvironmentVariableW(name.c_str(), nullptr);
    }
};

void test_persisted_mode_and_combo_mapping() {
    using setup_ui::PersistedModeRead;
    using setup_ui::checked_persisted_mode;
    using setup_ui::google_drive_combo_index;
    using setup_ui::google_drive_mode;
    using setup_ui::mode_for_combo;
    using setup_ui::onedrive_combo_index;
    using setup_ui::onedrive_mode;
    using setup_ui::settings_combo_index;

    // 1. Canonical mode & combo constants
    TEST_CHECK(google_drive_mode == 5);
    TEST_CHECK(google_drive_combo_index == 4);
    TEST_CHECK(onedrive_mode == 6);
    TEST_CHECK(onedrive_combo_index == 5);
    TEST_CHECK(setup_ui::mode_count == 4);

    // 2. settings_combo_index / mode_for_combo round-trips
    for (int m : {0, 1, 2, 3, 5, 6}) {
        TEST_CHECK(mode_for_combo(settings_combo_index(m)) == m);
    }
    TEST_CHECK(settings_combo_index(google_drive_mode) == 4);
    TEST_CHECK(settings_combo_index(onedrive_mode) == 5);
    TEST_CHECK(mode_for_combo(4) == google_drive_mode);
    TEST_CHECK(mode_for_combo(5) == onedrive_mode);

    // 3. checked_persisted_mode acceptance & strict rejection
    TEST_CHECK(checked_persisted_mode(PersistedModeRead::Missing) == 0);
    TEST_CHECK(!checked_persisted_mode(PersistedModeRead::Unreadable).has_value());
    TEST_CHECK(checked_persisted_mode(PersistedModeRead::Present, L"0") == 0);
    TEST_CHECK(checked_persisted_mode(PersistedModeRead::Present, L"1") == 1);
    TEST_CHECK(checked_persisted_mode(PersistedModeRead::Present, L"2") == 2);
    TEST_CHECK(checked_persisted_mode(PersistedModeRead::Present, L"3") == 3);
    TEST_CHECK(!checked_persisted_mode(PersistedModeRead::Present, L"4").has_value());
    TEST_CHECK(checked_persisted_mode(PersistedModeRead::Present, L"5") == google_drive_mode);
    TEST_CHECK(checked_persisted_mode(PersistedModeRead::Present, L"6") == onedrive_mode);
    TEST_CHECK(!checked_persisted_mode(PersistedModeRead::Present, L"05").has_value());
    TEST_CHECK(!checked_persisted_mode(PersistedModeRead::Present, L"06").has_value());
    TEST_CHECK(!checked_persisted_mode(PersistedModeRead::Present, L"7").has_value());
    TEST_CHECK(!checked_persisted_mode(PersistedModeRead::Present, L" 5").has_value());
    TEST_CHECK(!checked_persisted_mode(PersistedModeRead::Present, L"6 ").has_value());

    // 4. Wizard Mode enum conversions
    TEST_CHECK(setup_ui::settings_mode_index(setup_ui::Mode::GoogleDrive) == 5);
    TEST_CHECK(setup_ui::settings_mode_index(setup_ui::Mode::OneDrive) == 6);
    TEST_CHECK(setup_ui::mode_from_settings_index(5) == setup_ui::Mode::GoogleDrive);
    TEST_CHECK(setup_ui::mode_from_settings_index(6) == setup_ui::Mode::OneDrive);
    TEST_CHECK(setup_ui::mode_from_key(L"google-drive") == setup_ui::Mode::GoogleDrive);
    TEST_CHECK(setup_ui::mode_from_key(L"onedrive") == setup_ui::Mode::OneDrive);
    TEST_CHECK(setup_ui::is_cloud_drive_mode(setup_ui::Mode::GoogleDrive));
    TEST_CHECK(setup_ui::is_cloud_drive_mode(setup_ui::Mode::OneDrive));
    TEST_CHECK(!setup_ui::is_cloud_drive_mode(setup_ui::Mode::Direct));
}

void test_onedrive_json_round_trip() {
    using namespace cloud_drive_config_ui;

    // 5. Refresh token mode (public app, defaults)
    OneDriveConfigDraft od;
    od.client_id = L"11111111-2222-3333-4444-555555555555";
    std::string json = build_onedrive_json(od);
    TEST_CHECK(json.find("\"backend\": \"onedrive\"") != std::string::npos);
    TEST_CHECK(json.find("\"account_type\": \"auto\"") != std::string::npos);
    TEST_CHECK(json.find("\"tenant\": \"common\"") != std::string::npos);
    TEST_CHECK(json.find("\"client_id\": \"11111111-2222-3333-4444-555555555555\"") != std::string::npos);
    TEST_CHECK(json.find("\"refresh_token\": \"CLOUDSYNC_ONEDRIVE_REFRESH_TOKEN\"") != std::string::npos);
    TEST_CHECK(json.find("\"access_token\"") == std::string::npos);
    TEST_CHECK(json.find("\"client_secret\"") == std::string::npos);

    std::wstring parseErr;
    auto parsed = parse_onedrive_json(json, &parseErr);
    TEST_CHECK(parsed.has_value());
    TEST_CHECK(parseErr.empty());
    if (parsed) {
        TEST_CHECK(parsed->account_type == L"auto");
        TEST_CHECK(parsed->tenant == L"common");
        TEST_CHECK(parsed->client_id == od.client_id);
        TEST_CHECK(parsed->root.empty());
        TEST_CHECK(parsed->drive_id.empty());
        TEST_CHECK(!parsed->use_access_token);
        TEST_CHECK(parsed->refresh_token_env == L"CLOUDSYNC_ONEDRIVE_REFRESH_TOKEN");
        TEST_CHECK(parsed->client_secret_env.empty());
    }

    // 6. Business account + tenant GUID + Unicode root + drive_id + optional client_secret_env
    OneDriveConfigDraft biz;
    biz.account_type = L"business";
    biz.tenant = L"a1b2c3d4-e5f6-4789-abcd-ef0123456789";
    biz.client_id = L"app-client-id-01";
    biz.root = L"Documents/\u9879\u76EE/Reports";
    biz.drive_id = L"b!DriveId_123-ABC";
    biz.use_access_token = false;
    biz.refresh_token_env = L"MY_OD_REFRESH";
    biz.client_secret_env = L"MY_OD_SECRET";

    std::string bizJson = build_onedrive_json(biz);
    auto bizParsed = parse_onedrive_json(bizJson, &parseErr);
    TEST_CHECK(bizParsed.has_value());
    if (bizParsed) {
        TEST_CHECK(bizParsed->account_type == L"business");
        TEST_CHECK(bizParsed->tenant == biz.tenant);
        TEST_CHECK(bizParsed->client_id == biz.client_id);
        TEST_CHECK(bizParsed->root == biz.root);
        TEST_CHECK(bizParsed->drive_id == biz.drive_id);
        TEST_CHECK(!bizParsed->use_access_token);
        TEST_CHECK(bizParsed->refresh_token_env == L"MY_OD_REFRESH");
        TEST_CHECK(bizParsed->client_secret_env == L"MY_OD_SECRET");
    }

    // 7. Short-lived access token mode (client_id optional, refresh_token omitted)
    OneDriveConfigDraft acc;
    acc.account_type = L"personal";
    acc.tenant = L"consumers";
    acc.use_access_token = true;
    acc.access_token_env = L"OD_ACCESS_ENV";

    std::string accJson = build_onedrive_json(acc);
    TEST_CHECK(accJson.find("\"access_token\": \"OD_ACCESS_ENV\"") != std::string::npos);
    TEST_CHECK(accJson.find("\"refresh_token\"") == std::string::npos);
    auto accParsed = parse_onedrive_json(accJson, &parseErr);
    TEST_CHECK(accParsed.has_value());
    if (accParsed) {
        TEST_CHECK(accParsed->use_access_token);
        TEST_CHECK(accParsed->account_type == L"personal");
        TEST_CHECK(accParsed->tenant == L"consumers");
        TEST_CHECK(accParsed->access_token_env == L"OD_ACCESS_ENV");
    }

    // 8. UTF-8 BOM + JSON \uXXXX escape handling
    std::string bomJson = "\xEF\xBB\xBF"
                          "{\"backend\":\"onedrive\",\"processor_family\":\"cloudsync\",\"options\":{\"account_type\":\"auto\","
                          "\"root\":\"Docs/\\u4E2D\\u6587\"},\"credentials\":{\"access_token\":\"OD_TOK\"}}";
    auto bomParsed = parse_onedrive_json(bomJson, &parseErr);
    TEST_CHECK(bomParsed.has_value());
    if (bomParsed) {
        TEST_CHECK(bomParsed->root == L"Docs/\u4E2D\u6587");
        TEST_CHECK(bomParsed->use_access_token);
        TEST_CHECK(bomParsed->access_token_env == L"OD_TOK");
    }
}

void test_google_drive_json_round_trip() {
    using namespace cloud_drive_config_ui;

    // 9. Default offline refresh-token draft
    GoogleDriveConfigDraft gd;
    std::string json = build_google_drive_json(gd);
    TEST_CHECK(json.find("\"backend\": \"google-drive\"") != std::string::npos);
    TEST_CHECK(json.find("\"root_id\": \"root\"") != std::string::npos);
    TEST_CHECK(json.find("\"drive_id\"") == std::string::npos);
    TEST_CHECK(json.find("\"client_id\": \"CLOUDSYNC_DRIVE_CLIENT_ID\"") != std::string::npos);
    TEST_CHECK(json.find("\"client_secret\": \"CLOUDSYNC_DRIVE_CLIENT_SECRET\"") != std::string::npos);
    TEST_CHECK(json.find("\"refresh_token\": \"CLOUDSYNC_DRIVE_REFRESH_TOKEN\"") != std::string::npos);

    std::wstring err;
    auto parsed = parse_google_drive_json(json, &err);
    TEST_CHECK(parsed.has_value());
    if (parsed) {
        TEST_CHECK(parsed->root_id == L"root");
        TEST_CHECK(parsed->drive_id.empty());
        TEST_CHECK(!parsed->use_access_token);
        TEST_CHECK(parsed->client_id_env == L"CLOUDSYNC_DRIVE_CLIENT_ID");
        TEST_CHECK(parsed->client_secret_env == L"CLOUDSYNC_DRIVE_CLIENT_SECRET");
        TEST_CHECK(parsed->refresh_token_env == L"CLOUDSYNC_DRIVE_REFRESH_TOKEN");
    }

    // 10. Shared Drive + custom folder ID
    GoogleDriveConfigDraft shared;
    shared.root_id = L"1AbCdEfGhIjKlMnOpQrStUvWxYz-09_";
    shared.drive_id = L"0APSharedDriveId_123";
    shared.use_access_token = false;
    shared.client_id_env = L"GD_CID";
    shared.client_secret_env = L"GD_CSEC";
    shared.refresh_token_env = L"GD_RTOK";
    auto sharedParsed = parse_google_drive_json(build_google_drive_json(shared), &err);
    TEST_CHECK(sharedParsed.has_value());
    if (sharedParsed) {
        TEST_CHECK(sharedParsed->root_id == shared.root_id);
        TEST_CHECK(sharedParsed->drive_id == shared.drive_id);
        TEST_CHECK(sharedParsed->client_id_env == L"GD_CID");
    }

    // 11. Short-lived access token mode
    GoogleDriveConfigDraft acc;
    acc.root_id = L"root";
    acc.use_access_token = true;
    acc.access_token_env = L"GD_ACCESS_ONLY";
    std::string accJson = build_google_drive_json(acc);
    TEST_CHECK(accJson.find("\"access_token\": \"GD_ACCESS_ONLY\"") != std::string::npos);
    TEST_CHECK(accJson.find("\"refresh_token\"") == std::string::npos);
    auto accParsed = parse_google_drive_json(accJson, &err);
    TEST_CHECK(accParsed.has_value());
    if (accParsed) {
        TEST_CHECK(accParsed->use_access_token);
        TEST_CHECK(accParsed->access_token_env == L"GD_ACCESS_ONLY");
    }
}

void test_secret_in_env_field_rejection() {
    using namespace cloud_drive_config_ui;

    // 12. Reject Bearer tokens, JWTs, spaces, '=', line breaks, invalid chars, reserved names
    std::vector<std::wstring> forbidden = {
        L"",
        L"Bearer eyJhbGciOiJSUzI1NiJ9.payload.sig",
        L"bearer ya29_secret_token",
        L"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjMifQ.sig",
        L"eyJRawJwtPrefixWithoutDots",
        L"ya29.a0AfH6SMBxSecretToken",
        L"1//0gGoogleRefreshTokenSecret",
        L"MY TOKEN WITH SPACES",
        L"CLOUDSYNC_TOKEN=my_actual_secret",
        L"MY_TOKEN\nEXTRA",
        L"MY_TOKEN\r\n",
        L"1STARTS_WITH_DIGIT",
        L"HYPHEN-NOT-ALLOWED",
        L"DOT.NOT.ALLOWED",
        L"CLOUDSYNC_MANAGED_MASTER",
        std::wstring(129, L'A'),
    };
    for (auto const& bad : forbidden) {
        auto problem = env_var_name_problem(bad);
        TEST_CHECK(!problem.empty());
        TEST_CHECK(!is_valid_env_var_name(bad));
        // Error message must NEVER echo a literal secret back to the user or logs
        // (known constant reserved identifier CLOUDSYNC_MANAGED_MASTER is named explicitly to match ui_language.h).
        if (bad.size() >= 6 && bad != L"CLOUDSYNC_MANAGED_MASTER") {
            TEST_CHECK(problem.find(bad) == std::wstring::npos);
        }
    }
    TEST_CHECK(env_var_name_problem(L"CLOUDSYNC_MANAGED_MASTER") ==
               L"CLOUDSYNC_MANAGED_MASTER is reserved and cannot be used for cloud drive credentials.");

    // 13. Valid env var names accepted
    for (wchar_t const* good : {
             L"CLOUDSYNC_ONEDRIVE_REFRESH_TOKEN",
             L"CLOUDSYNC_DRIVE_CLIENT_ID",
             L"_PRIVATE_TOKEN_2",
             L"A",
             L"my_var_99"}) {
        TEST_CHECK(env_var_name_problem(good).empty());
        TEST_CHECK(is_valid_env_var_name(good));
    }

    // 14. Builder throws if draft contains a literal secret in env-var field
    OneDriveConfigDraft badOd;
    badOd.client_id = L"client-123";
    badOd.refresh_token_env = L"Bearer super_secret_token";
    bool threw = false;
    try {
        (void)build_onedrive_json(badOd);
    } catch (std::invalid_argument const& e) {
        threw = true;
        TEST_CHECK(std::string(e.what()).find("super_secret_token") == std::string::npos);
    }
    TEST_CHECK(threw);

    // 15. Parser rejects inline secrets in options & literal JWT in credentials
    std::wstring parseErr;
    TEST_CHECK(!parse_onedrive_json(
        "{\"backend\":\"onedrive\",\"processor_family\":\"cloudsync\",\"options\":{\"access_token\":\"raw-secret\"},\"credentials\":{\"access_token\":\"TOK\"}}",
        &parseErr).has_value());
    TEST_CHECK(!parse_onedrive_json(
        "{\"backend\":\"onedrive\",\"processor_family\":\"cloudsync\",\"options\":{},\"credentials\":{\"access_token\":\"eyJabc.def.ghi\"}}",
        &parseErr).has_value());
    TEST_CHECK(!parse_google_drive_json(
        "{\"backend\":\"google-drive\",\"processor_family\":\"cloudsync\",\"options\":{\"root_id\":\"root\"},\"credentials\":{\"access_token\":\"Bearer abc\"}}",
        &parseErr).has_value());
}

void test_provider_field_validation() {
    using namespace cloud_drive_config_ui;

    // 16. OneDrive account_type & tenant validation
    TEST_CHECK(is_valid_onedrive_account_type(L"auto"));
    TEST_CHECK(is_valid_onedrive_account_type(L"personal"));
    TEST_CHECK(is_valid_onedrive_account_type(L"business"));
    TEST_CHECK(!is_valid_onedrive_account_type(L"enterprise"));
    TEST_CHECK(!is_valid_onedrive_account_type(L""));

    TEST_CHECK(is_valid_onedrive_tenant(L"common"));
    TEST_CHECK(is_valid_onedrive_tenant(L"consumers"));
    TEST_CHECK(is_valid_onedrive_tenant(L"organizations"));
    TEST_CHECK(is_valid_onedrive_tenant(L"12345678-9abc-def0-1234-56789abcdef0"));
    TEST_CHECK(!is_valid_onedrive_tenant(L"contoso.onmicrosoft.com"));
    TEST_CHECK(!is_valid_onedrive_tenant(L"12345678-9abc-def0-1234-56789abcdefz"));

    // 17. OneDrive root path validation (matches src/onedrive/mod.rs)
    TEST_CHECK(onedrive_root_problem(L"").empty());
    TEST_CHECK(onedrive_root_problem(L"Documents/Work/2026").empty());
    TEST_CHECK(!onedrive_root_problem(L"/leading").empty());
    TEST_CHECK(!onedrive_root_problem(L"trailing/").empty());
    TEST_CHECK(!onedrive_root_problem(L"a//b").empty());
    TEST_CHECK(!onedrive_root_problem(L"a\\b").empty());
    TEST_CHECK(!onedrive_root_problem(L"a/../b").empty());
    TEST_CHECK(!onedrive_root_problem(L"NUL.txt").empty());
    TEST_CHECK(!onedrive_root_problem(L"desktop.ini").empty());
    TEST_CHECK(!onedrive_root_problem(L"~$temp.docx").empty());
    TEST_CHECK(!onedrive_root_problem(L".lock").empty());
    TEST_CHECK(!onedrive_root_problem(L"dir/_vti_cnf").empty());
    TEST_CHECK(!onedrive_root_problem(L".CloudSync-Work").empty());
    TEST_CHECK(!onedrive_root_problem(L"trailingdot.").empty());

    // 18. OneDrive drive_id & client_id requirement for refresh_token
    TEST_CHECK(is_valid_onedrive_id(L"b!Drive123"));
    TEST_CHECK(!is_valid_onedrive_id(L".."));
    TEST_CHECK(!is_valid_onedrive_id(L"drive/bad"));
    TEST_CHECK(!is_valid_onedrive_id(L"drive?q=1"));
    TEST_CHECK(!is_valid_onedrive_id(L"drive%20"));

    OneDriveConfigDraft missingClientId;
    missingClientId.use_access_token = false;
    missingClientId.client_id.clear();
    TEST_CHECK(!validate_onedrive_draft(missingClientId).empty());

    // 19. OneDrive parser rejects client_secret without refresh_token
    std::wstring err;
    TEST_CHECK(!parse_onedrive_json(
        "{\"backend\":\"onedrive\",\"processor_family\":\"cloudsync\",\"options\":{},\"credentials\":{\"access_token\":\"OD_A\",\"client_secret\":\"OD_S\"}}",
        &err).has_value());

    // 20. Google Drive root_id, drive_id, and exact credential shapes
    TEST_CHECK(is_valid_google_drive_id(L"root"));
    TEST_CHECK(is_valid_google_drive_id(L"1AbC-dEf_09"));
    TEST_CHECK(!is_valid_google_drive_id(L""));
    TEST_CHECK(!is_valid_google_drive_id(L"bad/id"));
    TEST_CHECK(!is_valid_google_drive_id(L"bad id"));
    TEST_CHECK(!is_valid_google_drive_id(L"bad.id"));
    TEST_CHECK(!is_valid_google_drive_id(std::wstring(257, L'a')));

    TEST_CHECK(!parse_google_drive_json(
        "{\"backend\":\"google-drive\",\"processor_family\":\"cloudsync\",\"options\":{\"root_id\":\"root\"},\"credentials\":{\"client_id\":\"A\",\"refresh_token\":\"B\"}}",
        &err).has_value());
    TEST_CHECK(!parse_google_drive_json(
        "{\"backend\":\"google-drive\",\"processor_family\":\"cloudsync\",\"options\":{\"root_id\":\"root\",\"extra\":\"1\"},\"credentials\":{\"access_token\":\"A\"}}",
        &err).has_value());
    TEST_CHECK(!parse_google_drive_json(
        "{\"backend\":\"onedrive\",\"processor_family\":\"cloudsync\",\"options\":{\"root_id\":\"root\"},\"credentials\":{\"access_token\":\"A\"}}",
        &err).has_value());
}

void test_path_overlap_and_folder_rules() {
    using namespace cloud_drive_config_ui;

    const std::wstring syncRoot = L"C:\\Users\\Alice\\Documents\\CloudSync";
    const std::wstring indexDir = L"C:\\Users\\Alice\\AppData\\Local\\CloudSync\\OneDrive\\default";

    // 21. Reject JSON inside sync folder (case-insensitive, forward slashes, traversal)
    TEST_CHECK(!validate_config_output_path(
        L"C:\\Users\\Alice\\Documents\\CloudSync\\onedrive.json", syncRoot, indexDir).empty());
    TEST_CHECK(!validate_config_output_path(
        L"c:\\users\\alice\\documents\\cloudsync\\sub\\onedrive.json", syncRoot, indexDir).empty());
    TEST_CHECK(!validate_config_output_path(
        L"C:/Users/Alice/Documents/CloudSync/onedrive.json", syncRoot, indexDir).empty());
    TEST_CHECK(!validate_config_output_path(
        L"C:\\Users\\Alice\\Documents\\Other\\..\\CloudSync\\onedrive.json", syncRoot, indexDir).empty());

    // 22. Reject JSON inside index directory (case-insensitive)
    TEST_CHECK(!validate_config_output_path(
        L"c:\\users\\alice\\appdata\\local\\cloudsync\\onedrive\\default\\onedrive.json", syncRoot, indexDir).empty());
    TEST_CHECK(!validate_config_output_path(
        L"C:\\Users\\Alice\\AppData\\Local\\CloudSync\\OneDrive\\default\\nested\\cfg.json", syncRoot, indexDir).empty());

    // 23. Reject relative path and non-.json extension
    TEST_CHECK(!validate_config_output_path(L"onedrive.json", syncRoot, indexDir).empty());
    TEST_CHECK(!validate_config_output_path(L"C:\\Configs\\onedrive.txt", syncRoot, indexDir).empty());

    // 24. Accept valid external JSON path (including sibling prefix without false positive!)
    TEST_CHECK(validate_config_output_path(
        L"C:\\Users\\Alice\\Documents\\CloudSyncConfigs\\onedrive.json", syncRoot, indexDir).empty());
    TEST_CHECK(validate_config_output_path(
        L"C:\\Users\\Alice\\AppData\\Local\\CloudSync\\configs\\onedrive.JSON", syncRoot, indexDir).empty());

    // 25. Default OneDrive external index recommendation
    auto recIdx = default_onedrive_index_directory(L"C:\\Users\\Alice\\AppData\\Local", L"work-od");
    TEST_CHECK(recIdx == L"C:\\Users\\Alice\\AppData\\Local\\CloudSync\\OneDrive\\work-od");
    auto defaultRecIdx = default_onedrive_index_directory(L"C:\\Users\\Alice\\AppData\\Local", L"");
    TEST_CHECK(defaultRecIdx == L"C:\\Users\\Alice\\AppData\\Local\\CloudSync\\OneDrive\\default");

    // 26. setup_ui::folder_problem enforces external index & non-overlapping config for OneDrive
    namespace fs = std::filesystem;
    auto tempBase = fs::temp_directory_path() / L"cloudsync_ui1_test_folder_rules";
    std::error_code ec;
    fs::remove_all(tempBase, ec);
    auto realSync = tempBase / L"sync";
    auto realExternalIdx = tempBase / L"od-index";
    auto realExternalCfg = tempBase / L"configs" / L"onedrive.json";
    fs::create_directories(realSync, ec);
    fs::create_directories(realExternalIdx, ec);
    fs::create_directories(realExternalCfg.parent_path(), ec);

    setup_ui::Values odVals;
    odVals.mode_chosen = true;
    odVals.mode = setup_ui::Mode::OneDrive;
    odVals.local_folder = realSync.wstring();
    odVals.storage_config = realExternalCfg.wstring();

    // Internal .cloudsync-work\index must be REJECTED for OneDrive
    odVals.state_folder = setup_ui::default_index_directory(realSync.wstring());
    TEST_CHECK(!setup_ui::folder_problem(odVals).empty());

    // External index + external config must be ACCEPTED for OneDrive
    odVals.state_folder = realExternalIdx.wstring();
    TEST_CHECK(setup_ui::folder_problem(odVals).empty());

    // Config inside sync folder must be REJECTED for OneDrive & Google Drive
    odVals.storage_config = (realSync / L"onedrive.json").wstring();
    TEST_CHECK(!setup_ui::folder_problem(odVals).empty());

    setup_ui::Values gdVals;
    gdVals.mode_chosen = true;
    gdVals.mode = setup_ui::Mode::GoogleDrive;
    gdVals.local_folder = realSync.wstring();
    gdVals.state_folder = realExternalIdx.wstring();
    gdVals.storage_config = (realExternalIdx / L"google-drive.json").wstring();
    TEST_CHECK(!setup_ui::folder_problem(gdVals).empty());
    gdVals.storage_config = (tempBase / L"configs" / L"google-drive.json").wstring();
    TEST_CHECK(setup_ui::folder_problem(gdVals).empty());

    fs::remove_all(tempBase, ec);
}

void test_live_env_var_presence_and_file_round_trip() {
    using namespace cloud_drive_config_ui;

    // 27. Live env-var presence checks (without exposing secret values)
    const std::wstring varName = L"CLOUDSYNC_UI1_UNIT_TEST_TOKEN_PRESENT";
    const std::wstring emptyVarName = L"CLOUDSYNC_UI1_UNIT_TEST_TOKEN_EMPTY";
    const std::wstring missingVarName = L"CLOUDSYNC_UI1_UNIT_TEST_TOKEN_MISSING";
    ::SetEnvironmentVariableW(missingVarName.c_str(), nullptr);

    TEST_CHECK(!check_env_var_present(missingVarName));
    TEST_CHECK(!check_env_var_present(L"Bearer not_a_var_name"));
    TEST_CHECK(!check_env_var_present(L"eyJ.not.valid"));

    {
        ScopedEnvVar presentGuard(varName, L"opaque-dummy-test-token");
        ScopedEnvVar emptyGuard(emptyVarName, L"");
        TEST_CHECK(check_env_var_present(varName));
        TEST_CHECK(!check_env_var_present(emptyVarName));

        // 28. File save + inspect_config_file_env_vars for OneDrive & Google Drive
        namespace fs = std::filesystem;
        auto tempDir = fs::temp_directory_path() / L"cloudsync_ui1_test_env_inspect";
        std::error_code ec;
        fs::remove_all(tempDir, ec);

        OneDriveConfigDraft od;
        od.client_id = L"client-id-abc";
        od.refresh_token_env = varName;
        od.client_secret_env = missingVarName;
        auto odPath = tempDir / L"onedrive.json";
        std::wstring ioErr;
        TEST_CHECK(save_json_file(odPath, build_onedrive_json(od), ioErr));
        TEST_CHECK(ioErr.empty());

        std::wstring inspectErr;
        auto odStatuses = inspect_config_file_env_vars(onedrive_mode, odPath, &inspectErr);
        TEST_CHECK(inspectErr.empty());
        TEST_CHECK(odStatuses.size() == 2);
        if (odStatuses.size() == 2) {
            TEST_CHECK(odStatuses[0].credential_key == L"refresh_token" && odStatuses[0].present);
            TEST_CHECK(odStatuses[1].credential_key == L"client_secret" && !odStatuses[1].present);
        }

        GoogleDriveConfigDraft gd;
        gd.use_access_token = true;
        gd.access_token_env = varName;
        auto gdPath = tempDir / L"google-drive.json";
        TEST_CHECK(save_json_file(gdPath, build_google_drive_json(gd), ioErr));
        auto gdStatuses = inspect_config_file_env_vars(google_drive_mode, gdPath, &inspectErr);
        TEST_CHECK(inspectErr.empty());
        TEST_CHECK(gdStatuses.size() == 1);
        if (gdStatuses.size() == 1) {
            TEST_CHECK(gdStatuses[0].credential_key == L"access_token" && gdStatuses[0].present);
        }

        fs::remove_all(tempDir, ec);
    }

    // After ScopedEnvVar destructs, variable is gone
    TEST_CHECK(!check_env_var_present(varName));

    // 28b. Live registry fallback reads HKCU/HKLM environment key and propagates into process PEB
    {
        const std::wstring regVar = L"CLOUDSYNC_UI1_UNIT_TEST_REG_FALLBACK";
        const std::wstring tmpSubKey = L"Software\\CloudSyncUnitTestEnvFallbackTmp";
        ::SetEnvironmentVariableW(regVar.c_str(), nullptr);
        HKEY hKey = nullptr;
        if (::RegCreateKeyExW(HKEY_CURRENT_USER, tmpSubKey.c_str(), 0, nullptr, 0,
                              KEY_WRITE | KEY_READ, nullptr, &hKey, nullptr) == ERROR_SUCCESS) {
            const std::wstring dummyVal = L"dummy-registry-token";
            const DWORD byteLen = static_cast<DWORD>((dummyVal.size() + 1) * sizeof(wchar_t));
            ::RegSetValueExW(hKey, regVar.c_str(), 0, REG_SZ,
                             reinterpret_cast<BYTE const*>(dummyVal.c_str()), byteLen);
            ::RegCloseKey(hKey);

            TEST_CHECK(::GetEnvironmentVariableW(regVar.c_str(), nullptr, 0) == 0);
            TEST_CHECK(detail::sync_registry_env_var_into_process(
                regVar, HKEY_CURRENT_USER, tmpSubKey.c_str(), nullptr, nullptr));
            TEST_CHECK(::GetEnvironmentVariableW(regVar.c_str(), nullptr, 0) > 1);

            ::SetEnvironmentVariableW(regVar.c_str(), nullptr);
            ::RegDeleteKeyW(HKEY_CURRENT_USER, tmpSubKey.c_str());
        }
    }
}

void test_safety_defaults_copy() {
    // 29. Verify OneDrive & Google Drive safety defaults copy
    auto odDel = setup_ui::deletion_effect(setup_ui::Mode::OneDrive, true);
    auto gdDel = setup_ui::deletion_effect(setup_ui::Mode::GoogleDrive, true);
    TEST_CHECK(odDel.find(L"Off") != std::wstring::npos);
    TEST_CHECK(gdDel.find(L"Off") != std::wstring::npos);

    auto odDemand = setup_ui::on_demand_effect(setup_ui::Mode::OneDrive, true, true);
    auto gdDemand = setup_ui::on_demand_effect(setup_ui::Mode::GoogleDrive, true, true);
    TEST_CHECK(odDemand.find(L"Off") != std::wstring::npos);
    TEST_CHECK(gdDemand.find(L"Off") != std::wstring::npos);

    auto odConflict = setup_ui::conflict_effect(setup_ui::Mode::OneDrive, true);
    auto gdConflict = setup_ui::conflict_effect(setup_ui::Mode::GoogleDrive, true);
    TEST_CHECK(odConflict.find(L"Keep both copies") != std::wstring::npos);
    TEST_CHECK(gdConflict.find(L"Keep both copies") != std::wstring::npos);
}

void test_wizard_intent_and_app_origin_helpers() {
    using setup_ui::CloudDriveAppChoice;
    using setup_ui::ConfigIntent;
    using setup_ui::Mode;

    TEST_CHECK(setup_ui::default_config_intent(L"") == ConfigIntent::CreateNew);
    TEST_CHECK(setup_ui::default_config_intent(L"   \t\r\n ") == ConfigIntent::CreateNew);
    TEST_CHECK(setup_ui::default_config_intent(L"C:\\CloudSync\\onedrive.json") == ConfigIntent::ImportExisting);

    // Without compile-time official Client ID macros, no fake app ID is advertised.
    TEST_CHECK(!cloud_drive_config_ui::has_official_app(cloud_drive_config_ui::onedrive_mode));
    TEST_CHECK(!cloud_drive_config_ui::has_official_app(cloud_drive_config_ui::google_drive_mode));
    TEST_CHECK(!cloud_drive_config_ui::has_official_app(0));
    TEST_CHECK(std::wstring_view(cloud_drive_config_ui::official_onedrive_client_id()).empty());
    TEST_CHECK(std::wstring_view(cloud_drive_config_ui::official_google_drive_client_id()).empty());
    TEST_CHECK(setup_ui::default_cloud_drive_app_choice(Mode::OneDrive) == CloudDriveAppChoice::CustomApp);
    TEST_CHECK(setup_ui::default_cloud_drive_app_choice(Mode::GoogleDrive) == CloudDriveAppChoice::CustomApp);

    const std::wstring_view entra = cloud_drive_config_ui::app_registration_portal_url(cloud_drive_config_ui::onedrive_mode);
    const std::wstring_view gcp = cloud_drive_config_ui::app_registration_portal_url(cloud_drive_config_ui::google_drive_mode);
    TEST_CHECK(entra.starts_with(L"https://portal.azure.com/"));
    TEST_CHECK(gcp.starts_with(L"https://console.cloud.google.com/"));
    TEST_CHECK(std::wstring_view(cloud_drive_config_ui::app_registration_portal_url(0)).empty());
}

} // namespace

static void test_shared_processor_and_no_clobber(){
    using namespace cloud_drive_config_ui;
    const auto g=std::string(R"({"backend":"google-drive","processor_family":"cloudsync","options":{"root_id":"root","transform_encrypt":"true","transform_rules":"[]"},"credentials":{"access_token":"GD_TOKEN","transform_crypt_password":"CS_KEY"}})");
    const auto o=std::string(R"({"backend":"onedrive","processor_family":"cloudsync","options":{"account_type":"auto","transform_encrypt":"true","transform_compress":"zstd"},"credentials":{"access_token":"OD_TOKEN","transform_crypt_password":"CS_KEY"}})");
    std::wstring error;auto gd=parse_google_drive_json(g,&error);auto od=parse_onedrive_json(o,&error);TEST_CHECK(gd.has_value());TEST_CHECK(od.has_value());
    if(gd&&od){auto gd2=parse_google_drive_json(build_google_drive_json(*gd),&error);auto od2=parse_onedrive_json(build_onedrive_json(*od),&error);TEST_CHECK(gd2&&gd2->shared.options==gd->shared.options&&gd2->shared.credentials==gd->shared.credentials);TEST_CHECK(od2&&od2->shared.options==od->shared.options&&od2->shared.credentials==od->shared.credentials);}
    TEST_CHECK(!parse_google_drive_json(R"({"backend":"google-drive","processor_family":"cloudsync","options":{"root_id":"root","transform_crypt_password":"bad inline"},"credentials":{"access_token":"GD_TOKEN"}})",&error));
    TEST_CHECK(!parse_google_drive_json(R"({"backend":"google-drive","processor_family":"cloudsync","options":{"root_id":"root","transform_encrypt":"true"},"credentials":{"access_token":"GD_TOKEN"}})",&error));
    TEST_CHECK(!parse_google_drive_json(R"({"backend":"google-drive","processor_family":"restic","options":{"root_id":"root"},"credentials":{"access_token":"GD_TOKEN"}})",&error));
    auto root=std::filesystem::temp_directory_path()/(L"cs-family-ui-"+std::to_wstring(GetCurrentProcessId())+L"-"+std::to_wstring(GetTickCount64()));std::filesystem::create_directory(root);auto path=root/L"gd.json";
    TEST_CHECK(save_json_file(path,g,error));TEST_CHECK(!save_json_file(path,o,error));TEST_CHECK(read_json_file(path,error)==g);
    TEST_CHECK(!save_json_file(path,o,error,g));TEST_CHECK(read_json_file(path,error)==g);
    auto updated=g;updated.replace(updated.find("GD_TOKEN"),8,"GD_NEW");TEST_CHECK(save_json_file(path,updated,error,g));TEST_CHECK(read_json_file(path,error)==updated);
    TEST_CHECK(!save_json_file(path,g,error,g));TEST_CHECK(read_json_file(path,error)==updated);
    std::filesystem::remove(path);std::filesystem::remove(root);
}
static void test_shared_connection_security_roundtrips(){
    using namespace cloud_drive_config_ui;
    using namespace connection_security_ui;
    auto defaults=Settings{};
    TEST_CHECK(!defaults.flags[0]&&defaults.flags[1]&&!defaults.flags[2]&&!defaults.flags[3]);
    std::wstring error;
    auto legacyOD=parse_onedrive_json(R"({"backend":"onedrive","processor_family":"cloudsync","options":{},"credentials":{"access_token":"DUMMY_OD_TOKEN"}})",&error);
    auto legacyGD=parse_google_drive_json(R"({"backend":"google-drive","processor_family":"cloudsync","options":{"root_id":"root"},"credentials":{"access_token":"DUMMY_GD_TOKEN"}})",&error);
    TEST_CHECK(legacyOD&&legacyOD->security==defaults);
    TEST_CHECK(legacyGD&&legacyGD->security==defaults);
    for(unsigned bits=0;bits<16;++bits){
        Settings values;
        for(size_t i=0;i<keys.size();++i)values.flags[i]=(bits&(1u<<i))!=0;
        OneDriveConfigDraft od;od.use_access_token=true;od.security=values;
        GoogleDriveConfigDraft gd;gd.use_access_token=true;gd.security=values;
        auto o=parse_onedrive_json(build_onedrive_json(od),&error);
        auto g=parse_google_drive_json(build_google_drive_json(gd),&error);
        TEST_CHECK(o&&o->security==values);
        TEST_CHECK(g&&g->security==values);
        Options settings;
        write_options(settings,values,Transport::Http);
        TEST_CHECK(from_options(settings)==values);
        auto args=native_cli_arguments(values);
        std::wstring expected;
        constexpr wchar_t const* nativeFlags[]={L" --ignore-tls-certificate-errors=",L" --follow-redirects=",L" --allow-cross-domain-redirects=",L" --allow-credential-forwarding="};
        for(size_t i=0;i<keys.size();++i){expected+=nativeFlags[i];expected+=values.flags[i]?L"true":L"false";}
        TEST_CHECK(args==expected);
        auto previous=settings;
        write_options(settings,defaults,Transport::Ssh);
        TEST_CHECK(settings.at(keys[0])==L"false");
        for(size_t i=1;i<keys.size();++i)TEST_CHECK(settings.at(keys[i])==previous.at(keys[i]));
        write_options(settings,values,Transport::NoTls);
        TEST_CHECK(settings.at(keys[0])==L"false");
        Options wpsOld=previous;wpsOld[L"scope"]=L"drive";
        Options wpsNext=previous;wpsNext[L"scope"]=L"drive";
        TEST_CHECK(!cloudsync::wps_existing_edit::has_advanced(wpsOld,{{L"cookie",L"DUMMY_COOKIE"}}));
        auto wps=cloudsync::wps_existing_edit::preserve(wpsOld,{{L"cookie",L"DUMMY_COOKIE"}},wpsNext,{{L"cookie",L"DUMMY_NEW_COOKIE"}},false);
        TEST_CHECK(from_options(wps.options)==values);
    }
    TEST_CHECK(!parse_google_drive_json(R"({"backend":"google-drive","processor_family":"cloudsync","options":{"root_id":"root","follow_redirects":"yes"},"credentials":{"access_token":"DUMMY_GD_TOKEN"}})",&error));
    TEST_CHECK(!parse_onedrive_json(R"({"backend":"onedrive","processor_family":"cloudsync","options":{},"credentials":{"access_token":"DUMMY_OD_TOKEN","allow_cross_domain_redirects":"DUMMY_FLAG"}})",&error));
}
int main() {
    test_persisted_mode_and_combo_mapping();
    test_onedrive_json_round_trip();
    test_google_drive_json_round_trip();
    test_secret_in_env_field_rejection();
    test_provider_field_validation();
    test_path_overlap_and_folder_rules();
    test_live_env_var_presence_and_file_round_trip();
    test_safety_defaults_copy();
    test_wizard_intent_and_app_origin_helpers();
    test_shared_processor_and_no_clobber();
    test_shared_connection_security_roundtrips();

    std::cout << "cloud_drive_config_test: " << g_passed << " checks passed, " << g_failed << " failed.\n";
    return g_failed == 0 ? 0 : 1;
}
