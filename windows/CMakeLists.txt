cmake_minimum_required(VERSION 3.24)
project(CloudSyncDesktop LANGUAGES C CXX RC)
add_library(CloudSyncBlake3 STATIC ../native/cloudsync_blake3.c)
target_compile_features(CloudSyncBlake3 PRIVATE c_std_11)
if(MSVC_C_ARCHITECTURE_ID STREQUAL "x64")
    target_sources(CloudSyncBlake3 PRIVATE ../native/blake3/blake3_sse41.c ../native/blake3/blake3_avx2.c)
    target_compile_options(CloudSyncBlake3 PRIVATE /arch:AVX2)
else()
    target_sources(CloudSyncBlake3 PRIVATE ../native/blake3/blake3_portable.c)
    if(MSVC_C_ARCHITECTURE_ID MATCHES "ARM64")
        target_sources(CloudSyncBlake3 PRIVATE ../native/blake3/blake3_neon.c)
    endif()
endif()
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(MSVC)
    add_compile_options(/MP)
    # Check the target, not the host. The installer gates all shipped x64 code.
    if(MSVC_CXX_ARCHITECTURE_ID STREQUAL "x64")
        add_compile_options($<$<COMPILE_LANGUAGE:CXX>:/arch:AVX2>)
    endif()
endif()
# Optional local build label, independent of the public product/update version.
set(CLOUDSYNC_LOCAL_BUILD_ID "" CACHE STRING "Optional local CloudSync build identity")
if(NOT "${CLOUDSYNC_LOCAL_BUILD_ID}" STREQUAL "")
    if(NOT "${CLOUDSYNC_LOCAL_BUILD_ID}" MATCHES "^alpha-([1-9][0-9]*)-([0-9A-F]+)$")
        message(FATAL_ERROR "Invalid local CloudSync build identity format")
    endif()
    string(LENGTH "${CMAKE_MATCH_1}" CLOUDSYNC_LOCAL_BUILD_COUNT_LENGTH)
    string(LENGTH "${CMAKE_MATCH_2}" CLOUDSYNC_LOCAL_BUILD_HASH_LENGTH)
    if(CLOUDSYNC_LOCAL_BUILD_COUNT_LENGTH GREATER 6 OR NOT CLOUDSYNC_LOCAL_BUILD_HASH_LENGTH EQUAL 12)
        message(FATAL_ERROR "Invalid local CloudSync build identity bounds")
    endif()
endif()
if(CMAKE_HOST_SYSTEM_PROCESSOR MATCHES "ARM64|aarch64")
    set(WINAPP_ARCH arm64)
else()
    set(WINAPP_ARCH x64)
endif()
find_program(WINAPP_CLI winapp)
if(NOT WINAPP_CLI)
    set(WINAPP_DIR "${CMAKE_CURRENT_BINARY_DIR}/winapp-tools")
    set(WINAPP_CLI "${WINAPP_DIR}/winapp.exe")
    if(NOT EXISTS "${WINAPP_CLI}")
        file(DOWNLOAD "https://github.com/microsoft/WinAppCli/releases/download/v0.8.0/winappcli-${WINAPP_ARCH}.zip"
             "${CMAKE_CURRENT_BINARY_DIR}/winappcli.zip" TLS_VERIFY ON STATUS DOWNLOAD_STATUS)
        list(GET DOWNLOAD_STATUS 0 DOWNLOAD_CODE)
        if(NOT DOWNLOAD_CODE EQUAL 0)
            message(FATAL_ERROR "Windows App SDK tools download failed: ${DOWNLOAD_STATUS}")
        endif()
        file(ARCHIVE_EXTRACT INPUT "${CMAKE_CURRENT_BINARY_DIR}/winappcli.zip" DESTINATION "${WINAPP_DIR}")
    endif()
endif()
if(NOT EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/.winapp/include/winrt/Microsoft.UI.Xaml.h")
    execute_process(COMMAND "${WINAPP_CLI}" restore WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}" COMMAND_ERROR_IS_FATAL ANY)
endif()
file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/../Cargo.toml" VERSION_LINE REGEX "^version = \"[0-9]+\\.[0-9]+\\.[0-9]+\"$")
string(REGEX MATCH "[0-9]+\\.[0-9]+\\.[0-9]+" CLOUDSYNC_VERSION "${VERSION_LINE}")
if(NOT CLOUDSYNC_VERSION)
    message(FATAL_ERROR "Cannot determine CloudSync version")
endif()
string(REPLACE "." "," CLOUDSYNC_VERSION_COMMAS "${CLOUDSYNC_VERSION}.0")
set(ASSET_DIR "${CMAKE_CURRENT_BINARY_DIR}/assets")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/assets/make-assets.ps1"
    "${CMAKE_CURRENT_SOURCE_DIR}/assets/make-large-file-split-icon.ps1"
    "${CMAKE_CURRENT_SOURCE_DIR}/assets/make-index-folder-icon.ps1"
    "${CMAKE_CURRENT_SOURCE_DIR}/assets/cloudsync-icon-master.png"
    "${CMAKE_CURRENT_SOURCE_DIR}/assets/cloudsync-icon-small.png")
set(CLOUDSYNC_ASSETS_NEEDED TRUE)
if(EXISTS "${ASSET_DIR}/cloudsync.ico" AND EXISTS "${ASSET_DIR}/wizard.bmp" AND EXISTS "${ASSET_DIR}/index-folder.ico" AND EXISTS "${ASSET_DIR}/sync-root-folder.ico")
    set(CLOUDSYNC_ASSETS_NEEDED FALSE)
    foreach(ASSET_DEP
        "${CMAKE_CURRENT_SOURCE_DIR}/assets/make-assets.ps1"
        "${CMAKE_CURRENT_SOURCE_DIR}/assets/make-large-file-split-icon.ps1"
    "${CMAKE_CURRENT_SOURCE_DIR}/assets/make-index-folder-icon.ps1"
        "${CMAKE_CURRENT_SOURCE_DIR}/assets/cloudsync-icon-master.png"
        "${CMAKE_CURRENT_SOURCE_DIR}/assets/cloudsync-icon-small.png")
        if(EXISTS "${ASSET_DEP}" AND "${ASSET_DEP}" IS_NEWER_THAN "${ASSET_DIR}/cloudsync.ico")
            set(CLOUDSYNC_ASSETS_NEEDED TRUE)
        endif()
    endforeach()
endif()
if(CLOUDSYNC_ASSETS_NEEDED)
    execute_process(COMMAND powershell.exe -NoProfile -ExecutionPolicy Bypass -File
        "${CMAKE_CURRENT_SOURCE_DIR}/assets/make-assets.ps1" -OutputDirectory "${ASSET_DIR}"
        COMMAND_ERROR_IS_FATAL ANY)
endif()
set(CLOUDSYNC_ICON "${ASSET_DIR}/cloudsync.ico")
configure_file(assets/app.rc.in "${CMAKE_CURRENT_BINARY_DIR}/app.rc" @ONLY)
# Track every embedded ICO, including menu verbs and processor commands.
file(STRINGS "${CMAKE_CURRENT_BINARY_DIR}/app.rc" CLOUDSYNC_ICON_ROWS REGEX "^[0-9]+ ICON ")
set(CLOUDSYNC_RESOURCE_ICONS "")
foreach(row IN LISTS CLOUDSYNC_ICON_ROWS)
    string(REGEX REPLACE "^[0-9]+ ICON \"([^\"]+)\".*" "\\1" icon_path "${row}")
    list(APPEND CLOUDSYNC_RESOURCE_ICONS "${icon_path}")
endforeach()
set_source_files_properties("${CMAKE_CURRENT_BINARY_DIR}/app.rc" PROPERTIES OBJECT_DEPENDS "${CLOUDSYNC_RESOURCE_ICONS}")
add_executable(CloudSyncDesktop WIN32 main.cpp ui_language.cpp ../native/signature.cpp app.manifest "${CMAKE_CURRENT_BINARY_DIR}/app.rc")
target_link_libraries(CloudSyncDesktop PRIVATE CloudSyncBlake3)
target_compile_definitions(CloudSyncDesktop PRIVATE UNICODE _UNICODE NOMINMAX WIN32_LEAN_AND_MEAN CLOUDSYNC_UI_LANGUAGE_EXTERNAL_IMPL CLOUDSYNC_VERSION=L\"${CLOUDSYNC_VERSION}\")
if(NOT "${CLOUDSYNC_LOCAL_BUILD_ID}" STREQUAL "")
    target_compile_definitions(CloudSyncDesktop PRIVATE CLOUDSYNC_LOCAL_BUILD_ID=L\"${CLOUDSYNC_LOCAL_BUILD_ID}\")
endif()
# The Debug configuration can use the redistributable /MD runtime, which
# does not define _DEBUG. Keep the diagnostic paired with Rust debug_assertions.
target_compile_definitions(CloudSyncDesktop PRIVATE "$<$<CONFIG:Debug>:CLOUDSYNC_DEBUG_WPS_PROBE>")
target_compile_options(CloudSyncDesktop PRIVATE /bigobj /utf-8 /W4)
# cmake -S windows -B windows/build -DCLOUDSYNC_FAST_DEBUG=ON
# cmake --build windows/build --config Debug --target CloudSyncDesktop
option(CLOUDSYNC_USE_PCH "Use precompiled headers for CloudSyncDesktop (Debug & Release)" ON)
option(CLOUDSYNC_FAST_DEBUG "Deprecated alias for CLOUDSYNC_USE_PCH" OFF)
if(MSVC AND (CLOUDSYNC_USE_PCH OR CLOUDSYNC_FAST_DEBUG))
    target_precompile_headers(CloudSyncDesktop PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/pch.h")
    set_source_files_properties(../native/signature.cpp ui_language.cpp PROPERTIES SKIP_PRECOMPILE_HEADERS ON)
endif()
# Consume the explicitly supplied test pin for this configure only.
# Never add the definition to the normal or FirstUseTest targets. Automatic
# reconfigure without an explicit pin removes the dedicated target (fail closed).
set(SEED_ONLY_EXPLICIT_CLI_SHA "${CLOUDSYNC_WPS_SEED_ONLY_APPROVED_CLI_SHA}")
unset(CLOUDSYNC_WPS_SEED_ONLY_APPROVED_CLI_SHA CACHE)
unset(CLOUDSYNC_WPS_SEED_ONLY_APPROVED_CLI_SHA)
# No default approved external storage authority. This compile-time list must
# come from separate owner authorization, never from provider output or GUI.
set(SEED_ONLY_EXPLICIT_STORAGE_AUTHORITIES "${CLOUDSYNC_WPS_SEED_ONLY_APPROVED_STORAGE_AUTHORITIES}")
unset(CLOUDSYNC_WPS_SEED_ONLY_APPROVED_STORAGE_AUTHORITIES CACHE)
unset(CLOUDSYNC_WPS_SEED_ONLY_APPROVED_STORAGE_AUTHORITIES)
# Provider-signed dynamic mode is a separate one-time owner test input. Nothing
# here changes normal/default targets or accepts a storage URL from the UI.
set(SEED_ONLY_PROVIDER_SIGNED "${CLOUDSYNC_WPS_SEED_ONLY_PROVIDER_SIGNED_STORAGE}")
unset(CLOUDSYNC_WPS_SEED_ONLY_PROVIDER_SIGNED_STORAGE CACHE)
unset(CLOUDSYNC_WPS_SEED_ONLY_PROVIDER_SIGNED_STORAGE)
foreach(OWNER_FIELD PROFILE ROOT STATE FIXTURE FILE SHA BYTES VOLUME ROOT_FILEID STATE_FILEID PARENT_FILEID)
    set(SEED_ONLY_OWNER_${OWNER_FIELD} "${CLOUDSYNC_WPS_SEED_ONLY_OWNER_${OWNER_FIELD}}")
    unset(CLOUDSYNC_WPS_SEED_ONLY_OWNER_${OWNER_FIELD} CACHE)
    unset(CLOUDSYNC_WPS_SEED_ONLY_OWNER_${OWNER_FIELD})
endforeach()
# Historical one-shot owner-specific pending recovery is not distributable.
# Refuse even explicit old flags; do not silently fall through to upload/test.
set(SEED_ONLY_PENDING_RECOVERY "${CLOUDSYNC_WPS_PENDING_RECOVERY_ONLY}")
unset(CLOUDSYNC_WPS_PENDING_RECOVERY_ONLY CACHE)
unset(CLOUDSYNC_WPS_PENDING_RECOVERY_ONLY)
if(NOT SEED_ONLY_PENDING_RECOVERY STREQUAL "")
    message(FATAL_ERROR "Historical owner-specific pending recovery is retired; no replacement authority")
endif()
if(NOT SEED_ONLY_PROVIDER_SIGNED STREQUAL "")
    if(NOT SEED_ONLY_PROVIDER_SIGNED STREQUAL "1" OR SEED_ONLY_EXPLICIT_CLI_SHA STREQUAL "" OR NOT SEED_ONLY_EXPLICIT_STORAGE_AUTHORITIES STREQUAL "")
        message(FATAL_ERROR "Provider-signed mode requires an explicit dedicated companion and no static storage authority list")
    endif()
    if(NOT SEED_ONLY_OWNER_PROFILE MATCHES "^[A-Za-z0-9_-]+$" OR SEED_ONLY_OWNER_PROFILE STREQUAL "default" OR
       NOT SEED_ONLY_OWNER_FILE MATCHES "^[A-Za-z0-9][A-Za-z0-9._-]+$")
        message(FATAL_ERROR "Dedicated provider-signed owner fixture identity is invalid")
    endif()
    foreach(OWNER_PATH ROOT STATE FIXTURE)
        if(NOT SEED_ONLY_OWNER_${OWNER_PATH} MATCHES "^[A-Za-z]:/[A-Za-z0-9._/-]+$" OR SEED_ONLY_OWNER_${OWNER_PATH} MATCHES "(^|/)[.][.](/|$)|//|/$")
            message(FATAL_ERROR "Dedicated provider-signed fixture path must be an explicit ordinary absolute drive path")
        endif()
    endforeach()
    string(LENGTH "${SEED_ONLY_OWNER_SHA}" OWNER_SHA_LEN)
    if(NOT OWNER_SHA_LEN EQUAL 64 OR NOT SEED_ONLY_OWNER_SHA MATCHES "^[0-9A-F]+$" OR NOT SEED_ONLY_OWNER_BYTES MATCHES "^[1-9][0-9]*$" OR SEED_ONLY_OWNER_BYTES GREATER_EQUAL 20971520)
        message(FATAL_ERROR "Dedicated provider-signed fixture byte/hash identity is invalid")
    endif()
    string(LENGTH "${SEED_ONLY_OWNER_VOLUME}" OWNER_VOLUME_LEN)
    if(NOT OWNER_VOLUME_LEN EQUAL 16 OR NOT SEED_ONLY_OWNER_VOLUME MATCHES "^[0-9A-F]+$" OR SEED_ONLY_OWNER_VOLUME MATCHES "^0+$")
        message(FATAL_ERROR "Dedicated provider-signed expected volume identity is invalid")
    endif()
    foreach(OWNER_ID ROOT_FILEID STATE_FILEID PARENT_FILEID)
        string(LENGTH "${SEED_ONLY_OWNER_${OWNER_ID}}" OWNER_ID_LEN)
        if(NOT OWNER_ID_LEN EQUAL 32 OR NOT SEED_ONLY_OWNER_${OWNER_ID} MATCHES "^[0-9A-F]+$" OR SEED_ONLY_OWNER_${OWNER_ID} MATCHES "^0+$")
            message(FATAL_ERROR "Dedicated provider-signed expected directory FileID is invalid")
        endif()
    endforeach()
else()
    foreach(OWNER_FIELD PROFILE ROOT STATE FIXTURE FILE SHA BYTES VOLUME ROOT_FILEID STATE_FILEID PARENT_FILEID)
        if(NOT SEED_ONLY_OWNER_${OWNER_FIELD} STREQUAL "")
            message(FATAL_ERROR "Dedicated fixture tuple specified without explicit provider-signed mode")
        endif()
    endforeach()
endif()
if(NOT SEED_ONLY_EXPLICIT_STORAGE_AUTHORITIES STREQUAL "")
    if(SEED_ONLY_EXPLICIT_CLI_SHA STREQUAL "" OR
       NOT SEED_ONLY_EXPLICIT_STORAGE_AUTHORITIES MATCHES "^[a-z0-9.,-]+$" OR
       SEED_ONLY_EXPLICIT_STORAGE_AUTHORITIES MATCHES "(^,|,,|,$)")
        message(FATAL_ERROR "Dedicated WPS test requires exact owner-approved storage authority list")
    endif()
    string(REPLACE "," ";" SEED_ONLY_HOSTS "${SEED_ONLY_EXPLICIT_STORAGE_AUTHORITIES}")
    list(LENGTH SEED_ONLY_HOSTS SEED_ONLY_HOST_COUNT)
    if(SEED_ONLY_HOST_COUNT GREATER 4)
        message(FATAL_ERROR "Dedicated WPS test storage authority list exceeds bound")
    endif()
    set(SEED_ONLY_LAST_HOST "")
    foreach(SEED_ONLY_HOST IN LISTS SEED_ONLY_HOSTS)
        string(LENGTH "${SEED_ONLY_HOST}" SEED_ONLY_HOST_LEN)
        if(SEED_ONLY_HOST_LEN GREATER 253 OR NOT SEED_ONLY_HOST MATCHES "^[a-z0-9][a-z0-9.-]*[.][a-z0-9-]*[a-z][a-z0-9-]*$" OR
           (NOT SEED_ONLY_LAST_HOST STREQUAL "" AND NOT SEED_ONLY_LAST_HOST STRLESS SEED_ONLY_HOST))
            message(FATAL_ERROR "Dedicated WPS test requires canonical sorted unique storage hosts")
        endif()
        string(REPLACE "." ";" SEED_ONLY_LABELS "${SEED_ONLY_HOST}")
        foreach(SEED_ONLY_LABEL IN LISTS SEED_ONLY_LABELS)
            string(LENGTH "${SEED_ONLY_LABEL}" SEED_ONLY_LABEL_LEN)
            if(SEED_ONLY_LABEL_LEN GREATER 63 OR NOT SEED_ONLY_LABEL MATCHES "^[a-z0-9]([a-z0-9-]*[a-z0-9])?$")
                message(FATAL_ERROR "Dedicated WPS test storage DNS label invalid")
            endif()
        endforeach()
        set(SEED_ONLY_LAST_HOST "${SEED_ONLY_HOST}")
    endforeach()
endif()
if(NOT SEED_ONLY_EXPLICIT_CLI_SHA STREQUAL "")
    string(LENGTH "${SEED_ONLY_EXPLICIT_CLI_SHA}" SEED_ONLY_SHA_LEN)
    if(NOT SEED_ONLY_SHA_LEN EQUAL 64 OR NOT SEED_ONLY_EXPLICIT_CLI_SHA MATCHES "^[0-9A-F]+$")
        message(FATAL_ERROR "Dedicated WPS test requires exact uppercase SHA256")
    endif()
endif()
target_include_directories(CloudSyncDesktop PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/.winapp/include")
if(CMAKE_GENERATOR_PLATFORM STREQUAL "ARM64")
    set(APP_ARCH arm64)
else()
    set(APP_ARCH x64)
endif()
target_link_directories(CloudSyncDesktop PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/.winapp/lib/${APP_ARCH}")
target_link_libraries(CloudSyncDesktop PRIVATE WindowsApp OneCoreUap Microsoft.WindowsAppRuntime.Bootstrap ole32 shell32 advapi32 crypt32 gdi32 user32 wintrust bcrypt dwmapi winhttp ws2_32)
set(BOOTSTRAP_DLL "${CMAKE_CURRENT_SOURCE_DIR}/.winapp/bin/${APP_ARCH}/Microsoft.WindowsAppRuntime.Bootstrap.dll")
if(NOT EXISTS "${BOOTSTRAP_DLL}")
    message(FATAL_ERROR "Windows App Runtime bootstrapper was not restored")
endif()
add_custom_command(TARGET CloudSyncDesktop POST_BUILD COMMAND "${CMAKE_COMMAND}" -E copy_if_different
    "${BOOTSTRAP_DLL}" "$<TARGET_FILE_DIR:CloudSyncDesktop>")
set(WEBVIEW2_CORE_DLL "${CMAKE_CURRENT_SOURCE_DIR}/webview2/${APP_ARCH}/Microsoft.Web.WebView2.Core.dll")
set(WEBVIEW2_LOADER_DLL "${CMAKE_CURRENT_SOURCE_DIR}/.winapp/bin/${APP_ARCH}/WebView2Loader.dll")
if(EXISTS "${WEBVIEW2_CORE_DLL}")
    add_custom_command(TARGET CloudSyncDesktop POST_BUILD COMMAND "${CMAKE_COMMAND}" -E copy_if_different
        "${WEBVIEW2_CORE_DLL}" "$<TARGET_FILE_DIR:CloudSyncDesktop>")
endif()
if(EXISTS "${WEBVIEW2_LOADER_DLL}")
    add_custom_command(TARGET CloudSyncDesktop POST_BUILD COMMAND "${CMAKE_COMMAND}" -E copy_if_different
        "${WEBVIEW2_LOADER_DLL}" "$<TARGET_FILE_DIR:CloudSyncDesktop>")
endif()

# Isolated developer-only first-use runner: never default-build, install or package.
set(CLOUDSYNC_TEST_DISPOSABLE_SID "" CACHE STRING "Verified disposable Windows test principal SID; empty disables execution")
if(NOT CLOUDSYNC_TEST_DISPOSABLE_SID STREQUAL "" AND NOT CLOUDSYNC_TEST_DISPOSABLE_SID MATCHES "^S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+$")
    message(FATAL_ERROR "Invalid disposable first-use test principal SID")
endif()
# Separate normal selection settings helper candidate. It is not a fixture and
# is not a dependency of the existing default Desktop/package. A future
# approved normal install includes it only with its exact protected receipt.
add_executable(CloudSyncSelectionSettings WIN32 EXCLUDE_FROM_ALL managed_selection_settings_main.cpp app.manifest "${CMAKE_CURRENT_BINARY_DIR}/app.rc")
target_compile_definitions(CloudSyncSelectionSettings PRIVATE UNICODE _UNICODE NOMINMAX WIN32_LEAN_AND_MEAN)
target_compile_features(CloudSyncSelectionSettings PRIVATE cxx_std_20)
target_compile_options(CloudSyncSelectionSettings PRIVATE /bigobj /utf-8 /W4)
target_include_directories(CloudSyncSelectionSettings PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/.winapp/include")
target_link_directories(CloudSyncSelectionSettings PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/.winapp/lib/${APP_ARCH}")
target_link_libraries(CloudSyncSelectionSettings PRIVATE CloudSyncBlake3 WindowsApp OneCoreUap Microsoft.WindowsAppRuntime.Bootstrap ole32 shell32 advapi32 crypt32 gdi32 user32 wintrust bcrypt dwmapi winhttp ws2_32)
add_custom_command(TARGET CloudSyncSelectionSettings POST_BUILD COMMAND "${CMAKE_COMMAND}" -E copy_if_different "${BOOTSTRAP_DLL}" "$<TARGET_FILE_DIR:CloudSyncSelectionSettings>")

# Pure typed settings/batch receipt contract; no helper launch, runtime
# admission or default/package dependency. Keep assertions in Release too.
add_executable(CloudSyncManagedActiveContractTest EXCLUDE_FROM_ALL managed_workspace_picker_active_contract_test.cpp)
target_compile_definitions(CloudSyncManagedActiveContractTest PRIVATE UNICODE _UNICODE NOMINMAX WIN32_LEAN_AND_MEAN)
target_compile_features(CloudSyncManagedActiveContractTest PRIVATE cxx_std_20)
target_compile_options(CloudSyncManagedActiveContractTest PRIVATE /utf-8 /W4 /UNDEBUG)
target_link_libraries(CloudSyncManagedActiveContractTest PRIVATE CloudSyncBlake3 WindowsApp ole32 bcrypt)

add_executable(CloudSyncDesktopFirstUseTest WIN32 EXCLUDE_FROM_ALL main.cpp ui_language.cpp ../native/signature.cpp app.manifest "${CMAKE_CURRENT_BINARY_DIR}/app.rc")
set_target_properties(CloudSyncDesktopFirstUseTest PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/developer-first-use/$<CONFIG>")
get_target_property(FIRST_USE_DEFS CloudSyncDesktop COMPILE_DEFINITIONS)
get_target_property(FIRST_USE_OPTIONS CloudSyncDesktop COMPILE_OPTIONS)
get_target_property(FIRST_USE_INCLUDES CloudSyncDesktop INCLUDE_DIRECTORIES)
get_target_property(FIRST_USE_LINK_DIRS CloudSyncDesktop LINK_DIRECTORIES)
get_target_property(FIRST_USE_LIBRARIES CloudSyncDesktop LINK_LIBRARIES)

# Developer-only WinUI recovery fixture. No worker, user profile, toast or
# provider is opened. The package contains only the ordinary desktop target.
add_executable(CloudSyncRecoveryUiTest WIN32 EXCLUDE_FROM_ALL main.cpp ui_language.cpp ../native/signature.cpp app.manifest "${CMAKE_CURRENT_BINARY_DIR}/app.rc")
set_target_properties(CloudSyncRecoveryUiTest PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/developer-recovery/$<CONFIG>")
target_compile_definitions(CloudSyncRecoveryUiTest PRIVATE ${FIRST_USE_DEFS} CLOUDSYNC_RECOVERY_UI_TEST=1)
target_compile_options(CloudSyncRecoveryUiTest PRIVATE ${FIRST_USE_OPTIONS} /Od)
target_include_directories(CloudSyncRecoveryUiTest PRIVATE ${FIRST_USE_INCLUDES})
target_link_directories(CloudSyncRecoveryUiTest PRIVATE ${FIRST_USE_LINK_DIRS})
target_link_libraries(CloudSyncRecoveryUiTest PRIVATE ${FIRST_USE_LIBRARIES})
add_custom_command(TARGET CloudSyncRecoveryUiTest POST_BUILD COMMAND "${CMAKE_COMMAND}" -E copy_if_different "${BOOTSTRAP_DLL}" "$<TARGET_FILE_DIR:CloudSyncRecoveryUiTest>")
if(MSVC AND (CLOUDSYNC_USE_PCH OR CLOUDSYNC_FAST_DEBUG))
    target_precompile_headers(CloudSyncRecoveryUiTest PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/pch.h")
    target_precompile_headers(CloudSyncDesktopFirstUseTest PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/pch.h")
endif()

target_compile_definitions(CloudSyncDesktopFirstUseTest PRIVATE ${FIRST_USE_DEFS} CLOUDSYNC_FIRST_USE_TESTS=1 CLOUDSYNC_ISOLATED_FIRST_USE_RUNNER=1 CLOUDSYNC_TEST_DISPOSABLE_SID=L\"${CLOUDSYNC_TEST_DISPOSABLE_SID}\")
target_compile_options(CloudSyncDesktopFirstUseTest PRIVATE ${FIRST_USE_OPTIONS})
target_include_directories(CloudSyncDesktopFirstUseTest PRIVATE ${FIRST_USE_INCLUDES})
target_link_directories(CloudSyncDesktopFirstUseTest PRIVATE ${FIRST_USE_LINK_DIRS})
target_link_libraries(CloudSyncDesktopFirstUseTest PRIVATE ${FIRST_USE_LIBRARIES} uuid)
add_custom_command(TARGET CloudSyncDesktopFirstUseTest POST_BUILD COMMAND "${CMAKE_COMMAND}" -E copy_if_different "${BOOTSTRAP_DLL}" "$<TARGET_FILE_DIR:CloudSyncDesktopFirstUseTest>")
foreach(FIRST_USE_DLL "${WEBVIEW2_CORE_DLL}" "${WEBVIEW2_LOADER_DLL}")
    if(EXISTS "${FIRST_USE_DLL}")
        add_custom_command(TARGET CloudSyncDesktopFirstUseTest POST_BUILD COMMAND "${CMAKE_COMMAND}" -E copy_if_different "${FIRST_USE_DLL}" "$<TARGET_FILE_DIR:CloudSyncDesktopFirstUseTest>")
    endif()
endforeach()

# The desktop with its first-use tests, for the suite desktop-wps. It keeps the
# name of the desktop, which starts itself by that name, in a folder of its own.
# Never default-build, install or package.
add_executable(CloudSyncDesktopWpsTest WIN32 EXCLUDE_FROM_ALL main.cpp ui_language.cpp ../native/signature.cpp app.manifest "${CMAKE_CURRENT_BINARY_DIR}/app.rc")
set_target_properties(CloudSyncDesktopWpsTest PROPERTIES OUTPUT_NAME "CloudSyncDesktop"
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/developer-wps/$<CONFIG>")
target_compile_definitions(CloudSyncDesktopWpsTest PRIVATE ${FIRST_USE_DEFS} CLOUDSYNC_FIRST_USE_TESTS=1)
target_compile_options(CloudSyncDesktopWpsTest PRIVATE ${FIRST_USE_OPTIONS})
target_include_directories(CloudSyncDesktopWpsTest PRIVATE ${FIRST_USE_INCLUDES})
target_link_directories(CloudSyncDesktopWpsTest PRIVATE ${FIRST_USE_LINK_DIRS})
target_link_libraries(CloudSyncDesktopWpsTest PRIVATE ${FIRST_USE_LIBRARIES} uuid)
if(MSVC AND (CLOUDSYNC_USE_PCH OR CLOUDSYNC_FAST_DEBUG))
    target_precompile_headers(CloudSyncDesktopWpsTest PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/pch.h")
endif()

# Explicit developer-only seed-only GUI. Never normal-build, install or package.
# A fresh owned build directory and exact x64 companion are required by the
# launch owner. Outputs cannot overwrite the normal Desktop or FirstUseTest.
if(NOT SEED_ONLY_EXPLICIT_CLI_SHA STREQUAL "")
    if(NOT APP_ARCH STREQUAL "x64" OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
        message(FATAL_ERROR "Dedicated WPS test requires x64")
    endif()
    add_executable(CloudSyncDesktopSeedOnlyTest WIN32 EXCLUDE_FROM_ALL main.cpp ui_language.cpp ../native/signature.cpp app.manifest "${CMAKE_CURRENT_BINARY_DIR}/app.rc")
    set_target_properties(CloudSyncDesktopSeedOnlyTest PROPERTIES OUTPUT_NAME "CloudSyncDesktop"
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/developer-wps-seed-only/$<CONFIG>")
    target_compile_definitions(CloudSyncDesktopSeedOnlyTest PRIVATE ${FIRST_USE_DEFS}
        CLOUDSYNC_WPS_SEED_ONLY_APPROVED_CLI_SHA=L\"${SEED_ONLY_EXPLICIT_CLI_SHA}\"
        CLOUDSYNC_WPS_SEED_ONLY_APPROVED_STORAGE_AUTHORITIES=L\"${SEED_ONLY_EXPLICIT_STORAGE_AUTHORITIES}\")
    # Historical pending-recovery target removed; ordinary dedicated test stays unchanged.
    if(SEED_ONLY_PROVIDER_SIGNED STREQUAL "1")
        target_compile_definitions(CloudSyncDesktopSeedOnlyTest PRIVATE
            CLOUDSYNC_WPS_SEED_ONLY_PROVIDER_SIGNED_STORAGE=1
            CLOUDSYNC_WPS_SEED_ONLY_OWNER_PROFILE=L\"${SEED_ONLY_OWNER_PROFILE}\"
            CLOUDSYNC_WPS_SEED_ONLY_OWNER_ROOT=L\"${SEED_ONLY_OWNER_ROOT}\"
            CLOUDSYNC_WPS_SEED_ONLY_OWNER_STATE=L\"${SEED_ONLY_OWNER_STATE}\"
            CLOUDSYNC_WPS_SEED_ONLY_OWNER_FIXTURE=L\"${SEED_ONLY_OWNER_FIXTURE}\"
            CLOUDSYNC_WPS_SEED_ONLY_OWNER_FILE=L\"${SEED_ONLY_OWNER_FILE}\"
            CLOUDSYNC_WPS_SEED_ONLY_OWNER_SHA=L\"${SEED_ONLY_OWNER_SHA}\"
            CLOUDSYNC_WPS_SEED_ONLY_OWNER_VOLUME=L\"${SEED_ONLY_OWNER_VOLUME}\"
            CLOUDSYNC_WPS_SEED_ONLY_OWNER_ROOT_FILEID=L\"${SEED_ONLY_OWNER_ROOT_FILEID}\"
            CLOUDSYNC_WPS_SEED_ONLY_OWNER_STATE_FILEID=L\"${SEED_ONLY_OWNER_STATE_FILEID}\"
            CLOUDSYNC_WPS_SEED_ONLY_OWNER_PARENT_FILEID=L\"${SEED_ONLY_OWNER_PARENT_FILEID}\"
            CLOUDSYNC_WPS_SEED_ONLY_OWNER_BYTES=${SEED_ONLY_OWNER_BYTES}ull)
    endif()
    target_compile_options(CloudSyncDesktopSeedOnlyTest PRIVATE ${FIRST_USE_OPTIONS})
    target_include_directories(CloudSyncDesktopSeedOnlyTest PRIVATE ${FIRST_USE_INCLUDES})
    target_link_directories(CloudSyncDesktopSeedOnlyTest PRIVATE ${FIRST_USE_LINK_DIRS})
    target_link_libraries(CloudSyncDesktopSeedOnlyTest PRIVATE ${FIRST_USE_LIBRARIES})
    foreach(SEED_ONLY_DLL "${BOOTSTRAP_DLL}" "${WEBVIEW2_CORE_DLL}" "${WEBVIEW2_LOADER_DLL}")
        if(NOT EXISTS "${SEED_ONLY_DLL}")
            message(FATAL_ERROR "Dedicated WPS test companion DLL missing")
        endif()
        add_custom_command(TARGET CloudSyncDesktopSeedOnlyTest POST_BUILD COMMAND "${CMAKE_COMMAND}" -E copy_if_different "${SEED_ONLY_DLL}" "$<TARGET_FILE_DIR:CloudSyncDesktopSeedOnlyTest>")
    endforeach()
endif()
unset(SEED_ONLY_EXPLICIT_CLI_SHA)
unset(SEED_ONLY_EXPLICIT_STORAGE_AUTHORITIES)
unset(SEED_ONLY_PROVIDER_SIGNED)
unset(SEED_ONLY_PENDING_RECOVERY)
foreach(OWNER_FIELD PROFILE ROOT STATE FIXTURE FILE SHA BYTES VOLUME ROOT_FILEID STATE_FILEID PARENT_FILEID)
    unset(SEED_ONLY_OWNER_${OWNER_FIELD})
endforeach()

add_library(CloudSyncShell SHARED shell_command.cpp shell_command.def)
add_executable(CloudSyncShellHost WIN32 shell_host.cpp)
foreach(target CloudSyncShell CloudSyncShellHost)
    target_compile_definitions(${target} PRIVATE UNICODE _UNICODE NOMINMAX WIN32_LEAN_AND_MEAN)
    target_compile_options(${target} PRIVATE /utf-8 /W4)
    target_link_libraries(${target} PRIVATE ole32 shell32 advapi32 uuid)
endforeach()

target_link_libraries(CloudSyncShell PRIVATE windowsapp)
add_executable(CloudSyncShellTest EXCLUDE_FROM_ALL shell_test.cpp)
target_compile_definitions(CloudSyncShellTest PRIVATE UNICODE _UNICODE NOMINMAX WIN32_LEAN_AND_MEAN)
target_compile_options(CloudSyncShellTest PRIVATE /utf-8)
target_link_libraries(CloudSyncShellTest PRIVATE ole32 shell32 advapi32 uuid)

# Opt-in isolated developer DPAPI binding test; never part of default or install.
add_executable(CloudSyncManagedMasterBindingTest EXCLUDE_FROM_ALL managed_master_binding_test.cpp)
target_compile_definitions(CloudSyncManagedMasterBindingTest PRIVATE UNICODE _UNICODE NOMINMAX WIN32_LEAN_AND_MEAN)
target_link_libraries(CloudSyncManagedMasterBindingTest PRIVATE Crypt32)

add_library(CloudSyncThumbnail SHARED ../native/shell_thumbnail.cpp shell_thumbnail.def)
add_executable(CloudSyncThumbnailSimdTest EXCLUDE_FROM_ALL ../tests/native_thumbnail_simd.cpp)
target_compile_options(CloudSyncThumbnailSimdTest PRIVATE /utf-8 /W4 /WX)
add_executable(CloudSyncThumbnailTest EXCLUDE_FROM_ALL thumbnail_test.cpp)
add_executable(CloudSyncThumbnailDocVideoFixture EXCLUDE_FROM_ALL thumbnail_doc_video_fixture.cpp)
add_executable(CloudSyncThumbnailLocalPriorityContractTest EXCLUDE_FROM_ALL ../tests/thumbnail_local_priority_contract.cpp)
add_executable(CloudSyncDesktopCloudMediaHttpTest EXCLUDE_FROM_ALL desktop_cloud_media_http_test.cpp)
target_compile_definitions(CloudSyncDesktopCloudMediaHttpTest PRIVATE UNICODE _UNICODE NOMINMAX WIN32_LEAN_AND_MEAN)
target_compile_options(CloudSyncDesktopCloudMediaHttpTest PRIVATE /utf-8 /W4)
target_link_libraries(CloudSyncDesktopCloudMediaHttpTest PRIVATE winhttp ws2_32)
foreach(target CloudSyncThumbnail CloudSyncThumbnailTest CloudSyncThumbnailDocVideoFixture)
    target_compile_definitions(${target} PRIVATE UNICODE _UNICODE NOMINMAX WIN32_LEAN_AND_MEAN)
    target_compile_options(${target} PRIVATE /utf-8 /W4)
    target_link_libraries(${target} PRIVATE ole32 shell32 shlwapi gdi32 user32 windowscodecs winhttp crypt32 advapi32 uuid ws2_32)
endforeach()

target_link_libraries(CloudSyncThumbnail PRIVATE CldApi)
target_link_libraries(CloudSyncThumbnailDocVideoFixture PRIVATE mfplat mfreadwrite mfuuid bcrypt)

add_executable(CloudSyncIpcTest EXCLUDE_FROM_ALL ipc_smoke.cpp)
target_compile_definitions(CloudSyncIpcTest PRIVATE UNICODE _UNICODE NOMINMAX WIN32_LEAN_AND_MEAN)
target_compile_options(CloudSyncIpcTest PRIVATE /utf-8 /W4)
target_link_libraries(CloudSyncIpcTest PRIVATE advapi32 bcrypt)
# Standalone constexpr contract: opt-in only; no Windows/Explorer registration.
add_executable(CloudSyncExplorerItemStatusContractTest EXCLUDE_FROM_ALL explorer_item_status_contract_test.cpp)
target_compile_options(CloudSyncExplorerItemStatusContractTest PRIVATE /utf-8 /W4)
add_executable(CloudSyncExplorerJointProcessorProjectionTest EXCLUDE_FROM_ALL explorer_joint_processor_projection_test.cpp)
target_compile_options(CloudSyncExplorerJointProcessorProjectionTest PRIVATE /utf-8 /W4)
add_executable(CloudSyncExplorerJointV3DesktopRouteTest EXCLUDE_FROM_ALL explorer_joint_v3_desktop_route_test.cpp)
target_compile_features(CloudSyncExplorerJointV3DesktopRouteTest PRIVATE cxx_std_20)
target_compile_options(CloudSyncExplorerJointV3DesktopRouteTest PRIVATE /utf-8 /W4 /WX)
# Pure agent-output contracts; opt-in, no product launch, no install, no registration.
add_executable(CloudSyncAgentLineFramerContractTest EXCLUDE_FROM_ALL agent_line_framer_contract_test.cpp)
target_compile_options(CloudSyncAgentLineFramerContractTest PRIVATE /utf-8 /W4)
add_executable(CloudSyncNotificationPayloadTest EXCLUDE_FROM_ALL ../tests/notification_payload.cpp)
target_compile_options(CloudSyncNotificationPayloadTest PRIVATE /utf-8 /W4)
add_executable(CloudSyncRecoveryGuidanceTest EXCLUDE_FROM_ALL ../tests/sync_recovery_guidance.cpp)
target_compile_options(CloudSyncRecoveryGuidanceTest PRIVATE /utf-8 /W4)
add_executable(CloudSyncAgentExitDrainContractTest EXCLUDE_FROM_ALL agent_exit_drain_contract_test.cpp)
target_compile_options(CloudSyncAgentExitDrainContractTest PRIVATE /utf-8 /W4)
add_executable(CloudSyncAgentPipeReplayContractTest EXCLUDE_FROM_ALL agent_pipe_replay_contract_test.cpp)
target_compile_features(CloudSyncAgentPipeReplayContractTest PRIVATE cxx_std_20)
target_compile_options(CloudSyncAgentPipeReplayContractTest PRIVATE /utf-8 /W4)
add_executable(CloudSyncTransferAdvisoryV2ReceiverTest EXCLUDE_FROM_ALL transfer_advisory_v2_receiver_test.cpp)
target_compile_features(CloudSyncTransferAdvisoryV2ReceiverTest PRIVATE cxx_std_20)
target_compile_options(CloudSyncTransferAdvisoryV2ReceiverTest PRIVATE /utf-8 /W4)
add_executable(CloudSyncNativeAdvisoryLaunchAdmissionTest EXCLUDE_FROM_ALL native_advisory_launch_admission_test.cpp)
target_compile_features(CloudSyncNativeAdvisoryLaunchAdmissionTest PRIVATE cxx_std_20)
target_compile_options(CloudSyncNativeAdvisoryLaunchAdmissionTest PRIVATE /utf-8 /W4)
# Pure Windows Search readiness policy; no COM, service, registry or CFAPI.
add_executable(CloudSyncSearchScopeReadinessTest EXCLUDE_FROM_ALL ../native/search_scope_readiness_test.cpp)
target_compile_features(CloudSyncSearchScopeReadinessTest PRIVATE cxx_std_17)
target_compile_options(CloudSyncSearchScopeReadinessTest PRIVATE /utf-8 /W4 /WX)

# Opt-in only. LiveTest requires --live or --click and is never packaged.
foreach(case Routing Live)
    string(TOLOWER "${case}" source_name)
    set(test_name "CloudSyncNotification${case}Test")
    add_executable(${test_name} EXCLUDE_FROM_ALL "../tests/notification_${source_name}.cpp")
    target_compile_options(${test_name} PRIVATE /utf-8 /W4 /bigobj)
    target_compile_definitions(${test_name} PRIVATE UNICODE _UNICODE NOMINMAX WIN32_LEAN_AND_MEAN)
    target_include_directories(${test_name} PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/.winapp/include")
    target_link_directories(${test_name} PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/.winapp/lib/${APP_ARCH}")
    target_link_libraries(${test_name} PRIVATE WindowsApp Microsoft.WindowsAppRuntime.Bootstrap ole32 user32)
endforeach()
add_custom_command(TARGET CloudSyncNotificationLiveTest POST_BUILD COMMAND "${CMAKE_COMMAND}" -E copy_if_different
    "${BOOTSTRAP_DLL}" "$<TARGET_FILE_DIR:CloudSyncNotificationLiveTest>")

# Uses only an isolated HKCU test key and synthetic retirement responses.
add_executable(CloudSyncWorkspaceNameReuseTest EXCLUDE_FROM_ALL ../tests/workspace_name_reuse.cpp)
add_executable(CloudSyncRecycleSettingsContractTest EXCLUDE_FROM_ALL ../tests/recycle-settings-contract.cpp)
target_compile_features(CloudSyncRecycleSettingsContractTest PRIVATE cxx_std_20)
target_compile_options(CloudSyncRecycleSettingsContractTest PRIVATE /utf-8 /W4 /WX)
add_executable(CloudSyncHistorySettingsContractTest EXCLUDE_FROM_ALL ../tests/processor-history-ui-contract.cpp)
target_compile_features(CloudSyncHistorySettingsContractTest PRIVATE cxx_std_20)
target_compile_options(CloudSyncHistorySettingsContractTest PRIVATE /utf-8 /W4 /WX)
add_executable(CloudSyncWorkspaceDesktopShortcutTest EXCLUDE_FROM_ALL workspace_desktop_shortcut_test.cpp)
target_link_libraries(CloudSyncWorkspaceDesktopShortcutTest PRIVATE ole32 shell32 advapi32 uuid)
# Pure synthetic path and profile-value fixtures: no registry, shell UI or live links.
add_executable(CloudSyncShellLinkPolicyTest EXCLUDE_FROM_ALL shell_link_policy_test.cpp)
target_compile_features(CloudSyncShellLinkPolicyTest PRIVATE cxx_std_20)
target_compile_definitions(CloudSyncShellLinkPolicyTest PRIVATE UNICODE _UNICODE NOMINMAX WIN32_LEAN_AND_MEAN)
target_compile_options(CloudSyncShellLinkPolicyTest PRIVATE /utf-8 /W4 /WX)
add_executable(CloudSyncJumpListContractTest EXCLUDE_FROM_ALL jump_list_contract_test.cpp)
target_compile_features(CloudSyncJumpListContractTest PRIVATE cxx_std_20)
target_compile_options(CloudSyncJumpListContractTest PRIVATE /utf-8 /W4)
target_link_libraries(CloudSyncJumpListContractTest PRIVATE ole32 shell32 uuid)
add_executable(CloudSyncWorkspaceJumpListLifecycleTest EXCLUDE_FROM_ALL workspace_jump_list_lifecycle_test.cpp)
target_compile_features(CloudSyncWorkspaceJumpListLifecycleTest PRIVATE cxx_std_20)
target_compile_options(CloudSyncWorkspaceJumpListLifecycleTest PRIVATE /utf-8 /W4 /WX)
target_link_libraries(CloudSyncWorkspaceJumpListLifecycleTest PRIVATE ole32 shell32 advapi32 user32 uuid)
add_executable(CloudSyncWorkspaceEntryRouteTest EXCLUDE_FROM_ALL ../tests/workspace_entry_route.cpp)
target_compile_features(CloudSyncWorkspaceEntryRouteTest PRIVATE cxx_std_20)
target_compile_options(CloudSyncWorkspaceEntryRouteTest PRIVATE /utf-8 /W4 /WX /UNDEBUG)
target_link_libraries(CloudSyncWorkspaceEntryRouteTest PRIVATE advapi32 ole32 user32)
add_executable(CloudSyncShellActivationTest EXCLUDE_FROM_ALL ../tests/shell_activation.cpp)
target_compile_features(CloudSyncShellActivationTest PRIVATE cxx_std_20)
target_compile_options(CloudSyncShellActivationTest PRIVATE /utf-8 /W4 /UNDEBUG)
target_link_libraries(CloudSyncShellActivationTest PRIVATE user32 advapi32 ole32)
add_executable(CloudSyncWpsExistingEditContractTest EXCLUDE_FROM_ALL ../tests/wps_existing_edit_contract.cpp)
target_compile_features(CloudSyncWpsExistingEditContractTest PRIVATE cxx_std_20)
target_compile_options(CloudSyncWpsExistingEditContractTest PRIVATE /utf-8)
add_executable(CloudSyncDirectDeletionLanguageTest EXCLUDE_FROM_ALL ../tests/ui_language_direct_deletion.cpp)
target_compile_features(CloudSyncDirectDeletionLanguageTest PRIVATE cxx_std_20)
target_compile_options(CloudSyncDirectDeletionLanguageTest PRIVATE /utf-8 /W4)
target_compile_options(CloudSyncWorkspaceNameReuseTest PRIVATE /utf-8 /W4)
target_link_libraries(CloudSyncWorkspaceNameReuseTest PRIVATE advapi32 ole32)

# Opt-in transparent encrypted folder-name decryption oracle & live WinUI UIA tests.
add_executable(CloudSyncTransparentNameCryptTest EXCLUDE_FROM_ALL transparent_name_crypt_test.cpp)
target_compile_features(CloudSyncTransparentNameCryptTest PRIVATE cxx_std_20)
target_compile_options(CloudSyncTransparentNameCryptTest PRIVATE /utf-8 /W4 /WX /UNDEBUG)
target_link_libraries(CloudSyncTransparentNameCryptTest PRIVATE bcrypt)

add_executable(CloudSyncSelectiveDecryptUiTest EXCLUDE_FROM_ALL selective_sync_decrypt_ui_test.cpp app.manifest)
target_compile_features(CloudSyncSelectiveDecryptUiTest PRIVATE cxx_std_20)
target_compile_options(CloudSyncSelectiveDecryptUiTest PRIVATE /utf-8 /W4 /bigobj)
target_compile_definitions(CloudSyncSelectiveDecryptUiTest PRIVATE UNICODE _UNICODE NOMINMAX WIN32_LEAN_AND_MEAN)
target_include_directories(CloudSyncSelectiveDecryptUiTest PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/.winapp/include")
target_link_directories(CloudSyncSelectiveDecryptUiTest PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/.winapp/lib/${APP_ARCH}")
target_link_libraries(CloudSyncSelectiveDecryptUiTest PRIVATE WindowsApp Microsoft.WindowsAppRuntime.Bootstrap ole32 user32 gdi32 gdiplus bcrypt crypt32)
add_custom_command(TARGET CloudSyncSelectiveDecryptUiTest POST_BUILD COMMAND "${CMAKE_COMMAND}" -E copy_if_different
    "${BOOTSTRAP_DLL}" "$<TARGET_FILE_DIR:CloudSyncSelectiveDecryptUiTest>")

add_executable(CloudSyncR27WorkspaceOptionsTest EXCLUDE_FROM_ALL r2_7_workspace_options_view_test.cpp)
target_compile_features(CloudSyncR27WorkspaceOptionsTest PRIVATE cxx_std_20)
target_compile_options(CloudSyncR27WorkspaceOptionsTest PRIVATE /utf-8 /W4 /WX /UNDEBUG)

# Optional opt-in C++20 UI contract test suites for Dual Capacity, Conflict/Pending Decision,
# OneDrive/Google Drive workspace contracts, and Cloud Drive JSON config builder.
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/dual_capacity_view_test.cpp")
    add_executable(CloudSyncDualCapacityViewTest EXCLUDE_FROM_ALL dual_capacity_view_test.cpp)
    target_compile_features(CloudSyncDualCapacityViewTest PRIVATE cxx_std_20)
    target_compile_options(CloudSyncDualCapacityViewTest PRIVATE /utf-8 /W4 /WX /UNDEBUG)
endif()
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/conflict_pending_decision_test.cpp")
    add_executable(CloudSyncConflictPendingDecisionTest EXCLUDE_FROM_ALL conflict_pending_decision_test.cpp)
    target_compile_features(CloudSyncConflictPendingDecisionTest PRIVATE cxx_std_20)
    target_compile_options(CloudSyncConflictPendingDecisionTest PRIVATE /utf-8 /W4 /WX /UNDEBUG)
endif()
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/od_gd_workspace_contract_test.cpp")
    add_executable(CloudSyncOdGdWorkspaceContractTest EXCLUDE_FROM_ALL od_gd_workspace_contract_test.cpp)
    target_compile_features(CloudSyncOdGdWorkspaceContractTest PRIVATE cxx_std_20)
    target_compile_options(CloudSyncOdGdWorkspaceContractTest PRIVATE /utf-8 /W4 /WX /UNDEBUG)
endif()
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/cloud_drive_config_test.cpp")
    add_executable(CloudSyncCloudDriveConfigTest EXCLUDE_FROM_ALL cloud_drive_config_test.cpp)
    target_compile_features(CloudSyncCloudDriveConfigTest PRIVATE cxx_std_20)
    target_compile_options(CloudSyncCloudDriveConfigTest PRIVATE /utf-8 /W4 /WX /UNDEBUG)
    target_compile_definitions(CloudSyncCloudDriveConfigTest PRIVATE CLOUDSYNC_CLOUD_DRIVE_CONFIG_PURE_TEST=1 CLOUDSYNC_FIRST_USE_TESTS=1)
endif()
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/od_gd_ui_ux_audit_test.cpp")
    add_executable(CloudSyncOdGdUiUxAuditTest EXCLUDE_FROM_ALL od_gd_ui_ux_audit_test.cpp)
    target_compile_features(CloudSyncOdGdUiUxAuditTest PRIVATE cxx_std_20)
    target_compile_options(CloudSyncOdGdUiUxAuditTest PRIVATE /utf-8 /W4 /WX /UNDEBUG)
endif()

# CTest registration. Build CloudSyncTests_<label>, then run
# `ctest --test-dir <build> -C Release -L <label>`:
#   pure    in memory only; safe on any machine
#   system  starts processes, opens pipes, windows or loopback sockets, or writes
#           DPAPI blobs and HKCU test keys; meant for disposable CI machines
#   agent   needs cloudsync.exe next to CloudSyncDesktop.exe
# Programs that need an interactive desktop (NotificationLive, SelectiveDecryptUi),
# their own arguments (ThumbnailDocVideoFixture) or a driver script stay unregistered.
enable_testing()
add_custom_target(CloudSyncTests_pure)
add_custom_target(CloudSyncTests_system)
add_custom_target(CloudSyncTests_agent)
function(cloudsync_test label target)
    # Release defines NDEBUG, which turns assert() into nothing.
    target_compile_options(${target} PRIVATE /UNDEBUG)
    add_dependencies(CloudSyncTests_${label} ${target})
    add_test(NAME ${target} COMMAND ${target} ${ARGN})
    set_tests_properties(${target} PROPERTIES LABELS ${label} TIMEOUT 120)
endfunction()
function(cloudsync_test_program target source)
    add_executable(${target} EXCLUDE_FROM_ALL ${source})
    target_compile_options(${target} PRIVATE /utf-8 /W4)
    target_link_libraries(${target} PRIVATE ${ARGN})
endfunction()

cloudsync_test_program(CloudSyncHydrationAdmissionTest ../native/hydration_admission_test.cpp)
cloudsync_test_program(CloudSyncExplorerSchemaStatusViewTest ../tests/explorer-schema-status-view.cpp)
cloudsync_test_program(CloudSyncExplorerProcessingNoticeTest ../tests/explorer_processing_notice.cpp)
cloudsync_test_program(CloudSyncManagedPackedDataManualTest ../tests/managed-packed-data-manual-contract.cpp WindowsApp)
cloudsync_test_program(CloudSyncManagedPackedDataNextTest ../tests/managed-packed-data-next-contract.cpp WindowsApp)
cloudsync_test_program(CloudSyncManagedPackedDesktopRouteTest ../tests/managed-packed-desktop-route.cpp)
cloudsync_test_program(CloudSyncManagedPackedMasterGrantTest ../tests/managed-packed-master-grant.cpp)
cloudsync_test_program(CloudSyncManagedSplitLayoutReceiptTest ../tests/managed-split-layout-receipt.cpp WindowsApp)
cloudsync_test_program(CloudSyncThumbnailContractAuditTest ../tests/native_thumbnail_perf_and_contract_audit.cpp)
cloudsync_test_program(CloudSyncSettingsWindowLayoutTest ../tests/settings_window_layout.cpp)
cloudsync_test_program(CloudSyncThumbnailLocalResultFenceTest ../tests/thumbnail_local_result_fence.cpp)
cloudsync_test_program(CloudSyncThumbnailVersionLoopbackTest ../tests/thumbnail_version_loopback.cpp
    ole32 shell32 shlwapi gdi32 user32 windowscodecs winhttp crypt32 advapi32 uuid ws2_32 CldApi)
target_compile_definitions(CloudSyncThumbnailVersionLoopbackTest PRIVATE UNICODE _UNICODE NOMINMAX WIN32_LEAN_AND_MEAN)
cloudsync_test_program(CloudSyncUiLanguageWpsExistingEditorTest ../tests/ui_language_wps_existing_editor.cpp)
cloudsync_test_program(CloudSyncWebdavMoveNoticeTest ../tests/webdav_move_notice.cpp)
cloudsync_test_program(CloudSyncJointReadbackShapeTest ../tests/windows-joint-readback-shape.cpp)
cloudsync_test_program(CloudSyncJointRegistrationTest ../tests/windows-joint-registration.cpp)
cloudsync_test_program(CloudSyncJointRegistrationV3Test ../tests/windows-joint-registration-v3.cpp)
cloudsync_test_program(CloudSyncWizardCloseGateTest ../tests/wizard-close-gate.cpp)
cloudsync_test_program(CloudSyncWizardFolderPathEditTest ../tests/wizard-folder-path-edit.cpp)
cloudsync_test_program(CloudSyncUiUxDefectsAuditTest audit_ui_ux_defects_test.cpp)
cloudsync_test_program(CloudSyncDirectProviderUiContractTest direct_provider_ui_contract_test.cpp)
cloudsync_test_program(CloudSyncIpcGoldenTest ipc_golden_test.cpp bcrypt advapi32)
cloudsync_test_program(CloudSyncLaunchPathSnapshotTest launch_path_snapshot_test.cpp)
cloudsync_test_program(CloudSyncManagedSelectionReceiptTest managed_selection_settings_receipt_test.cpp)
cloudsync_test_program(CloudSyncProcessorPolicyCapabilityTest processor_policy_capability_test.cpp WindowsApp)
cloudsync_test_program(CloudSyncSftpCapabilityStatusTest sftp_capability_status_test.cpp WindowsApp)
cloudsync_test_program(CloudSyncSharedInfraTest shared_infra_test.cpp bcrypt advapi32 shell32)
cloudsync_test_program(CloudSyncShellGenerationPathTest shell_generation_path_test.cpp)
cloudsync_test_program(CloudSyncSftpLiteralValidationTest storage_sftp_literal_validation_test.cpp)
cloudsync_test_program(CloudSyncTransportCapabilitiesTest transport_capabilities_test.cpp WindowsApp)
cloudsync_test_program(CloudSyncWizardFooterLayoutTest wizard_footer_layout_test.cpp)
cloudsync_test_program(CloudSyncWpsTargetFixtureTest wps_test_target_fixture.cpp)

foreach(name
    AgentExitDrainContract AgentLineFramerContract AgentPipeReplayContract ConflictPendingDecision
    DirectDeletionLanguage DirectProviderUiContract DualCapacityView ExplorerItemStatusContract
    ExplorerJointProcessorProjection ExplorerJointV3DesktopRoute ExplorerProcessingNotice
    ExplorerSchemaStatusView HydrationAdmission JointReadbackShape JointRegistration JointRegistrationV3
    LaunchPathSnapshot ManagedActiveContract ManagedPackedDataManual ManagedPackedDataNext
    ManagedPackedDesktopRoute ManagedSelectionReceipt ManagedSplitLayoutReceipt
    NativeAdvisoryLaunchAdmission NotificationPayload OdGdUiUxAudit OdGdWorkspaceContract
    ProcessorPolicyCapability R27WorkspaceOptions RecoveryGuidance SearchScopeReadiness
    SettingsWindowLayout SftpCapabilityStatus SftpLiteralValidation ShellGenerationPath
    ThumbnailContractAudit ThumbnailLocalPriorityContract ThumbnailLocalResultFence
    TransferAdvisoryV2Receiver TransparentNameCrypt TransportCapabilities UiLanguageWpsExistingEditor
    UiUxDefectsAudit WebdavMoveNotice WizardCloseGate WizardFolderPathEdit WizardFooterLayout
    WpsExistingEditContract WpsTargetFixture)
    cloudsync_test(pure CloudSync${name}Test)
endforeach()
if(MSVC_CXX_ARCHITECTURE_ID STREQUAL "x64")
    cloudsync_test(pure CloudSyncThumbnailSimdTest)
endif()
foreach(name
    CloudDriveConfig DesktopCloudMediaHttp JumpListContract ManagedMasterBinding
    ManagedPackedMasterGrant NotificationRouting SharedInfra ShellActivation
    WorkspaceDesktopShortcut WorkspaceEntryRoute WorkspaceJumpListLifecycle WorkspaceNameReuse)
    cloudsync_test(system CloudSync${name}Test)
endforeach()
cloudsync_test(system CloudSyncIpcGoldenTest "${CMAKE_CURRENT_SOURCE_DIR}/../tests/golden/ipc")
set(THUMBNAIL_FIXTURE "${CMAKE_CURRENT_SOURCE_DIR}/../tests/fixtures/cloud_thumbnail_test.png")
cloudsync_test(system CloudSyncShellTest $<TARGET_FILE:CloudSyncShell>)
cloudsync_test(system CloudSyncThumbnailTest $<TARGET_FILE:CloudSyncThumbnail> "${THUMBNAIL_FIXTURE}")
cloudsync_test(system CloudSyncThumbnailVersionLoopbackTest "${THUMBNAIL_FIXTURE}")
cloudsync_test(agent CloudSyncIpcTest $<TARGET_FILE_DIR:CloudSyncDesktop>/cloudsync.exe)
