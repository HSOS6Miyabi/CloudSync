cmake_minimum_required(VERSION 3.24)
project(CloudSyncResidentWorker LANGUAGES CXX)
if(NOT WIN32 OR NOT MSVC)
  message(FATAL_ERROR "Windows/MSVC only")
endif()
set(CLOUDSYNC_CPPWINRT_INCLUDE "" CACHE PATH "Independently verified installed Windows SDK cppwinrt include")
if(NOT EXISTS "${CLOUDSYNC_CPPWINRT_INCLUDE}/winrt/Windows.Data.Pdf.h")
  message(FATAL_ERROR "Existing C++/WinRT SDK required; no download")
endif()
add_executable(CloudSyncResidentWorker ../resident_renderer_supervisor.cpp)
# The signed native activation copies this executable alone into a private
# AppContainer install directory; the machine install's app-local VC runtime
# DLLs are not present there. CMP0091 is NEW from the minimum version above.
set_property(TARGET CloudSyncResidentWorker PROPERTY
  MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
target_compile_features(CloudSyncResidentWorker PRIVATE cxx_std_20)
target_compile_definitions(CloudSyncResidentWorker PRIVATE CLOUDSYNC_RESIDENT_CHILD_MAIN UNICODE _UNICODE)
target_compile_options(CloudSyncResidentWorker PRIVATE /EHsc /W4 /utf-8)
target_include_directories(CloudSyncResidentWorker PRIVATE "${CLOUDSYNC_CPPWINRT_INCLUDE}")
target_link_libraries(CloudSyncResidentWorker PRIVATE shcore windowsapp ole32 windowscodecs gdi32 uuid mfplat mfreadwrite mfuuid bcrypt advapi32)
# Standalone target: no install, registration, profile creation or downloads.
