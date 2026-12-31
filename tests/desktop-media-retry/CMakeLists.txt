cmake_minimum_required(VERSION 3.24)
project(CloudSyncMediaRetryFixture LANGUAGES CXX)
# Separate build tree. This target must never be part of the installer.
add_executable(CloudSyncMediaRetryFixture fake_cloudsync.cpp)
target_compile_features(CloudSyncMediaRetryFixture PRIVATE cxx_std_20)
target_compile_options(CloudSyncMediaRetryFixture PRIVATE /W4 /EHsc /utf-8)
