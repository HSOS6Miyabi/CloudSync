/* Developer-only companion. No network, registry, user paths, accounts or sync. */
#include <windows.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <chrono>
#include <thread>
namespace fs=std::filesystem;
int wmain(int argc,wchar_t** argv){
    try{
        if(argc!=2)return 64;
        auto scratch=fs::canonical(fs::temp_directory_path()),state=fs::canonical(fs::path(argv[1]));
        auto parent=state.parent_path();
        if(state.filename()!=L"media-state-a"||!parent.filename().wstring().starts_with(L"media-stop-fixture-")||parent.parent_path()!=scratch)return 65;
        auto attrs=GetFileAttributesW(state.c_str());
        if(attrs==INVALID_FILE_ATTRIBUTES||!(attrs&FILE_ATTRIBUTE_DIRECTORY)||(attrs&FILE_ATTRIBUTE_REPARSE_POINT))return 65;
        auto marker=state/L"cloud-media.stop.request";
        const auto until=std::chrono::steady_clock::now()+std::chrono::seconds(20);
        while(std::chrono::steady_clock::now()<until){
            attrs=GetFileAttributesW(marker.c_str());
            if(attrs!=INVALID_FILE_ATTRIBUTES&&!(attrs&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT))){
                std::ifstream in(marker,std::ios::binary);
                std::string bytes((std::istreambuf_iterator<char>(in)),{});
                in.close();
                if(bytes=="stop\n"){
                    std::error_code ec;
                    if(fs::remove(marker,ec)&&!ec){
                        // Deliberately late parser input, not an actual listener.
                        std::cout<<"CloudSync listening on 127.0.0.1:54321\n"<<std::flush;
                        std::this_thread::sleep_for(std::chrono::seconds(5));
                        std::cout<<"MEDIA STOP FIXTURE NATURAL TERMINAL v1\n"<<std::flush;
                        return std::cout.good()?0:68;
                    }
                }
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
        return 66; // No force, no deletion of unknown marker, bounded natural failure.
    }catch(...){return 67;}
}