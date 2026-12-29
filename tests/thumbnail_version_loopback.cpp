// One native transport fixture: exact production fetch path, synthetic
// loopback only. No registry, Shell installation, provider or original file.
#include <winsock2.h>
#include <ws2tcpip.h>
#include "../native/shell_thumbnail.cpp"
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <thread>

namespace {
void require_version(bool ok,const char* text){if(!ok)throw std::runtime_error(text);}
struct VersionSocket {
    SOCKET fd=INVALID_SOCKET;
    ~VersionSocket(){if(fd!=INVALID_SOCKET)closesocket(fd);}
    VersionSocket()=default;
    VersionSocket(const VersionSocket&)=delete;
    VersionSocket& operator=(const VersionSocket&)=delete;
};
struct VersionWinsock {
    VersionWinsock(){WSADATA data{};require_version(WSAStartup(MAKEWORD(2,2),&data)==0,"WSAStartup");}
    ~VersionWinsock(){WSACleanup();}
};
struct VersionCOM {
    VersionCOM(){require_version(SUCCEEDED(CoInitializeEx(nullptr,COINIT_MULTITHREADED)),"COM init");}
    ~VersionCOM(){CoUninitialize();}
};
struct VersionStep {std::string target,response;};
std::string reply_version(const std::string& status,const std::string& type,const std::string& body,const std::string& extra=""){
    return "HTTP/1.1 "+status+"\r\nConnection: close\r\n"+
        (type.empty()?"":"Content-Type: "+type+"\r\n")+
        extra+
        "Content-Length: "+std::to_string(body.size())+"\r\n\r\n"+body;
}
bool readable_version(SOCKET socket,long seconds,long micros=0){
    fd_set f;FD_ZERO(&f);FD_SET(socket,&f);timeval timeout{seconds,micros};
    return select(0,&f,nullptr,nullptr,&timeout)==1;
}
void scenario_version(const std::vector<VersionStep>& steps,bool expect_bitmap){
    VersionSocket listener;listener.fd=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);
    require_version(listener.fd!=INVALID_SOCKET,"fixture socket");
    sockaddr_in addr{};addr.sin_family=AF_INET;addr.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    require_version(bind(listener.fd,reinterpret_cast<sockaddr*>(&addr),sizeof(addr))==0
        &&listen(listener.fd,4)==0,"fixture bind/listen");
    int len=sizeof(addr);require_version(getsockname(listener.fd,reinterpret_cast<sockaddr*>(&addr),&len)==0,"fixture port");
    bool wire_ok=false;std::atomic<bool> caller_done{false};
    std::jthread server([&]{
        for(const auto& step:steps){
            if(!readable_version(listener.fd,6))return;
            VersionSocket peer;peer.fd=accept(listener.fd,nullptr,nullptr);if(peer.fd==INVALID_SOCKET)return;
            DWORD ms=3000;if(setsockopt(peer.fd,SOL_SOCKET,SO_RCVTIMEO,reinterpret_cast<const char*>(&ms),sizeof(ms))!=0
                ||setsockopt(peer.fd,SOL_SOCKET,SO_SNDTIMEO,reinterpret_cast<const char*>(&ms),sizeof(ms))!=0)return;
            std::string request;char chunk[1024];
            while(request.find("\r\n\r\n")==std::string::npos&&request.size()<16384){
                int n=recv(peer.fd,chunk,sizeof(chunk),0);if(n<=0)return;request.append(chunk,static_cast<size_t>(n));
            }
            if(!request.starts_with("GET "+step.target+" HTTP/1.1\r\n")
                ||request.find("\r\nAuthorization: Bearer synthetic-owned-thumbnail-version-token\r\n")==std::string::npos)return;
            size_t offset=0;while(offset<step.response.size()){
                int n=send(peer.fd,step.response.data()+offset,static_cast<int>(step.response.size()-offset),0);
                if(n<=0)return;offset+=static_cast<size_t>(n);
            }
            shutdown(peer.fd,SD_SEND);
        }
        // Observe through the synchronous caller lifetime; a late extra
        // connection is failure even if its request subsequently times out.
        const ULONGLONG deadline=GetTickCount64()+15000;
        while(!caller_done.load()){
            if(GetTickCount64()>=deadline||readable_version(listener.fd,0,100000))return;
        }
        wire_ok=!readable_version(listener.fd,0,250000);
    });
    CloudEndpoint endpoint;endpoint.port=ntohs(addr.sin_port);
    endpoint.root=L"X:\\synthetic-owned-thumbnail-version-fixture";
    endpoint.token=L"synthetic-owned-thumbnail-version-token";
    HBITMAP bitmap=nullptr;WTS_ALPHATYPE alpha=WTSAT_UNKNOWN;
    bool ok=false;
    try{ok=fetch_cloud_thumbnail(endpoint,endpoint.root+L"\\nested\\item space.jpg",64,&bitmap,&alpha);}
    catch(...){caller_done.store(true);server.join();if(bitmap)DeleteObject(bitmap);throw;}
    caller_done.store(true);
    server.join();
    bool has_bitmap=bitmap!=nullptr;if(bitmap)DeleteObject(bitmap);
    require_version(wire_ok,"exact loopback requests/auth/no extra snapshot");
    require_version(ok==expect_bitmap&&has_bitmap==expect_bitmap,"native thumbnail disposition");
}
}

int wmain(int argc,wchar_t** argv){
    try{
        require_version(argc==2,"exact synthetic PNG fixture path");
        std::ifstream file(std::filesystem::path(argv[1]),std::ios::binary|std::ios::ate);
        const auto extent=file.tellg();
        require_version(file.is_open()&&extent>0&&extent<1024*1024,"bounded synthetic PNG");
        std::string png(static_cast<size_t>(extent),'\0');
        file.seekg(0);file.read(png.data(),static_cast<std::streamsize>(png.size()));
        require_version(file.good()&&file.gcount()==static_cast<std::streamsize>(png.size()),"exact synthetic PNG bytes");
        VersionWinsock winsock;VersionCOM com;
        const std::string hash(64,'a'),mtime="1700000000000000000",size="123";
        const std::string path="nested%2Fitem%20space.jpg";
        const std::string query="/v1/thumbnail/version?path="+path;
        const std::string image="/v1/thumbnail?path="+path+"&modified="+mtime+"&size="+size+"&hash="+hash+"&max_edge=64";
        const std::string type="application/vnd.cloudsync.thumbnail-version.v1";
        const std::string body=hash+"\n"+mtime+"\n"+size+"\n";
        const auto png_reply=reply_version("200 OK","image/png",png,"x-cloudsync-thumbnail-source: cloud\r\n");
        scenario_version({{query,reply_version("200 OK",type,body)},{image,png_reply}},true);
        const std::string snapshot="{\"entries\":{\"nested/item space.jpg\":{\"kind\":\"file\",\"hash\":\""+hash+
            "\",\"modified\":"+mtime+",\"size\":"+size+"}}}";
        scenario_version({{query,reply_version("404 Not Found","","")},
            {"/v1/snapshot",reply_version("200 OK","application/json",snapshot)},{image,png_reply}},true);
        for(const auto& rejected:std::vector<std::string>{
            reply_version("409 Conflict","text/plain","File version unavailable"),
            reply_version("401 Unauthorized","text/plain","Unauthorized"),
            reply_version("404 Not Found","text/plain",""),
            reply_version("503 Service Unavailable","text/plain","Unavailable"),
            reply_version("200 OK",type,body+"trailing"),
            reply_version("200 OK",type,hash+"\n18446744073709551616\n123\n"),
            reply_version("200 OK",type,std::string(257,'a'))})
            scenario_version({{query,rejected}},false);
        std::cout<<"THUMBNAIL_VERSION_LOOPBACK_PASS exact=2 legacy=3 rejected=7 original=none\n";
        return 0;
    }catch(const std::exception& e){std::cerr<<e.what()<<"\n";return 1;}
}