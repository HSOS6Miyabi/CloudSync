// Owned synthetic loopback only. Exercise the exact Desktop transport header
// without loading the GUI, consulting a profile, or running a real provider.
#include <winsock2.h>
#include <ws2tcpip.h>
#include "cloud_media_http.h"
#include <algorithm>
#include <atomic>
#include <cctype>
#include <iostream>
#include <initializer_list>
#include <stdexcept>
#include <thread>

using cloudsync_desktop_cloud_http::cloud_http_get;
using cloudsync_desktop_cloud_http::CloudHttpResponse;
namespace {
void require(bool value,const char* text){if(!value)throw std::runtime_error(text);}
struct Socket {SOCKET fd=INVALID_SOCKET;~Socket(){if(fd!=INVALID_SOCKET)closesocket(fd);}Socket()=default;Socket(Socket const&)=delete;Socket& operator=(Socket const&)=delete;};
struct Winsock {Winsock(){WSADATA data{};require(WSAStartup(MAKEWORD(2,2),&data)==0,"Winsock startup");}~Winsock(){WSACleanup();}};
CloudHttpResponse one_response(std::string response,size_t budget,bool require_send){
    Socket listener;listener.fd=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);require(listener.fd!=INVALID_SOCKET,"fixture socket");
    sockaddr_in addr{};addr.sin_family=AF_INET;addr.sin_addr.s_addr=htonl(INADDR_LOOPBACK);addr.sin_port=0;
    require(bind(listener.fd,reinterpret_cast<sockaddr*>(&addr),sizeof(addr))==0&&listen(listener.fd,1)==0,"fixture bind/listen");
    int len=sizeof(addr);require(getsockname(listener.fd,reinterpret_cast<sockaddr*>(&addr),&len)==0,"fixture port");
    std::atomic<bool> request_ok{false},sent_all{false};
    std::jthread server([&]{
        fd_set readable;FD_ZERO(&readable);FD_SET(listener.fd,&readable);timeval timeout{5,0};
        if(select(0,&readable,nullptr,nullptr,&timeout)!=1)return;
        Socket peer;peer.fd=accept(listener.fd,nullptr,nullptr);if(peer.fd==INVALID_SOCKET)return;
        DWORD ms=5000;setsockopt(peer.fd,SOL_SOCKET,SO_RCVTIMEO,reinterpret_cast<const char*>(&ms),sizeof(ms));
        setsockopt(peer.fd,SOL_SOCKET,SO_SNDTIMEO,reinterpret_cast<const char*>(&ms),sizeof(ms));
        std::string request;char chunk[1024];
        while(request.size()<8192&&request.find("\r\n\r\n")==std::string::npos){int n=recv(peer.fd,chunk,sizeof(chunk),0);if(n<=0)return;request.append(chunk,n);}
        std::transform(request.begin(),request.end(),request.begin(),[](unsigned char c){return static_cast<char>(std::tolower(c));});
        if(request.find("get /v1/thumbnail?fixture=1 http/1.1\r\n")!=0||request.find("\r\nauthorization: bearer synthetic-owned-thumbnail-token\r\n")==std::string::npos||request.find("\r\ncache-control: no-store\r\n")==std::string::npos||request.find("\r\naccept: application/json, image/*\r\n")==std::string::npos)return;
        request_ok=true;
        size_t offset=0;while(offset<response.size()){int n=send(peer.fd,response.data()+offset,static_cast<int>(response.size()-offset),0);if(n<=0)break;offset+=static_cast<size_t>(n);}
        sent_all=(offset==response.size());shutdown(peer.fd,SD_SEND);
    });
    auto result=cloud_http_get(L"/v1/thumbnail?fixture=1",ntohs(addr.sin_port),L"synthetic-owned-thumbnail-token",budget);
    server.join();require(request_ok,"fixture exact request/auth");if(require_send)require(sent_all,"fixture complete send");return result;
}
std::string reply(std::string status,std::string framing,std::string body){return "HTTP/1.1 "+status+"\r\nConnection: close\r\nContent-Type: application/json\r\nx-cloudsync-thumbnail-source: local\r\n"+framing+"\r\n"+body;}
}
int main(){
    try{
        Winsock winsock;
        auto fixed=one_response(reply("200 OK","Content-Length: 2\r\n","{}"),2,true);
        require(fixed.has_success_body()&&fixed.complete&&fixed.body=="{}"&&fixed.contentType==L"application/json"&&fixed.thumbnailSource==L"local","valid fixed length");
        auto chunked=one_response(reply("200 OK","Transfer-Encoding: chunked\r\n","2\r\n{}\r\n0\r\n\r\n"),2,true);
        require(chunked.has_success_body()&&chunked.body=="{}","valid chunked");
        auto closed=one_response(reply("200 OK","","{}"),2,true);
        require(closed.has_success_body()&&closed.body=="{}"&&!closed.content_length_visible&&!closed.transfer_encoding_visible,"valid close-delimited response");
        auto equal=one_response(reply("200 OK","Content-Length: 2\r\nContent-Length: 2\r\n","{}"),2,false);
        require(!equal.duplicate_content_length_visible||!equal.has_success_body(),"visible equal duplicate accepted");
        // WinHTTP sometimes rejects or collapses a raw header before exposing it.
        // Report actual visibility and completion rather than claiming a wire parse.
        if(equal.complete)require(equal.has_success_body()&&equal.body=="{}"&&!equal.duplicate_content_length_visible,"unexpected normalized duplicate");
        auto mixed=one_response(reply("200 OK","Transfer-Encoding: chunked\r\nContent-Length: 2\r\n","2\r\n{}\r\n0\r\n\r\n"),2,false);
        require(!(mixed.content_length_visible&&mixed.transfer_encoding_visible)||!mixed.has_success_body(),"visible TE+CL accepted");
        if(mixed.complete)require(mixed.has_success_body()&&mixed.body=="{}"&&!(mixed.content_length_visible&&mixed.transfer_encoding_visible),"unexpected normalized mixed framing");
        auto report=[](const char* label,CloudHttpResponse const& out){
            std::cout<<"DESKTOP_HTTP_HEADER_VISIBILITY "<<label<<" status="<<out.status<<" complete="<<out.complete<<" content_length="<<out.content_length_visible<<" duplicate_length="<<out.duplicate_content_length_visible<<" transfer_encoding="<<out.transfer_encoding_visible<<"\n";
        };
        report("equal_duplicate",equal);report("mixed_te_cl",mixed);
        auto empty=one_response(reply("200 OK","Content-Length: 0\r\n",""),2,true);
        require(empty.complete&&empty.status==200&&empty.body.empty()&&!empty.has_success_body(),"empty complete is not a successful body");
        // A separate ephemeral loopback listener must never receive the redirect.
        Socket redirect_target;redirect_target.fd=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);require(redirect_target.fd!=INVALID_SOCKET,"redirect target socket");
        sockaddr_in target{};target.sin_family=AF_INET;target.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
        require(bind(redirect_target.fd,reinterpret_cast<sockaddr*>(&target),sizeof(target))==0&&listen(redirect_target.fd,1)==0,"redirect target bind/listen");
        int target_size=sizeof(target);require(getsockname(redirect_target.fd,reinterpret_cast<sockaddr*>(&target),&target_size)==0,"redirect target port");
        std::string location="Location: http://127.0.0.1:"+std::to_string(ntohs(target.sin_port))+"/must-not-follow\r\nContent-Length: 0\r\n";
        auto redirect=one_response(reply("302 Found",location,""),2,true);
        require(redirect.status==302&&redirect.complete&&!redirect.has_success_body(),"preserve original redirect status");
        fd_set pending;FD_ZERO(&pending);FD_SET(redirect_target.fd,&pending);timeval no_wait{0,100000};
        require(select(0,&pending,nullptr,nullptr,&no_wait)==0,"redirect target received a connection");
        auto missing=one_response(reply("404 Not Found","Content-Length: 2\r\n","{}"),2,true);
        require(missing.complete&&missing.status==404&&missing.body=="{}"&&!missing.has_success_body(),"preserved non-success status");
        struct Bad {const char* framing;const char* body;size_t budget;};
        for(auto const& b: {Bad{"Content-Length: 5\r\n","{}",8}, Bad{"Content-Length: 2\r\nContent-Length: 5\r\n","{}",8},
            Bad{"Content-Length: 2x\r\n","{}",8}, Bad{"Content-Length: 3\r\n","{}x",2},
            Bad{"Transfer-Encoding: chunked\r\n","2\r\n{}\r\n",8}, Bad{"Transfer-Encoding: chunked\r\n","3\r\n{}x\r\n0\r\n\r\n",2}}){
            auto denied=one_response(reply("200 OK",b.framing,b.body),b.budget,false);
            require(!denied.complete&&!denied.has_success_body(),"invalid framing accepted as complete");
        }
        std::cout<<"DESKTOP_CLOUD_MEDIA_HTTP_PASS fixed=1 chunked=1 close_delimited=1 empty_denied=1 non200_status=1 incomplete_denied=6 header_visibility_cases=2 redirect_status=302 redirect_target_connections=0 exact_loopback_auth=14\n";
        return 0;
    }catch(std::exception const& e){std::cerr<<"FAIL: "<<e.what()<<"\n";return 1;}
}
