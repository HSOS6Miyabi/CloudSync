#include "transfer_advisory_v2_receiver.h"
#include <iostream>
#include <limits>
#include <cstdlib>
#include <vector>
using namespace transfer_advisory_v2_fixture;
void require(bool ok){if(!ok)std::exit(1);}
void put(std::string& out,std::uint64_t n,std::size_t count){
    for(std::size_t i=0;i<count;++i)out.push_back(static_cast<char>((n>>(8*i))&255));
}
Generation gen(){Generation g{};g.fill(0x11);return g;}
std::string raw(Kind k,std::uint64_t pass,std::uint64_t attempt,std::uint64_t seq,std::string const& body){
    std::string b="CSAP";put(b,2,1);put(b,static_cast<std::uint8_t>(k),1);put(b,0,2);put(b,body.size(),4);
    for(auto c:gen())put(b,c,1);
    put(b,pass,8);put(b,attempt,8);put(b,seq,8);b+=body;return b;
}
std::string hello(){std::string p;put(p,max_frame,4);put(p,max_active,2);return raw(Kind::Hello,0,0,0,p);}
std::string start(std::uint64_t p,std::uint64_t a,std::string_view path="a.txt",std::optional<std::uint64_t> total=10){
    std::string b;put(b,1,1);put(b,total.has_value()?1u:0u,1);put(b,0,2);put(b,total.value_or(0),8);put(b,path.size(),2);b+=path;
    return raw(Kind::Start,p,a,1,b);
}
std::string progress(std::uint64_t p,std::uint64_t a,std::uint64_t s,std::uint64_t ready,std::uint64_t sent,
                     std::optional<std::uint64_t> total=10,Kind k=Kind::Progress){
    std::string b;put(b,ready,8);put(b,sent,8);put(b,total.value_or(0),8);put(b,total.has_value()?1u:0u,1);
    return raw(k,p,a,s,b);
}
int main(){
    namespace receiver=transfer_advisory_v2_receiver;
    require(parse_generation_hex("11111111111111111111111111111111")==std::optional<Generation>(gen()));
    require(!parse_generation_hex("00000000000000000000000000000000"));
    require(!parse_generation_hex("1111111111111111111111111111111A"));
    require(format_generation_hex_wide(gen())==L"11111111111111111111111111111111");
    receiver::Receiver r;
    require(!r.armed()&&!r.announce(1,gen(),1));
    require(r.feed(1,gen(),hello()).state==FeedState::Closed);
    require(r.arm(1,gen())&&!r.arm(1,gen()));
    auto source=r.capture_source(1);require(source.has_value()&&!r.capture_source(2));
    auto stamp=r.stamp_line(*source);require(stamp.has_value());
    r.authoritative_start(*r.stamp_line(*source),true);require(r.announce(1,gen(),1));
    r.authoritative_end(*r.stamp_line(*source));
    r.authoritative_start(*r.stamp_line(*source),true);require(!r.announce(1,gen(),1)&&r.announce(1,gen(),2));
    require(r.feed(1,gen(),hello()+start(1,1)+start(2,1)).state==FeedState::Consumed);
    require(r.active_count()==1&&r.observed(1)->ready==0);
    auto first=r.snapshot(1,gen(),2,1);require(first&&first->identity.path=="a.txt"&&first->identity.direction==Direction::Upload);
    require(!r.snapshot(1,gen(),1,1)&&!r.snapshot(2,gen(),2,1));
    require(r.feed(1,gen(),progress(2,1,2,7,3)).state==FeedState::Consumed);
    require(r.observed(1)->ready==7&&r.observed(1)->transferred==3);
    auto download=start(2,2,"folder/b.txt");download[head]=static_cast<char>(Direction::Download);
    r.feed(1,gen(),download);auto second=r.snapshot(1,gen(),2,2);
    require(second&&second->identity.path=="folder/b.txt"&&second->identity.direction==Direction::Download);
    std::vector<receiver::Snapshot> activeList;
    r.for_each_active(1,gen(),[&](receiver::Snapshot const& s){activeList.push_back(s);});
    require(activeList.size()==2&&activeList[0].identity.path=="a.txt"&&activeList[1].identity.path=="folder/b.txt");
    r.feed(1,gen(),start(2,2,"wrong.txt"));require(r.snapshot(1,gen(),2,2)->identity.path=="folder/b.txt");
    r.feed(1,gen(),progress(2,1,3,10,3,10,Kind::Complete));require(!r.snapshot(1,gen(),2,1));
    r.feed(1,gen(),progress(2,2,2,1,1,10,Kind::Error));require(!r.snapshot(1,gen(),2,2)&&r.active_count()==0);
    auto old_pass=r.stamp_line(*source);require(old_pass.has_value());
    r.authoritative_end(*old_pass);require(r.active_count()==0);
    r.feed(1,gen(),start(2,3));require(r.active_count()==0&&!r.snapshot(1,gen(),2,3));
    r.authoritative_start(*r.stamp_line(*source),false);require(!r.announce(1,gen(),3));
    r.authoritative_start(*r.stamp_line(*source),true);require(r.announce(1,gen(),3));
    r.feed(1,gen(),start(3,1,"new.txt"));require(r.active_count()==1);
    require(!r.snapshot(1,gen(),2,1)&&r.snapshot(1,gen(),3,1)->identity.path=="new.txt");
    r.authoritative_end(*old_pass);r.authoritative_start(*old_pass,false);
    require(r.snapshot(1,gen(),3,1)->identity.path=="new.txt");
    Generation foreign=gen();foreign[0]=2;
    require(r.feed(1,foreign,"BAD").state==FeedState::Closed&&r.armed());
    require(!r.eof(2,gen())&&r.armed()&&!r.snapshot(1,foreign,3,1));
    require(r.eof(1,gen())&&!r.armed()&&r.active_count()==0&&!r.snapshot(1,gen(),3,1));
    require(r.arm(1,foreign));
    auto new_source=r.capture_source(1);require(new_source.has_value());
    r.authoritative_start(*stamp,true);require(!r.announce(1,foreign,1)&&!r.stamp_line(*source));
    r.authoritative_start(*r.stamp_line(*new_source),true);require(r.announce(1,foreign,1));
    auto new_hello=hello();new_hello[12]=static_cast<char>(foreign[0]);
    auto new_start=start(1,1,"fresh.txt");new_start[12]=static_cast<char>(foreign[0]);
    r.feed(1,foreign,new_hello+new_start);require(r.active_count()==1);
    r.authoritative_end(*stamp);r.authoritative_start(*stamp,false);
    require(r.snapshot(1,foreign,1,1)->identity.path=="fresh.txt");
    require(r.feed(1,gen(),"BAD").state==FeedState::Closed&&r.armed());
    auto malformed=hello();malformed[0]='X';
    require(r.feed(1,foreign,malformed).state==FeedState::Closed&&!r.armed());
    require(r.arm(2,gen()));
    require(r.feed(2,gen(),hello().substr(0,5)).state==FeedState::Consumed);
    require(!r.eof(2,gen())&&!r.armed());
    std::cout<<"F1_CPP_RECEIVER_LIFECYCLE_PURE_PASS\n";
}
