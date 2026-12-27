#pragma once
// Pure C++17 counterpart to Rust transfer_advisory_v2_model; no OS handles or product include.
// Parsed path is a view into the caller's bounded whole frame, never a file.
#include <array>
#include <cstdint>
#include <cstddef>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <algorithm>

namespace transfer_advisory_v2_fixture {
constexpr std::size_t head=52,max_frame=8192,max_path=4096,max_active=64;
using Generation=std::array<std::uint8_t,16>;
enum class Kind:std::uint8_t{Hello=0,Start=1,Progress=2,Complete=3,Error=4};
enum class Direction:std::uint8_t{Upload=1,Download=2};
struct Counts{
    std::uint64_t ready=0,transferred=0;
    std::optional<std::uint64_t> total;
    bool valid()const noexcept{return transferred<=ready&&(!total||ready<=*total);}
    bool follows(Counts const& old)const noexcept{
        return valid()&&ready>=old.ready&&transferred>=old.transferred&&(!old.total||total==old.total);
    }
};
struct Frame{
    Generation generation{};
    std::uint64_t pass=0,attempt=0,seq=0;
    Kind kind=Kind::Hello;
    Direction direction=Direction::Upload;
    std::string_view path;
    Counts counts;
};
inline std::uint8_t byte(std::string_view b,std::size_t p) noexcept {
    return static_cast<std::uint8_t>(static_cast<unsigned char>(b[p]));
}
inline std::uint64_t little(std::string_view b,std::size_t p,std::size_t n) noexcept {
    std::uint64_t out=0;
    for(std::size_t i=0;i<n;++i)out|=static_cast<std::uint64_t>(byte(b,p+i))<<(8*i);
    return out;
}
inline bool nonzero(Generation const& g) noexcept{
    return std::any_of(g.begin(),g.end(),[](std::uint8_t v){return v!=0;});
}
inline std::optional<Generation> parse_generation_hex(std::string_view text) noexcept{
    if(text.size()!=32)return {};
    Generation out{};
    auto nibble=[](char c)->int{
        if(c>='0'&&c<='9')return c-'0';
        if(c>='a'&&c<='f')return c-'a'+10;
        return -1;
    };
    for(std::size_t i=0;i<16;++i){
        int hi=nibble(text[2*i]),lo=nibble(text[2*i+1]);
        if(hi<0||lo<0)return {};
        out[i]=static_cast<std::uint8_t>((hi<<4)|lo);
    }
    if(!nonzero(out))return {};
    return out;
}
inline std::wstring format_generation_hex_wide(Generation const& g){
    static constexpr wchar_t digits[]=L"0123456789abcdef";
    std::wstring out;out.reserve(32);
    for(auto v:g){out.push_back(digits[(v>>4)&0xf]);out.push_back(digits[v&0xf]);}
    return out;
}
inline bool read_total(std::uint8_t flag,std::uint64_t raw,std::optional<std::uint64_t>& out) noexcept {
    if(flag==0&&raw==0){out.reset();return true;}
    if(flag==1){out=raw;return true;}
    return false;
}
inline std::string ascii_upper(std::string_view s){
    std::string out(s);
    for(char& c:out)if(c>='a'&&c<='z')c=static_cast<char>(c-'a'+'A');
    return out;
}
inline bool utf8_path_component(std::string_view s) noexcept{
    for(std::size_t i=0;i<s.size();){
        auto first=byte(s,i++);std::uint32_t cp=first;std::size_t rem=0;std::uint32_t minimum=0;
        if(first<0x80){}
        else if(first>=0xc2&&first<=0xdf){cp=first&0x1f;rem=1;minimum=0x80;}
        else if(first>=0xe0&&first<=0xef){cp=first&0x0f;rem=2;minimum=0x800;}
        else if(first>=0xf0&&first<=0xf4){cp=first&7;rem=3;minimum=0x10000;}
        else return false;
        if(rem>s.size()-i)return false;
        for(std::size_t k=0;k<rem;++k){auto c=byte(s,i++);if((c&0xc0)!=0x80)return false;cp=(cp<<6)|(c&0x3f);}
        if(cp<minimum||cp>0x10ffff||(cp>=0xd800&&cp<=0xdfff))return false;
        if(cp<0x20||(cp>=0x7f&&cp<=0x9f))return false;
        if(cp=='\\'||cp==':'||cp=='<'||cp=='>'||cp=='"'||cp=='|'||cp=='?'||cp=='*')return false;
    }
    return true;
}
inline bool logical_path(std::string_view p){
    if(p.empty()||p.size()>max_path)return false;
    std::size_t at=0;
    for(;;){
        auto sep=p.find('/',at);
        auto s=p.substr(at,sep==std::string_view::npos?p.size()-at:sep-at);
        if(s.empty()||s=="."||s==".."||s.back()==' '||s.back()=='.'||!utf8_path_component(s))return false;
        if(ascii_upper(s)==".CLOUDSYNC-WORK")return false;
        auto stem=ascii_upper(s.substr(0,s.find('.')));
        if(stem=="CON"||stem=="PRN"||stem=="AUX"||stem=="NUL"||stem=="CONIN$"||stem=="CONOUT$")return false;
        if(stem.size()==4&&(stem.compare(0,3,"COM")==0||stem.compare(0,3,"LPT")==0)&&stem[3]>='1'&&stem[3]<='9')return false;
        if(sep==std::string_view::npos)return true;
        at=sep+1;
    }
}
inline std::optional<Frame> parse(std::string_view b){
    if(b.size()<head||b.size()>max_frame||b.substr(0,4)!="CSAP"||byte(b,4)!=2||byte(b,6)!=0||byte(b,7)!=0||
       little(b,8,4)!=b.size()-head)return {};
    Frame f;
    std::copy_n(b.begin()+12,f.generation.size(),f.generation.begin());
    if(!nonzero(f.generation))return {};
    f.pass=little(b,28,8);f.attempt=little(b,36,8);f.seq=little(b,44,8);
    auto k=byte(b,5);if(k>4)return {};f.kind=static_cast<Kind>(k);
    auto p=b.substr(head);
    if(f.kind==Kind::Hello){
        if(f.pass||f.attempt||f.seq||p.size()!=6||little(p,0,4)!=max_frame||little(p,4,2)!=max_active)return {};
        return f;
    }
    if(!f.pass||!f.attempt||!f.seq)return {};
    if(f.kind==Kind::Start){
        if(f.seq!=1||p.size()<14||byte(p,2)||byte(p,3))return {};
        auto d=byte(p,0);if(d!=1&&d!=2)return {};
        f.direction=static_cast<Direction>(d);
        if(!read_total(byte(p,1),little(p,4,8),f.counts.total))return {};
        auto len=little(p,12,2);
        if(!len||len>max_path||len!=p.size()-14)return {};
        f.path=p.substr(14);if(!logical_path(f.path))return {};
    }else{
        if(p.size()!=25)return {};
        f.counts.ready=little(p,0,8);f.counts.transferred=little(p,8,8);
        if(!read_total(byte(p,24),little(p,16,8),f.counts.total)||!f.counts.valid())return {};
        if(f.kind==Kind::Complete&&f.counts.total&&f.counts.ready!=*f.counts.total)return {};
    }
    return f;
}
enum class Admission { Accepted,Ignored,Closed };
struct Active{std::uint64_t seq;Counts counts;};
class Gate{
    Generation generation_;
    bool hello_=false,closed_=false;
    std::optional<std::uint64_t> pass_;
    std::uint64_t last_pass_=0,high_attempt_=0;
    std::map<std::uint64_t,Active> active_;
public:
    explicit Gate(Generation generation):generation_(generation),closed_(!nonzero(generation)){}
    bool open_pass(std::uint64_t pass){
        if(closed_||!hello_||!pass||pass<=last_pass_)return false;
        last_pass_=pass;pass_=pass;high_attempt_=0;active_.clear();return true;
    }
    void close_pass(){pass_.reset();active_.clear();}
    void disconnect(){close_pass();closed_=true;}
    std::size_t active_count()const noexcept{return active_.size();}
    std::optional<Counts> observed(std::uint64_t attempt)const{
        auto it=active_.find(attempt);return it==active_.end()?std::optional<Counts>{}:std::optional<Counts>{it->second.counts};
    }
    Admission feed(std::string_view raw){
        if(closed_)return Admission::Closed;
        auto f=parse(raw);if(!f){disconnect();return Admission::Closed;}
        if(f->generation!=generation_)return Admission::Ignored;
        if(f->kind==Kind::Hello){
            if(hello_)return Admission::Ignored;
            hello_=true;return Admission::Accepted;
        }
        if(!hello_||pass_!=f->pass)return Admission::Ignored;
        if(f->kind==Kind::Start){
            if(f->attempt<=high_attempt_)return Admission::Ignored;
            high_attempt_=f->attempt;
            if(active_.size()>=max_active)return Admission::Ignored;
            active_.emplace(f->attempt,Active{f->seq,f->counts});return Admission::Accepted;
        }
        auto it=active_.find(f->attempt);
        if(it==active_.end()||f->seq<=it->second.seq||!f->counts.follows(it->second.counts))return Admission::Ignored;
        if(f->kind==Kind::Complete||f->kind==Kind::Error)active_.erase(it);
        else it->second=Active{f->seq,f->counts};
        return Admission::Accepted;
    }
};
}
