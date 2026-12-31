#include "agent_line_framer.h"
#include "agent_exit_drain_contract.h"
#include "agent_exit_diagnostic.h"
#include "pause_marker_contract.h"
#include <algorithm>
#include <chrono>
#include <cstddef>
#include <deque>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>
using namespace std::chrono_literals;
using P=AgentPipeObservation;
using D=AgentDrainDecision;
static void require(bool ok,char const* why){if(!ok)throw std::runtime_error(why);}

// Virtual availability/ticks, not Windows scheduling or WinUI performance.
// Mirrors main.cpp's soft 128 KiB read budget, <=4096 bytes per read, inline
// framing and one recent-render per dirty tick. Last read may cross budget.
constexpr std::size_t budget=131072, read_chunk=4096, recent_limit=50;
constexpr int tick_ms=250;
struct Record{std::string line;std::size_t wire_end;int ready_ms;};
static D decision(AgentLineFramer const& f,bool exited,P observation,
                  std::chrono::milliseconds elapsed){
    const auto e=f.evidence();
    return decide_agent_exit_drain(exited,observation,elapsed,
        e.incomplete_row||e.discarding_record||e.dropped_record_seen,
        e.callback_failed_seen);
}
static void ordered_burst(){
    AgentLineFramer framer;
    std::string wire;
    std::vector<Record> expected;
    auto append=[&](std::string line,bool crlf,int ready){
        wire.append(line);wire.append(crlf?"\r\n":"\n");
        expected.push_back({std::move(line),wire.size(),ready});
    };
    append("SYNC START",false,1);
    for(int i=0;i<320;++i)
        append("ACTIVITY {\"path\":\"fixture-"+std::to_string(i)+
            "-\xE4\xB8\xAD-"+std::string(900,'x')+
            "\",\"action\":\"uploaded\",\"size\":900,\"time\":1}",i%2==0,251);
    append("SYNC STATUS {\"state\":\"permanent-error\"}",false,251);
    append("SYNC ERROR synthetic",true,251);
    append("SYNC PAUSED",false,251);
    append("SYNC OK",false,251); // ordering only; not WinUI pause policy
    append("SYNC RESUMED",true,251);
    append("DETACH START",false,251);
    append("DETACH OK",true,251);
    const auto utf8=wire.find("\xE4\xB8\xAD");
    require(utf8!=std::string::npos&&utf8>expected[0].wire_end,"missing split");
    const auto first_prefix=utf8+1;
    require(first_prefix<expected[1].wire_end&&wire.size()>budget*2,
            "fixture must split and exceed one tick");
    std::vector<std::string> delivered;
    std::deque<std::string> recent;
    std::vector<int> virtual_delivery_ms;
    std::size_t offset=0,activity_count=0,render_count=0,dropped=0;
    std::size_t peak_available=0,max_read_per_tick=0;
    bool dirty=false,terminal_seen=false,terminal_drained=false;
    int first_exit_observed=-1;
    // Fixed bound, no actual waits or handles or processes or threads.
    for(int now=tick_ms;now<=2000;now+=tick_ms){
        const auto available_end=now<251?first_prefix:wire.size();
        const bool child_exited=now>=251;
        peak_available=std::max(peak_available,available_end-offset);
        std::size_t read_total=0;
        while(read_total<budget&&offset<available_end){
            const auto n=std::min(read_chunk,available_end-offset);
            const auto chunk=std::string_view(wire).substr(offset,n);
            read_total+=n;offset+=n;
            require(framer.feed(chunk,[&](std::string const& line){
                const auto index=delivered.size();
                // Framer catches callback exceptions; feed false is a failed
                // replay, never permission to skip an event.
                require(index<expected.size()&&line==expected[index].line,
                        "lost, duplicated or reordered record");
                require(now>=expected[index].ready_ms,"delivered early");
                virtual_delivery_ms.push_back(now-expected[index].ready_ms);
                delivered.push_back(line);
                if(line.starts_with("ACTIVITY ")){
                    ++activity_count;recent.push_front(line);
                    if(recent.size()>recent_limit)recent.pop_back();
                    dirty=true;
                }
                if(line=="DETACH OK")terminal_seen=true;
            },[&]{++dropped;}),"callback failed in valid replay");
        }
        max_read_per_tick=std::max(max_read_per_tick,read_total);
        require(read_total<=budget+read_chunk-1,"soft read budget exceeded");
        if(dirty){++render_count;dirty=false;}
        if(now==tick_ms){
            require(delivered.size()==1&&framer.evidence().incomplete_row,
                    "partial UTF-8 record delivered prematurely");
            require(decision(framer,false,P::EmptyOpen,0ms)==D::Await,
                    "running child incorrectly terminal");
        }
        if(child_exited){
            if(first_exit_observed<0)first_exit_observed=now;
            const auto observation=offset<wire.size()?P::Buffered:P::ConfirmedEof;
            const auto d=decision(framer,true,observation,
                                  std::chrono::milliseconds(now-first_exit_observed));
            if(offset<wire.size())
                require(d==D::Await&&!terminal_seen,"success before buffered lines drained");
            else{
                require(d==D::Drained&&terminal_seen,"clean terminal not confirmed after EOF");
                terminal_drained=true;break;
            }
        }
    }
    require(terminal_drained&&offset==wire.size()&&delivered.size()==expected.size()&&
            dropped==0&&activity_count==320&&recent.size()==recent_limit,
            "valid finite replay did not finish exactly");
    require(render_count>=2&&render_count<activity_count,"recent view not batched");
    for(std::size_t i=0;i<recent_limit;++i)
        require(recent[i]==expected[320-i].line,"latest 50 view incorrect");
    require(delivered[321].starts_with("SYNC STATUS ")&&
            delivered[322]=="SYNC ERROR synthetic"&&delivered.back()=="DETACH OK",
            "ordered terminal/control stream changed");
    std::sort(virtual_delivery_ms.begin(),virtual_delivery_ms.end());
    const auto count=virtual_delivery_ms.size();
    std::cout<<"AGENT_PIPE_REPLAY_VIRTUAL records="<<count<<" activities="<<activity_count
             <<" recent="<<recent.size()<<" renders="<<render_count<<" bytes="<<wire.size()
             <<" peak_available="<<peak_available<<" max_tick_bytes="<<max_read_per_tick
             <<" virtual_p50_ms="<<virtual_delivery_ms[(count-1)/2]
             <<" virtual_p95_ms="<<virtual_delivery_ms[(count-1)*95/100]
             <<" virtual_max_ms="<<virtual_delivery_ms.back()<<'\n';
}
static void uncertain_terminal(){
    AgentLineFramer framer;bool terminal=false;int dropped=0;
    auto line=[&](std::string const& s){
        if(s=="FAULT")throw std::runtime_error("synthetic callback");
        if(s=="DETACH OK")terminal=true;
    };
    auto drop=[&]{++dropped;};
    auto clean_marker=[&]{
        framer.reset();terminal=false;
        require(framer.feed("DETACH OK\n",line,drop)&&terminal,"terminal marker missing");
    };
    clean_marker();
    require(decision(framer,true,P::EmptyOpen,1999ms)==D::Await,"empty-open too early");
    require(decision(framer,true,P::EmptyOpen,2000ms)==D::Uncertain,"open timeout clean");
    require(decision(framer,true,P::ReadError,0ms)==D::Uncertain,"read error clean");
    require(framer.feed("incomplete",line,drop),"partial feed failed");
    require(decision(framer,true,P::ConfirmedEof,0ms)==D::Uncertain,"partial row accepted");
    clean_marker();
    require(!framer.feed("FAULT\nlater-complete\n",line,drop),"callback failure swallowed");
    require(decision(framer,true,P::ConfirmedEof,250ms)==D::Uncertain,"callback evidence lost");
    clean_marker();
    const std::string oversize(1024*1024+1,'x');
    require(framer.feed(oversize,line,drop)&&framer.evidence().discarding_record&&dropped==1,
            "oversized record not bounded");
    require(framer.feed("\nSYNC OK\n",line,drop)&&
            decision(framer,true,P::ConfirmedEof,250ms)==D::Uncertain,"drop evidence lost");
    clean_marker();
    require(decision(framer,true,P::ConfirmedEof,250ms)==D::Drained,"new generation not clean");
    std::cout<<"AGENT_PIPE_REPLAY_UNCERTAINTY_PASS\n";
}
static void pause_expiry_error_replay(){
    using pause_marker::content_active;
    using pause_marker::clear_unacknowledged_on_error;
    constexpr std::uint64_t now=100;
    // A first SYNC ERROR without START/ACK after reconnect is safe to settle
    // only when this child owns the pending pause and the marker is inactive.
    require(!content_active("100\n",now)&&!content_active("+99\r\n",now),"expired pause remained active");
    require(content_active("101",now)&&content_active("0\n",now)&&content_active("",now),"active pause was released");
    require(content_active("-18446744073709551615",now)&&content_active("18446744073709551616",now)&&content_active("99x",now),"invalid pause marker appeared expired");
    require(clear_unacknowledged_on_error(true,true,false,false),"expired pause left the error transition stuck");
    require(!clear_unacknowledged_on_error(true,true,false,true),"active/unknown marker released pause");
    require(!clear_unacknowledged_on_error(true,true,true,false),"acknowledged pause cleared");
    require(!clear_unacknowledged_on_error(true,false,false,false),"resume/idle transition cleared");
    require(!clear_unacknowledged_on_error(false,true,false,false),"stale/transitioning child cleared pause");
    std::cout<<"AGENT_PIPE_PAUSE_EXPIRY_ERROR_REPLAY_PASS\n";
}
static void connection_exit_replay(){
    agent_exit::Evidence evidence;
    AgentLineFramer framer;
    auto consume=[&](std::string const& line){require(evidence.consume(line),"checkpoint leaked into activity");};
    auto dropped=[](){throw std::runtime_error("unexpected dropped marker");};
    for(auto key:{"volume","owner","events","root","shell","filter","connected","scope","ready","restore","capabilities","watch"}){
        require(framer.feed("CloudSync connection check",consume,dropped),"partial checkpoint");
        require(framer.feed(std::string("point: ")+key+"\r\n",consume,dropped),"completed checkpoint");
        require(evidence.checkpoint==key&&!evidence.capabilities,"checkpoint inferred a capabilities event");
    }
    require(!evidence.consume("ordinary error"),"other diagnostics swallowed");
    require(evidence.consume("CloudSync connection checkpoint: root private")&&evidence.checkpoint=="watch","unknown checkpoint retained");
    evidence.lastStage=L"cloud-provider";
    evidence.code=3221226505u;evidence.pid=97531;
    auto detail=evidence.technical();
    for(auto expected:{L"0xC0000409",L"PID: 97531",L"checkpoint: watch",L"stage: cloud-provider",L"observed: no"})
        require(detail.find(expected)!=std::wstring::npos,"lost abnormal exit evidence");
    require(detail.find(L"private")==std::wstring::npos,"untrusted detail retained");
    evidence.capabilities=true;
    require(evidence.technical().find(L"observed: yes")!=std::wstring::npos,"observed capabilities lost");
    evidence={};
    require(evidence.technical().empty()&&evidence.checkpoint.empty()&&evidence.lastStage.empty()&&
        !evidence.capabilities&&!evidence.pid,"previous child leaked into reconnect");
    require(!agent_exit::abnormal(1)&&!agent_exit::abnormal(0x7fffffffu)&&agent_exit::abnormal(0x80000000u),"exit boundary");
    std::cout<<"AGENT_CONNECTION_EXIT_REPLAY_PASS\n";
}
int main(){
    ordered_burst();uncertain_terminal();pause_expiry_error_replay();connection_exit_replay();
    std::cout<<"AGENT_PIPE_REPLAY_CONTRACT_PASS\n";
}
