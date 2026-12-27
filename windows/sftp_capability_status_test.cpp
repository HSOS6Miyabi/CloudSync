#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Data.Json.h>
#include <winrt/base.h>
#include <cstddef>
#include <cstdlib>
#include <iostream>
#include <initializer_list>
#include <optional>
#include <string>
#include <string_view>
#include "sftp_capability_status.h"
#include "agent_line_framer.h"

void require(bool condition){if(!condition)std::exit(1);}
int main(){
    winrt::init_apartment();
    const std::string prefix="SYNC SFTP CAPABILITIES ";
    const std::string compact=prefix+R"({"native_session":true,"copy_data":true,"fsync":true,"statvfs":true,"posix_rename":false})";
    auto existing=sftp_status::parse(compact);
    require(existing&&existing->nativeSession==true&&existing->copyData&&existing->fsync&&existing->statvfs&&!existing->posixRename);
    // Normal nested POSIX/Synology-style absolute mapping, each component
    // well below 255 bytes and each path below a typical 4096-byte extent.
    // These are synthetic text, not any actual user path or endpoint.
    std::string suffix;
    for(unsigned i=0;i<35;++i)suffix+="/fixture-private-folder-"+std::to_string(i);
    const auto selected=std::string("/documents")+suffix;
    const auto mapped=std::string("/volume1/share")+suffix;
    auto line=compact;line.pop_back();
    line+=R"(,"capacity_bytes":4096000,"available_bytes":2048000,"mapping":{"sftp_root":")"+selected+
        R"(","sftp_mapping_root":"/documents","ssh_mapping_root":"/volume1/share","ssh_mapped_root":")"+mapped+
        R"(","canonical_root":")"+mapped+R"("}})";
    require(line.size()>512&&line.size()<sftp_status::max_event_bytes&&mapped.size()<4096);
    auto actual=sftp_status::parse(line);
    require(actual&&actual->nativeSession==true&&actual->copyData&&actual->fsync&&actual->statvfs&&!actual->posixRename);
    for(bool zh:{false,true}){
        const auto visible=sftp_status::text(*actual,zh);
        require(visible==sftp_status::text(*existing,zh));
        require(visible.find(L"fixture-private-folder")==std::wstring::npos&&visible.find(L"/volume1/")==std::wstring::npos);
    }
    // The production agent line framer may receive the long event in pieces.
    AgentLineFramer framer;
    unsigned delivered=0,dropped=0;
    const auto row=line+"\n";
    for(std::size_t at=0;at<row.size();at+=127){
        require(framer.feed(std::string_view(row).substr(at,127),[&](std::string const& received){
            ++delivered;auto observed=sftp_status::parse(received);
            require(observed&&sftp_status::text(*observed,false)==sftp_status::text(*existing,false));
        },[&]{++dropped;}));
    }
    require(delivered==1&&dropped==0&&!framer.evidence().incomplete_row);
    // The event cap remains a hard bound before JSON conversion/parse.
    auto oversized=line;oversized.append(sftp_status::max_event_bytes+1-oversized.size(),' ');
    require(!sftp_status::parse(oversized));
    require(!sftp_status::parse(prefix+R"({"native_session":false,"copy_data":true,"fsync":false,"statvfs":false,"posix_rename":false})"));
    auto old=sftp_status::parse(prefix+R"({"copy_data":true,"fsync":false,"statvfs":false,"posix_rename":false})");
    require(old&&!old->nativeSession&&old->copyData);
    winrt::uninit_apartment();
    std::cout<<"SFTP_LONG_MAPPING_STATUS_PASS\n";
}
