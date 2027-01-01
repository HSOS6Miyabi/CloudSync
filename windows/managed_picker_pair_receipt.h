#pragma once
// Versioned protected installed pair receipt model. Existing MachineInstallV1
// marker and legacy startup behavior are unchanged. No installer writes here.
#include <algorithm>
#include <cstdint>
#include <string>
#include <string_view>
#include <optional>
namespace managed_picker_pair {
inline constexpr std::uint64_t max_binary_bytes=1024ull*1024ull*1024ull;
inline constexpr wchar_t receipt_directory[]=L"CompanionPairV1";
inline constexpr wchar_t receipt_file[]=L"pair.txt";
inline constexpr std::size_t max_receipt_bytes=1024;
inline constexpr std::uint32_t field_count=8;
inline bool hex(std::wstring_view s,std::size_t length=64){
    return s.size()==length&&std::all_of(s.begin(),s.end(),[](wchar_t v){return (v>=L'0'&&v<=L'9')||(v>=L'a'&&v<=L'f');});
}
struct Binary{std::wstring blake3;std::uint64_t bytes{};bool operator==(Binary const&)const=default;};
inline bool valid(Binary const& b){return hex(b.blake3)&&b.bytes>0&&b.bytes<=max_binary_bytes;}
enum class Architecture{Unknown,X64,Arm64};
struct ReceiptV2{
    std::uint32_t schema{},complete{},normalPackage{};
    Architecture architecture{Architecture::Unknown};
    Binary desktop,companion;
};
inline bool valid(ReceiptV2 const& r,Architecture expected){
    return r.schema==2&&r.complete==1&&r.normalPackage==1&&expected!=Architecture::Unknown&&r.architecture==expected&&valid(r.desktop)&&valid(r.companion);
}
inline std::optional<ReceiptV2> parse(std::string_view bytes,Architecture expected){
    if(bytes.empty()||bytes.size()>max_receipt_bytes)return std::nullopt;
    auto take=[&](std::string_view name)->std::optional<std::string_view>{
        auto end=bytes.find('\n');if(end==bytes.npos)return std::nullopt;
        auto line=bytes.substr(0,end);bytes.remove_prefix(end+1);
        if(!line.starts_with(name))return std::nullopt;
        return line.substr(name.size());
    };
    auto schema=take("Schema="),complete=take("Complete="),normal=take("NormalPackage="),arch=take("Architecture=");
    auto d=take("DesktopBlake3="),db=take("DesktopBytes="),c=take("CompanionBlake3="),cb=take("CompanionBytes=");
    if(!schema||*schema!="2"||!complete||*complete!="1"||!normal||*normal!="1"||!arch||!d||!db||!c||!cb||!bytes.empty())return std::nullopt;
    auto size=[](std::string_view v)->std::uint64_t{
        if(v.empty()||v.front()=='0'||v.size()>10)return 0;
        std::uint64_t out=0;for(char x:v){if(x<'0'||x>'9')return 0;out=out*10+static_cast<unsigned>(x-'0');if(out>max_binary_bytes)return 0;}return out;
    };
    ReceiptV2 r{2,1,1,*arch=="x64"?Architecture::X64:*arch=="arm64"?Architecture::Arm64:Architecture::Unknown,
        {std::wstring(d->begin(),d->end()),size(*db)},{std::wstring(c->begin(),c->end()),size(*cb)}};
    if(!valid(r,expected))return std::nullopt;return r;
}

// Future installer order under its existing exclusive maintenance lock:
// mark new separate receipt incomplete before replacing either file,
// write all seven non-completion values from actual verified normal package,
// qualify the new protected receipt ACL and exact readback, then publish complete receipt last.
// Failure leaves only this optional picker disabled; old marker unmodified.
enum class WriterStep{Hold,MarkIncomplete,WriteFields,VerifyFields,PublishComplete,Done};
struct WriterFacts{
    bool normalInstaller{},exclusiveMaintenance{},oldMarkerQualified{},oldReceiptIncomplete{},
        exactDesktopVerified{},exactCompanionVerified{},receiptAclQualified{},fieldsWritten{},fieldsReadbackExact{},completeReadbackExact{};
};
inline WriterStep next(WriterFacts const& f){
    if(!f.normalInstaller||!f.exclusiveMaintenance||!f.oldMarkerQualified)return WriterStep::Hold;
    if(!f.oldReceiptIncomplete)return WriterStep::MarkIncomplete;
    if(!f.exactDesktopVerified||!f.exactCompanionVerified||!f.receiptAclQualified)return WriterStep::Hold;
    if(!f.fieldsWritten)return WriterStep::WriteFields;
    if(!f.fieldsReadbackExact)return WriterStep::VerifyFields;
    return f.completeReadbackExact?WriterStep::Done:WriterStep::PublishComplete;
}
// Development pair is separate from installed registry receipt. The root
// must qualify actual normal, non-test, matching source build receipts and
// exact artifacts, not merely names or an arbitrary supplied BLAKE3 string.
struct DevelopmentPair{
    std::wstring desktopHead,companionHead,desktopTree,companionTree;
    Binary desktop,companion;
    bool desktopNormal{},companionNormal{},receiptsVerified{},ordinarySameDirectory{};
};
inline bool development_valid(DevelopmentPair const& p){
    return p.desktopNormal&&p.companionNormal&&p.receiptsVerified&&p.ordinarySameDirectory
      &&hex(p.desktopHead,40)&&p.desktopHead==p.companionHead&&hex(p.desktopTree,40)&&p.desktopTree==p.companionTree
      &&valid(p.desktop)&&valid(p.companion);
}
}