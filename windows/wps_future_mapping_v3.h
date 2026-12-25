#pragma once
// Detached future lexical decoder. No provider calls, filesystem mutation, or GUI wiring.
// The host must independently derive the exact sanitized component and bind it to a v3 digest.
#include <windows.h>
#include <string>
#include <string_view>
#include <optional>
#include <algorithm>
namespace wps_future_mapping_v3 {
inline int digit(char c) noexcept {if(c>='A'&&c<='Z')return c-'A';if(c>='a'&&c<='z')return c-'a'+26;if(c>='0'&&c<='9')return c-'0'+52;if(c=='-')return 62;if(c=='_')return 63;return -1;}
inline std::optional<std::string> decode(std::string_view s){
    if(s.empty()||s.size()>227||s.size()%4==1)return {}; // no padding
    std::string out;out.reserve(170);unsigned acc=0,bits=0;
    for(char c:s){int v=digit(c);if(v<0)return {};acc=(acc<<6)|static_cast<unsigned>(v);bits+=6;
        if(bits>=8){bits-=8;out.push_back(static_cast<char>((acc>>bits)&255));acc&=(1u<<bits)-1u;}}
    // Canonical trailing bits and size. No alternate base64 spelling, embedded NUL, or empty path.
    if(acc!=0||out.empty()||out.size()>170||out.find('\0')!=std::string::npos)return {};
    return out;
}
inline wchar_t ascii_upper(wchar_t c) noexcept{return c>=L'a'&&c<=L'z'?static_cast<wchar_t>(c-L'a'+L'A'):c;}
inline bool dos_equal(std::wstring_view a,std::wstring_view b) noexcept{return a.size()==b.size()&&std::equal(a.begin(),a.end(),b.begin(),[](wchar_t x,wchar_t y){return ascii_upper(x)==y;});}
inline bool rust_whitespace(wchar_t c) noexcept{
    return (c>=0x0009&&c<=0x000d)||c==0x0020||c==0x0085||c==0x00a0||c==0x1680||
        (c>=0x2000&&c<=0x200a)||c==0x2028||c==0x2029||c==0x202f||c==0x205f||c==0x3000;
}
inline bool safe_component(std::wstring_view s) noexcept{
    if(s.empty()||s.size()>170||s==L"."||s==L".."||rust_whitespace(s.front())||s.front()==L'.'||rust_whitespace(s.back())||s.back()==L'.')return false;
    for(wchar_t c:s)if(c<32||(c>=0x007f&&c<=0x009f)||std::wstring_view(L"<>:\"/\\|?*").find(c)!=std::wstring_view::npos)return false;
    auto stem=s.substr(0,s.find(L'.'));if(stem.empty()||stem.back()==L' ')return false;
    for(auto device:{L"CON",L"PRN",L"AUX",L"NUL",L"CONIN$",L"CONOUT$"})if(dos_equal(stem,device))return false;
    if(stem.size()==4&&(dos_equal(stem.substr(0,3),L"COM")||dos_equal(stem.substr(0,3),L"LPT"))){
        wchar_t n=stem[3];if((n>=L'0'&&n<=L'9')||n==L'\u00b9'||n==L'\u00b2'||n==L'\u00b3')return false;
    }
    return true;
}
inline std::optional<std::wstring> local_component(std::string_view encoded){
    auto b=decode(encoded);if(!b)return {};
    const int n=MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,b->data(),static_cast<int>(b->size()),nullptr,0);
    if(n<=0||n>170)return {};std::wstring text(static_cast<size_t>(n),L'\0');
    if(MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,b->data(),static_cast<int>(b->size()),text.data(),n)!=n||!safe_component(text))return {};
    // Require exact roundtrip; no locale/normalization/alias conversion.
    const int size=WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,text.data(),n,nullptr,0,nullptr,nullptr);
    if(size!=static_cast<int>(b->size()))return {};std::string roundtrip(static_cast<size_t>(size),'\0');
    if(WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,text.data(),n,roundtrip.data(),size,nullptr,nullptr)!=size||roundtrip!=*b)return {};
    return text;
}
inline bool digest(std::string_view s) noexcept{return s.size()==64&&std::all_of(s.begin(),s.end(),[](char c){return(c>='0'&&c<='9')||(c>='a'&&c<='f');});}
// No handle is manufactured from these bits. Caller must retain exact root, state,
// reference, CLI, and existing component directory handles/identity across the action.
// No path creation, arbitrary display labels, or metadata-only v2 compatibility fallback.
struct BindingWitness{unsigned schema=0,unique_components=0;std::string_view old_digest,new_digest;std::wstring_view old_component,new_component;bool held_identity_unchanged=false;};
inline bool same_v3(BindingWitness const& w) noexcept{return w.schema==3&&w.unique_components==1&&w.held_identity_unchanged&&digest(w.old_digest)&&w.old_digest==w.new_digest&&safe_component(w.old_component)&&w.old_component==w.new_component;}
}