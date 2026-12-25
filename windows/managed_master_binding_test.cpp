#include "managed_master_binding.h"
#include <algorithm>
#include <iostream>
int main(){
    using namespace managed_master_fixture;
    std::wstring master=L"synthetic-managed-master-test-only-3c";
    struct Wipe{std::wstring& value;~Wipe(){SecureZeroMemory(value.data(),value.size()*sizeof(wchar_t));}} wipe{master};
    std::wstring profile=L"dot-first-use-test-managed-alpha",other=L"dot-first-use-test-managed-beta",repo(64,L'a'),otherRepo(64,L'b');
    try{
        auto blob=protect(master,profile,repo);
        auto start=reinterpret_cast<BYTE const*>(master.data()),end=start+master.size()*sizeof(wchar_t);
        if(blob.empty()||std::search(blob.begin(),blob.end(),start,end)!=blob.end())return 1;
        if(!matches(blob,profile,repo,master))return 2;
        if(matches(blob,other,repo,master)||matches(blob,profile,otherRepo,master)||matches(blob,L"actual-profile-not-fixture",repo,master))return 3;
        if(matches(blob,profile,repo,L"different-synthetic-master"))return 4;
        blob.back()^=1;if(matches(blob,profile,repo,master))return 5;
        std::cout<<"PASS: actual Windows user DPAPI synthetic roundtrip, profile/repository entropy isolation, no plaintext in blob, wrong value and tampering rejected\n";
    }catch(...){return 6;}
}