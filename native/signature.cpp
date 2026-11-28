#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <wintrust.h>
#include <softpub.h>
#include <wincrypt.h>
#include <cstdint>

extern "C" int32_t cs_trusted_signer(const wchar_t* path,uint8_t* hash,uint32_t length){
    if(!path||!hash||length!=32)return E_INVALIDARG;
    WINTRUST_FILE_INFO file{};
    file.cbStruct=sizeof(file);file.pcwszFilePath=path;
    WINTRUST_DATA data{};
    data.cbStruct=sizeof(data);
    data.dwUIChoice=WTD_UI_NONE;
    data.fdwRevocationChecks=WTD_REVOKE_WHOLECHAIN;
    data.dwUnionChoice=WTD_CHOICE_FILE;data.pFile=&file;
    data.dwStateAction=WTD_STATEACTION_VERIFY;
    data.dwProvFlags=WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT|WTD_DISABLE_MD2_MD4;
    GUID action=WINTRUST_ACTION_GENERIC_VERIFY_V2;
    LONG result=WinVerifyTrust(nullptr,&action,&data);
    if(result==ERROR_SUCCESS){
        auto provider=WTHelperProvDataFromStateData(data.hWVTStateData);
        auto signer=provider?WTHelperGetProvSignerFromChain(provider,0,FALSE,0):nullptr;
        auto cert=signer&&signer->csCertChain?signer->pasCertChain[0].pCert:nullptr;
        DWORD n=length;
        if(!cert||!CertGetCertificateContextProperty(cert,CERT_SHA256_HASH_PROP_ID,hash,&n)||n!=length)
            result=TRUST_E_NOSIGNATURE;
    }
    data.dwStateAction=WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr,&action,&data);
    return static_cast<int32_t>(result);
}
