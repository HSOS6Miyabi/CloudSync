#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <wintrust.h>
#include <softpub.h>
#include <wincrypt.h>
#include <cstdint>
#include <cstring>
#include <vector>
#include <bcrypt.h>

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


extern "C" int32_t cs_lock_verified_update(const wchar_t* desktop,const wchar_t* path,const uint8_t* expected,HANDLE* locked){
    if(!desktop||!path||!expected||!locked)return E_INVALIDARG;
    *locked=nullptr;
    HANDLE file=CreateFileW(path,GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_SEQUENTIAL_SCAN,nullptr);
    if(file==INVALID_HANDLE_VALUE)return HRESULT_FROM_WIN32(GetLastError());
    HRESULT result=E_FAIL;
    BCRYPT_ALG_HANDLE algorithm=nullptr;BCRYPT_HASH_HANDLE hash=nullptr;
    std::vector<uint8_t> object;
    try{
        FILE_ATTRIBUTE_TAG_INFO info{};LARGE_INTEGER size{};
        if(!GetFileInformationByHandleEx(file,FileAttributeTagInfo,&info,sizeof info)||!GetFileSizeEx(file,&size))throw HRESULT_FROM_WIN32(GetLastError());
        if(info.FileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT)||size.QuadPart<=0||size.QuadPart>512LL*1024*1024)throw E_INVALIDARG;
        if(BCryptOpenAlgorithmProvider(&algorithm,BCRYPT_SHA256_ALGORITHM,nullptr,0)<0)throw E_FAIL;
        DWORD bytes=0,n=0;
        if(BCryptGetProperty(algorithm,BCRYPT_OBJECT_LENGTH,reinterpret_cast<PUCHAR>(&bytes),sizeof bytes,&n,0)<0||bytes==0||bytes>1024*1024)throw E_FAIL;
        object.resize(bytes);std::vector<uint8_t> buffer(128*1024);
        if(BCryptCreateHash(algorithm,&hash,object.data(),bytes,nullptr,0,0)<0)throw E_FAIL;
        DWORD read=0;uint8_t digest[32]{};
        for(;;){
            if(!ReadFile(file,buffer.data(),static_cast<DWORD>(buffer.size()),&read,nullptr))throw HRESULT_FROM_WIN32(GetLastError());
            if(!read)break;
            if(BCryptHashData(hash,buffer.data(),read,0)<0)throw E_FAIL;
        }
        if(BCryptFinishHash(hash,digest,32,0)<0)throw E_FAIL;
        BCryptDestroyHash(hash);hash=nullptr;
        constexpr char hex[]="0123456789abcdef";
        for(size_t i=0;i<32;++i){
            if(expected[2*i]!=hex[digest[i]>>4]||expected[2*i+1]!=hex[digest[i]&15])throw TRUST_E_BAD_DIGEST;
        }
        uint8_t installed[32]{},downloaded[32]{};
        auto r=cs_trusted_signer(desktop,installed,32);
        if(r!=0)throw static_cast<HRESULT>(r);
        r=cs_trusted_signer(path,downloaded,32);
        if(r!=0)throw static_cast<HRESULT>(r);
        if(memcmp(installed,downloaded,32)!=0)throw TRUST_E_SUBJECT_NOT_TRUSTED;
        *locked=file;file=INVALID_HANDLE_VALUE;result=S_OK;
    }catch(HRESULT e){result=e;}
    catch(...){result=E_FAIL;}
    if(hash)BCryptDestroyHash(hash);
    if(algorithm)BCryptCloseAlgorithmProvider(algorithm,0);
    if(file!=INVALID_HANDLE_VALUE)CloseHandle(file);
    return result;
}
