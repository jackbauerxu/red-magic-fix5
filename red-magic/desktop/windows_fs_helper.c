/* Red Magic Windows filesystem boundary. Ordinary user, no shell or policy change.
 * Build: x86_64-w64-mingw32-gcc -std=c11 -O2 -Wall -Wextra -Werror -municode
 *   -Wl,--nxcompat,--dynamicbase,--high-entropy-va -static-libgcc
 *   windows_fs_helper.c -ladvapi32 -lbcrypt -lcrypt32 -o windows_fs_helper.exe
 * Fixed actions only. Configuration bytes, credentials and paths are never printed.
 */
#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <bcrypt.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#define MAX_FILE_BYTES (2u * 1024u * 1024u)
#define MAX_IMAGE_BYTES (1024ull * 1024ull * 1024ull)
#define MAX_PATH_CHARS 32760
#define OTHER_WRITE (FILE_WRITE_DATA|FILE_APPEND_DATA|FILE_WRITE_EA|FILE_DELETE_CHILD|FILE_WRITE_ATTRIBUTES|DELETE|WRITE_DAC|WRITE_OWNER|GENERIC_ALL|GENERIC_WRITE)

static PSID user_sid, system_sid, administrators_sid;
static void die(const char *reason) {
  DWORD error=GetLastError();
  fprintf(stderr,"{\"ok\":false,\"reason\":\"%s\",\"win32_error\":%lu}\n",reason,(unsigned long)error);
  exit(70);
}
static void need(int condition,const char *reason) { if(!condition)die(reason); }
static void sid_init(void) {
  HANDLE token=NULL;DWORD length=0;TOKEN_USER *value;
  need(OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token),"token_unavailable");
  GetTokenInformation(token,TokenUser,NULL,0,&length);
  need(length>0 && length<65536,"token_invalid");
  value=(TOKEN_USER*)calloc(1,length);need(value!=NULL,"allocation_failed");
  need(GetTokenInformation(token,TokenUser,value,length,&length),"token_unavailable");
  DWORD size=GetLengthSid(value->User.Sid);user_sid=malloc(size);
  need(user_sid!=NULL && CopySid(size,user_sid,value->User.Sid),"token_invalid");
  free(value);CloseHandle(token);
  need(ConvertStringSidToSidW(L"S-1-5-18",&system_sid),"system_sid_invalid");
  need(ConvertStringSidToSidW(L"S-1-5-32-544",&administrators_sid),"administrators_sid_invalid");
}
static int trusted_sid(PSID sid) {
  return IsValidSid(sid) && (EqualSid(sid,user_sid)||EqualSid(sid,system_sid)||EqualSid(sid,administrators_sid));
}
static wchar_t *path_copy(const wchar_t *path) {
  size_t n=wcslen(path);wchar_t *out;DWORD count;
  need(n>=4 && n<MAX_PATH_CHARS,"path_invalid");
  need(((path[0]>=L'A'&&path[0]<=L'Z')||(path[0]>=L'a'&&path[0]<=L'z')) && path[1]==L':' && path[2]==L'\\',"local_drive_required");
  wchar_t drive[4]={path[0],L':',L'\\',0};need(GetDriveTypeW(drive)==DRIVE_FIXED,"fixed_local_drive_required");
  for(size_t i=3;i<n;i++)need(path[i]>=32 && !wcschr(L"/:*?\"<>|",path[i]),"path_invalid");
  out=(wchar_t*)calloc(MAX_PATH_CHARS+1,sizeof(wchar_t));need(out!=NULL,"allocation_failed");
  count=GetFullPathNameW(path,MAX_PATH_CHARS,out,NULL);
  need(count>0 && count<MAX_PATH_CHARS && _wcsicmp(out,path)==0,"noncanonical_path");
  const wchar_t *start=out+3;
  for(const wchar_t *p=start;;p++) {
    if(*p==L'\\'||*p==0) {
      need(p>start && p[-1]!=L'.' && p[-1]!=L' ',"path_invalid");
      if(*p==0)break;
      start=p+1;
    }
  }
  return out;
}
static wchar_t *parent_path(const wchar_t *path) {
  wchar_t *parent=_wcsdup(path),*last;need(parent!=NULL,"allocation_failed");
  last=wcsrchr(parent,L'\\');need(last!=NULL && last>parent+2,"parent_invalid");
  *last=0;return parent;
}
static void reject_reparse_chain(const wchar_t *path,int absent_leaf) {
  wchar_t *copy=_wcsdup(path);need(copy!=NULL,"allocation_failed");
  size_t n=wcslen(copy);
  for(size_t i=3;i<=n;i++)if(copy[i]==L'\\'||copy[i]==0) {
    wchar_t saved=copy[i];copy[i]=0;DWORD attr=GetFileAttributesW(copy);copy[i]=saved;
    if(attr==INVALID_FILE_ATTRIBUTES && i==n && absent_leaf && GetLastError()==ERROR_FILE_NOT_FOUND)continue;
    need(attr!=INVALID_FILE_ATTRIBUTES && !(attr&FILE_ATTRIBUTE_REPARSE_POINT),"reparse_or_missing_path");
    if(i<n)need(attr&FILE_ATTRIBUTE_DIRECTORY,"parent_not_directory");
  }
  free(copy);
}
typedef struct { BCRYPT_ALG_HANDLE algorithm; BCRYPT_HASH_HANDLE hash; PUCHAR object; } Digest;
static void digest_begin(Digest *d) {
  DWORD size=0,got=0;ZeroMemory(d,sizeof(*d));
  need(BCryptOpenAlgorithmProvider(&d->algorithm,BCRYPT_SHA256_ALGORITHM,NULL,0)>=0,"sha_unavailable");
  need(BCryptGetProperty(d->algorithm,BCRYPT_OBJECT_LENGTH,(PUCHAR)&size,sizeof(size),&got,0)>=0 && size>0 && size<65536,"sha_unavailable");
  d->object=(PUCHAR)calloc(1,size);need(d->object!=NULL,"allocation_failed");
  need(BCryptCreateHash(d->algorithm,&d->hash,d->object,size,NULL,0,0)>=0,"sha_unavailable");
}
static void digest_add(Digest *d,const void *bytes,DWORD length) {
  need(BCryptHashData(d->hash,(PUCHAR)bytes,length,0)>=0,"sha_unavailable");
}
static void digest_end(Digest *d,char out[65]) {
  unsigned char result[32];static const char digits[]="0123456789abcdef";
  need(BCryptFinishHash(d->hash,result,sizeof(result),0)>=0,"sha_unavailable");
  for(int i=0;i<32;i++){out[i*2]=digits[result[i]>>4];out[i*2+1]=digits[result[i]&15];}out[64]=0;
  BCryptDestroyHash(d->hash);BCryptCloseAlgorithmProvider(d->algorithm,0);free(d->object);
}
typedef struct {
  HANDLE handle;PSECURITY_DESCRIPTOR descriptor;PSID owner;PACL acl;
  SECURITY_DESCRIPTOR_CONTROL control;BY_HANDLE_FILE_INFORMATION info;char acl_hash[65];
} Checked;
static Checked check_bounded(const wchar_t *path,int directory,int private_only,DWORD access,DWORD share,ULONGLONG limit) {
  Checked result;ZeroMemory(&result,sizeof(result));reject_reparse_chain(path,0);
  result.handle=CreateFileW(path,READ_CONTROL|FILE_READ_ATTRIBUTES|access,share,NULL,OPEN_EXISTING,
    FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_BACKUP_SEMANTICS,NULL);
  need(result.handle!=INVALID_HANDLE_VALUE,"open_refused");
  need(GetFileType(result.handle)==FILE_TYPE_DISK && GetFileInformationByHandle(result.handle,&result.info),"file_identity_unavailable");
  need(!(result.info.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT),"reparse_refused");
  need(!!(result.info.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)==!!directory,"file_type_invalid");
  if(!directory)need(result.info.nNumberOfLinks==1 &&
    (((ULONGLONG)result.info.nFileSizeHigh<<32)|result.info.nFileSizeLow)<=limit,"linked_or_oversize_file");
  need(GetSecurityInfo(result.handle,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,
    &result.owner,NULL,&result.acl,NULL,&result.descriptor)==ERROR_SUCCESS,"acl_unavailable");
  need(result.owner!=NULL && IsValidSid(result.owner) && EqualSid(result.owner,user_sid),"owner_mismatch");
  need(result.acl!=NULL && IsValidAcl(result.acl),"null_or_invalid_dacl");
  DWORD revision=0;need(GetSecurityDescriptorControl(result.descriptor,&result.control,&revision),"acl_unavailable");
  int user_grant=0;
  for(DWORD i=0;i<result.acl->AceCount;i++) {
    void *raw=NULL;need(GetAce(result.acl,i,&raw),"ace_unavailable");ACE_HEADER *header=(ACE_HEADER*)raw;
    need(header->AceType==ACCESS_ALLOWED_ACE_TYPE || header->AceType==ACCESS_DENIED_ACE_TYPE,"unsupported_ace");
    if(header->AceType==ACCESS_DENIED_ACE_TYPE)continue;
    ACCESS_ALLOWED_ACE *ace=(ACCESS_ALLOWED_ACE*)raw;PSID sid=(PSID)&ace->SidStart;
    need(IsValidSid(sid),"invalid_ace_sid");
    if(!trusted_sid(sid))need(!private_only && !(ace->Mask&OTHER_WRITE),"unsafe_dacl");
    if(EqualSid(sid,user_sid) && !(header->AceFlags&INHERIT_ONLY_ACE) && (ace->Mask&FILE_ALL_ACCESS)==FILE_ALL_ACCESS)user_grant=1;
  }
  need(user_grant,"owner_full_control_required");
  Digest digest;digest_begin(&digest);digest_add(&digest,result.owner,GetLengthSid(result.owner));
  digest_add(&digest,result.acl,result.acl->AclSize);
  unsigned char protected=(result.control&SE_DACL_PROTECTED)?1:0;digest_add(&digest,&protected,1);digest_end(&digest,result.acl_hash);
  return result;
}
/* The existing configuration actions retain their 2 MiB ceiling. Only the
 * fixed verify-image action below may select the separate executable bound. */
static Checked check(const wchar_t *path,int directory,int private_only,DWORD access,DWORD share) {
  return check_bounded(path,directory,private_only,access,share,MAX_FILE_BYTES);
}
static void close_checked(Checked *value) {CloseHandle(value->handle);LocalFree(value->descriptor);}
static void file_hash_bounded(Checked *value,char out[65],ULONGLONG limit) {
  LARGE_INTEGER zero;zero.QuadPart=0;need(SetFilePointerEx(value->handle,zero,NULL,FILE_BEGIN),"seek_failed");
  unsigned char buffer[65536];DWORD got=0;ULONGLONG total=0;Digest digest;digest_begin(&digest);
  while(1) {
    need(ReadFile(value->handle,buffer,sizeof(buffer),&got,NULL),"read_failed");
    if(!got)break;
    total+=got;need(total<=limit,"oversize_file");digest_add(&digest,buffer,got);
  }
  need(total==(((ULONGLONG)value->info.nFileSizeHigh<<32)|value->info.nFileSizeLow),"file_changed");digest_end(&digest,out);
}
static void file_hash(Checked *value,char out[65]) {
  file_hash_bounded(value,out,MAX_FILE_BYTES);
}
static int equal_hash(const char *hash,const wchar_t *expected) {
  if(wcslen(expected)!=64)return 0;
  for(int i=0;i<64;i++)if(expected[i]!=(wchar_t)hash[i])return 0;
  return 1;
}
static int valid_hash(const wchar_t *value) {
  if(wcslen(value)!=64)return 0;
  for(int i=0;i<64;i++)if(!((value[i]>=L'0'&&value[i]<=L'9')||(value[i]>=L'a'&&value[i]<=L'f')))return 0;
  return 1;
}
static void read_image_at(HANDLE handle,LONGLONG offset,void *buffer,DWORD size) {
  LARGE_INTEGER position;position.QuadPart=offset;DWORD got=0;
  need(SetFilePointerEx(handle,position,NULL,FILE_BEGIN) && ReadFile(handle,buffer,size,&got,NULL) && got==size,"image_header_invalid");
}
static const char *image_machine(Checked *image) {
  IMAGE_DOS_HEADER dos;read_image_at(image->handle,0,&dos,sizeof(dos));
  ULONGLONG length=((ULONGLONG)image->info.nFileSizeHigh<<32)|image->info.nFileSizeLow;
  need(dos.e_magic==IMAGE_DOS_SIGNATURE && dos.e_lfanew>=(LONG)sizeof(dos) &&
    (ULONGLONG)dos.e_lfanew+sizeof(DWORD)+sizeof(IMAGE_FILE_HEADER)+sizeof(IMAGE_OPTIONAL_HEADER64)<=length,"image_header_invalid");
  DWORD signature;IMAGE_FILE_HEADER header;IMAGE_OPTIONAL_HEADER64 optional;
  read_image_at(image->handle,dos.e_lfanew,&signature,sizeof(signature));
  read_image_at(image->handle,dos.e_lfanew+sizeof(signature),&header,sizeof(header));
  need(signature==IMAGE_NT_SIGNATURE && (header.Characteristics&IMAGE_FILE_EXECUTABLE_IMAGE) &&
    !(header.Characteristics&IMAGE_FILE_DLL) && header.SizeOfOptionalHeader>=sizeof(optional),"image_header_invalid");
  read_image_at(image->handle,dos.e_lfanew+sizeof(signature)+sizeof(header),&optional,sizeof(optional));
  need(optional.Magic==IMAGE_NT_OPTIONAL_HDR64_MAGIC,"image_header_invalid");
  if(header.Machine==IMAGE_FILE_MACHINE_AMD64)return "x64";
  if(header.Machine==IMAGE_FILE_MACHINE_ARM64)return "arm64";
  die("image_machine_unsupported");return "";
}
typedef LONG (WINAPI *TrustVerify)(HWND,GUID*,LPVOID);
typedef CRYPT_PROVIDER_DATA *(WINAPI *TrustData)(HANDLE);
typedef CRYPT_PROVIDER_SGNR *(WINAPI *TrustSigner)(CRYPT_PROVIDER_DATA*,DWORD,BOOL,DWORD);
static int publisher_attribute(PCCERT_CONTEXT cert,const char *oid) {
  wchar_t name[128];ZeroMemory(name,sizeof(name));
  DWORD length=CertGetNameStringW(cert,CERT_NAME_ATTR_TYPE,0,(void*)oid,name,128);
  return length==sizeof(L"Anthropic, PBC")/sizeof(wchar_t) && wcscmp(name,L"Anthropic, PBC")==0;
}
static void verify_authenticode(Checked *image,const wchar_t *path,char signer_hash[65]) {
  /* Resolve only the system Wintrust DLL. Neither PATH nor a caller-selected
   * provider library participates in signature verification. */
  HMODULE library=LoadLibraryExW(L"wintrust.dll",NULL,LOAD_LIBRARY_SEARCH_SYSTEM32);
  need(library!=NULL,"image_trust_unavailable");
  union { FARPROC raw; TrustVerify call; } verify;
  union { FARPROC raw; TrustData call; } data_for;
  union { FARPROC raw; TrustSigner call; } signer_for;
  verify.raw=GetProcAddress(library,"WinVerifyTrust");
  data_for.raw=GetProcAddress(library,"WTHelperProvDataFromStateData");
  signer_for.raw=GetProcAddress(library,"WTHelperGetProvSignerFromChain");
  need(verify.raw!=NULL && data_for.raw!=NULL && signer_for.raw!=NULL,"image_trust_unavailable");
  LARGE_INTEGER start;start.QuadPart=0;need(SetFilePointerEx(image->handle,start,NULL,FILE_BEGIN),"seek_failed");
  WINTRUST_FILE_INFO file;ZeroMemory(&file,sizeof(file));file.cbStruct=sizeof(file);
  file.pcwszFilePath=path;file.hFile=image->handle;
  WINTRUST_DATA trust;ZeroMemory(&trust,sizeof(trust));trust.cbStruct=sizeof(trust);
  trust.dwUIChoice=WTD_UI_NONE;trust.fdwRevocationChecks=WTD_REVOKE_WHOLECHAIN;
  trust.dwUnionChoice=WTD_CHOICE_FILE;trust.pFile=&file;trust.dwStateAction=WTD_STATEACTION_VERIFY;
  trust.dwProvFlags=WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT;
  GUID action=WINTRUST_ACTION_GENERIC_VERIFY_V2;
  LONG status=verify.call((HWND)INVALID_HANDLE_VALUE,&action,&trust);
  int publisher_ok=0;
  if(status==ERROR_SUCCESS && trust.hWVTStateData!=NULL) {
    CRYPT_PROVIDER_DATA *provider=data_for.call(trust.hWVTStateData);
    CRYPT_PROVIDER_SGNR *signer=provider==NULL?NULL:signer_for.call(provider,0,FALSE,0);
    if(signer!=NULL && signer->dwError==ERROR_SUCCESS && signer->csCertChain>0 && signer->pasCertChain!=NULL) {
      PCCERT_CONTEXT cert=signer->pasCertChain[0].pCert;
      if(cert!=NULL && cert->cbCertEncoded>0 && cert->cbCertEncoded<=65536 &&
          publisher_attribute(cert,szOID_COMMON_NAME) && publisher_attribute(cert,szOID_ORGANIZATION_NAME)) {
        Digest digest;digest_begin(&digest);digest_add(&digest,cert->pbCertEncoded,cert->cbCertEncoded);digest_end(&digest,signer_hash);
        publisher_ok=1;
      }
    }
  }
  /* Close the provider state even for an untrusted or wrong-publisher file. */
  trust.dwStateAction=WTD_STATEACTION_CLOSE;verify.call((HWND)INVALID_HANDLE_VALUE,&action,&trust);FreeLibrary(library);
  if(status!=ERROR_SUCCESS) {SetLastError((DWORD)status);die("image_signature_untrusted");}
  if(!publisher_ok) {SetLastError(ERROR_ACCESS_DENIED);die("image_publisher_mismatch");}
}
static void verify_image(const wchar_t *path,const wchar_t *expected) {
  size_t length=wcslen(path);need(length>4 && _wcsicmp(path+length-4,L".exe")==0 && valid_hash(expected),"image_arguments_invalid");
  wchar_t *parent=parent_path(path);
  /* Private parent and a non-delete-sharing directory handle keep this
   * managed location fixed during the verification operation. */
  Checked outer=check(parent,1,1,0,FILE_SHARE_READ|FILE_SHARE_WRITE);
  /* Hold this same handle without write/delete sharing through header, SHA,
   * WinVerifyTrust and final identity checks. The image is never executed. */
  Checked image=check_bounded(path,0,1,GENERIC_READ,FILE_SHARE_READ,MAX_IMAGE_BYTES);
  const char *machine=image_machine(&image);char actual[65],signer[65];
  file_hash_bounded(&image,actual,MAX_IMAGE_BYTES);need(equal_hash(actual,expected),"image_checksum_mismatch");
  verify_authenticode(&image,path,signer);
  BY_HANDLE_FILE_INFORMATION after;need(GetFileInformationByHandle(image.handle,&after),"image_identity_unavailable");
  need(after.nNumberOfLinks==1 && !(after.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT)) &&
    after.dwVolumeSerialNumber==image.info.dwVolumeSerialNumber && after.nFileIndexHigh==image.info.nFileIndexHigh &&
    after.nFileIndexLow==image.info.nFileIndexLow && after.nFileSizeHigh==image.info.nFileSizeHigh &&
    after.nFileSizeLow==image.info.nFileSizeLow && CompareFileTime(&after.ftLastWriteTime,&image.info.ftLastWriteTime)==0,"image_changed");
  printf("{\"ok\":true,\"schema\":1,\"kind\":\"verified-image\",\"acl_sha256\":\"%s\",\"volume\":%lu,\"index\":\"%llu\",\"links\":1,\"sha256\":\"%s\",\"bytes\":%llu,\"machine\":\"%s\",\"publisher\":\"Anthropic, PBC\",\"signer_sha256\":\"%s\",\"authenticode_verified\":true}\n",
    image.acl_hash,(unsigned long)image.info.dwVolumeSerialNumber,
    ((unsigned long long)image.info.nFileIndexHigh<<32)|image.info.nFileIndexLow,actual,
    ((unsigned long long)image.info.nFileSizeHigh<<32)|image.info.nFileSizeLow,machine,signer);
  close_checked(&image);close_checked(&outer);free(parent);
}
static PSECURITY_DESCRIPTOR private_descriptor(void) {
  LPWSTR sid=NULL;need(ConvertSidToStringSidW(user_sid,&sid),"sid_format_failed");
  wchar_t text[512];int count=swprintf(text,512,L"O:%lsD:P(A;OICI;FA;;;%ls)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",sid,sid);
  LocalFree(sid);need(count>0 && count<512,"sddl_failed");PSECURITY_DESCRIPTOR descriptor=NULL;
  need(ConvertStringSecurityDescriptorToSecurityDescriptorW(text,SDDL_REVISION_1,&descriptor,NULL),"sddl_failed");return descriptor;
}
static void print_checked(Checked *value) {
  printf("{\"ok\":true,\"acl_sha256\":\"%s\",\"volume\":%lu,\"index\":\"%llu\",\"links\":%lu}\n",
    value->acl_hash,(unsigned long)value->info.dwVolumeSerialNumber,
    ((unsigned long long)value->info.nFileIndexHigh<<32)|value->info.nFileIndexLow,(unsigned long)value->info.nNumberOfLinks);
}
static void ensure_directory(const wchar_t *path) {
  wchar_t *parent=parent_path(path);Checked outer=check(parent,1,0,0,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE);
  if(GetFileAttributesW(path)==INVALID_FILE_ATTRIBUTES) {
    need(GetLastError()==ERROR_FILE_NOT_FOUND,"directory_unavailable");
    PSECURITY_DESCRIPTOR descriptor=private_descriptor();SECURITY_ATTRIBUTES sa={sizeof(sa),descriptor,FALSE};
    BOOL made=CreateDirectoryW(path,&sa);DWORD error=GetLastError();LocalFree(descriptor);
    need(made||error==ERROR_ALREADY_EXISTS,"directory_create_failed");
  }
  Checked current=check(path,1,1,0,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE);
  print_checked(&current);close_checked(&current);close_checked(&outer);free(parent);
}
static void create_file(const wchar_t *path,const wchar_t *reference,const wchar_t *expected) {
  int private_only=wcscmp(reference,L"-")==0;wchar_t *parent=parent_path(path);
  Checked outer=check(parent,1,private_only,0,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE);
  Checked original;ZeroMemory(&original,sizeof(original));
  if(!private_only) {
    wchar_t *refparent=parent_path(reference);need(_wcsicmp(parent,refparent)==0,"same_directory_required");free(refparent);
    original=check(reference,0,0,GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_DELETE);
    char hash[65];file_hash(&original,hash);need(equal_hash(hash,expected),"original_changed");
  }
  reject_reparse_chain(path,1);PSECURITY_DESCRIPTOR descriptor=private_descriptor();
  SECURITY_ATTRIBUTES sa={sizeof(sa),descriptor,FALSE};
  HANDLE handle=CreateFileW(path,GENERIC_WRITE|READ_CONTROL|WRITE_DAC,FILE_SHARE_READ|FILE_SHARE_DELETE,&sa,CREATE_NEW,
    FILE_ATTRIBUTE_NORMAL|FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_WRITE_THROUGH,NULL);LocalFree(descriptor);
  need(handle!=INVALID_HANDLE_VALUE,"exclusive_create_failed");
  if(!private_only) {
    SECURITY_INFORMATION flags=DACL_SECURITY_INFORMATION|((original.control&SE_DACL_PROTECTED)?PROTECTED_DACL_SECURITY_INFORMATION:UNPROTECTED_DACL_SECURITY_INFORMATION);
    need(SetSecurityInfo(handle,SE_FILE_OBJECT,flags,NULL,NULL,original.acl,NULL)==ERROR_SUCCESS,"acl_clone_failed");
  }
  need(FlushFileBuffers(handle),"flush_failed");CloseHandle(handle);
  Checked staged=check(path,0,private_only,0,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE);
  if(!private_only)need(strcmp(staged.acl_hash,original.acl_hash)==0,"acl_clone_mismatch");
  print_checked(&staged);close_checked(&staged);if(!private_only)close_checked(&original);close_checked(&outer);free(parent);
}
static void replace_file(const wchar_t *stage,const wchar_t *target,const wchar_t *expected_old,const wchar_t *expected_new,const wchar_t *expected_acl,int private_only) {
  wchar_t *left=parent_path(stage),*right=parent_path(target);need(_wcsicmp(left,right)==0,"same_directory_required");
  Checked outer=check(left,1,private_only,0,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE);
  Checked incoming=check(stage,0,private_only,GENERIC_READ|GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_DELETE);
  char newhash[65];file_hash(&incoming,newhash);need(equal_hash(newhash,expected_new),"stage_changed");need(FlushFileBuffers(incoming.handle),"flush_failed");
  int absent=wcscmp(expected_old,L"-")==0;Checked before;ZeroMemory(&before,sizeof(before));
  if(absent)need(GetFileAttributesW(target)==INVALID_FILE_ATTRIBUTES && GetLastError()==ERROR_FILE_NOT_FOUND,"target_appeared");
  else {
    before=check(target,0,private_only,GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_DELETE);
    char oldhash[65];file_hash(&before,oldhash);need(equal_hash(oldhash,expected_old),"target_changed");
    if(!private_only)need(equal_hash(before.acl_hash,expected_acl) && strcmp(incoming.acl_hash,before.acl_hash)==0,"target_acl_changed");
    Checked name=check(target,0,private_only,0,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE);
    need(name.info.dwVolumeSerialNumber==before.info.dwVolumeSerialNumber && name.info.nFileIndexHigh==before.info.nFileIndexHigh && name.info.nFileIndexLow==before.info.nFileIndexLow,"target_replaced");close_checked(&name);
  }
  DWORD flags=MOVEFILE_WRITE_THROUGH|(absent?0:MOVEFILE_REPLACE_EXISTING);
  need(MoveFileExW(stage,target,flags),"replace_failed");
  if(!absent)close_checked(&before);
  close_checked(&incoming);
  Checked after=check(target,0,private_only,GENERIC_READ|GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_DELETE);
  char actual[65];file_hash(&after,actual);need(strcmp(actual,newhash)==0,"replace_unconfirmed");
  if(!private_only)need(equal_hash(after.acl_hash,expected_acl),"replacement_acl_mismatch");
  need(FlushFileBuffers(after.handle),"replacement_flush_failed");print_checked(&after);
  close_checked(&after);close_checked(&outer);free(left);free(right);
}
int wmain(int argc,wchar_t **argv) {
  need(argc>=3 && argc<=7,"arguments_invalid");sid_init();wchar_t *first=path_copy(argv[2]);
  if(wcscmp(argv[1],L"ensure-dir")==0 && argc==3)ensure_directory(first);
  else if(wcscmp(argv[1],L"verify-image")==0 && argc==4)verify_image(first,argv[3]);
  else if((wcscmp(argv[1],L"check-dir")==0 || wcscmp(argv[1],L"check-file")==0) && argc==4) {
    need(wcscmp(argv[3],L"private")==0||wcscmp(argv[3],L"writable")==0,"arguments_invalid");
    Checked value=check(first,wcscmp(argv[1],L"check-dir")==0,wcscmp(argv[3],L"private")==0,0,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE);
    print_checked(&value);close_checked(&value);
  } else if(wcscmp(argv[1],L"create-file")==0 && argc==5) {
    wchar_t *reference=wcscmp(argv[3],L"-")==0?_wcsdup(L"-"):path_copy(argv[3]);
    create_file(first,reference,argv[4]);free(reference);
  } else if((wcscmp(argv[1],L"replace-private")==0||wcscmp(argv[1],L"replace-config")==0) && argc==7) {
    wchar_t *target=path_copy(argv[3]);replace_file(first,target,argv[4],argv[5],argv[6],wcscmp(argv[1],L"replace-private")==0);free(target);
  } else die("action_not_allowed");
  free(first);free(user_sid);LocalFree(system_sid);LocalFree(administrators_sid);return 0;
}
