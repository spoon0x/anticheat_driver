#pragma once
#include <ntddk.h>

#define POLICY_POOL_TAG 'PloP' //PolP
#define SHA256_SIZE 32
#define MAX_POLICY_SIZE (8 * 1024 * 1024)
#define MAX_POLICY_RULES 100000
#define MAX_STR_SIZE     256

typedef enum _HASH_RESULT {
    HashNotFound,
    HashAllowed,
    HashDenied
}HASH_RESULT;

typedef enum _SIG_RESULT {
    SignerNotFound,
    SignerAllowed,
    SignerDenied
} SIG_RESULT;



typedef struct _SIG_INFO {
    ULONG type;       //0 TBS, 1 wellknown
    ULONG length;
    UCHAR root[64];

    WCHAR issuer[MAX_STR_SIZE];
    WCHAR publisher[MAX_STR_SIZE];
    WCHAR oemID[MAX_STR_SIZE];

    ULONG attribCount;

} SIG_INFO, * PSIG_INFO;


typedef struct _POLICY_DB {
    volatile LONG loaded;
    ULONG dbVer;
    ULONG ruleCount;
    ULONG allowedCount;
    ULONG deniedCount;
    ULONG ignoredCount;
    UCHAR* allowedList;
    UCHAR* deniedList;
    ULONG sigCount;
    SIG_INFO* signers;
    ULONG allowedSigCount;
    ULONG* allowedSigIndexes;
    ULONG deniedSigCount;
    ULONG* deniedSigIndexes;
} POLICY_DB;

typedef struct _POLICY_DATA {
    const UCHAR* data;
    SIZE_T length;
    SIZE_T offset;
} POLICY_DATA;



#ifdef __cplusplus
extern "C" {
#endif

    HASH_RESULT DriverPolicyInfo_Sha256(_In_ UCHAR Hash[32]);
    SIG_RESULT SignerPolicyInfo_Sha256(_In_ UCHAR* TbsHash, _In_ ULONG TbsHashLength);

    NTSTATUS LoadPolicyDB(_In_ PCUNICODE_STRING Path);
    VOID UnloadPolicyDB(VOID);

#ifdef __cplusplus
}
#endif

