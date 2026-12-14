#pragma once
#include <ntifs.h>
#include <bcrypt.h>
#include <ntimage.h>
#include <fltKernel.h>
#include "processAccess.h"
#include "maindefs.h"
#include "rtlDefs.h"

#pragma warning(disable : 4201) //nameless struct/union

#define LOADED_DRIVERS_POOL 'vrdL' //Ldrv
#define SystemModuleInformation 11
#define PROCESS_WHITELIST_COUNT (sizeof(PROCESS_WHITELIST) / sizeof(PROCESS_WHITELIST[0]))


extern PVOID ObRegistrationHandle;
extern volatile LONG64 gamePID;
static const UNICODE_STRING PROCESS_WHITELIST[] = {
    RTL_CONSTANT_STRING(L"conhost.exe"),
    RTL_CONSTANT_STRING(L"csrss.exe"),
    RTL_CONSTANT_STRING(L"lsass.exe"),
    RTL_CONSTANT_STRING(L"svchost.exe"),
    RTL_CONSTANT_STRING(L"OpenConsole.exe"),
    RTL_CONSTANT_STRING(L"WindowsTerminal.exe")
};




typedef struct _PS_PROTECTION
{
    union
    {
        UCHAR Level;
        struct
        {
            UCHAR Type : 3;
            UCHAR Audit : 1;
            UCHAR Signer : 4;
        };
    };
} PS_PROTECTION, * PPS_PROTECTION;



typedef enum _PS_PROTECTED_TYPE
{
    PsProtectedTypeNone,            // No protection.
    PsProtectedTypeProtectedLight,  // Light protection.
    PsProtectedTypeProtected,       // Full protection.
    PsProtectedTypeMax
} PS_PROTECTED_TYPE, * PPS_PROTECTED_TYPE;

typedef enum _PS_PROTECTED_SIGNER
{
    PsProtectedSignerNone,          // No signer.
    PsProtectedSignerAuthenticode,  // Authenticode signer.
    PsProtectedSignerCodeGen,       // Code generation signer.
    PsProtectedSignerAntimalware,   // Antimalware signer.
    PsProtectedSignerLsa,           // Local Security Authority signer.
    PsProtectedSignerWindows,       // Windows signer.
    PsProtectedSignerWinTcb,        // Windows Trusted Computing Base signer.
    PsProtectedSignerWinSystem,     // Windows system signer.
    PsProtectedSignerApp,           // Application signer.
    PsProtectedSignerMax
} PS_PROTECTED_SIGNER, * PPS_PROTECTED_SIGNER;













NTSYSAPI NTSTATUS NTAPI ZwProtectVirtualMemory(
    _In_ HANDLE ProcessHandle,
    _Inout_ PVOID* BaseAddress,
    _Inout_ PSIZE_T RegionSize,
    _In_ ULONG NewProtect,
    _Out_ PULONG OldProtect
);

NTKERNELAPI NTSTATUS NTAPI ZwQuerySystemInformation(
    _In_ ULONG SystemInformationClass,
    _Out_writes_bytes_opt_(SystemInformationLength) PVOID SystemInformation,
    _In_ ULONG SystemInformationLength,
    _Out_opt_ PULONG ReturnLength
);

NTKERNELAPI UCHAR NTAPI PsGetProcessSignatureLevel(
    _In_ PEPROCESS Process
);

NTKERNELAPI NTSTATUS NTAPI PsReferenceProcessFilePointer(
    _In_ PEPROCESS Process,
    _Out_ PFILE_OBJECT* OutFileObject
);
NTKERNELAPI PS_PROTECTION NTAPI PsGetProcessProtection(_In_ PEPROCESS Process);





NTSTATUS ScanLoadedDrivers(VOID);
NTSTATUS RegisterObCallback(VOID);
VOID UnregisterObCallback(VOID);
VOID LoadImageNotifyRoutine(
    _In_opt_ PUNICODE_STRING FullImageName,
    _In_ HANDLE ProcessId,
    _In_ PIMAGE_INFO ImageInfo
);
NTSTATUS RegisterDllFilter(_In_ PDRIVER_OBJECT DriverObject);
VOID UnregisterDllFilter(VOID);

