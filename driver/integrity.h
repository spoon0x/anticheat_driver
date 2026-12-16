#pragma once
#include <ntifs.h>
#include <ntimage.h>
#include "processScan.h"
#include "maindefs.h"

#define FNV1A_64_OFFSET_BASIS 14695981039346656037ULL
#define FNV1A_64_PRIME        1099511628211ULL

extern UINT64 baselineEncPayloadHash;
extern UINT64 baselineVmEncHash;

extern UINT64 baselineVmEncHash;



BOOLEAN SystemEnvTrusted(VOID);
NTSTATUS GetGameHashes(_In_ PEPROCESS Process, _Out_ PUINT64 OutTextHash, _Out_ PUINT64 OutDataProtHash, _Out_ PUINT64 OutVmData, _Out_ PDRIVER_PAYLOAD OutPayload);
UINT64 HashPayloadNo_goBool(_In_ const DRIVER_PAYLOAD* Payload);
NTSTATUS StartIntegrityThread(VOID);
VOID StopIntegrityThread(VOID);





extern NTKERNELAPI PVOID NTAPI PsGetProcessSectionBaseAddress(PEPROCESS Process);

NTSYSAPI NTSTATUS NTAPI ZwQuerySystemInformation(
    ULONG SystemInformationClass,
    PVOID SystemInformation,
    ULONG SystemInformationLength,
    PULONG ReturnLength
);
NTSTATUS NTAPI MmCopyVirtualMemory(
    PEPROCESS       SourceProcess,
    PVOID           SourceAddress,
    PEPROCESS       TargetProcess,
    PVOID           TargetAddress,
    SIZE_T          BufferSize,
    KPROCESSOR_MODE PreviousMode,
    PSIZE_T         ReturnSize
);
