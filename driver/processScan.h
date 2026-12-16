#pragma once

#include <ntifs.h>
#include <ntimage.h>
#include <bcrypt.h> //needs cng.lib linked



extern volatile BOOLEAN allowGameLoad;
extern volatile LONG64 gamePID;









NTSTATUS NTAPI MmCopyVirtualMemory(
    PEPROCESS       SourceProcess,
    PVOID           SourceAddress,
    PEPROCESS       TargetProcess,
    PVOID           TargetAddress,
    SIZE_T          BufferSize,
    KPROCESSOR_MODE PreviousMode,
    PSIZE_T         ReturnSize
);

extern NTKERNELAPI PVOID NTAPI PsGetProcessSectionBaseAddress(PEPROCESS Process);


VOID ProcessNotifyCallback(
    _Inout_ PEPROCESS Process,
    _In_ HANDLE ProcessId,
    _Inout_opt_ PPS_CREATE_NOTIFY_INFO CreateInfo
);







PVOID GetPayloadAddress(_In_ PEPROCESS Process, _In_ PVOID ImageBase);



    

