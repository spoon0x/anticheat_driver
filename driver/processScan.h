#pragma once

#include <ntifs.h>
#include <ntimage.h>
#include <bcrypt.h> //needs cng.lib linked


extern volatile BOOLEAN allowGameLoad;
extern volatile LONG64 gamePID;

#pragma pack(push, 1)
typedef struct _DRIVER_PAYLOAD {
    UINT64 magic;              //0x414E544947414D45 ("ANTIGAME")
    UINT64 vm_section_key;     //decrypts .vmexec, must be the same here, in game and, and in the python script. named userKeyCpl in usermode
    UINT64 session_key;        //decrypts vm opcodes and pointers. random each game launch
    UINT64 opsLen;
    CHAR     opcodes[256];
    volatile UINT32 goBool;

    UINT64 anchor_print_1;
    UINT64 anchor_print_2;
    UINT64 anchor_pause_1;
    UINT64 anchor_pause_2;
    UINT64 anchor_add_1;
    UINT64 anchor_add_2;

    UINT64 printOp_address;
    UINT64 systemCall_address;
    UINT64 addF_address;
} DRIVER_PAYLOAD, * PDRIVER_PAYLOAD;
#pragma pack(pop)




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
