#include "processScan.h"
#include "stringHelp.h"
#include "stripHandles.h"
#include "maindefs.h"
#include "integrity.h"
#include "bugCheckScrub.h"

extern KEVENT triggerIntegrityScanEvent;

volatile BOOLEAN allowGameLoad = TRUE;
LONG64 volatile gamePID = 0;
LONG64 volatile parentPID = 0;


//encrypts pointer of real indirectly called function. inverse of decryptPtr in usermode
UINT64 EncryptPtr(_In_ UINT64 fn1, _In_ UINT64 fn2, _In_ UINT64 key)
{
    UINT64 size = fn2 - fn1;
    UINT64 targetF = fn1 + (size * 2);
    return (targetF ^ (targetF << 1)) ^ key;
}


//find payload with PAYLOAD_MAGIC
PVOID GetPayloadAddress(_In_ PEPROCESS Process, _In_ PVOID ImageBase)
{
    if (Process == NULL || ImageBase == NULL) {
        return NULL;
    }

    PVOID foundAddress = NULL;
    KAPC_STATE apcState;

    KeStackAttachProcess(Process, &apcState);

    __try {
        PIMAGE_DOS_HEADER dosHeader = (PIMAGE_DOS_HEADER)ImageBase;
        if (dosHeader->e_magic != IMAGE_DOS_SIGNATURE) {
            __leave;
        }

        PIMAGE_NT_HEADERS64 ntHeaders = (PIMAGE_NT_HEADERS64)((PUCHAR)ImageBase + dosHeader->e_lfanew);
        if (ntHeaders->Signature != IMAGE_NT_SIGNATURE) {
            __leave;
        }

        PIMAGE_SECTION_HEADER section = IMAGE_FIRST_SECTION(ntHeaders);
        for (USHORT i = 0; i < ntHeaders->FileHeader.NumberOfSections; i++, section++) {
            if ((section->Characteristics & IMAGE_SCN_MEM_WRITE) &&
                (section->Characteristics & IMAGE_SCN_CNT_INITIALIZED_DATA))
            {
                PUCHAR secStart = (PUCHAR)ImageBase + section->VirtualAddress;
                ULONG  secSize = section->Misc.VirtualSize;

                if (secSize >= sizeof(DRIVER_PAYLOAD)) {
                    for (ULONG offset = 0; offset <= secSize - sizeof(DRIVER_PAYLOAD); offset += sizeof(UINT64)) {
                        if (*(PUINT64)(secStart + offset) == PAYLOAD_MAGIC) {
                            foundAddress = secStart + offset;
                            __leave;
                        }
                    }
                }
            }
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        foundAddress = NULL;
    }

    KeUnstackDetachProcess(&apcState);
    return foundAddress;
}




//generates random session key for decrypting vm ops and pointers inside usermode
UINT64 GenRndKey64(VOID)
{
    UINT64 randKey = 0;
    if (!NT_SUCCESS(BCryptGenRandom(NULL, (PUCHAR)&randKey, sizeof(randKey), BCRYPT_USE_SYSTEM_PREFERRED_RNG)) || randKey == 0) {
        //fallback
        LARGE_INTEGER perf = KeQueryPerformanceCounter(NULL);
        ULONG seed = perf.LowPart ^ (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
        randKey = ((UINT64)RtlRandomEx(&seed) << 32) | RtlRandomEx(&seed);
    }
    return randKey;
}

//encrypts vm ops
VOID EncOpcodes(_In_ PUCHAR RawOps, _Out_ PCHAR EncOps, _In_ SIZE_T Len, _In_ UINT64 Key)
{
    for (SIZE_T i = 0; i < Len; i++) {
        UCHAR keyByte = (UCHAR)(((Key >> ((i % 8) * 8)) ^ (i * 0x5A)) & 0xFF);
        EncOps[i] = (CHAR)(RawOps[i] ^ keyByte);
    }
}


//must be attached before calling
NTSTATUS GetVmExecAddy(_In_ PUCHAR Base, _Out_ PVOID* StartOut, _Out_ SIZE_T* SizeOut)
{
    PVOID imageBase = Base;
    NTSTATUS status = STATUS_NOT_FOUND;

    __try
    {

        PIMAGE_DOS_HEADER dosHeader = (PIMAGE_DOS_HEADER)imageBase;
        if (dosHeader->e_magic != IMAGE_DOS_SIGNATURE)
        {
            status = STATUS_INVALID_IMAGE_FORMAT;
            __leave;
        }

        PIMAGE_NT_HEADERS64 ntHeaders = (PIMAGE_NT_HEADERS64)((PUCHAR)imageBase + dosHeader->e_lfanew);
        if (ntHeaders->Signature != IMAGE_NT_SIGNATURE) {
            status = STATUS_INVALID_IMAGE_FORMAT;
            __leave;
        }


        PIMAGE_SECTION_HEADER section = IMAGE_FIRST_SECTION(ntHeaders);
        for (USHORT i = 0; i < ntHeaders->FileHeader.NumberOfSections; i++, section++)
        {
            if (RtlCompareMemory(section->Name, ".vmexec\0", 8) == 8)
            {
                PUCHAR secStart = (PUCHAR)imageBase + section->VirtualAddress;
                ULONG secSize = section->Misc.VirtualSize;
                
                *StartOut = secStart;
                *SizeOut = secSize;

                return STATUS_SUCCESS;
            }
        }

    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        KdPrint(("EXCEPTION_EXECUTE_HANDLER\n"));
        status = GetExceptionCode();
    }

    return status;
}





//triggered when a process is opened. logs info of process and compares filename to find the game
VOID ProcessNotifyCallback(
    _Inout_ PEPROCESS Process,
    _In_ HANDLE ProcessId,
    _Inout_opt_ PPS_CREATE_NOTIFY_INFO CreateInfo
) {
    UNREFERENCED_PARAMETER(Process);


    //CreateInfo is null if program is closing
    if (CreateInfo != NULL && CreateInfo->ImageFileName != NULL) {

        UNICODE_STRING filename = getFilename(*CreateInfo->ImageFileName);

        if (CreateInfo->CommandLine != NULL) {
            //KdPrint(("CommandLine: %wZ\n", CreateInfo->CommandLine));
        }

        UNICODE_STRING targetName = RTL_CONSTANT_STRING(GAME_NAME);

        //if name matches and gamePID is 0 set gamePID to this PID
        if (RtlEqualUnicodeString(&filename, &targetName, TRUE) && InterlockedCompareExchange64(&gamePID, (LONG64)ProcessId, 0) == 0)
        {


            //cancel launch if game loading is blocked (done from other functions like ScanLoadedDrivers
            if (allowGameLoad == 0) {
                KdPrint(("[Anticheat] [ProcessScan] Blocked game launch (allowGameLoad == 0)\n"));
                CreateInfo->CreationStatus = STATUS_ACCESS_DENIED;
                InterlockedExchangePointer((PVOID*)&gamePID, NULL);
                return;
            }

            
            UINT64 randomSessionKey = GenRndKey64();

            KdPrint(("[Anticheat] [ProcessScan] Game found\n"));
            InterlockedExchange64(&parentPID, (LONG64)CreateInfo->ParentProcessId);

            PUCHAR base = (PUCHAR)PsGetProcessSectionBaseAddress(Process);
            PVOID payloadDest = GetPayloadAddress(Process, base);

            NTSTATUS mdlStatus = STATUS_SUCCESS;

            if (base != NULL && payloadDest != NULL) {

                DRIVER_PAYLOAD localPayload = { 0 };
                SIZE_T bytes = 0;

                

                KAPC_STATE apcState;
                PVOID vmExecAddy = 0;
                SIZE_T vmExecSize = 0;
                NTSTATUS lockStatus = STATUS_SUCCESS;

                //locking mdl pages for bsod info scrub
                {

                    KeStackAttachProcess(Process, &apcState);

                    GetVmExecAddy(base, &vmExecAddy, &vmExecSize);

                    PVOID vmExecAddy_c = vmExecAddy;
                    SIZE_T vmExecSize_c = vmExecSize;
                    ULONG oldProtect = 0;


                    NTSTATUS protStatus = ZwProtectVirtualMemory(ZwCurrentProcess(), &vmExecAddy_c, &vmExecSize_c, PAGE_EXECUTE_READWRITE, &oldProtect);

                    //getting around rx protection. locked region will have write access even after resetting prot 
                    if (NT_SUCCESS(protStatus))
                    {
                        if (!NT_SUCCESS(LockScrubRegion(1, vmExecAddy, vmExecSize, IoWriteAccess)))
                            lockStatus = STATUS_UNSUCCESSFUL;

                        vmExecAddy_c = vmExecAddy;
                        vmExecSize_c = vmExecSize;
                        ZwProtectVirtualMemory(ZwCurrentProcess(), &vmExecAddy_c, &vmExecSize_c, oldProtect, &oldProtect);
                    }


                    if (!NT_SUCCESS(LockScrubRegion(0, payloadDest, sizeof(DRIVER_PAYLOAD), IoWriteAccess)))
                        lockStatus = STATUS_UNSUCCESSFUL;

                    KeUnstackDetachProcess(&apcState);


                    if (!NT_SUCCESS(lockStatus) || !NT_SUCCESS(protStatus))
                    {
                        mdlStatus = STATUS_UNSUCCESSFUL;
                        CleanupMdlRegions();
                    }

                }
               

                //reads current usermode payload. values include MAGIC and anchors
                if (NT_SUCCESS(MmCopyVirtualMemory(Process, payloadDest, PsGetCurrentProcess(), &localPayload, sizeof(localPayload), KernelMode, &bytes)) && NT_SUCCESS(mdlStatus))
                {
                    //setting up payload to be written to usermode
                    localPayload.vm_section_key = UM_KEY;
                    localPayload.session_key = randomSessionKey;
                    localPayload.opsLen = sizeof(opsUnenc);

                    
                    EncOpcodes((PUCHAR)opsUnenc, localPayload.opcodes, sizeof(opsUnenc), randomSessionKey);



                    //use um supplied anchors to calculate the actual target function 
                    //size = (&anchor1 - &anchor2); targetF = &anchor2 + size;
                    localPayload.printOp_address = EncryptPtr(localPayload.anchor_print_1, localPayload.anchor_print_2, randomSessionKey);
                    localPayload.systemCall_address = EncryptPtr(localPayload.anchor_pause_1, localPayload.anchor_pause_2, randomSessionKey);
                    localPayload.addF_address = EncryptPtr(localPayload.anchor_add_1, localPayload.anchor_add_2, randomSessionKey);

                    localPayload.anchor_print_1 = 0;
                    localPayload.anchor_print_2 = 0;
                    localPayload.anchor_pause_1 = 0;
                    localPayload.anchor_pause_2 = 0;
                    localPayload.anchor_add_1 = 0;
                    localPayload.anchor_add_2 = 0;

                    //getting encrypted hashes before writing to the game and letting it decrypt itself
                    baselineEncPayloadHash = HashPayloadNo_goBool(&localPayload);
                    UINT64 initText = 0, initRdata = 0, initVmEnc = 0;
                    if (NT_SUCCESS(GetGameHashes(Process, &initText, &initRdata, &initVmEnc, 0))) {
                        baselineVmEncHash = initVmEnc;

                        KdPrint(("[Anticheat] [ProcessScan] baselineVmEncHash and baselineEncPayloadHash obtained\n"));



                        KdPrint(("[Anticheat] [ProcessScan] initRdata %llx initText %llx\n", initRdata, initText));
                    }


                    MmCopyVirtualMemory(PsGetCurrentProcess(), &localPayload, Process, payloadDest, FIELD_OFFSET(DRIVER_PAYLOAD, goBool), KernelMode, &bytes);

                    SIZE_T tailOffset = FIELD_OFFSET(DRIVER_PAYLOAD, goBool) + sizeof(localPayload.goBool);
                    MmCopyVirtualMemory(PsGetCurrentProcess(), (PUCHAR)&localPayload + tailOffset, Process, (PUCHAR)payloadDest + tailOffset, sizeof(DRIVER_PAYLOAD) - tailOffset, KernelMode, &bytes);

                    RtlSecureZeroMemory(&localPayload, sizeof(localPayload));


                    KeMemoryBarrier();
                    UINT32 go = GOBOOL_START;
                    MmCopyVirtualMemory(PsGetCurrentProcess(), &go, Process, (PUCHAR)payloadDest + FIELD_OFFSET(DRIVER_PAYLOAD, goBool), sizeof(go), KernelMode, &bytes);


                    KdPrint(("[Anticheat] [ProcessScan] Wrote payload to game\n"));
                    
                    KeSetEvent(&triggerIntegrityScanEvent, IO_NO_INCREMENT, FALSE);
                }

            }
            
        }

    }
    else 
    {

        if (InterlockedCompareExchangePointer((PVOID*)&gamePID, NULL, ProcessId) == ProcessId)
        {
            //unlocking mdl pages on normal game shutdown
            CleanupMdlRegions();

            KdPrint(("[Anticheat] [ProcessScan] Game closed, PID cleared. oldPID: %llu\n", (ULONG64)ProcessId));
            InterlockedExchangePointer((PVOID*)&parentPID, NULL);
            InterlockedExchangePointer((PVOID*)&gamePID, NULL);
        }

        
    }
}
