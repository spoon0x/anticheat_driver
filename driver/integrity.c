#include "integrity.h"
#include "maindefs.h"
#include "systemInteg.h"
#include "mappedDrivers.h"
#include "terminate.h"
#include "piddb.h"

#pragma warning (disable : 4702)

UINT64 baselineEncPayloadHash = 0;
UINT64 baselineVmEncHash = 0;


KEVENT stopIntegrityThreadEvent;
KEVENT triggerIntegrityScanEvent;
PVOID  integrityThreadObj = NULL;
extern volatile LONG64 gamePID;

//unused int 20 call. can be used to bsod
/*
UCHAR triggerPG[3] = { 0xCD, 0x20, 0xC3 };
typedef PVOID(*pInvokePatchGuardRoutine)(PVOID);
static const pInvokePatchGuardRoutine InvokePatchGuardVerificationRoutine = (pInvokePatchGuardRoutine)&triggerPG;
*/

//FNV-1a hash
UINT64 HashSection(_In_ PUCHAR Buffer, _In_ SIZE_T Length, _In_ UINT64 CurrentHash)
{
    for (SIZE_T i = 0; i < Length; i++) {
        CurrentHash ^= Buffer[i];
        CurrentHash *= FNV1A_64_PRIME;
    }
    return CurrentHash;
}

//calculate hashes for all monitored sections
NTSTATUS GetGameHashes(_In_ PEPROCESS Process, _Out_ PUINT64 OutTextHash, _Out_ PUINT64 OutDataProtHash, _Out_ PUINT64 OutVmData, _Out_opt_ PDRIVER_PAYLOAD OutPayload)
{
    if (Process == NULL || OutTextHash == NULL || OutDataProtHash == NULL || OutVmData == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    PVOID imageBase = PsGetProcessSectionBaseAddress(Process);
    if (imageBase == NULL) {
        return STATUS_UNSUCCESSFUL;
    }

    NTSTATUS status = STATUS_NOT_FOUND;
    UINT64 textHash = FNV1A_64_OFFSET_BASIS;
    UINT64 protHash = FNV1A_64_OFFSET_BASIS;
    UINT64 vmHash = FNV1A_64_OFFSET_BASIS;
    BOOLEAN foundText = FALSE;
    BOOLEAN foundProt = FALSE;
    BOOLEAN foundVm = FALSE;

    KAPC_STATE apcState;
    KeStackAttachProcess(Process, &apcState);

    __try {

        PIMAGE_DOS_HEADER dosHeader = (PIMAGE_DOS_HEADER)imageBase;
        if (dosHeader->e_magic != IMAGE_DOS_SIGNATURE) {
            status = STATUS_INVALID_IMAGE_FORMAT;
            __leave;
        }

        PIMAGE_NT_HEADERS64 ntHeaders = (PIMAGE_NT_HEADERS64)((PUCHAR)imageBase + dosHeader->e_lfanew);
        if (ntHeaders->Signature != IMAGE_NT_SIGNATURE) {
            status = STATUS_INVALID_IMAGE_FORMAT;
            __leave;
        }
        

        PIMAGE_SECTION_HEADER section = IMAGE_FIRST_SECTION(ntHeaders);
        for (USHORT i = 0; i < ntHeaders->FileHeader.NumberOfSections; i++, section++) {

            PUCHAR secStart = (PUCHAR)imageBase + section->VirtualAddress;
            ULONG secSize = min(section->Misc.VirtualSize, section->SizeOfRawData);

           

            if (RtlCompareMemory(section->Name, ".text\0\0\0", 8) == 8) {
                textHash = HashSection(secStart, secSize, textHash);                
                foundText = TRUE;
            }

            else if (RtlCompareMemory(section->Name, ".dprot\0\0", 8) == 8) {
                protHash = HashSection(secStart, secSize, protHash);
                foundProt = TRUE;
            }

            else if (RtlCompareMemory(section->Name, ".vmexec\0", 8) == 8) {
                vmHash = HashSection(secStart, secSize, vmHash);
                foundVm = TRUE;
            }


        }

        if (foundText && foundProt && foundVm)
        {
            PVOID payloadAddy = GetPayloadAddress(Process, imageBase);
            if (payloadAddy != NULL) {
                if (OutPayload != NULL)
                    memcpy(OutPayload, payloadAddy, sizeof(DRIVER_PAYLOAD));
                *OutTextHash = textHash;
                *OutDataProtHash = protHash;
                *OutVmData = vmHash;
                status = STATUS_SUCCESS;
            }
        }


    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        status = GetExceptionCode();
    }

    KeUnstackDetachProcess(&apcState);
    return status;
}

//used for tamper scan when .vmexec is decrypted (in case it is still mid encryption and counting down goBool)
UINT64 HashPayloadNo_goBool(_In_ const DRIVER_PAYLOAD* Payload)
{
    DRIVER_PAYLOAD temp = *Payload;
    temp.goBool = 0;
    return HashSection((PUCHAR)&temp, sizeof(temp), FNV1A_64_OFFSET_BASIS);
}

//main thread for checking system and game integrity
VOID IntegrityMonitorThread(_In_ PVOID Context)
{



    UNREFERENCED_PARAMETER(Context);

    HANDLE lastCheckedPid = NULL;
    UINT64 baselineVmHash = 0;
    UINT64 baselinePayloadHash = 0;
    UINT64 baselineTextHash = 0;
    UINT64 baselineDprotHash = 0;

    BOOLEAN textDprotCaptured = FALSE;
    BOOLEAN vmBaselineCaptured = FALSE;
    BOOLEAN vmBaselineEncCaptured = FALSE;
    ULONG stallTicks = 0;

    LARGE_INTEGER interval;
    interval.QuadPart = -20000000LL; //thread chechs every 2 seconds

    BOOLEAN firstScan = TRUE;

    PVOID waitObjects[2] = { &stopIntegrityThreadEvent, &triggerIntegrityScanEvent }; //can now be triggered by other functions
    KWAIT_BLOCK waitBlocks[2];

    //KeWaitForSingleObject(&stopIntegrityThreadEvent, Executive, KernelMode, FALSE, &interval) == STATUS_TIMEOUT))
    while (KeReadStateEvent(&stopIntegrityThreadEvent) == 0 &&
        (firstScan || KeWaitForMultipleObjects(2, waitObjects, WaitAny, Executive, KernelMode, FALSE, &interval, waitBlocks) != STATUS_WAIT_0))
    {



        firstScan = FALSE;

        UINT64 currText = 0;
        UINT64 currDprot = 0;
        UINT64 currVm = 0;

        BOOLEAN closeGame = FALSE;

        if (!SystemEnvTrusted())
        {
            KdPrint(("[Anticheat] [Integrity] IsSystemEnvironmentTrusted returned false\n"));
            allowGameLoad = FALSE;
            closeGame = TRUE;

        }

#ifndef BLOCK_WIN_VERSION_SPECIFIC_FUNCTIONS
        
        if (BigPoolEnum())
        {
            KdPrint(("[Anticheat] [Integrity] BigPoolEnum returned true\n"));
            allowGameLoad = FALSE;
            closeGame = TRUE;
        }

        if (DetectMMDriverThreads())
        {
            KdPrint(("[Anticheat] [Integrity] DetectManuallyMappedDriverThreads returned true\n"));
            allowGameLoad = FALSE;
            closeGame = TRUE;
        }

        NTSTATUS enumRet = EnumUnloadedDrivers();
        if (!NT_SUCCESS(enumRet))
        {
            if (enumRet == 0xFFFFFFFF)
            {
                KdPrint(("[Anticheat] [Integrity] EnumUnloadedDrivers detected a problem\n"));
                allowGameLoad = FALSE;
                closeGame = TRUE;
            }
            else
            {
                KdPrint(("[Anticheat] [Integrity] EnumUnloadedDrivers returned err: 0x%lx\n", enumRet));
            }
        }
        
#else
        //KdPrint(("[Anticheat] DetectMMDriverThreads and EnumUnloadedDrivers disabled by BLOCK_WIN_VERSION_SPECIFIC_FUNCTIONS\n"));
#endif
        





        //read pid
        HANDLE currentGamePid = (HANDLE)InterlockedCompareExchange64(&gamePID, 0, 0);

        

        

        //baseline reset
        if (currentGamePid == NULL) {
            lastCheckedPid = NULL;
            textDprotCaptured = FALSE;
            vmBaselineCaptured = FALSE;
            vmBaselineEncCaptured = FALSE;
            stallTicks = 0;
            continue;
        }


        PEPROCESS gameProcess = NULL;
        if (!NT_SUCCESS(PsLookupProcessByProcessId(currentGamePid, &gameProcess))) {
            continue;
        }

        if (closeGame)
            Terminate(gameProcess);


        //handles pid change
        if (currentGamePid != lastCheckedPid) {
            lastCheckedPid = currentGamePid;
            textDprotCaptured = FALSE;
            vmBaselineCaptured = FALSE;
            vmBaselineEncCaptured = FALSE;
            stallTicks = 0;
        }

        

        DRIVER_PAYLOAD curPayload = { 0 };
        NTSTATUS status = GetGameHashes(gameProcess, &currText, &currDprot, &currVm, &curPayload);


        //check hashes and compare

        if (NT_SUCCESS(status)) 
        {
            //if 0 capture them again

            if (!textDprotCaptured)
            {
                baselineTextHash = currText;
                baselineDprotHash = currDprot;
                textDprotCaptured = TRUE;

                KdPrint(("[Anticheat] [Integrity] Baseline captured. .text: 0x%llX .dprot: 0x%llX\n",
                    baselineTextHash, baselineDprotHash));
            }
            else if (currText != baselineTextHash || currDprot != baselineDprotHash) {
                KdPrint(("[Anticheat] [Integrity] .text or .dprot TAMPER DETECTED\n"));
                KdPrint(("[Anticheat] [Integrity] currText %llx currDprot %llx\n", currText, currDprot));
                Terminate(gameProcess);
                ObDereferenceObject(gameProcess);
                continue;
            }


            //if unencrypted baseline is not captured try to capture it
            if (!vmBaselineCaptured) 
            {

                //curPayload.goBool being 1 would mean usermode vm is decrypted
                if (curPayload.goBool != 1) 
                {
                    
                    //curPayload.goBool != 1 means um vm is encrypted or mid decryption and currVm should be baselineVmEncHash
                    //GOBOOL_START == fully encrypted
                    if (curPayload.goBool == GOBOOL_START && currVm == baselineVmEncHash)
                    {
                        UINT64 curPayloadHashNoB = HashPayloadNo_goBool(&curPayload);
                        if (curPayloadHashNoB != baselineEncPayloadHash) {
                            KdPrint(("[Anticheat] [Integrity] Encrypted Payload TAMPER DETECTED!\n"));
                            Terminate(gameProcess);
                        }
                        ObDereferenceObject(gameProcess);
                        continue; //good
                    }

                    //only time this should trigger is if game is mid decryption, handled by stallTicks
                    if (++stallTicks > 1)
                    {
                        KdPrint(("[Anticheat] [Integrity] goBool stalled 0x%X\n", curPayload.goBool));
                        Terminate(gameProcess);
                    }
                    ObDereferenceObject(gameProcess);
                    continue;
                }

                //game is decrypted, save hash
                baselineVmHash = currVm;
                vmBaselineCaptured = TRUE;
                baselinePayloadHash = HashSection((PUCHAR)&curPayload, sizeof(curPayload), FNV1A_64_OFFSET_BASIS);

                KdPrint(("[Anticheat] [Integrity] .vmexec decrypted baseline: 0x%llX\n", baselineVmHash));
            }
            else {
                //g_Payload, .text, .dprot, .vmexe integrity
                UINT64 curPayloadHash = HashSection((PUCHAR)&curPayload, sizeof(curPayload), FNV1A_64_OFFSET_BASIS);

                //if currVm is not encrypted vm it must be decrypted and gobool should be 1
                if (currVm != baselineVmEncHash)
                {
                    if (curPayload.goBool != 1 ||
                        curPayloadHash != baselinePayloadHash ||
                        currVm != baselineVmHash)
                    {
                        KdPrint(("[Anticheat] [Integrity] baselineVmEncHash TAMPER DETECTED!\n"));
                        Terminate(gameProcess);
                    }
                }
                else
                {
                    //currVm is encrypted. ignore goBool, everything else should be the same
                    UINT64 curPayloadHashNoB = HashPayloadNo_goBool(&curPayload);


                    if (curPayloadHashNoB != baselineEncPayloadHash)
                    {
                        KdPrint(("[Anticheat] [Integrity] baselineEncPayloadHash TAMPER DETECTED! baselineEncPayloadHash.\n"));
                        Terminate(gameProcess);
                    }

                }
            }

        }

        ObDereferenceObject(gameProcess);
    }

    PsTerminateSystemThread(STATUS_SUCCESS);
}






//validates that there is no kernel debugger attached/enabled, code integrity is enabled, testsigning is disabled
BOOLEAN SystemEnvTrusted(VOID) {
    //kernel debugger
    if (KernelDebuggerAttached())
        return FALSE;

    //code integrity, testsigning, debugging
    if (IntegrityCheck())
        return FALSE;

    return TRUE;
}







//starts integrity monitor which scans for:
//whether or not system can be trusted (no kernel debugger attached/enabled, code integrity enabled, testsigning disabled)
//game code hash change on .text, .dprot, .vmexec (both encrypted and decrypted) and payload used for comms
NTSTATUS StartIntegrityThread(VOID)
{
    KeInitializeEvent(&stopIntegrityThreadEvent, NotificationEvent, FALSE);
    KeInitializeEvent(&triggerIntegrityScanEvent, SynchronizationEvent, FALSE);


    HANDLE threadHandle = NULL;
    NTSTATUS status = PsCreateSystemThread(
        &threadHandle,
        THREAD_ALL_ACCESS,
        NULL,
        NULL,
        NULL,
        IntegrityMonitorThread,
        NULL
    );

    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = ObReferenceObjectByHandle(
        threadHandle,
        THREAD_ALL_ACCESS,
        *PsThreadType,
        KernelMode,
        &integrityThreadObj,
        NULL
    );

    ZwClose(threadHandle);

    return status;
}

VOID StopIntegrityThread(VOID)
{
    if (integrityThreadObj != NULL) {
        KeSetEvent(&stopIntegrityThreadEvent, IO_NO_INCREMENT, FALSE);
        KeWaitForSingleObject(integrityThreadObj, Executive, KernelMode, FALSE, NULL);

        ObDereferenceObject(integrityThreadObj);
        integrityThreadObj = NULL;
    }
}
