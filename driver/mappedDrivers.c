#include "mappedDrivers.h"
#include "ntimage.h"
#include "maindefs.h"


extern KEVENT stopIntegrityThreadEvent;
extern KEVENT triggerIntegrityScanEvent;

VOID ReleaseApcContext(_In_ PSTACK_WALK_APC StackContext)
{
    if (InterlockedDecrement(&StackContext->RefCount) == 0) {
        ExFreePoolWithTag(StackContext, APC_POOL_TAG);
    }
}

VOID StackWalkKernelRoutine(
    _In_ PRKAPC Apc,
    _Inout_opt_ PKNORMAL_ROUTINE* NormalRoutine,
    _Inout_opt_ PVOID* NormalContext,
    _Inout_opt_ PVOID* SystemArgument1,
    _Inout_opt_ PVOID* SystemArgument2
)
{
    UNREFERENCED_PARAMETER(NormalRoutine);
    UNREFERENCED_PARAMETER(NormalContext);
    UNREFERENCED_PARAMETER(SystemArgument1);
    UNREFERENCED_PARAMETER(SystemArgument2);

    PSTACK_WALK_APC stackContext = CONTAINING_RECORD(Apc, STACK_WALK_APC, Apc);

    //force thread to run
    stackContext->FrameCount = RtlCaptureStackBackTrace(1, MAX_STACK_FRAMES, stackContext->Frames, NULL);
    InterlockedExchange(&stackContext->Completed, 1);

    KeSetEvent(&stackContext->Done, IO_NO_INCREMENT, FALSE);
    ReleaseApcContext(stackContext);
}

VOID StackWalkRundownRoutine(_In_ PRKAPC Apc)
{
    PSTACK_WALK_APC stackContext = CONTAINING_RECORD(Apc, STACK_WALK_APC, Apc);
    KeSetEvent(&stackContext->Done, IO_NO_INCREMENT, FALSE);
    ReleaseApcContext(stackContext);
}



//check if unbacked StartAddress is owned by a manual mapped driver
BOOLEAN IsMappedPE(_In_ PVOID Address)
{
    ULONG_PTR page = (ULONG_PTR)PAGE_ALIGN(Address);

    //loop through pages
    for (int i = 0; i < MAX_HEADER_SCAN_PAGES; i++, page -= PAGE_SIZE) {
        if (!MmIsAddressValid((PVOID)page)) {
            break;
        }

        PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)page;
        if (dos->e_magic == IMAGE_DOS_SIGNATURE &&
            dos->e_lfanew > 0 &&
            dos->e_lfanew < 0x400)
        {
            //if address is valid, has a valid signature and is not inside a valid module (checked by IsAddressInsideLegitimateModule) its most likely a MM driver
            PVOID ntAddy = (PVOID)(page + dos->e_lfanew);
            if (MmIsAddressValid(ntAddy) &&
                ((PIMAGE_NT_HEADERS64)ntAddy)->Signature == IMAGE_NT_SIGNATURE)
            {
                return TRUE;
            }
        }
    }

    return FALSE;
}





//check if return addresses of frames lead to unbacked memory that looks like it belongs to a mm driver
BOOLEAN InspectSystemThreadStack(_In_ HANDLE ThreadId, _In_ PRTL_PROCESS_MODULES Modules)
{
    //skip this thread, and threads marked as terminating
    if (ThreadId == PsGetCurrentThreadId()) {
        return FALSE;
    }

    PETHREAD targetThread = NULL;
    if (!NT_SUCCESS(PsLookupThreadByThreadId(ThreadId, &targetThread))) {
        return FALSE;
    }
    
    //a driver could use this as a bypass by setting the flag to true. removed. KeInsertQueueApc should check a different flag already anyway
    //if (PsIsThreadTerminating(targetThread)) {
        //ObDereferenceObject(targetThread);
        //return FALSE;
    //}  



    PSTACK_WALK_APC stackContext = (PSTACK_WALK_APC)ExAllocatePool2(
        POOL_FLAG_NON_PAGED,
        sizeof(STACK_WALK_APC),
        APC_POOL_TAG
    );

    if (stackContext == NULL) {
        ObDereferenceObject(targetThread);
        return FALSE;
    }

    RtlSecureZeroMemory(stackContext, sizeof(STACK_WALK_APC));
    KeInitializeEvent(&stackContext->Done, NotificationEvent, FALSE);
    stackContext->RefCount = 2; //1 for caller + 1 for APC

    KeInitializeApc(
        &stackContext->Apc,
        (PRKTHREAD)targetThread,
        OriginalApcEnvironment,
        StackWalkKernelRoutine,
        StackWalkRundownRoutine,
        NULL,
        KernelMode,
        NULL
    );

    BOOLEAN detected = FALSE;

    if (KeInsertQueueApc(&stackContext->Apc, NULL, NULL, IO_NO_INCREMENT)) {
        LARGE_INTEGER timeout;
        timeout.QuadPart = -1000000LL; //100 ms

        KeWaitForSingleObject(&stackContext->Done, Executive, KernelMode, FALSE, &timeout);

        if (InterlockedCompareExchange(&stackContext->Completed, 0, 0) == 1) {
            for (USHORT i = 0; i < stackContext->FrameCount; i++) {
                PVOID frameAddy = stackContext->Frames[i];

                
                if (frameAddy != NULL &&
                    (ULONG_PTR)frameAddy >= (ULONG_PTR)MmSystemRangeStart &&
                    !AddressInLegitModule(frameAddy, Modules) 
                    //&& IsMappedPE(frameAddy) //removed to detect threads with wiped PE headers
                    )
                {
                    KdPrint(("[Anticheat] [StackWalk] Unbacked return address TID %llu (Frame %u): 0x%p\n",
                        (ULONG64)ThreadId, i, frameAddy));
                    detected = TRUE;
                    break;
                }
            }
        }

        ReleaseApcContext(stackContext);
    }
    else {
        ExFreePoolWithTag(stackContext, APC_POOL_TAG);
    }

    ObDereferenceObject(targetThread);
    return detected;
}















//ZwQuerySystemInformation wrapper. need to free pool after
PVOID QuerySysInfo(_In_ ULONG InfoClass)
{
    ULONG bufferSize = 0x10000;
    PVOID buffer = NULL;
    NTSTATUS status;

    for (int attempt = 0; attempt < 5; attempt++) {
        buffer = ExAllocatePool2(POOL_FLAG_PAGED, bufferSize, SCAN_POOL_TAG);
        if (buffer == NULL) {
            return NULL;
        }

        ULONG needed = 0;
        status = ZwQuerySystemInformation(InfoClass, buffer, bufferSize, &needed);
        if (NT_SUCCESS(status)) {
            return buffer;
        }

        ExFreePoolWithTag(buffer, SCAN_POOL_TAG);
        buffer = NULL;

        if (status == STATUS_INFO_LENGTH_MISMATCH && needed > bufferSize) {
            bufferSize = needed + 0x4000;
        }
        else {
            return NULL;
        }
    }

    return NULL;
}

//loops through modules and checks if Address arg is inside any of them
BOOLEAN AddressInLegitModule(_In_ PVOID Address, _In_ PRTL_PROCESS_MODULES Modules)
{
    for (ULONG i = 0; i < Modules->NumberOfModules; i++) {
        ULONG_PTR base = (ULONG_PTR)Modules->Modules[i].ImageBase;
        ULONG_PTR end = base + Modules->Modules[i].ImageSize;

        if ((ULONG_PTR)Address >= base && (ULONG_PTR)Address < end) {
            return TRUE;
        }
    }

    return FALSE;
}


//scans all system threads for invalid StartAddresses outside known kernel drivers
BOOLEAN DetectMMDriverThreads(VOID)
{
    PRTL_PROCESS_MODULES modules = (PRTL_PROCESS_MODULES)QuerySysInfo(SystemModuleInformation);
    if (modules == NULL) {
        return FALSE;
    }

    PSYSTEM_PROCESS_INFORMATION procInfo = (PSYSTEM_PROCESS_INFORMATION)QuerySysInfo(SystemProcessInformation);
    if (procInfo == NULL) {
        ExFreePoolWithTag(modules, SCAN_POOL_TAG);
        return FALSE;
    }

    BOOLEAN detected = FALSE;
    PSYSTEM_PROCESS_INFORMATION cur = procInfo;

    while (TRUE) {
        if (cur->UniqueProcessId == (HANDLE)4) 
        {
            for (ULONG t = 0; t < cur->NumberOfThreads; t++) 
            {
                //stop if this driver is unloading
                if (KeReadStateEvent(&stopIntegrityThreadEvent) != 0) {
                    break;
                }

                //skip suspended threads to prevent hangs
                if (cur->Threads[t].WaitReason == Suspended || cur->Threads[t].WaitReason == WrSuspended) {
                    continue;
                }

                PVOID startAddy = cur->Threads[t].StartAddress;

                //check for bad StartAddress
                if (startAddy != NULL &&
                    (ULONG_PTR)startAddy >= (ULONG_PTR)MmSystemRangeStart &&
                    !AddressInLegitModule(startAddy, modules))
                {
                    KdPrint(("[Anticheat] [MappedDriver] Bad StartAddress system thread ID %llu StartAddress 0x%p\n",
                        (ULONG64)cur->Threads[t].ClientId.UniqueThread, startAddy));
                    detected = TRUE;
                    continue;
                }



                if (InspectSystemThreadStack(cur->Threads[t].ClientId.UniqueThread, modules)) {
                    detected = TRUE;
                }
            }
            break;
        }

        if (cur->NextEntryOffset == 0) {
            break;
        }
        cur = (PSYSTEM_PROCESS_INFORMATION)((PUCHAR)cur + cur->NextEntryOffset);
    }

    ExFreePoolWithTag(procInfo, SCAN_POOL_TAG);
    ExFreePoolWithTag(modules, SCAN_POOL_TAG);
    return detected;
}








