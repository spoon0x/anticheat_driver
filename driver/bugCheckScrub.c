#include "bugCheckScrub.h"

PMDL payloadMdl = 0;
PVOID payloadMdlSystemAddy = 0;
SCRUB_REGION scrubRegions[MAX_SCRUB_REGIONS] = { 0 };


//unlocks and clears pointers
VOID CleanupMdlRegions(VOID)
{

    for (ULONG i = 0; i < MAX_SCRUB_REGIONS; i++)
    {
        InterlockedExchangePointer(&scrubRegions[i].sysAddy, NULL);
        scrubRegions[i].size = 0;

        PMDL mdl = (PMDL)InterlockedExchangePointer((PVOID*)&scrubRegions[i].mdl, NULL);

        if (mdl != NULL)
        {
            MmUnlockPages(mdl);
            IoFreeMdl(mdl);
        }
    }
}


//zeroes all locked regions in game
VOID ScrubUMData(VOID)
{
    PVOID payloadAddy = InterlockedExchangePointer(&payloadMdlSystemAddy, NULL);

    if (payloadAddy != NULL)
    {
        //zero the usermode payload
        RtlSecureZeroMemory(payloadAddy, sizeof(DRIVER_PAYLOAD));
    }


    for (ULONG i = 0; i < MAX_SCRUB_REGIONS; i++)
    {
        PVOID sysAddy = InterlockedExchangePointer(&scrubRegions[i].sysAddy, NULL);
        SIZE_T size = scrubRegions[i].size;

        if (sysAddy != NULL && size > 0) {
            RtlSecureZeroMemory(sysAddy, size);
        }
    }


    //scrub driver info (keys, ops...)
    //RtlSecureZeroMemory(opsUnenc, sizeof(opsUnenc));
}



//old bugcheck callback
VOID BugcheckScrubCb(_In_ PVOID Buffer, _In_ ULONG Length)
{
    UNREFERENCED_PARAMETER(Buffer);
    UNREFERENCED_PARAMETER(Length);
     

    ScrubUMData();
}

//new bugcheck callback
VOID BugcheckScrubCb_Reason(_In_ KBUGCHECK_CALLBACK_REASON Reason, _In_ PKBUGCHECK_REASON_CALLBACK_RECORD Record,
    _Inout_ PVOID ReasonSpecificData, _In_ ULONG ReasonSpecificDataLength)
{
    UNREFERENCED_PARAMETER(Reason);
    UNREFERENCED_PARAMETER(Record);
    UNREFERENCED_PARAMETER(ReasonSpecificData);
    UNREFERENCED_PARAMETER(ReasonSpecificDataLength);
    ScrubUMData();
}



//locks region for scrubbing
NTSTATUS LockScrubRegion(_In_ ULONG Index, _In_ PVOID UMAddy, _In_ SIZE_T Size, _In_ LOCK_OPERATION Operation) 
{
    if (Index >= MAX_SCRUB_REGIONS || UMAddy == NULL || Size == 0) {
        return STATUS_INVALID_PARAMETER;
    }

    NTSTATUS status = STATUS_SUCCESS;
    PMDL mdl = NULL;

    __try
    {
        mdl = IoAllocateMdl(UMAddy, (ULONG)Size, FALSE, FALSE, NULL);
        if (mdl == NULL)
            return STATUS_INSUFFICIENT_RESOURCES;

        MmProbeAndLockPages(mdl, UserMode, Operation);


        PVOID sysAddy = MmGetSystemAddressForMdlSafe(mdl, NormalPagePriority | MdlMappingNoExecute);
        if (sysAddy == NULL)
        {
            MmUnlockPages(mdl);
            IoFreeMdl(mdl);
            mdl = NULL;
            return STATUS_INSUFFICIENT_RESOURCES;
        }


        scrubRegions[Index].size = Size;
        scrubRegions[Index].sysAddy = sysAddy;
        InterlockedExchangePointer((PVOID*)&scrubRegions[Index].mdl, mdl);
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {

        status = GetExceptionCode();
        if (mdl != NULL)
        {
            IoFreeMdl(mdl);
        }
    }

    return status;
}



