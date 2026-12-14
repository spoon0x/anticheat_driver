#include "stripHandles.h"
#include "piddb.h"

#pragma warning (disable : 4189 4702)


PRTL_AVL_TABLE PiDDB_table = 0;
PUNLOADED_DRIVER MmUlDrv = 0;
PERESOURCE PiDDBLock = 0;
PLIST_ENTRY PsLoadedModuleList = 0;
PPIDDB_SNAPSHOT PiDDBSnap = NULL;
ULONG PiDDBSnapCount = 0;
ULONG PiDDBSnapMax = 0;


//simple signature scan
UINT64 SigScanDirect(_In_ PVOID StartAddress, _In_ PVOID EndAddress, _In_ const UCHAR Pattern[], _In_ const UCHAR Mask[], _In_ ULONG PatternSize)
{
    UCHAR* startAddy = StartAddress;
    UCHAR* endAddy = EndAddress;

    if (endAddy <= startAddy || (endAddy - startAddy) < PatternSize)
        return 0;

    for (UINT64 i = 0; i <= (UINT64)(endAddy - startAddy - PatternSize); i++)
    {
        if (*(startAddy + i) == Pattern[0])
        {
            ULONG foundC = 0;
            for (ULONG iPat = 0; iPat < PatternSize; iPat++)
            {
                if (*(startAddy + i + iPat) == Pattern[iPat] || Mask[iPat] == '?') {
                    foundC++;
                }
            }

            if (foundC == PatternSize)
                return (UINT64)(startAddy + i);
        } 
    }

    return 0;
}


//finds addresses of PiDDBCacheTable, MmUnloadedDrivers and PiDDBLock
//signatures depend on windows version
NTSTATUS GetVarsForPiDDBCheck(_Out_ PRTL_AVL_TABLE* PiDDB_ptr_out, _Out_ PUNLOADED_DRIVER* MmUD_ptr_out, _Out_ PERESOURCE* PiDDBLock_ptr_out, _In_ PLIST_ENTRY* PsLoadedModuleList_ptr_out)
{
    UINT64 PiDDB_ptr = 0;
    UINT64 MmUD_ptr = 0;
    UINT64 PiDDBLock_ptr = 0;
    UINT64 PsLoadedModuleList_ptr = 0;
    NTSTATUS status = STATUS_UNSUCCESSFUL;

    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        KdPrint(("[Anticheat] [MappedDriver] GetPiDDB_and_MmUnloadedDrivers IRQL too high\n"));
        return status;
    }


    PRTL_PROCESS_MODULES sysInfo = (PRTL_PROCESS_MODULES)QuerySysInfo(SystemModuleInformation);

    if (sysInfo == NULL) 
    {
        KdPrint(("[Anticheat] [MappedDriver] GetPiDDB_and_MmUnloadedDrivers QuerySystemInfo failed\n"));
        return status;
    }

    RTL_PROCESS_MODULE_INFORMATION ntoskrnl = sysInfo->Modules[0];
    IMAGE_DOS_HEADER dosHeader = { 0 }; 
    SIZE_T bytesRead = 0;
    MM_COPY_ADDRESS readAddy = { 0 }; 
    readAddy.VirtualAddress = ntoskrnl.ImageBase;
    status = MmCopyMemory(&dosHeader, readAddy, sizeof(IMAGE_DOS_HEADER), MM_COPY_MEMORY_VIRTUAL, &bytesRead);


    if (!NT_SUCCESS(status)) 
    {
        goto free_and_return;
    }


    if (dosHeader.e_magic != IMAGE_DOS_SIGNATURE) {
        status = STATUS_UNSUCCESSFUL;
        goto free_and_return;
    }

    PIMAGE_NT_HEADERS64 ntHeaders = (PIMAGE_NT_HEADERS64)((UINT64)ntoskrnl.ImageBase + dosHeader.e_lfanew);
    PIMAGE_SECTION_HEADER secHeader = IMAGE_FIRST_SECTION(ntHeaders);

    for (ULONG i = 0; i < ntHeaders->FileHeader.NumberOfSections; i++, secHeader++)
    {
        if (!(secHeader->Characteristics & IMAGE_SCN_MEM_EXECUTE) || (secHeader->Characteristics & IMAGE_SCN_MEM_DISCARDABLE)) 
            continue;

        UINT64 secStart = (UINT64)ntoskrnl.ImageBase + secHeader->VirtualAddress;
        ULONG secSize = secHeader->Misc.VirtualSize;

        //PiDDBCacheTable from PAGE
        if (!PiDDB_ptr)
        {
            PiDDB_ptr = SigScanDirect((PVOID)secStart, (PVOID)(secStart + secSize), PiDDBCacheTable_sigscan.pattern, PiDDBCacheTable_sigscan.mask, PiDDBCacheTable_sigscan.size);
            if (PiDDB_ptr) 
            {
                PiDDB_ptr += PiDDBCacheTable_sigscan.adjustment;
                PiDDB_ptr = *(INT32*)(PiDDB_ptr)+PiDDB_ptr + 4;
            }
        }

        //MmUnloadedDrivers from .text
        if (!MmUD_ptr)
        {
            MmUD_ptr = SigScanDirect((PVOID)secStart, (PVOID)(secStart + secSize), MmUnloadedDrivers_sigscan.pattern, MmUnloadedDrivers_sigscan.mask, MmUnloadedDrivers_sigscan.size);
            if (MmUD_ptr) 
            {
                MmUD_ptr += MmUnloadedDrivers_sigscan.adjustment;
                MmUD_ptr = *(INT32*)(MmUD_ptr)+MmUD_ptr + 4;
            }
        }

        
        if (!PiDDBLock_ptr)
        {
            PiDDBLock_ptr = SigScanDirect((PVOID)secStart, (PVOID)(secStart + secSize), PiDDBLock_sigscan.pattern, PiDDBLock_sigscan.mask, PiDDBLock_sigscan.size);
            if (PiDDBLock_ptr) 
            {
                PiDDBLock_ptr += PiDDBLock_sigscan.adjustment;
                PiDDBLock_ptr = *(INT32*)(PiDDBLock_ptr)+PiDDBLock_ptr + 4;
            }
        }


        if (!PsLoadedModuleList_ptr)
        {
            PsLoadedModuleList_ptr = SigScanDirect((PVOID)secStart, (PVOID)(secStart + secSize), PsLoadedModuleList_sigscan.pattern, PsLoadedModuleList_sigscan.mask, PsLoadedModuleList_sigscan.size);
            if (PsLoadedModuleList_ptr) 
            {
                PsLoadedModuleList_ptr += PsLoadedModuleList_sigscan.adjustment;
                PsLoadedModuleList_ptr = *(INT32*)(PsLoadedModuleList_ptr)+PsLoadedModuleList_ptr + 4;
            }
        }

        if (MmUD_ptr && PiDDB_ptr && PiDDBLock_ptr && PsLoadedModuleList_ptr)
            break;

    }

    *PiDDB_ptr_out = *(PRTL_AVL_TABLE*)PiDDB_ptr;
    *MmUD_ptr_out = *(PUNLOADED_DRIVER*)MmUD_ptr;
    *PiDDBLock_ptr_out = *(PERESOURCE*)PiDDBLock_ptr;
    *PsLoadedModuleList_ptr_out = *(PLIST_ENTRY*)PsLoadedModuleList_ptr;

    status = STATUS_SUCCESS;

free_and_return:

    ExFreePoolWithTag(sysInfo, SCAN_POOL_TAG);

    return status;
}




/*
DONE:
TimeDateStamp blacklist
duplicates in piddb list entries and avl
impossible timestamps
bad cleared names
piddb snapshot for detecting changes to the table

FALSE POSITIVES
reused timestamps
mmunloaded and piddb comparison. if in mm it must be in piddb
PsLoadedModuleList and piddb comparison

NOT DONE
g_KernelHashBucketList and piddb + mmunloaded comparison
check deletecount and allocateroutine in piddb. TableContext, CompareRoutine, AllocateRoutine, FreeRoutine must point inside ntoskrnl
*/

//enumerates PiDDBCacheTable and MmUnloadedDrivers for mismatches and signs of tampering
//GetVarsForPiDDBCheck sigscan signatures are version dependant
NTSTATUS EnumUnloadedDrivers(VOID)
{

#ifdef BLOCK_WIN_VERSION_SPECIFIC_FUNCTIONS
    return STATUS_NOT_IMPLEMENTED;
#endif

    NTSTATUS status = STATUS_UNSUCCESSFUL;

    
    ULONG listEntryCount = 0;
    ULONG rtlTableCount = 0;
    ULONG* tsArr = 0;

    ULONG foundInLoadedCound = 0;
    ULONG loadedTotalCount = 0;



    BOOLEAN validMmSlot[MAX_UNLOADED_DRIVERS] = { FALSE };
    BOOLEAN foundInPiDDB[MAX_UNLOADED_DRIVERS] = { FALSE };


    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        KdPrint(("[Anticheat] [PiDDB] IRQL too high\n"));
        return status;
    }

    if (!PiDDB_table || !PiDDBLock || !MmUlDrv) {
        GetVarsForPiDDBCheck(&PiDDB_table, &MmUlDrv, &PiDDBLock, &PsLoadedModuleList);
    }
    if (!PiDDB_table || !PiDDBLock || !MmUlDrv || !PsLoadedModuleList) {
        KdPrint(("[Anticheat] [PiDDB] EnumUnloadedDrivers initialization failed\n"));
        return status;
    }



    
    //locking before reading piddb and mmunloaded
    UNICODE_STRING resName = RTL_CONSTANT_STRING(L"PsLoadedModuleResource");
    PERESOURCE PsLoadedModuleResource = (PERESOURCE)MmGetSystemRoutineAddress(&resName);
    if (!PsLoadedModuleResource) {
        return status;
    }
    KeEnterCriticalRegion();
    ExAcquireResourceSharedLite(PsLoadedModuleResource, TRUE);
    ExAcquireResourceSharedLite(PiDDBLock, TRUE);

    PVOID restartKey = NULL;
    PPiDDBCacheEntry firstEntry = (PPiDDBCacheEntry)RtlEnumerateGenericTableWithoutSplayingAvl(
        PiDDB_table,
        &restartKey
    );

    ULONG expectedCount = PiDDB_table->NumberGenericTableElements;
    if (!expectedCount) {
        goto release;
    }


    tsArr = ExAllocatePool2(POOL_FLAG_PAGED, expectedCount * sizeof(ULONG), TIMESTAMP_ARRAY_TAG);
    if (!tsArr) {
        goto release;
    }


    PPiDDBCacheEntry curEntry = 0;
    __try {

        status = STATUS_SUCCESS;

        if (MmIsAddressValid(MmUlDrv))
        {
            for (ULONG i = 0; i < MAX_UNLOADED_DRIVERS; i++) 
            {
                PUNLOADED_DRIVER mmEntry = &MmUlDrv[i];

                //check if element in array is empty
                if (mmEntry->Name.Buffer == NULL || mmEntry->Name.Length == 0 || mmEntry->Name.Length > mmEntry->Name.MaximumLength) {
                    continue;
                }

                //check if StartAddress or EndAddress was spoofed
                if (mmEntry->StartAddress >= mmEntry->EndAddress) {
                    KdPrint(("[Anticheat] [PiDDB] %wZ MmUnloadedDrivers StartAddress mismatch\n", &mmEntry->Name));
                    status = -1;
                }
                validMmSlot[i] = TRUE;

            }
        }

        //create piddb snapshot if not created yet. freed in Driver.c
        if (!PiDDBSnap) {
            PiDDBSnapMax = expectedCount + 128;
            PiDDBSnap = (PPIDDB_SNAPSHOT)ExAllocatePool2(
                POOL_FLAG_PAGED,
                PiDDBSnapMax * sizeof(PIDDB_SNAPSHOT),
                PIDDB_SNAP_TAG
            );
            PiDDBSnapCount = 0;
        }


        {
            PKLDR_DATA_TABLE_ENTRY loadedEntry = (PKLDR_DATA_TABLE_ENTRY)PsLoadedModuleList->Flink;
            while ((PLIST_ENTRY)loadedEntry != PsLoadedModuleList)
            {
                loadedTotalCount++;
                loadedEntry = (PKLDR_DATA_TABLE_ENTRY)loadedEntry->InLoadOrderLinks.Flink;
            }
        }



        ULONG foundInSnapCount = 0;
        ULONG prevSnapCount = PiDDBSnapCount;

        if (firstEntry != NULL && firstEntry->DriverName.Buffer != NULL)
        {

            ULONG tsArrI = 0;

            //looping over piddb table using rtl avl
            for (curEntry = firstEntry; curEntry != NULL; curEntry = RtlEnumerateGenericTableWithoutSplayingAvl(PiDDB_table, &restartKey), tsArrI++)
            {
                ULONG curTs = curEntry->TimeDateStamp;

                if (tsArrI < expectedCount) {
                    tsArr[tsArrI] = curTs;
                }
                else {
                    KdPrint(("[Anticheat] [PiDDB] expectedCount does not match real entry count. expected: %ul real: %lu\n", expectedCount, tsArrI));
                    status = -1;
                }

                if (PiDDBSnap)
                {
                    BOOLEAN foundInSnap = FALSE;

                    //loop through piddb snapshot and look for entry matching TimeDateStamp and DriverName
                    for (ULONG s = 0; s < prevSnapCount; s++) 
                    {
                        if (PiDDBSnap[s].TimeDateStamp == curEntry->TimeDateStamp && PiDDBSnap[s].NameLength == curEntry->DriverName.Length)
                        {
                            UNICODE_STRING snapStr =
                            {
                                PiDDBSnap[s].NameLength,
                                sizeof(PiDDBSnap[s].DriverName),
                                PiDDBSnap[s].DriverName
                            };
                            if (RtlCompareUnicodeString(&curEntry->DriverName, &snapStr, TRUE) == 0)
                            {
                                foundInSnap = TRUE;
                                foundInSnapCount++;
                                break;
                            }
                        }
                    }

                    //if entry wasnt found in snapshot add it
                    if (!foundInSnap && PiDDBSnapCount < PiDDBSnapMax)
                    {
                        USHORT nameLen = min(curEntry->DriverName.Length, (USHORT)(sizeof(PiDDBSnap[0].DriverName) - sizeof(WCHAR)));
                        PiDDBSnap[PiDDBSnapCount].TimeDateStamp = curEntry->TimeDateStamp;
                        PiDDBSnap[PiDDBSnapCount].NameLength = nameLen;
                        RtlCopyMemory(PiDDBSnap[PiDDBSnapCount].DriverName, curEntry->DriverName.Buffer, nameLen);
                        PiDDBSnap[PiDDBSnapCount].DriverName[nameLen / sizeof(WCHAR)] = L'\0'; //null terminator
                        PiDDBSnapCount++;
                    }

                }

                //KdPrint(("[Anticheat] [PiDDB] %wZ\n", &curEnty->DriverName));

                //if an entry is in MmUnloadedDrivers it must be in PiDDB too
                {
                    if (curEntry->DriverName.Buffer != NULL && curEntry->DriverName.Length > 0)
                    {
                        for (ULONG i = 0; i < MAX_UNLOADED_DRIVERS; i++)
                        {
                            if (validMmSlot[i] && !foundInPiDDB[i])
                            {
                                if (RtlCompareUnicodeString(&curEntry->DriverName, &MmUlDrv[i].Name, TRUE) == 0) {
                                    foundInPiDDB[i] = TRUE;
                                }
                            }
                        }
                    }
                }

                if (curEntry->DriverName.Buffer == NULL || curEntry->DriverName.Length == 0) {
                    KdPrint(("[Anticheat] [PiDDB] Empty driver name detected\n"));
                    status = -1;
                }

                rtlTableCount++;

                if (curTs == 0 || curTs == MAXULONG)
                {
                    KdPrint(("[Anticheat] [PiDDB] Invalid TimeDateStamp detected %ul\n", curTs));
                    status = -1;
                }

                for (ULONG i = 0; i < driverTimestampBlacklistCount; i++)
                {
                    if (driverTimestampBlacklist[i] == curTs)
                    {
                        KdPrint(("[Anticheat] [PiDDB] Blacklisted driver detected by timestamp in PiDDB %lu\n", curTs));
                        status = -1;
                        break;
                    }
                }
            }


            if (PiDDBSnap && foundInSnapCount < prevSnapCount) {
                KdPrint(("[Anticheat] [PiDDB] PiDDBSnap entry missing from live data\n"));
                status = -1;
            }

            //manual list enum loop
            if (firstEntry != NULL && MmIsAddressValid(firstEntry))
            {
                PLIST_ENTRY startEntry = &firstEntry->List;
                PLIST_ENTRY currListEntry = startEntry;

                ULONG maxEntries = PiDDB_table->NumberGenericTableElements + 64;

                do
                {
                    if (!MmIsAddressValid(currListEntry) || !MmIsAddressValid(currListEntry->Flink))
                    {
                        KdPrint(("[Anticheat] [PiDDB] Broken Flink in list\n"));
                        status = -1;
                        break;
                    }

                    //verifying that blink of next entry leads back here
                    if (currListEntry->Flink->Blink != currListEntry)
                    {
                        KdPrint(("[Anticheat] [PiDDB] Broken flink->blink chain found\n"));
                        status = -1;
                    }


                    listEntryCount++;

                    currListEntry = currListEntry->Flink;

                    if (listEntryCount > maxEntries) {
                        KdPrint(("[Anticheat] [PiDDB] Too many list entries\n"));
                        status = -1;
                        break;
                    }


                } while (currListEntry != startEntry);

                //adjust for first entry
                listEntryCount -= 1;
            }


            //mmunloaded vs piddb check
            //false positives on dump_dumpfve.sys, dump_storahci.sys, dump_storport.sys, HIDCLASS.SYS
            /*
            if (MmUlDrv != NULL)
            {

                for (ULONG i = 0; i < MAX_UNLOADED_DRIVERS; i++)
                {
                    if (validMmSlot[i] && !foundInPiDDB[i]) {
                        KdPrint(("[Anticheat] [PiDDB] %wZ not in PiDDB but found in MmUnloadedDrivers\n", &MmUlDrv[i].Name));
                    }
                }
            }*/


            //checking if PsLoadedModuleList drivers are in piddb
            /*
            PKLDR_DATA_TABLE_ENTRY loadedEntry = (PKLDR_DATA_TABLE_ENTRY)PsLoadedModuleList->Flink;
            while ((PLIST_ENTRY)loadedEntry != PsLoadedModuleList)
            {
                //find a way to skip early boot modules
                if (firstEntry != NULL && MmIsAddressValid(firstEntry))
                {
                    ULONG entryCountL = 0;
                    PLIST_ENTRY startEntry = &firstEntry->List;
                    PPiDDBCacheEntry piddb = CONTAINING_RECORD(startEntry, PiDDBCacheEntry, List);
                    ULONG maxEntries = PiDDB_table->NumberGenericTableElements + 64;
                    BOOLEAN found = FALSE;

                    //looping over all entries in piddb, checking if loadedEntry is in it
                    do
                    {
                        if (piddb->DriverName.Buffer != NULL &&
                            MmIsAddressValid(piddb->DriverName.Buffer) &&
                            piddb->TimeDateStamp == loadedEntry->TimeDateStamp &&
                            RtlCompareUnicodeString(&loadedEntry->BaseDllName, &piddb->DriverName, TRUE) == 0)
                        {
                            found = TRUE;
                            break;
                        }

                        piddb = CONTAINING_RECORD(piddb->List.Flink, PiDDBCacheEntry, List);
                        entryCountL++;

                        if (entryCountL > maxEntries) {
                            KdPrint(("[Anticheat] [PiDDB] Too many list entries\n"));
                            status = -1;
                            break;
                        }

                    } while (&piddb->List != startEntry);

                    if (!found) {
                        KdPrint(("[Anticheat] [PiDDB] Loaded driver missing from PiDDB: %wZ\n", &loadedEntry->BaseDllName));
                        status = -1;
                    }
                }

                loadedEntry = (PKLDR_DATA_TABLE_ENTRY)loadedEntry->InLoadOrderLinks.Flink;
            }
            */

            //foundInLoadedCound != loadedTotalCount

            if (rtlTableCount != expectedCount || listEntryCount != expectedCount || rtlTableCount != listEntryCount)
            {
                KdPrint(("[Anticheat] [PiDDB] Count mismatch\n"));
                status = -1;
            }
                



        }
        


            


    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        KdPrint(("[Anticheat] [PiDDB] EnumUnloadedDrivers Err 0x%lx\n", GetExceptionCode()));
    }

release:
    ExReleaseResourceLite(PiDDBLock);
    ExReleaseResourceLite(PsLoadedModuleResource);
    KeLeaveCriticalRegion();

    //duplicate timestamp check, false positives on virtualbox drivers
    /*
    if (tsArr)
    {

        for (ULONG i = 0; i < expectedCount; i++) {
            if (tsArr[i] == 0) continue;

            for (ULONG j = i + 1; j < expectedCount; j++) {
                if (tsArr[i] == tsArr[j]) {
                    KdPrint(("[Anticheat] [PiDDB] Found duplicate timestamp in PiDDB table ts: %lu\n", tsArr[i]));
                    break;
                }
            }
        }

        ExFreePoolWithTag(tsArr, TIMESTAMP_ARRAY_TAG);
    }*/

    if (tsArr) {
        ExFreePoolWithTag(tsArr, TIMESTAMP_ARRAY_TAG);
    }

    return status;
    
}



