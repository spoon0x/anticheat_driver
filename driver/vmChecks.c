#include "vmChecks.h"


//checks hypervisor, vendor name and feature bits
BOOLEAN InsideVM_cpuidBits(_Out_ BOOLEAN* IsHost)
{
    *IsHost = FALSE;

    INT32 regs[4] = { 0 };
    __cpuid(regs, 1);

    //hypervisor bit check
    BOOLEAN hypervisor = (((UINT32)regs[2] & (1U << 31)) != 0) ? TRUE : FALSE;;
    if (!hypervisor)
        return FALSE;



    //vendor name
    RtlZeroMemory(regs, sizeof(regs));
    __cpuid(regs, 0x40000000);

    CHAR vendorName[13] = { 0 };  
    RtlCopyMemory(vendorName + 0, &regs[1], sizeof(UINT32)); //EBX
    RtlCopyMemory(vendorName + 4, &regs[2], sizeof(UINT32)); //ECX
    RtlCopyMemory(vendorName + 8, &regs[3], sizeof(UINT32)); //EDX 
    vendorName[12] = '\0';
     



    if (RtlEqualMemory("Microsoft Hv", vendorName, sizeof(vendorName)))  
    {
        //Hypervisor Feature Identification
        RtlZeroMemory(regs, sizeof(regs));
        __cpuid(regs, 0x40000003);

        //if EBX bit 0 == 1 it means this is a windows vbs host
        if (((UINT32)regs[1] & 1U) != 0) 
        {
            *IsHost = TRUE;
            return FALSE;
        }
    }

    return TRUE;
}





//measures the time one __cpuid takes
BOOLEAN InsideVM_cpuidTiming(VOID)
{
    INT32 regs[4] = { 0 };
    UINT64 cyclesLowest = MAXULONG64;

    __cpuid(regs, 0);

    for (ULONG i = 0; i < CPUID_TIMING_SAMPLES; i++) {
        //save interupt flags and set interupt to 0
        SIZE_T readFlags = __readeflags();
        _disable();

        //wait and run a simple timing check
        _mm_lfence();
        UINT64 start = __rdtsc();
        __cpuid(regs, 0);
        UINT64 end = __rdtsc();

        //restore interrupt if it was enabled
        if ((readFlags & 0x200) != 0) {
            _enable();
        }

        //calculate timing diff. if start >= end MAXULONG64 is used
        if (end > start) {
            UINT64 delta = end - start;
            if (delta < cyclesLowest) {
                cyclesLowest = delta;
            }
        }
    }

    //if ((cycles > CPUID_VM_MAX_TIMING))
        //KdPrint(("[Anticheat] [SysInteg] CPUID cycles too high\n"));

    return (cyclesLowest > CPUID_VM_MAX_TIMING);
}


//count cpu cores, l1 and l2 counts. if any of them dont match an expected real machine return true
BOOLEAN InsideVM_cpuCount(VOID)
{

    //get cpu count
    ULONG cpuCount = KeQueryActiveProcessorCountEx(ALL_PROCESSOR_GROUPS);

    //cpu must be a multiple of 2
    if (cpuCount > 1 && (cpuCount % 2) != 0) {
        //KdPrint(("[Anticheat] [SysInteg] Odd processor count: %lu\n", cpuCount));
        return TRUE;
    }


    //query cpu topology
    ULONG infoSize = 0;
    NTSTATUS status = KeQueryLogicalProcessorRelationship(NULL, RelationAll, NULL, &infoSize);

    if (status != STATUS_INFO_LENGTH_MISMATCH || infoSize == 0) {
        return FALSE;
    }

    PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX cpuInfo = (PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX)ExAllocatePool2(POOL_FLAG_NON_PAGED, infoSize, 'opoT');

    if (cpuInfo == NULL) {
        return FALSE;
    }

    status = KeQueryLogicalProcessorRelationship(NULL, RelationAll, cpuInfo, &infoSize);

    BOOLEAN badCpuFound = FALSE;

    if (NT_SUCCESS(status))
    {
        ULONG l1DataCount = 0;
        ULONG l1InstCount = 0;
        ULONG l2Count = 0;
        ULONG physicalCoreCount = 0;

        PUCHAR infoPtr = (PUCHAR)cpuInfo;
        PUCHAR infoEnd = infoPtr + infoSize;

        while (infoPtr < infoEnd)
        {
            PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX info = (PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX)infoPtr;

            //physical core
            if (info->Relationship == RelationProcessorCore)
            {
                physicalCoreCount++;
            }
            else if (info->Relationship == RelationCache) //shared cache
            {
                PCACHE_RELATIONSHIP cache = &info->Cache;

                if (cache->LineSize != 64)
                {
                    //KdPrint(("[Anticheat] [SysInteg] Bad cache->LineSize: %u\n", cache->LineSize));
                    badCpuFound = TRUE;
                }

                //single core
                if (cache->Level == 1)
                {
                    if (cache->Type == CacheData)
                        l1DataCount++;
                    else if (cache->Type == CacheInstruction)
                        l1InstCount++;
                }
                else if (cache->Level == 2) //single core or e-cores
                {
                    l2Count++;
                }
            }

            infoPtr += info->Size;
        }

        //every physical core needs its own instruction and data records
        if (physicalCoreCount > 0 && (l1DataCount != physicalCoreCount || l1InstCount != physicalCoreCount))
        {
            //KdPrint(("[Anticheat] [SysInteg] L1 cache count != physical cores\n"));
            badCpuFound = TRUE;
        }

        //normal pc should have some level 2 caches
        if (l2Count == 0) {
            //KdPrint(("[Anticheat] [SysInteg] No L2 caches found\n"));
            badCpuFound = TRUE;
        }
    }

    ExFreePoolWithTag(cpuInfo, 'opoT');
    return badCpuFound;
}


//common synthetic msr values
BOOLEAN InsideVM_syntheticMsr(VOID)
{
    //must be <= APC_LEVEL because of try except
    if (KeGetCurrentIrql() > APC_LEVEL) {
        return FALSE;
    }

    static const ULONG syntheticMsrs[] = {
        HV_MSR_ID,
        HV_MSR_HYPERCALL,
        KVM_MSR_WALL_CLOCK,
        KVM_MSR_SYSTEM_TIME
    };

    for (ULONG i = 0; i < RTL_NUMBER_OF(syntheticMsrs); i++) {
        __try {
            UINT64 val = __readmsr(syntheticMsrs[i]);
            UNREFERENCED_PARAMETER(val);

            //if __readmsr doesnt trigger STATUS_PRIVILEGED_INSTRUCTION it was executed inside a hypervisor
            
            //KdPrint(("[Anticheat] [SysInteg] Synthetic MSR 0x%08X no fault\n", syntheticMsrs[i]));
            return TRUE;
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            //an expected normal machine error
            //STATUS_PRIVILEGED_INSTRUCTION 
        }
    }

    return FALSE;
}




//main check wrapper
BOOLEAN InsideVM(VOID)
{
    BOOLEAN IsHost = FALSE;
    BOOLEAN detected = FALSE;

    if (InsideVM_cpuidBits(&IsHost)) 
    {
        KdPrint(("[Anticheat] [SysInteg] Running inside VM (InsideVM_cpuidBits)\n"));
        detected = TRUE;
    }

    if (InsideVM_cpuCount()) {
        KdPrint(("[Anticheat] [SysInteg] Running inside VM (InsideVM_cpuCount)\n"));
        detected = TRUE;
    }

    //IsHost is checked to reduce false positives with vbs. remove for more security
    if (!IsHost)
    {
        if (InsideVM_cpuidTiming()) {
            KdPrint(("[Anticheat] [SysInteg] Running inside VM (InsideVM_cpuidTiming)\n"));
            detected = TRUE;
        }

        if (InsideVM_syntheticMsr()) {
            KdPrint(("[Anticheat] [SysInteg] Running inside VM (InsideVM_syntheticMsr)\n"));
            detected = TRUE;
        }        
    }


    




    return detected;
}
