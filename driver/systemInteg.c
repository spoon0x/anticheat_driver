#include "systemInteg.h"
#include "maindefs.h"
#include "vmChecks.h"

//checks if a kernel debugger is currently attached
BOOLEAN KernelDebuggerAttached(VOID)
{
    //check kernel flags directly
    if (KdDebuggerEnabled != NULL && *KdDebuggerEnabled == TRUE) {
        KdPrint(("[Anticheat] [SysInteg] Kernel debugger detected KdDebuggerEnabled\n"));
        return TRUE;
    }

    //check KdDebuggerNotPresent as well in case of spoofing
    if (KdDebuggerNotPresent != NULL && *KdDebuggerNotPresent == FALSE) {
        KdPrint(("[Anticheat] [SysInteg] Kernel debugger detected KdDebuggerNotPresent\n"));
        return TRUE;
    }



    //also check with ZwQuerySystemInformation SystemKernelDebuggerInformation
    SYSTEM_KERNEL_DEBUGGER_INFORMATION kdInfo = { 0 };

    NTSTATUS status = ZwQuerySystemInformation(SystemKernelDebuggerInformation, &kdInfo, sizeof(kdInfo), NULL);

    if (NT_SUCCESS(status)) 
    {
        if (kdInfo.KernelDebuggerEnabled || !kdInfo.KernelDebuggerNotPresent) 
        {

            KdPrint(("[Anticheat] [SysInteg] Kernel debugger detected with ZwQuerySystemInformation\n"));
            return TRUE;
        }
    }

    return FALSE;
}

//check if testsigning and debug are disabled and code integrity is enabled 
BOOLEAN IntegrityCheck(VOID)
{
    SYSTEM_CODEINTEGRITY_INFORMATION ciInfo = { 0 };
    ciInfo.Length = sizeof(ciInfo);

    NTSTATUS status = ZwQuerySystemInformation(
        SystemCodeIntegrityInformation,
        &ciInfo,
        sizeof(ciInfo),
        NULL
    );

    if (!NT_SUCCESS(status)) {
        KdPrint(("[Anticheat] [SysInteg] CodeIntegrityInformation failed 0x%08X\n", status));
        return TRUE;
    }

    //CI must be enabled
    if ((ciInfo.CodeIntegrityOptions & CODEINTEGRITY_OPTION_ENABLED) == 0) {
        KdPrint(("[Anticheat] [SysInteg] Code Integrity is disabled\n"));
        return TRUE;
    }

#if !ALLOW_TESTSIGN

    //testsigning must be disabled
    if ((ciInfo.CodeIntegrityOptions & CODEINTEGRITY_OPTION_TESTSIGN) != 0) {
        KdPrint(("[Anticheat] [SysInteg] Test-Signing mode is ENABLED\n"));
        return TRUE;
    }

#endif 

    

    //debug must be disabled
    if ((ciInfo.CodeIntegrityOptions & CODEINTEGRITY_OPTION_DEBUGMODE_ENABLED) != 0) {
        KdPrint(("[Anticheat] [SysInteg] Kernel Debug Mode is ENABLED in CI\n"));
        return TRUE;
    }

#ifndef DISABLE_VM_CHECKS
    if (InsideVM())
    {
        KdPrint(("[Anticheat] [SysInteg] Running inside VM\n"));
        return TRUE;
    } 
#endif   
     

    return FALSE;
}







