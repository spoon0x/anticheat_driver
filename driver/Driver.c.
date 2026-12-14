#include "Driver.h"
#include "processScan.h"
#include "stripHandles.h"
#include "integrity.h"
#include "driverBlocklist.h"
#include "terminate.h"
#include "mappedDrivers.h"
#include "piddb.h"
#include "maindefs.h"
#include "policy.h"

#pragma warning (disable : 4702)

VOID DriverUnload(_In_ PDRIVER_OBJECT DriverObject);
extern volatile LONG64 gamePID;

NTSTATUS DriverEntry(
    _In_ PDRIVER_OBJECT DriverObject,
    _In_ PUNICODE_STRING RegistryPath
) {
    UNREFERENCED_PARAMETER(RegistryPath);

    KdPrint(("[Anticheat] Anticheat driver loading\n"));

    DriverObject->DriverUnload = DriverUnload;

    

    UNICODE_STRING policyPath;
    RtlInitUnicodeString(&policyPath, L"\\SystemRoot\\System32\\CodeIntegrity\\driversipolicy.p7b");
    //loading driver blocklist policy first so callback and startup scan can use it immediately
    NTSTATUS status = LoadPolicyDB(&policyPath); //LoadDrvBlocklistPolicy();
    KdPrint(("[Anticheat] LoadPolicyDB status: 0x%08X\n", status));
    if (!NT_SUCCESS(status)) {
        KdPrint(("[Anticheat] LoadPolicyDB failed: 0x%08X\n", status));
        return status;
    }


    

    //image load callback catches newly loaded dlls and drivers
    status = PsSetLoadImageNotifyRoutine(LoadImageNotifyRoutine);
    KdPrint(("[Anticheat] PsSetLoadImageNotifyRoutine status: 0x%08X\n", status));
    if (!NT_SUCCESS(status)) {
        KdPrint(("[Anticheat] PsSetLoadImageNotifyRoutine failed: 0x%08X\n", status));
        FreeDrvBlocklistPolicy();
        return status;
    }


    

    status = RegisterDllFilter(DriverObject);
    KdPrint(("[Anticheat] RegisterDllFilter status: 0x%08X\n", status));
    if (!NT_SUCCESS(status)) {
        KdPrint(("[Anticheat] RegisterDllFilter failed: 0x%08X\n", status));
        PsRemoveLoadImageNotifyRoutine(LoadImageNotifyRoutine);
        FreeDrvBlocklistPolicy();
        return status;
    }


    


    //scan already loaded drivers for blacklisted/mapped
    ScanLoadedDrivers();

    //callback stripping handles from game
    status = RegisterObCallback();
    KdPrint(("[Anticheat] RegisterObCallback status: 0x%08X\n", status));
    if (!NT_SUCCESS(status)) {
        KdPrint(("[Anticheat] RegisterObCallback failed: 0x%08X\n", status));
        UnregisterDllFilter();
        PsRemoveLoadImageNotifyRoutine(LoadImageNotifyRoutine);
        FreeDrvBlocklistPolicy();
        return status;
    }

    



    //moved before ProcessNotifyCallbackEx
    //scan system and game integrity (system settings, game sections)
    status = StartIntegrityThread();
    KdPrint(("[Anticheat] StartIntegrityMonitor status: 0x%08X\n", status));
    if (!NT_SUCCESS(status)) {
        KdPrint(("[Anticheat] StartIntegrityMonitor failed: 0x%08X\n", status));
        UnregisterObCallback();
        UnregisterDllFilter();
        PsRemoveLoadImageNotifyRoutine(LoadImageNotifyRoutine);
        FreeDrvBlocklistPolicy();
        return status;
    }


    

    if (!SystemEnvTrusted()) {
        allowGameLoad = FALSE;
    }


#ifndef BLOCK_WIN_VERSION_SPECIFIC_FUNCTIONS
    if (DetectMMDriverThreads()) {
        allowGameLoad = FALSE;
    }
#else
    KdPrint(("[Anticheat] DetectMMDriverThreads disabled by BLOCK_WIN_VERSION_SPECIFIC_FUNCTIONS\n"));
#endif

    


    //scan for game, set up comms, refuse load if blocked by allowGameLoad. start last and let previous checks run first
    status = PsSetCreateProcessNotifyRoutineEx(ProcessNotifyCallback, FALSE);
    KdPrint(("[Anticheat] PsSetCreateProcessNotifyRoutineEx status: 0x%08X\n", status));
    if (!NT_SUCCESS(status)) {
        KdPrint(("[Anticheat] PsSetCreateProcessNotifyRoutineEx failed: 0x%08X\n", status));
        StopIntegrityThread();
        UnregisterObCallback();
        UnregisterDllFilter();
        PsRemoveLoadImageNotifyRoutine(LoadImageNotifyRoutine);
        FreeDrvBlocklistPolicy();
        return status;
    }




    /*
    {
        LARGE_INTEGER interval;
        interval.QuadPart = -5 * 1000 * 1000 * 10; //5 seconds
        KeDelayExecutionThread(KernelMode, FALSE, &interval);

        KdPrint(("[Anticheat] EARLY EXIT\n"));

        PsSetCreateProcessNotifyRoutineEx(ProcessNotifyCallback, TRUE);
        StopIntegrityThread();
        UnregisterObCallback();
        UnregisterDllFilter();
        PsRemoveLoadImageNotifyRoutine(LoadImageNotifyRoutine);
        FreeDrvBlocklistPolicy();
        return status;
    }
    */



    KdPrint(("[Anticheat] Anticheat driver loaded\n"));
    return STATUS_SUCCESS;
}

VOID DriverUnload(_In_ PDRIVER_OBJECT DriverObject) {
    UNREFERENCED_PARAMETER(DriverObject);


    KdPrint(("[Anticheat] Anticheat driver unloading\n"));

    //clearing snapshot from piddb.h
    if (PiDDBSnap)
        ExFreePoolWithTag(PiDDBSnap, PIDDB_SNAP_TAG);


    //closing the game
    HANDLE currentGamePid = (HANDLE)InterlockedCompareExchange64(&gamePID, 0, 0);
    if (currentGamePid != 0)
    {
        KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL, "[Anticheat] Closing game\n"));
        PEPROCESS gameProcess = NULL;
        if (NT_SUCCESS(PsLookupProcessByProcessId(currentGamePid, &gameProcess))) {
            Terminate(gameProcess);
            ObDereferenceObject(gameProcess);
        }
    }
        

    
    

    //unregistering in reverse order
    PsSetCreateProcessNotifyRoutineEx(ProcessNotifyCallback, TRUE);
    StopIntegrityThread();
    UnregisterObCallback();
    UnregisterDllFilter();
    PsRemoveLoadImageNotifyRoutine(LoadImageNotifyRoutine);
    //FreeDrvBlocklistPolicy();
    UnloadPolicyDB();

    KdPrint(("[Anticheat] Anticheat driver unloaded\n"));
}



