#include "stripHandles.h"
#include "stringHelp.h"
#include "driverBlocklist.h"
#include "processScan.h"
#include "terminate.h"


extern volatile LONG64 gamePID;
extern volatile LONG64 parentPID;
PVOID ObRegistrationHandle = NULL;
extern volatile BOOLEAN allowGameLoad;
PDEVICE_OBJECT sysDevice = 0;
PFLT_FILTER filterHandle = 0;




BOOLEAN IsSystemPath_Unicode(_In_ PUNICODE_STRING FullPath, _In_ PDEVICE_OBJECT DevPath)
{

    if (DevPath != sysDevice && sysDevice != 0)
        return 0;


    UNICODE_STRING wow64Pat = RTL_CONSTANT_STRING(L"*\\WINDOWS\\SYSWOW64\\*");
    UNICODE_STRING sys32Pat = RTL_CONSTANT_STRING(L"*\\WINDOWS\\SYSTEM32\\*");
    UNICODE_STRING winAppsPat = RTL_CONSTANT_STRING(L"*\\PROGRAM FILES\\WINDOWSAPPS\\*");

    return FsRtlIsNameInExpression(&sys32Pat, FullPath, TRUE, NULL) ||
        FsRtlIsNameInExpression(&winAppsPat, FullPath, TRUE, NULL) || FsRtlIsNameInExpression(&wow64Pat, FullPath, TRUE, NULL);


}

BOOLEAN IsWindowsProtectedSigner(_In_ PEPROCESS Process)
{
    PS_PROTECTION prot = PsGetProcessProtection(Process);

    if (prot.Type != PsProtectedTypeNone && (prot.Signer == PsProtectedSignerWindows || prot.Signer == PsProtectedSignerWinTcb || prot.Signer == PsProtectedSignerWinSystem))
    {
        return TRUE;
    }

    return FALSE;

}




//gets the system drive object pointer ("\Device\HarddiskVolume...")
NTSTATUS getBaseSystemPath(VOID)
{


    UNICODE_STRING krnlPath = RTL_CONSTANT_STRING(L"\\SystemRoot\\System32\\ntoskrnl.exe");
    OBJECT_ATTRIBUTES objAttr;
    InitializeObjectAttributes(&objAttr, &krnlPath, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

    HANDLE krnlFileHandle = NULL;
    IO_STATUS_BLOCK ioStatus = { 0 };

    
    NTSTATUS status = ZwCreateFile(&krnlFileHandle, FILE_READ_ATTRIBUTES | SYNCHRONIZE, &objAttr, &ioStatus,
        NULL, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE, NULL, 0);

    if (!NT_SUCCESS(status)) {
        return status;
    }

    //extract device path form opened file
    PFILE_OBJECT fileObj = NULL;
    status = ObReferenceObjectByHandle(krnlFileHandle, FILE_READ_ATTRIBUTES, *IoFileObjectType,KernelMode, (PVOID*)&fileObj ,NULL);
    ZwClose(krnlFileHandle);
     
    PDEVICE_OBJECT devObj = (fileObj->Vpb != NULL && fileObj->Vpb->RealDevice != NULL)
        ? fileObj->Vpb->RealDevice : fileObj->DeviceObject;



    if (devObj != NULL)
    {
        sysDevice = devObj;
    }
    else
        status = STATUS_UNSUCCESSFUL;


    ObDereferenceObject(fileObj);
     
    return status;

}



//compares caller to a hardcoded list of allowed callers, defined in header. special check for cmd. checks for signature
BOOLEAN TrustedCaller(_In_ PEPROCESS CallerProc, _In_ HANDLE CallerPid)
{


    UNREFERENCED_PARAMETER(CallerProc);

    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        return FALSE;
    }

    PFILE_OBJECT fileObj = NULL;
    if (!NT_SUCCESS(PsReferenceProcessFilePointer(CallerProc, &fileObj)) || fileObj == NULL) {
        return FALSE;
    }
    PUNICODE_STRING fullPath = &fileObj->FileName;

    BOOLEAN isTrusted = FALSE;
    UNICODE_STRING imageName = getFilename(*fullPath);


    PDEVICE_OBJECT device = (fileObj->Vpb != NULL && fileObj->Vpb->RealDevice != NULL)
        ? fileObj->Vpb->RealDevice : fileObj->DeviceObject;


    if (!sysDevice)
        getBaseSystemPath();

    //checks if process is in whitelist
    for (size_t i = 0; i < PROCESS_WHITELIST_COUNT; i++)
    {
        if (RtlEqualUnicodeString(&imageName, &PROCESS_WHITELIST[i], TRUE))
        {

            if (IsWindowsProtectedSigner(CallerProc))
            {
                isTrusted = IsSystemPath_Unicode(fullPath, device);
            }
            
            break;
        }
    }

    //special exception for cmd.exe (for printf). only passes if parent PID == expected game parentPID and is located in system path
    if (!isTrusted)
    {
        HANDLE expectedParent = (HANDLE)InterlockedCompareExchange64(&parentPID, 0, 0);
        UNICODE_STRING cmdName = RTL_CONSTANT_STRING(L"cmd.exe");

        if (expectedParent != NULL && CallerPid == expectedParent && RtlEqualUnicodeString(&imageName, &cmdName, TRUE)) 
        {
            isTrusted = IsSystemPath_Unicode(fullPath, device);
        }
    }

    return isTrusted;
}




//checks if caller is kernel, game or in whitelist
BOOLEAN IsCallerDangerous(_In_ HANDLE TargetPid, _In_ BOOLEAN IsKernelHandle)
{
    if (IsKernelHandle)
        return FALSE;

    HANDLE protectedPid = (HANDLE)InterlockedCompareExchange64(&gamePID, 0, 0);
    if (protectedPid == NULL || TargetPid != protectedPid) 
    {
        return FALSE;
    }

    HANDLE callerPid = PsGetCurrentProcessId();
    if (callerPid == protectedPid || TrustedCaller(PsGetCurrentProcess(), callerPid)) {
        return FALSE;
    }

    return TRUE;
}





//runs before the handle is created. if caller is allowed to open a handle it lets it through. if caller is not allowed it strips the handle of al privs in STRIPPED_PROCESS_MASK
OB_PREOP_CALLBACK_STATUS ObPreOpCallback_process(_In_ PVOID RegistrationContext,_Inout_ POB_PRE_OPERATION_INFORMATION OperationInformation)
{
    UNREFERENCED_PARAMETER(RegistrationContext);

    HANDLE targetPid = PsGetProcessId((PEPROCESS)OperationInformation->Object);

    if (!IsCallerDangerous(targetPid, (BOOLEAN)OperationInformation->KernelHandle)) {
        return OB_PREOP_SUCCESS;

    }


    if (OperationInformation->Operation == OB_OPERATION_HANDLE_CREATE) {
        OperationInformation->Parameters->CreateHandleInformation.DesiredAccess &= ~STRIPPED_PROCESS_MASK;
    }
    else if (OperationInformation->Operation == OB_OPERATION_HANDLE_DUPLICATE) {
        OperationInformation->Parameters->DuplicateHandleInformation.DesiredAccess &= ~STRIPPED_PROCESS_MASK;
    }

    return OB_PREOP_SUCCESS;


}

//same as ObPreOpCallback_process but for threads
OB_PREOP_CALLBACK_STATUS ObPreOpCallback_thread(_In_ PVOID RegistrationContext, _Inout_ POB_PRE_OPERATION_INFORMATION OperationInformation) 
{

    UNREFERENCED_PARAMETER(RegistrationContext);

    HANDLE targetPid = PsGetThreadProcessId((PETHREAD)OperationInformation->Object);
    if (!IsCallerDangerous(targetPid, (BOOLEAN)OperationInformation->KernelHandle)) {
        return OB_PREOP_SUCCESS;
    }

    if (OperationInformation->Operation == OB_OPERATION_HANDLE_CREATE) {
        OperationInformation->Parameters->CreateHandleInformation.DesiredAccess &= ~STRIPPED_THREAD_MASK;
    }
    else if (OperationInformation->Operation == OB_OPERATION_HANDLE_DUPLICATE) 
    {
        OperationInformation->Parameters->DuplicateHandleInformation.DesiredAccess &= ~STRIPPED_THREAD_MASK;
    }

    return OB_PREOP_SUCCESS;
}




//registering process/thread callbacks
NTSTATUS RegisterObCallback(VOID)
{
    OB_OPERATION_REGISTRATION opReg[2] = { 0 };
    OB_CALLBACK_REGISTRATION cbReg = { 0 };

    //strip process
    opReg[0].ObjectType = PsProcessType;
    opReg[0].Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    opReg[0].PreOperation = ObPreOpCallback_process;  
    opReg[0].PostOperation = NULL;

    //strip thread
    opReg[1].ObjectType = PsThreadType;
    opReg[1].Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;   
    opReg[1].PreOperation = ObPreOpCallback_thread;
    opReg[1].PostOperation = NULL;

    cbReg.Version = OB_FLT_REGISTRATION_VERSION;
    cbReg.OperationRegistrationCount = 2;
    cbReg.RegistrationContext = NULL;
    cbReg.OperationRegistration = opReg; 
    RtlInitUnicodeString(&cbReg.Altitude, L"321000");

    return ObRegisterCallbacks(&cbReg, &ObRegistrationHandle);
}



//unregisted all callbacks
VOID UnregisterObCallback(VOID)
{
    if (ObRegistrationHandle != NULL) 
    {
        ObUnRegisterCallbacks(ObRegistrationHandle);
        ObRegistrationHandle = NULL;
    }
}







BOOLEAN TrustedDllPath(_In_ PUNICODE_STRING FullName)
{
    if (FullName == NULL || FullName->Buffer == NULL || FullName->Length == 0) {
        return FALSE;
    }

    UNICODE_STRING sys32Pattern = RTL_CONSTANT_STRING(L"*\\WINDOWS\\SYSTEM32\\*");
    UNICODE_STRING sysWowPattern = RTL_CONSTANT_STRING(L"*\\WINDOWS\\SYSWOW64\\*");
    UNICODE_STRING winSxsPattern = RTL_CONSTANT_STRING(L"*\\WINDOWS\\WINSXS\\*");

    return FsRtlIsNameInExpression(&sys32Pattern, FullName, TRUE, NULL) ||
        FsRtlIsNameInExpression(&sysWowPattern, FullName, TRUE, NULL) ||
        FsRtlIsNameInExpression(&winSxsPattern, FullName, TRUE, NULL);
}

BOOLEAN IsMainGameExe(_In_ PUNICODE_STRING FullName)
{
    UNICODE_STRING gamePattern = RTL_CONSTANT_STRING(GAME_NAME_WILDCARD);
    return FsRtlIsNameInExpression(&gamePattern, FullName, TRUE, NULL);
}


//overwrites dll entry to return 0
NTSTATUS PatchDLLEntry(_In_ PEPROCESS TargetProcess, _In_ PVOID ImageBase)
{
    if (TargetProcess == NULL || ImageBase == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    NTSTATUS status = STATUS_UNSUCCESSFUL;
    
    ULONG entryOffset = 0;
    BOOLEAN is32Bit = FALSE;
    PMDL mdl = 0;
    BOOLEAN mdlLocked = FALSE;

    KAPC_STATE apcState;
    KeStackAttachProcess(TargetProcess, &apcState);

    
    __try {

        //finding entry
        PIMAGE_DOS_HEADER dosHeader = (PIMAGE_DOS_HEADER)ImageBase;
        if (dosHeader->e_magic == IMAGE_DOS_SIGNATURE) {
            PIMAGE_NT_HEADERS64 nt = (PIMAGE_NT_HEADERS64)((PUCHAR)ImageBase + dosHeader->e_lfanew);
            if (nt->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
                if (nt->Signature == IMAGE_NT_SIGNATURE) {
                    entryOffset = nt->OptionalHeader.AddressOfEntryPoint;
                    status = STATUS_SUCCESS;
                }
            }
            else if (nt->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
                PIMAGE_NT_HEADERS32 nt32 = (PIMAGE_NT_HEADERS32)((PUCHAR)ImageBase + dosHeader->e_lfanew);
                if (nt32->Signature == IMAGE_NT_SIGNATURE) {
                    entryOffset = nt32->OptionalHeader.AddressOfEntryPoint;
                    status = STATUS_SUCCESS;
                    is32Bit = TRUE;
                }
            }
        }

        //overwrite entry
        if (NT_SUCCESS(status) && entryOffset != 0) {

            status = -0x1234;

            PVOID entryAddy = (PUCHAR)ImageBase + entryOffset;
            UCHAR patch32[5] = { 0x31, 0xC0, 0xC2, 0x0C, 0x00 };  //xor eax, eax; ret 0x0C;  (cleanup for x32)
            UCHAR patch64[3] = { 0x31, 0xC0, 0xC3 }; //xor eax, eax; ret;
            ULONG allocSize = is32Bit == TRUE ? sizeof(patch32) : sizeof(patch64);


            mdl = IoAllocateMdl(entryAddy, allocSize, FALSE, FALSE, NULL);

            if (mdl != NULL)
            {
                /*
                IoWriteAccess with ZwProtectVirtualMemory doesnt work. gets error 0xC0000045, reason is probably copy-on-write
                this method works but since it writes to the pfn it will block this dll from loading in any um process
                queueing an apc and a handler inside the game might solve this
                */
            
                MmProbeAndLockPages(mdl, UserMode, IoReadAccess);
                mdlLocked = TRUE;
                PVOID mappedAddy = MmGetSystemAddressForMdlSafe(mdl, NormalPagePriority | MdlMappingNoExecute);

                if (is32Bit) {
                    if (mappedAddy != NULL) {
                        RtlCopyMemory(mappedAddy, patch32, sizeof(patch32));
                        status = STATUS_SUCCESS;
                    }
                }
                else {
                    if (mappedAddy != NULL) {
                        RtlCopyMemory(mappedAddy, patch64, sizeof(patch64));
                        status = STATUS_SUCCESS;
                    }
                }

                
            }
        
            else {
                status = -0x5555; //mdl == 0
            }
        }
    }

    __except (EXCEPTION_EXECUTE_HANDLER) {
        status = GetExceptionCode();
    }

    //have to clean up outside in case __try fails
    if (mdlLocked) {
        MmUnlockPages(mdl);
    }
    if (mdl != NULL) {
        IoFreeMdl(mdl);
    }


    KeUnstackDetachProcess(&apcState);

    KdPrint(("[Anticheat] [StripH] Dll EntryPoint patched. status: 0x%08X\n", status));
    return status;
}




//catches and blocks DLLs and drivers
VOID LoadImageNotifyRoutine(_In_opt_ PUNICODE_STRING FullImageName, _In_ HANDLE ProcessId, _In_ PIMAGE_INFO ImageInfo) 
{

    HANDLE protectedPid = (HANDLE)InterlockedCompareExchange64(&gamePID, 0, 0);

    if (ImageInfo == NULL) {
        return;
    }

    

    //SystemModeImage == driver
    if (ImageInfo->SystemModeImage) 
    {
        if (FullImageName != NULL && IsDrivrDangerous2(FullImageName))
        {
            KdPrint(("[Anticheat] [StripH] Blacklisted driver detected. Closing and blocking game\n"));

            allowGameLoad = FALSE;

            PEPROCESS targetProc = NULL;

            if (protectedPid != 0)
            {
                if (NT_SUCCESS(PsLookupProcessByProcessId(protectedPid, &targetProc)))
                {
                    Terminate(targetProc);
                    ObDereferenceObject(targetProc);
                    return;
                }
            }
            
        }
        else
        {
            return;
        }

    }


    if (ProcessId != protectedPid || protectedPid == NULL)
        return;


    
    if (FullImageName != NULL && (IsMainGameExe(FullImageName) || TrustedDllPath(FullImageName)))
    {
        return;
    }
    




    
    
    
    //block DLL
    //backup if filter doesnt work
    PEPROCESS targetProc = NULL;
    if (NT_SUCCESS(PsLookupProcessByProcessId(protectedPid, &targetProc))) {

        NTSTATUS patchRet = PatchDLLEntry(targetProc, ImageInfo->ImageBase);

        if (!NT_SUCCESS(patchRet)) {
            KdPrint(("[Anticheat] [StripH] Failed to block unauthorized dll load. Err: %lx\n", patchRet));
        }
        else
            KdPrint(("[Anticheat] [StripH] Blocked unauthorized dll in PID %llu: %wZ (Base: 0x%p)\n", (ULONG64)ProcessId, FullImageName, ImageInfo->ImageBase));
        ObDereferenceObject(targetProc);
    }
    
    
    

}


//scans already loaded drivers. called from DriverEntry
NTSTATUS ScanLoadedDrivers(VOID)
{
    ULONG bufferSize = 0;
    NTSTATUS status = ZwQuerySystemInformation(SystemModuleInformation, NULL, 0, &bufferSize);
    if (status != STATUS_INFO_LENGTH_MISMATCH || bufferSize == 0)
    {

        return status;
    }

    //adding extra padding just in case
    bufferSize += 4096;
    PRTL_PROCESS_MODULES modules = (PRTL_PROCESS_MODULES)ExAllocatePool2(POOL_FLAG_NON_PAGED, bufferSize, LOADED_DRIVERS_POOL);
    if (modules == NULL) 
    {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    BOOLEAN foundBlockedDrv = FALSE;






    //getting list of all loaded drivers
    status = ZwQuerySystemInformation(SystemModuleInformation, modules, bufferSize, &bufferSize);
    if (NT_SUCCESS(status)) {
        for (ULONG i = 0; i < modules->NumberOfModules; i++) {
            ANSI_STRING ansiPath;
            UNICODE_STRING unicodePath;

            RtlInitAnsiString(&ansiPath, (PCSZ)modules->Modules[i].FullPathName);
            if (NT_SUCCESS(RtlAnsiStringToUnicodeString(&unicodePath, &ansiPath, TRUE))) {

                


                if (IsDrivrDangerous2(&unicodePath)) {
                    KdPrint(("[Anticheat] [StripH] ScanLoadedDrivers blacklisted driver: %wZ (Base: 0x%p)\n",
                        &unicodePath, modules->Modules[i].ImageBase));
                    allowGameLoad = FALSE;
                    foundBlockedDrv = TRUE;
                }

                RtlFreeUnicodeString(&unicodePath);

                if (foundBlockedDrv) {
                    break;
                }
            }
        }
    }

    ExFreePoolWithTag(modules, LOADED_DRIVERS_POOL);
    return status;
}






//blocks unauth dlls being loaded into the game
FLT_PREOP_CALLBACK_STATUS FLTAPI DllFilterMain(
    _Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects, _Flt_CompletionContext_Outptr_ PVOID* CompletionContext)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);

    const FLT_PARAMETERS* params = &Data->Iopb->Parameters;

    HANDLE gamePIDLocal = (HANDLE)ReadPointerAcquire((PVOID volatile*)&gamePID);
    HANDLE callerPid = PsGetProcessId(FltGetRequestorProcess(Data));
    if (gamePIDLocal != callerPid)
        return FLT_PREOP_SUCCESS_NO_CALLBACK;

    if (params->AcquireForSectionSynchronization.SyncType != SyncTypeCreateSection || (params->AcquireForSectionSynchronization.PageProtection & PAGE_EXECUTE) == 0)
    {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }


    USHORT dosMagic = 0;
    ULONG bytesRead = 0;
    LARGE_INTEGER offset = { 0 };

    NTSTATUS status = FltReadFile(Data->Iopb->TargetInstance, Data->Iopb->TargetFileObject, &offset, sizeof(dosMagic), &dosMagic,
        FLTFL_IO_OPERATION_NON_CACHED | FLTFL_IO_OPERATION_DO_NOT_UPDATE_BYTE_OFFSET, &bytesRead, NULL, NULL);

    if (!NT_SUCCESS(status) || bytesRead != sizeof(dosMagic) || dosMagic != 0x5A4D) 
    {
        return FLT_PREOP_SUCCESS_NO_CALLBACK; 
    }


    {


        PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
        status = FltGetFileNameInformation(Data, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &nameInfo);


        if (NT_SUCCESS(status))
        {
            status = FltParseFileNameInformation(nameInfo);


            if (NT_SUCCESS(status))
            {

                if (!TrustedDllPath(&nameInfo->Name)) 
                {
                    KdPrint(("[Anticheat] [StripH] Dll filter blocked unauthorized dll load\n"));
                    //returns a fail status during dll creation
                    Data->IoStatus.Status = STATUS_INSUFFICIENT_RESOURCES;
                    FltReleaseFileNameInformation(nameInfo);
                    return FLT_PREOP_COMPLETE;
                }


            }


            FltReleaseFileNameInformation(nameInfo);
        }
    }

    return FLT_PREOP_SUCCESS_NO_CALLBACK;

}


NTSTATUS FLTAPI DllFilterUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(Flags);

    if (filterHandle != NULL)
    {
        FltUnregisterFilter(filterHandle);
        filterHandle = NULL;
    }

    return STATUS_SUCCESS;
}

const FLT_OPERATION_REGISTRATION filterCallbacks[] = {
    { IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION, 0, DllFilterMain, NULL },
    { IRP_MJ_OPERATION_END }
};

const FLT_REGISTRATION filterRegistration = {
    sizeof(FLT_REGISTRATION), FLT_REGISTRATION_VERSION, 0, NULL,
    filterCallbacks, //main callback functions
    DllFilterUnload, //triggered on unload
    NULL, NULL, NULL, NULL, NULL, NULL, NULL
};



NTSTATUS RegisterDllFilter(_In_ PDRIVER_OBJECT DriverObject)
{
    NTSTATUS status;
    status = FltRegisterFilter(DriverObject, &filterRegistration, &filterHandle);
    if (!NT_SUCCESS(status))
        return status;

    status = FltStartFiltering(filterHandle);

    if (!NT_SUCCESS(status))
    {
        FltUnregisterFilter(filterHandle);
        return status;
    }

    return status;
}

VOID UnregisterDllFilter(VOID)
{
    if (filterHandle != NULL)
    {
        FltUnregisterFilter(filterHandle);
        filterHandle = NULL;
    }
}



