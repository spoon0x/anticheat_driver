#include "terminate.h"
#include "bugCheckScrub.h"

#define PROCESS_VM_OPERATION 0x0008
#define PROCESS_VM_READ      0x0010
#define PROCESS_VM_WRITE     0x0020

//overwrites the entire .text and .vmexec section with 0xFF
NTSTATUS TerminateWithCorruption(_In_ PEPROCESS Game)
{
    if (Game == NULL) 
    {
        return STATUS_INVALID_PARAMETER;
    }

    PVOID imageBase = PsGetProcessSectionBaseAddress(Game);
    if (imageBase == NULL) 
    {
        return STATUS_UNSUCCESSFUL;
    }

    NTSTATUS status = STATUS_NOT_FOUND;
    BOOLEAN foundText = FALSE;
    BOOLEAN foundVm = FALSE;

    KAPC_STATE apcState;
    KeStackAttachProcess(Game, &apcState);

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


            if ((RtlCompareMemory(section->Name, ".text\0\0\0", 8) == 8) || (RtlCompareMemory(section->Name, ".vmexec\0", 8) == 8))
            {
                PUCHAR secStart = (PUCHAR)imageBase + section->VirtualAddress;
                ULONG secSize = section->Misc.VirtualSize;//min(section->Misc.VirtualSize, section->SizeOfRawData);;


                HANDLE hProcess = 0;

                status = ObOpenObjectByPointer(
                    Game,
                    OBJ_KERNEL_HANDLE,  
                    NULL,
                    PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_VM_WRITE, 
                    *PsProcessType,
                    KernelMode,
                    &hProcess
                );

                ULONG oldProt = 0;

                SIZE_T protectSize = secSize;

                status = ZwProtectVirtualMemory(hProcess, (PVOID)&secStart, &protectSize, PAGE_READWRITE, &oldProt);

                if (NT_SUCCESS(status))
                {
                    memset(secStart, 0xff, secSize);

                    if (RtlCompareMemory(section->Name, ".text\0\0\0", 8) == 8) 
                        foundText = TRUE;
                    else if (RtlCompareMemory(section->Name, ".vmexec\0", 8) == 8)
                        foundVm = TRUE;
                }

            }

            
        }

        if (foundText && foundVm) {
            status = STATUS_SUCCESS;
        }


    }
    __except (EXCEPTION_EXECUTE_HANDLER) 
    {
        KdPrint(("EXCEPTION_EXECUTE_HANDLER\n"));
        status = GetExceptionCode();
    }

    KeUnstackDetachProcess(&apcState);
    return status;
}

//2 methods for closing the game
VOID Terminate(_In_ PEPROCESS Game)
{

    CleanupMdlRegions();

    HANDLE hProc = NULL;
    if (NT_SUCCESS(ObOpenObjectByPointer(Game, OBJ_KERNEL_HANDLE, NULL, 0x1, *PsProcessType, KernelMode, &hProc))) {
        ZwTerminateProcess(hProc, STATUS_ACCESS_VIOLATION);
        ZwClose(hProc);
    }
    else
    {
        //this means either a simple error or something actively preventing a process termination

        //try to overwrite .text and .vmexec with 0xFF bytes which will crash the game
        NTSTATUS status = TerminateWithCorruption(Game);
        if (!NT_SUCCESS(status))
        {
            KdPrint(("[Anticheat] [Terminate] TerminateWithCorruption failed err: %lx\n", status));

            //game cant be closed or written to
            //bsod system or contact server for a ban
        }
    }


}
