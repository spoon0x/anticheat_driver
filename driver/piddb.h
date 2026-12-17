#pragma once
#include <ntifs.h>
#include <intrin.h>
#include "rtlDefs.h"
#include "mappedDrivers.h"

#pragma warning (disable : 4201)

#define TIMESTAMP_ARRAY_TAG 'btsT' //Tstb
#define UNLOADED_ARRAY_TAG 'btmM' //Mmtb
#define PIDDB_SNAP_TAG 'pnsC' //Csnp
#define POOL_BIG_TABLE_ENTRY_FREE   0x1  
#define HEADER_SIZE 0x1000



typedef struct _UNLOADED_DRIVER {
    UNICODE_STRING Name;
    PVOID          StartAddress;
    PVOID          EndAddress;
    LARGE_INTEGER  CurrentTime;
} UNLOADED_DRIVER, * PUNLOADED_DRIVER;

typedef struct _PiDDBCacheEntry {
    LIST_ENTRY      List;
    UNICODE_STRING  DriverName;
    ULONG           TimeDateStamp;
    NTSTATUS        LoadStatus;
    char            _0x0028[16];
} PiDDBCacheEntry, * PPiDDBCacheEntry;

typedef struct _PPIDDB_SNAPSHOT {
    ULONG TimeDateStamp;
    USHORT NameLength;
    WCHAR DriverName[64];
} PIDDB_SNAPSHOT, * PPIDDB_SNAPSHOT;



typedef struct _KLDR_DATA_TABLE_ENTRY
{
    struct _LIST_ENTRY InLoadOrderLinks;                                    //0x0
    VOID* ExceptionTable;                                                   //0x10
    ULONG ExceptionTableSize;                                               //0x18
    VOID* GpValue;                                                          //0x20
    struct _NON_PAGED_DEBUG_INFO* NonPagedDebugInfo;                        //0x28
    VOID* DllBase;                                                          //0x30
    VOID* EntryPoint;                                                       //0x38
    ULONG SizeOfImage;                                                      //0x40
    struct _UNICODE_STRING FullDllName;                                     //0x48
    struct _UNICODE_STRING BaseDllName;                                     //0x58
    ULONG Flags;                                                            //0x68
    USHORT LoadCount;                                                       //0x6c
    union
    {
        USHORT SignatureLevel : 4;                                            //0x6e
        USHORT SignatureType : 3;                                             //0x6e
        USHORT Unused : 9;                                                    //0x6e
        USHORT EntireField;                                                 //0x6e
    } u1;                                                                   //0x6e
    VOID* SectionPointer;                                                   //0x70
    ULONG CheckSum;                                                         //0x78
    ULONG CoverageSectionSize;                                              //0x7c
    VOID* CoverageSection;                                                  //0x80
    VOID* LoadedImports;                                                    //0x88
    VOID* Spare;                                                            //0x90
    ULONG SizeOfImageNotRounded;                                            //0x98
    ULONG TimeDateStamp;                                                    //0x9c
}  KLDR_DATA_TABLE_ENTRY, * PKLDR_DATA_TABLE_ENTRY;



typedef union _HARDWARE_PTE_X64 {
    ULONG64 Value;
    struct {
        ULONG64 Valid : 1;               // Bit 0: Present in physical memory
        ULONG64 Write : 1;               // Bit 1: Writable (1 = RW, 0 = RO)
        ULONG64 Owner : 1;               // Bit 2: User-mode accessible (1 = User, 0 = Kernel)
        ULONG64 WriteThrough : 1;        // Bit 3: PWT
        ULONG64 CacheDisable : 1;        // Bit 4: PCD
        ULONG64 Accessed : 1;            // Bit 5: Accessed by CPU
        ULONG64 Dirty : 1;               // Bit 6: Written to
        ULONG64 LargePage : 1;           // Bit 7: PS (1 = 1GB PDPTE or 2MB PDE)
        ULONG64 Global : 1;              // Bit 8: Global translation
        ULONG64 CopyOnWrite : 1;         // Bit 9: Software bit (Windows CoW)
        ULONG64 Prototype : 1;           // Bit 10: Software bit
        ULONG64 Reserved0 : 1;           // Bit 11: Software bit
        ULONG64 PageFrameNumber : 36;    // Bits 12-47: Physical Page Frame Number
        ULONG64 Reserved1 : 4;           // Bits 48-51: Reserved
        ULONG64 SoftwareWsIndex : 11;    // Bits 52-62: Working Set index
        ULONG64 NoExecute : 1;           // Bit 63: NX bit (1 = Non-executable)
    };
} HARDWARE_PTE_X64, * PHARDWARE_PTE_X64;


//0x18 bytes (sizeof)
typedef struct _POOL_TRACKER_BIG_PAGES
{
    volatile ULONGLONG Va;                                                  //0x0
    ULONG Key;                                                              //0x8
    ULONG Pattern : 8;                                                        //0xc
    ULONG PoolType : 12;                                                      //0xc
    ULONG SlushSize : 12;                                                     //0xc
    ULONGLONG NumberOfBytes;                                                //0x10
} POOL_TRACKER_BIG_PAGES, * PPOOL_TRACKER_BIG_PAGES;


typedef struct _RUNTIME_FUNCTION {
    ULONG BeginAddress;
    ULONG EndAddress;
    ULONG UnwindInfoAddress;
} RUNTIME_FUNCTION, * PRUNTIME_FUNCTION;


extern PPIDDB_SNAPSHOT PiDDBSnap;


NTSTATUS EnumUnloadedDrivers(VOID);


BOOLEAN BigPoolEnum(VOID);


