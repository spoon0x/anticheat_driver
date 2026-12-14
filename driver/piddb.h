#pragma once
#include <ntifs.h>
#include "rtlDefs.h"
#include "mappedDrivers.h"

#pragma warning (disable : 4201)

#define TIMESTAMP_ARRAY_TAG 'btsT' //Tstb
#define UNLOADED_ARRAY_TAG 'btmM' //Mmtb
#define PIDDB_SNAP_TAG 'pnsC' //Csnp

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



extern PPIDDB_SNAPSHOT PiDDBSnap;

NTSTATUS EnumUnloadedDrivers(VOID);
