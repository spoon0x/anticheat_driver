#pragma once
#include <ntdef.h>

#define SHA256_LEN 32

typedef struct _SIGSCAN_DATA {
    UCHAR* pattern;
    UCHAR* mask;
    ULONG size;
    LONG adjustment;
} SIGSCAN_DATA, * PSIGSCAN_DATA;

#pragma pack(push, 1)
typedef struct _DRIVER_PAYLOAD {
    UINT64 magic;              //0x414E544947414D45 ("ANTIGAME")
    UINT64 vm_section_key;     //decrypts .vmexec, must be the same here, in game and, and in the python script. named userKeyCpl in usermode
    UINT64 session_key;        //decrypts vm opcodes and pointers. random each game launch
    UINT64 opsLen;
    CHAR     opcodes[256];
    volatile UINT32 goBool;

    UINT64 anchor_print_1;
    UINT64 anchor_print_2;
    UINT64 anchor_pause_1;
    UINT64 anchor_pause_2;
    UINT64 anchor_add_1;
    UINT64 anchor_add_2;

    UINT64 printOp_address;
    UINT64 systemCall_address;
    UINT64 addF_address;
} DRIVER_PAYLOAD, * PDRIVER_PAYLOAD;
#pragma pack(pop)



//MAIN FILE FOR DRIVER UPDATES
//hardcoded keys, magic, settings, variables...

//remove in release/if you have a real sig cert
#define ALLOW_TESTSIGN TRUE

//recommended undefined for full security, defined for testing on a different win version
#define BLOCK_WIN_VERSION_SPECIFIC_FUNCTIONS

//remove in release/ on real device
#define DISABLE_VM_CHECKS


//driver um comms
#define PAYLOAD_MAGIC 0x414E544947414D45 //ANTIGAME
#define UM_KEY 0xDEADBEEFDEADBEEF
#define GOBOOL_START 0x1ED
#define GAME_NAME L"antiGame.exe"
#define GAME_NAME_WILDCARD L"*\\ANTIGAME.EXE"



enum OpCode {
    OP_PRINT = 0x11,
    OP_PAUSE = 0x22,
    OP_ADD_XY = 0x33,
    OP_HALT = 0xFF
};
typedef UCHAR opcode_t;


//set in maindefs.c
extern const UCHAR opsUnenc[256]; //ops that usermode vm will execute

extern const ULONG driverWhitelistCount;
extern const ULONG driverBlacklistCount;
extern const ULONG driverTimestampBlacklist[];
extern const ULONG driverTimestampBlacklistCount;

extern const UCHAR driverWhitelist[][SHA256_LEN];
extern const UCHAR driverBlacklist[][SHA256_LEN];
extern const SIGSCAN_DATA PiDDBCacheTable_sigscan;
extern const SIGSCAN_DATA MmUnloadedDrivers_sigscan;
extern const SIGSCAN_DATA PiDDBLock_sigscan;
extern const SIGSCAN_DATA PsLoadedModuleList_sigscan;
extern const SIGSCAN_DATA PoolBigPageTable_sigscan;
extern const UINT64 PoolBigPageTable_size_offset;







