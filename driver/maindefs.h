#pragma once
#include <ntdef.h>

typedef struct _SIGSCAN_DATA {
    UCHAR* pattern;
    UCHAR* mask;
    ULONG size;
    LONG adjustment;
} SIGSCAN_DATA, * PSIGSCAN_DATA;
#define SHA256_LEN 32


//MAIN FILE FOR DRIVER UPDATES
//hardcoded keys, magic, settings, variables...

//remove in release/if you have a real sig cert
#define ALLOW_TESTSIGN TRUE

//recommended undefined for full security, defined for testing on a different win version
#define BLOCK_WIN_VERSION_SPECIFIC_FUNCTIONS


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








