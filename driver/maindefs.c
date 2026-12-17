#include "maindefs.h"



//ops that usermode vm will execute
const UCHAR opsUnenc[] = { OP_PRINT, OP_ADD_XY, OP_HALT };


/*
powershell script for translating hash string into char array

$h = "B438F85426E6FD0C4DA3291B2F3459F2956F8DEECB637B20B80779DB624528E8"
($h -replace '..', '0x$&, ').TrimEnd(', ')
*/

//drivers which will be cleared in IsDriverFileBlocked even if blacklisted by DriverSiPolicy.p7b
const UCHAR driverWhitelist[][SHA256_LEN] = {
    //VBoxGuest.sys
    { 
        0x0F, 0x16, 0xAF, 0x0C, 0xCC, 0x6C, 0x73, 0x46, 0xFB, 0xBA, 0x48, 0x5D, 0x89, 0x32, 0x82, 0x18, 0x33, 0x2A, 0xC7, 0x47, 0xE1, 0xB5, 0xF4, 0x80, 0x86, 0xEA, 0x57, 0x6A, 0xCA, 0xC5, 0xCC, 0xF7 
    }, 

      //VBoxSF.sys
    {
        0x11, 0xFC, 0x65, 0xA8, 0x4B, 0xFE, 0x57, 0x20, 0x59, 0xEA, 0x4B, 0xF4, 0x43, 0x90, 0x5C, 0x3E, 0x93, 0xAA, 0xA5, 0x08, 0x6F, 0xB3, 0x67, 0x68, 0xB0, 0x74, 0x08, 0x2F, 0x7C, 0xBC, 0x8D, 0xED
    }, 

    //VBoxMouse.sys
    {
        0x25, 0xF7, 0x4E, 0xC3, 0xED, 0xB6, 0xD0, 0xD4, 0x70, 0xEA, 0x32, 0x14, 0xFD, 0x11, 0xF3, 0x43, 0xE5, 0x7A, 0xD4, 0x07, 0x0A, 0x31, 0xB0, 0xCB, 0x63, 0x5B, 0x9E, 0x16, 0xF6, 0xA1, 0x47, 0x6D
    }, 

    //VBoxWddm.sys
    {
        0xB4, 0x38, 0xF8, 0x54, 0x26, 0xE6, 0xFD, 0x0C, 0x4D, 0xA3, 0x29, 0x1B, 0x2F, 0x34, 0x59, 0xF2, 0x95, 0x6F, 0x8D, 0xEE, 0xCB, 0x63, 0x7B, 0x20, 0xB8, 0x07, 0x79, 0xDB, 0x62, 0x45, 0x28, 0xE8
    }

};
const ULONG driverWhitelistCount = RTL_NUMBER_OF(driverWhitelist);



const UCHAR driverBlacklist[][SHA256_LEN] = {
    //iqvw64e.sys 1.3.2.7
    {
        0x08, 0x20, 0x9c, 0xd9, 0x27, 0x23, 0x52, 0x6d, 0x56, 0x86, 0x3e, 0x89, 0xf2, 0x83, 0x75, 0x0e, 0x2e, 0xe5, 0x7c, 0x69, 0xdb, 0x37, 0xae, 0x50, 0x1a, 0xa8, 0x89, 0xc0, 0xc6, 0x0b, 0xb5, 0x52
    }
};
const ULONG driverBlacklistCount = RTL_NUMBER_OF(driverBlacklist);

/*
$bytes = [System.IO.File]::ReadAllBytes("C:\Windows\System32\drivers\iqvw64e.sys")
$peOffset = [BitConverter]::ToInt32($bytes, 0x3C)
$timestamp = [BitConverter]::ToUInt32($bytes, $peOffset + 8)
$timestamp
*/
const ULONG driverTimestampBlacklist[] = {
    1472003529
};

//from battleye
/*
.data:0000000140016010 timestampBlacklist dd 4840B58Dh, 48DE171Dh, 48EBBC1Bh, 49353D57h, 49B24662h
.data:0000000140016010                 dd 49CC0D03h, 4B97C638h, 4BB26E58h, 4BE92A61h, 4BF18484h
.data:0000000140016010                 dd 4C27868Ah, 4C37052Ah, 4CD94DB0h, 4F3146FBh, 4FBCF9E2h
.data:0000000140016010                 dd 4F59C5D7h, 4E799F0Dh, 4D37145Eh, 4D18961Ch, 50260E44h
.data:0000000140016010                 dd 4ED389A7h, 518CEB4Bh, 508C18D9h, 51499807h, 5295CA97h
.data:0000000140016010                 dd 52C573A1h, 52554890h, 52187543h, 51F27C44h, 52667505h
.data:0000000140016010                 dd 52554890h, 508E6761h, 51E018F2h, 50701BB9h, 53021B18h
.data:0000000140016010                 dd 54188638h, 53E8C4C6h, 54EEC582h, 544918A9h, 56275953h
.data:0000000140016010                 dd 5477081Eh, 544918A9h, 54466F5Ah, 54401E59h, 5614D6F8h
.data:0000000140016010                 dd 54326E55h, 56A88B57h, 564C4BAAh, 57B0C35Eh, 57F4CD83h
.data:0000000140016010                 dd 5834463Bh, 58061240h, 45C63998h, 4A4C7A36h, 57206D8Dh
.data:0000000140016010                 dd 572081C4h, 50DF59B7h, 48D19B63h, 4B7C866Fh, 4BDE3C7Ch
.data:0000000140016010                 dd 4DC884DCh, 4DAE5E4Dh, 5B7EB3A1h, 5A7EDD6Eh, 5A617684h
.data:0000000140016010                 dd 5284EAC3h
*/


const ULONG driverTimestampBlacklistCount = RTL_NUMBER_OF(driverTimestampBlacklist);


const SIGSCAN_DATA PiDDBCacheTable_sigscan = { (UCHAR*)"\x0F\x11\x44\x24\x00\x48\x8B\xF2\xBB", (UCHAR*)"xxxx?xxxx", (ULONG)9, (-0x1E + 3) };
const SIGSCAN_DATA MmUnloadedDrivers_sigscan = { (UCHAR*)"\x0F\x84\x00\x00\x00\x00\x8B\x05\x00\x00\x00\x00\x83\xF8\x32" , (UCHAR*)"xx????xx????xxx", 15, -0xA + 3 };
const SIGSCAN_DATA PiDDBLock_sigscan = { (UCHAR*)"\xE8\x00\x00\x00\x00\x8B\xD8\x3D\x00\x00\x00\x00\x75\x1A\x4C" , (UCHAR*)"x????xxx????xxx", 15, -0x1C + 3 };
const SIGSCAN_DATA PsLoadedModuleList_sigscan = { (UCHAR*)"\x48\x8B\x51\x30\x48\x3B\xF2" , (UCHAR*)"xxxxxxx", 7, -0xC + 3 };

const SIGSCAN_DATA PoolBigPageTable_sigscan = { (UCHAR*)"\xE9\x00\x00\x00\x00\x48\x8B\x05\x00\x00\x00\x00\x48\x89\x98", (UCHAR*)"x????xxx????xxx", (ULONG)15, (-0xA + 0x3) };
const UINT64 PoolBigPageTable_size_offset = 0x18;
