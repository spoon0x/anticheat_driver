#include <array>
#include <iostream>
#include <windows.h>
#include "StrEnc.h"
#include "vars.h"
#include "antiGame.h"


//fwd dec
__declspec(noinline) void anchor_printOp();
__declspec(noinline) void anchor_systemPause();
__declspec(noinline) void anchor_addF();
__declspec(noinline) void anchor_printOp_end();
__declspec(noinline) void anchor_systemPause_end();
__declspec(noinline) void anchor_addF_end();


//global struct in .data (kernel driver writes here)
DriverPayload g_Payload = {
    MAGIC,
    0,
    0,
    0,
    { 0 },
    false,
    reinterpret_cast<uint64_t>(&anchor_printOp),
    reinterpret_cast<uint64_t>(&anchor_printOp_end),
    reinterpret_cast<uint64_t>(&anchor_systemPause),
    reinterpret_cast<uint64_t>(&anchor_systemPause_end),
    reinterpret_cast<uint64_t>(&anchor_addF),
    reinterpret_cast<uint64_t>(&anchor_addF_end),
    0,
    0,
    0
};


//vm call typedefs
typedef int(__cdecl* printf_t)(const char* format, ...);
typedef int(__cdecl* system_t)(const char* command);
typedef int(__cdecl* addf_t)();



//global counter. not protected
int x = 0;

#pragma section(".dprot", read)
__declspec(allocate(".dprot")) int y = 1;



//anchors will let driver find the target functions and create the vm indirect calls without the target function being passed anywhere
__declspec(noinline) void anchor_printOp() {
    volatile uint64_t id = 0x13341567315437;
    (void)id;
}
__declspec(noinline) void anchor_printOp_end() {
    volatile uint64_t id = 0x13341567315437 + 1;
    (void)id;
}

extern "C" __declspec(noinline) void printOp() {
    static printf_t pPrintf = nullptr;
    if (!pPrintf) {
        HMODULE hCrt = LoadLibraryA(XOR_STR_SH("msvcrt.dll").c_str());
        pPrintf = reinterpret_cast<printf_t>(GetProcAddress(hCrt, XOR_STR_SH("printf").c_str()));
    }
    pPrintf(XOR_STR_SH("x=%d\n").c_str(), x);
}
#pragma comment(linker, "/INCLUDE:printOp")



__declspec(noinline) void anchor_systemPause() {
    volatile uint64_t id = 0x9876543210FEDC;
    (void)id;
}

__declspec(noinline) void anchor_systemPause_end() {
    volatile uint64_t id = 0x9876543210FEDC + 1;
    (void)id;
}


extern "C" __declspec(noinline) void systemPause(const char* command) {
    static system_t pSystem = nullptr;
    if (!pSystem) {
        HMODULE hCrt = LoadLibraryA(XOR_STR_SH("msvcrt.dll").c_str());
        pSystem = reinterpret_cast<system_t>(GetProcAddress(hCrt, XOR_STR_SH("system").c_str()));
    }
    pSystem(command);
}

#pragma comment(linker, "/INCLUDE:systemPause")


__declspec(noinline) void anchor_addF() {
    volatile uint64_t id = 0x2152152151;
    (void)id;
}

__declspec(noinline) void anchor_addF_end() {
    volatile uint64_t id = 0x2152152151 + 1;
    (void)id;
}

extern "C" __declspec(noinline) void addF() {
    x += y;
}
#pragma comment(linker, "/INCLUDE:addF")







//translates encoded addresses. inverse of encryptPtr
__forceinline void* decryptPtr(uint64_t encoded) {
    uint64_t val = encoded ^ g_Payload.session_key;

    val ^= val << 1;
    val ^= val << 2;
    val ^= val << 4;
    val ^= val << 8;
    val ^= val << 16;
    val ^= val << 32;

    return (void*)val;
}




//simple virtualization. driver writes the ops in a 256 char array. encrypted with a python script post compile, done to avoid leaving the key in binary

#pragma code_seg(push, ".vmexec")
__declspec(noinline)
void VMEmu::run(const char* opcodesL, uint32_t key, size_t size) const {
    size_t ip = 0;

    while (ip < size) {
        //rotates the encryption byte used from key
        uint8_t keyByte = static_cast<uint8_t>((key >> ((ip % 8) * 8)) ^ (ip * 0x5A));
        uint8_t op = static_cast<uint8_t>(opcodesL[ip]) ^ keyByte;
        ip++;

        //functions decode pointers. encrypted pointers are obtained in driver using anchors, this process inits g_Payload with anchors
        switch (op) {
        case OP_PRINT: {
            auto fn = reinterpret_cast<void(*)()>(decryptPtr(g_Payload.printOp_address));
            fn();
            break;
        }
        case OP_PAUSE: {
            auto fn = reinterpret_cast<void(*)(const char*)>(decryptPtr(g_Payload.systemCall_address));
            fn(XOR_STR_SH("pause").c_str());
            break;
        }
        case OP_ADD_XY: {
            auto fn = reinterpret_cast<void(*)()>(decryptPtr(g_Payload.addF_address));
            fn();
            break;
        }
        case OP_HALT:
            return;
        default:
            return;
        }
    }
}
#pragma code_seg(pop)

//SplitMix64
//get random key byte from the key and index. should prevent known plaintext attack
__forceinline uint8_t SplitMix64_byte(uint64_t key, size_t index) {
    uint64_t z = key + (static_cast<uint64_t>(index) * 0x9E3779B97F4A7C15);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EB;
    z = z ^ (z >> 31);
    return static_cast<uint8_t>(z & 0xFF);
}



//decrypts the vm at runtime. needs a key and a correct goBool. driver sees goBool == 1 as .vmexec section being ready for hashing (integrity checks) 
void decryptVmExec(uint64_t key) {
    auto* base = reinterpret_cast<uint8_t*>(GetModuleHandleA(nullptr));
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    auto* sec = IMAGE_FIRST_SECTION(nt);

    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
        if (memcmp(sec->Name, ".vmexec\0", 8) == 0) {
            uint8_t* code = base + sec->VirtualAddress;
            size_t len = min(sec->Misc.VirtualSize, sec->SizeOfRawData);

            DWORD oldProtect = 0;
            if (VirtualProtect(code, len, PAGE_EXECUTE_READWRITE, &oldProtect)) {
                for (size_t j = 0; j < len; ++j) {
                    code[j] ^= SplitMix64_byte(key, j);
                    //decrements goBool, driver will expect decrypted code when goBool == 1. if goBool == GOBOOL_START it assumes it's encrypted and expects a valid hash
                    g_Payload.goBool--;
                }
                VirtualProtect(code, len, oldProtect, &oldProtect);
                FlushInstructionCache(GetCurrentProcess(), code, len);
            }
            break;
        }
    }
}

//only called to re-encrypt in main loop. disk enc done by python script. inverse of decryptVmExec
void encryptVmExec(uint64_t key) {
    auto* base = reinterpret_cast<uint8_t*>(GetModuleHandleA(nullptr));
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    auto* sec = IMAGE_FIRST_SECTION(nt);

    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
        if (memcmp(sec->Name, ".vmexec\0", 8) == 0) {
            uint8_t* code = base + sec->VirtualAddress;
            size_t len = min(sec->Misc.VirtualSize, sec->SizeOfRawData);

            DWORD oldProtect = 0;
            if (VirtualProtect(code, len, PAGE_EXECUTE_READWRITE, &oldProtect)) {
                for (size_t j = 0; j < len; ++j) {
                    code[j] ^= SplitMix64_byte(key, j);
                    g_Payload.goBool++;
                }
                VirtualProtect(code, len, oldProtect, &oldProtect);
                FlushInstructionCache(GetCurrentProcess(), code, len);
            }
            break;
        }
    }
}



#ifdef TESTRUN
__forceinline uint64_t encryptPtr(const void* fn1, const void* fn2) {

    uintptr_t size = (uintptr_t)fn2 - (uintptr_t)fn1;
    uintptr_t targetF = (uintptr_t)fn1 + size * 2;

    return ((uint64_t)targetF ^ ((uint64_t)targetF * 2)) ^ g_Payload.session_key;
}
#endif


#ifdef TESTRUN

//done in kernel in release

template <UINT32 N>
constexpr std::array<uint8_t, N> EncOpcodes(const std::array<uint8_t, N>& rawOps, uint32_t key) {

    std::array<uint8_t, N> data = { 0 };
    for (size_t i = 0; i < N; ++i) {
        uint8_t keyByte = static_cast<uint8_t>((key >> ((i % 8) * 8)) ^ (i * 0x5A));
        data[i] = rawOps[i] ^ keyByte;
    }

    return data;
}

#endif 


int main() {
    //allows process to start without driver
#ifdef TESTRUN


    uintptr_t base = reinterpret_cast<uintptr_t>(GetModuleHandleA(nullptr));
    std::cout << "PAYLOAD_OFFSET = 0x" << std::hex << (reinterpret_cast<uintptr_t>(&g_Payload) - base) << "\n";
    std::cout << "&g_Payload = 0x" << std::hex << &g_Payload << "\n";



    //getting encrypted ops;
    std::array<uint8_t, 3> raw_ops = { OP_PRINT, OP_ADD_XY, OP_HALT };
    std::array<uint8_t, 3> enc_ops = EncOpcodes(raw_ops, sessionKeyForTests);

    for (uint8_t op : enc_ops)
    {
        printf("0x%x, ", op);
    }
    printf("\n");

    g_Payload.vm_section_key = userKeyCpl;
    g_Payload.session_key = sessionKeyForTests;
    g_Payload.opsLen = sizeof(enc_ops);
    std::copy(enc_ops.begin(), enc_ops.end(), g_Payload.opcodes);


    g_Payload.goBool = goBoolTest;

    g_Payload.printOp_address = encryptPtr(&anchor_printOp, &anchor_printOp_end);
    g_Payload.systemCall_address = encryptPtr(reinterpret_cast<const void*>(&anchor_systemPause), reinterpret_cast<const void*>(&anchor_systemPause_end));
    g_Payload.addF_address = encryptPtr(reinterpret_cast<const void*>(&anchor_addF), reinterpret_cast<const void*>(&anchor_addF_end));
#endif    

#ifdef TESTDLL_LLA
    HMODULE llaRet = LoadLibraryA("test.dll");
    printf("Dll injection test done\n");
    if (!llaRet)
        printf("Test failed. Err (0x%lx)\n", GetLastError());
    else
        printf("Successfully injected dll\n");

    system("pause");
#endif


    //waits for kernel to write to goBool. kernel sets g_Payload before setting this
    while (g_Payload.goBool <= 1) {
#ifdef TESTRUN
        printf("g_Payload.goBool <= 1\n");
#endif   
        Sleep(10);
    }



    

    //decrypts the vm logic - this also gives the driver a chance to hash decrypted vm
    decryptVmExec(g_Payload.vm_section_key);

    //if payload was correct goBool should be 1
    while (g_Payload.goBool != 1) {
#ifdef TESTRUN
        printf("g_Payload.goBool != 1\n");
#endif   
        Sleep(10);
    }



    bool bFirstRun = true;

    VMEmu vm;
    while (true) {

        //decrypt, run, encrypt loop

        if (!bFirstRun)
            decryptVmExec(g_Payload.vm_section_key);

        vm.run(g_Payload.opcodes, g_Payload.session_key, static_cast<size_t>(g_Payload.opsLen));
        encryptVmExec(g_Payload.vm_section_key);

        //moved here to avoid exposing unencrypted vm in ram
        system("pause");
        //Sleep(10);

        bFirstRun = false;

#ifdef TESTSECTIONPROT

        printf("Press enter for .text write (memory protection test)\n");

        system("pause");


        DWORD oldProtect = 0;
        void* target = reinterpret_cast<void*>(&addF);
        if (VirtualProtect(target, 1, PAGE_EXECUTE_READWRITE, &oldProtect)) {
            *reinterpret_cast<uint8_t*>(target) = 0xC3;
            VirtualProtect(target, 1, oldProtect, &oldProtect);
        }


        printf("Write on .text done\n");
        system("pause");
#endif

    }

    return 0;
}










