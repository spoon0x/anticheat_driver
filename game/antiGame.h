#pragma once


#pragma pack(push, 1)
struct DriverPayload {
    uint64_t magic;              //0x414E544947414D45ULL "ANTIGAME"
    uint64_t vm_section_key;     //must match python script key. decrypts .vmexec
    uint64_t session_key;        //random from kernel. used for opcodes and pointers
    uint64_t opsLen;
    char     opcodes[256];
    volatile uint32_t goBool;

    //set in this process, cleared by driver
    uint64_t anchor_print_1;
    uint64_t anchor_print_2;
    uint64_t anchor_pause_1;
    uint64_t anchor_pause_2;
    uint64_t anchor_add_1;
    uint64_t anchor_add_2;

    //set by driver after resolving anchors
    uint64_t printOp_address;
    uint64_t systemCall_address;
    uint64_t addF_address;
};
#pragma pack(pop)



//opcodes for VMEmu
enum OpCode : uint8_t {
    OP_PRINT = 0x11,
    OP_PAUSE = 0x22,
    OP_ADD_XY = 0x33,
    OP_HALT = 0xFF
};



struct VMEmu {
    void run(const char* opcodesL, uint32_t key, size_t size) const;
};


