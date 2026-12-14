import os
import struct
import sys

MASK64 = 0xFFFFFFFFFFFFFFFF
IMAGE_SECTION_HEADER_SIZE = 0x28
section_key = 0xDEADBEEFDEADBEEF

#SplitMix64
#same as in game
def SplitMix64_byte(key: int, index: int) -> int:
    #mask prevents expansion, c would overflow python just expands ints
    z = (key + (index * 0x9E3779B97F4A7C15)) & MASK64
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & MASK64
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & MASK64
    z = (z ^ (z >> 31)) & MASK64
    return z & 0xFF

def encrypt_vmexec(pePath: str, key: int, backupPath: str) -> None:
    with open(pePath, "rb") as f:
        data = bytearray(f.read())
    with open(backupPath, "wb") as f:
        f.write(data)

    #check PE and DOS
    PEHeadStart = struct.unpack_from("<I", data, 0x3C)[0] #e_lfanew (<I = 4 bytes little endian)
    if data[PEHeadStart:PEHeadStart + 4] != b"PE\x00\x00":
        raise ValueError("Invalid PE signature")

    #section data
    sectionNum = struct.unpack_from("<H", data, PEHeadStart + 6)[0] #2 bytes (<H = 2 bytes little endian)
    optHeadSize = struct.unpack_from("<H", data, PEHeadStart + 0x14)[0]
    secTableOffset = PEHeadStart + 0x18 + optHeadSize

    found = False
    for i in range(sectionNum):
        secOffset = secTableOffset + (i * IMAGE_SECTION_HEADER_SIZE)
        secName = data[secOffset:secOffset + 8].rstrip(b"\x00")

        if secName == b".vmexec":
            virtSize, virtAddy, rawSize, rawPtr = struct.unpack_from(
                "<IIII", data, secOffset + 8
            ) #16 bytes

            #find the actual code lenght and encrypt it
            codeLen = min(virtSize, rawSize)
            for j in range(codeLen):
                data[rawPtr + j] ^= SplitMix64_byte(key, j)

            #overwrite end of section padding, makes static analysis harder. no predictable bytes
            padLen = rawSize - codeLen
            if padLen > 0:
                data[rawPtr + codeLen : rawPtr + rawSize] = os.urandom(padLen)

            print("\n\n================")
            print(f"encrypted .vmexec ({codeLen} bytes) and randomized {padLen} padding bytes.")
            print("")
            print(f"#define GOBOOL_START 0x{codeLen + 1:X}")
            print("================\n\n")

            found = True
            break

    if not found:
        raise RuntimeError("could not find .vmexec section")

    with open(pePath, "wb") as f:
        f.write(data)

if __name__ == "__main__":
    if len(sys.argv) != 3:
        print(f"usage: py {sys.argv[0]} <path_to_exe> <path_for_backup>")
        sys.exit(1)

    exe_path = sys.argv[1]
    encrypt_vmexec(exe_path, section_key, sys.argv[2])
