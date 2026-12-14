#include "driverBlocklist.h"
#include "maindefs.h"
#include "policy.h"



//global var for policy
static PVOID  policyBuffer = NULL;
static SIZE_T policySize = 0;

//loads files into global vars
NTSTATUS LoadDrvBlocklistPolicy(VOID)
{
    NTSTATUS status;
    HANDLE fileHandle = NULL;
    OBJECT_ATTRIBUTES objAttr;
    IO_STATUS_BLOCK ioStatusBlock = { 0 };
    FILE_STANDARD_INFORMATION fileInfo = { 0 };
    UNICODE_STRING filePath;
    PVOID buffer = NULL;

    RtlInitUnicodeString(&filePath, L"\\SystemRoot\\System32\\CodeIntegrity\\DriverSiPolicy.p7b");

    InitializeObjectAttributes(
        &objAttr,
        &filePath,
        OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
        NULL,
        NULL
    );

    status = ZwCreateFile(
        &fileHandle,
        GENERIC_READ | SYNCHRONIZE,
        &objAttr,
        &ioStatusBlock,
        NULL,
        FILE_ATTRIBUTE_NORMAL,
        FILE_SHARE_READ,
        FILE_OPEN,
        FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE,
        NULL,
        0
    );

    if (!NT_SUCCESS(status)) 
    {
        return status;
    }

    status = ZwQueryInformationFile(
        fileHandle,
        &ioStatusBlock,
        &fileInfo,
        sizeof(fileInfo),
        FileStandardInformation
    );

    if (!NT_SUCCESS(status)) 
    {
        ZwClose(fileHandle);
        return status;
    }

    if (fileInfo.EndOfFile.QuadPart <= 0 || fileInfo.EndOfFile.QuadPart > MAXULONG) 
    {
        ZwClose(fileHandle);
        return STATUS_INTEGER_OVERFLOW; //file too big
    }

    SIZE_T fileSize = (SIZE_T)fileInfo.EndOfFile.QuadPart;

    //new ver of ExAllocatePoolWithTag
    buffer = ExAllocatePool2(POOL_FLAG_PAGED, fileSize, DRIVER_TAG);
    if (buffer == NULL) 
    {
        ZwClose(fileHandle);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    LARGE_INTEGER byteOffset = { 0 };
    status = ZwReadFile(
        fileHandle,
        NULL,
        NULL,
        NULL,
        &ioStatusBlock,
        buffer,
        (ULONG)fileSize,
        &byteOffset,
        NULL
    );

    ZwClose(fileHandle);

    if (!NT_SUCCESS(status)) 
    {
        ExFreePoolWithTag(buffer, DRIVER_TAG);
        return status;
    }

    policyBuffer = buffer;
    policySize = fileSize;

    KdPrint(("[Anticheat] Loaded policy file\n"));

    return STATUS_SUCCESS;
}



//memory leak prevention for unload
VOID FreeDrvBlocklistPolicy(VOID)
{
    if (policyBuffer != NULL) {
        ExFreePoolWithTag(policyBuffer, DRIVER_TAG);
        policyBuffer = NULL;
        policySize = 0;
    }
}


//computes sha256 of driver file
NTSTATUS GetAuthenticodeSha256(_In_ PUCHAR FileBuffer, _In_ SIZE_T FileSize, _Out_ PUCHAR OutHash)
{
    if (FileBuffer == NULL || OutHash == NULL || FileSize < sizeof(IMAGE_DOS_HEADER)) {
        return STATUS_INVALID_PARAMETER;
    }

    PIMAGE_DOS_HEADER dosHeader = (PIMAGE_DOS_HEADER)FileBuffer;
    if (dosHeader->e_magic != IMAGE_DOS_SIGNATURE || dosHeader->e_lfanew <= 0) {
        return STATUS_INVALID_IMAGE_FORMAT;
    }

    SIZE_T ntOffset = (SIZE_T)dosHeader->e_lfanew;
    if (ntOffset + sizeof(ULONG) + sizeof(IMAGE_FILE_HEADER) > FileSize) {
        return STATUS_INVALID_IMAGE_FORMAT;
    }

    PIMAGE_NT_HEADERS64 ntHeaders64 = (PIMAGE_NT_HEADERS64)(FileBuffer + ntOffset);
    if (ntHeaders64->Signature != IMAGE_NT_SIGNATURE) {
        return STATUS_INVALID_IMAGE_FORMAT;
    }

    SIZE_T checksumOffset = 0;
    SIZE_T secDirOffset = 0;
    ULONG  sizeOfHeaders = 0;
    IMAGE_DATA_DIRECTORY securityDir = { 0 };

    if (ntHeaders64->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        if (ntOffset + sizeof(IMAGE_NT_HEADERS64) > FileSize) {
            return STATUS_INVALID_IMAGE_FORMAT;
        }
        checksumOffset = ntOffset + FIELD_OFFSET(IMAGE_NT_HEADERS64, OptionalHeader.CheckSum);
        secDirOffset = ntOffset + FIELD_OFFSET(IMAGE_NT_HEADERS64, OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY]);
        sizeOfHeaders = ntHeaders64->OptionalHeader.SizeOfHeaders;
        securityDir = ntHeaders64->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY];
    }
    else if (ntHeaders64->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        PIMAGE_NT_HEADERS32 ntHeaders32 = (PIMAGE_NT_HEADERS32)(FileBuffer + ntOffset);
        if (ntOffset + sizeof(IMAGE_NT_HEADERS32) > FileSize) {
            return STATUS_INVALID_IMAGE_FORMAT;
        }
        checksumOffset = ntOffset + FIELD_OFFSET(IMAGE_NT_HEADERS32, OptionalHeader.CheckSum);
        secDirOffset = ntOffset + FIELD_OFFSET(IMAGE_NT_HEADERS32, OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY]);
        sizeOfHeaders = ntHeaders32->OptionalHeader.SizeOfHeaders;
        securityDir = ntHeaders32->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY];
    }
    else {
        return STATUS_INVALID_IMAGE_FORMAT;
    }

    if (sizeOfHeaders > FileSize || secDirOffset + sizeof(IMAGE_DATA_DIRECTORY) > FileSize) {
        return STATUS_INVALID_IMAGE_FORMAT;
    }

    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_HASH_HANDLE hHash = NULL;
    NTSTATUS status = BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, NULL, 0);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = BCryptCreateHash(hAlg, &hHash, NULL, 0, NULL, 0, 0);
    if (!NT_SUCCESS(status)) {
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return status;
    }

    status = BCryptHashData(hHash, FileBuffer, (ULONG)checksumOffset, 0);

    if (NT_SUCCESS(status)) {
        SIZE_T afterChecksum = checksumOffset + sizeof(ULONG);
        status = BCryptHashData(hHash, FileBuffer + afterChecksum, (ULONG)(secDirOffset - afterChecksum), 0);
    }

    if (NT_SUCCESS(status)) {
        SIZE_T afterSecDir = secDirOffset + sizeof(IMAGE_DATA_DIRECTORY);
        status = BCryptHashData(hHash, FileBuffer + afterSecDir, (ULONG)(sizeOfHeaders - afterSecDir), 0);
    }

    if (NT_SUCCESS(status)) {
        SIZE_T certStart = securityDir.VirtualAddress;
        SIZE_T certSize = securityDir.Size;

        if (certStart == 0 || certSize == 0) {
            if (FileSize > sizeOfHeaders) {
                status = BCryptHashData(hHash, FileBuffer + sizeOfHeaders, (ULONG)(FileSize - sizeOfHeaders), 0);
            }
        }
        else {
            if (certStart < sizeOfHeaders || certStart > FileSize || certSize > FileSize - certStart) {
                status = STATUS_INVALID_IMAGE_FORMAT;
            }
            else {
                if (certStart > sizeOfHeaders) {
                    status = BCryptHashData(hHash, FileBuffer + sizeOfHeaders, (ULONG)(certStart - sizeOfHeaders), 0);
                }
                SIZE_T afterCert = certStart + certSize;
                if (NT_SUCCESS(status) && FileSize > afterCert) {
                    status = BCryptHashData(hHash, FileBuffer + afterCert, (ULONG)(FileSize - afterCert), 0);
                }
            }
        }
    }

    if (NT_SUCCESS(status)) {
        status = BCryptFinishHash(hHash, OutHash, SHA256_LEN, 0);
    }

    BCryptDestroyHash(hHash);
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return status;
}


//checks if TargetHash is in policyBuffer
BOOLEAN HashInPolicy(_In_ PUCHAR TargetHash)
{
    if (policyBuffer == NULL || policySize < SHA256_LEN || TargetHash == NULL) {
        return FALSE;
    }

    PUCHAR policyBytes = (PUCHAR)policyBuffer;
    for (SIZE_T i = 0; i <= policySize - SHA256_LEN; i++) {
        if (policyBytes[i] == TargetHash[0] && memcmp(&policyBytes[i], TargetHash, SHA256_LEN) == 0) {
            return TRUE;
        }
    }

    return FALSE;
}


//asn1 parsing
static BOOLEAN Asn1ParseElement(
    _In_ PUCHAR Buf,
    _In_ SIZE_T BufLen,
    _Out_ PUCHAR OutTag,
    _Out_ PUCHAR* OutVal,
    _Out_ PSIZE_T OutValLen,
    _Out_ PSIZE_T OutTotalLen
)
{
    if (BufLen < 2) return FALSE;
    *OutTag = Buf[0];

    SIZE_T idx = 1;
    SIZE_T len = 0;

    if ((Buf[idx] & 0x80) == 0) {
        len = Buf[idx++];
    }
    else 
    {
        SIZE_T numLenBytes = Buf[idx++] & 0x7F;
        if (numLenBytes == 0 || numLenBytes > sizeof(SIZE_T) || idx + numLenBytes > BufLen) 
        {
            return FALSE;
        }
        for (SIZE_T i = 0; i < numLenBytes; i++) {
            len = (len << 8) | Buf[idx++];
        }
    }

    if (idx + len > BufLen) return FALSE;

    *OutVal = Buf + idx;
    *OutValLen = len;
    *OutTotalLen = idx + len;
    return TRUE;
}



//like HashInPolicy but for sha1
BOOLEAN Sha1HashInPolicy(_In_ PUCHAR TargetHash)
{
    if (policyBuffer == NULL || policySize < SHA1_LEN || TargetHash == NULL) {
        return FALSE;
    }

    PUCHAR policyBytes = (PUCHAR)policyBuffer;
    for (SIZE_T i = 0; i <= policySize - SHA1_LEN; i++) 
    {
        if (policyBytes[i] == TargetHash[0] && memcmp(&policyBytes[i], TargetHash, SHA1_LEN) == 0) 
        {
            return TRUE;
        }
    }

    return FALSE;
}


//calculates signer hash
NTSTATUS GetTbsSha256(_In_ PUCHAR FileBuffer, _In_ SIZE_T FileSize, _Out_ PUCHAR OutTbsHash)
{
    if (FileBuffer == NULL || OutTbsHash == NULL || FileSize < sizeof(IMAGE_DOS_HEADER)) {
        return STATUS_INVALID_PARAMETER;
    }

    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)FileBuffer;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0) {
        return STATUS_INVALID_IMAGE_FORMAT;
    }

    SIZE_T ntOff = (SIZE_T)dos->e_lfanew;
    if (ntOff + sizeof(IMAGE_NT_HEADERS64) > FileSize) {
        return STATUS_INVALID_IMAGE_FORMAT;
    }

    PIMAGE_NT_HEADERS64 nt64 = (PIMAGE_NT_HEADERS64)(FileBuffer + ntOff);
    if (nt64->Signature != IMAGE_NT_SIGNATURE ||
        nt64->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return STATUS_INVALID_IMAGE_FORMAT;
    }

    IMAGE_DATA_DIRECTORY secDir = nt64->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY];
    if (secDir.VirtualAddress == 0 || secDir.Size <= 8 ||
        secDir.VirtualAddress > FileSize || secDir.Size > FileSize - secDir.VirtualAddress) {
        return STATUS_NOT_FOUND; //unsigned driver
    }

    PUCHAR pkcs7 = FileBuffer + secDir.VirtualAddress + 8;
    SIZE_T pkcs7Len = secDir.Size - 8;

    UCHAR tag;
    PUCHAR contentVal, val;
    SIZE_T contentValLen, valLen, totalLen;

    if (!Asn1ParseElement(pkcs7, pkcs7Len, &tag, &contentVal, &contentValLen, &totalLen) || tag != 0x30) {
        return STATUS_INVALID_IMAGE_FORMAT;
    }

    if (!Asn1ParseElement(contentVal, contentValLen, &tag, &val, &valLen, &totalLen)) {
        return STATUS_INVALID_IMAGE_FORMAT;
    }

    PUCHAR cursor = val + valLen;
    SIZE_T rem = (contentVal + contentValLen) - cursor;

    if (!Asn1ParseElement(cursor, rem, &tag, &val, &valLen, &totalLen) || tag != 0xA0) {
        return STATUS_INVALID_IMAGE_FORMAT;
    }
    if (!Asn1ParseElement(val, valLen, &tag, &val, &valLen, &totalLen) || tag != 0x30) {
        return STATUS_INVALID_IMAGE_FORMAT;
    }

    cursor = val;
    rem = valLen;
    while (rem > 0) {
        if (!Asn1ParseElement(cursor, rem, &tag, &val, &valLen, &totalLen)) {
            break;
        }

        if (tag == 0xA0) {
            PUCHAR certCursor = val;
            SIZE_T certRem = valLen;

            while (certRem > 0) {
                UCHAR cTag;
                PUCHAR cVal;
                SIZE_T cValLen, cTotalLen;
                if (!Asn1ParseElement(certCursor, certRem, &cTag, &cVal, &cValLen, &cTotalLen) || cTag != 0x30) {
                    break;
                }

                UCHAR tbsTag;
                PUCHAR tbsVal;
                SIZE_T tbsValLen, tbsTotalLen;
                if (Asn1ParseElement(cVal, cValLen, &tbsTag, &tbsVal, &tbsValLen, &tbsTotalLen) && tbsTag == 0x30) {
                    BCRYPT_ALG_HANDLE hAlg = NULL;
                    BCRYPT_HASH_HANDLE hHash = NULL;

                    UCHAR tbsSha256[SHA256_LEN] = { 0 };
                    if (NT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, NULL, 0))) {
                        if (NT_SUCCESS(BCryptCreateHash(hAlg, &hHash, NULL, 0, NULL, 0, 0))) {
                            BCryptHashData(hHash, cVal, (ULONG)tbsTotalLen, 0);
                            if (NT_SUCCESS(BCryptFinishHash(hHash, tbsSha256, SHA256_LEN, 0))) {
                                if (HashInPolicy(tbsSha256)) {
                                    RtlCopyMemory(OutTbsHash, tbsSha256, SHA256_LEN);
                                    BCryptDestroyHash(hHash);
                                    BCryptCloseAlgorithmProvider(hAlg, 0);
                                    return STATUS_SUCCESS;
                                }
                            }
                            BCryptDestroyHash(hHash);
                        }
                        BCryptCloseAlgorithmProvider(hAlg, 0);
                    }

                    UCHAR tbsSha1[SHA1_LEN] = { 0 };
                    if (NT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA1_ALGORITHM, NULL, 0))) {
                        if (NT_SUCCESS(BCryptCreateHash(hAlg, &hHash, NULL, 0, NULL, 0, 0))) {
                            BCryptHashData(hHash, cVal, (ULONG)tbsTotalLen, 0);
                            if (NT_SUCCESS(BCryptFinishHash(hHash, tbsSha1, SHA1_LEN, 0))) {
                                if (Sha1HashInPolicy(tbsSha1)) {
                                    RtlCopyMemory(OutTbsHash, tbsSha1, SHA1_LEN);
                                    BCryptDestroyHash(hHash);
                                    BCryptCloseAlgorithmProvider(hAlg, 0);
                                    return STATUS_SUCCESS;
                                }
                            }
                            BCryptDestroyHash(hHash);
                        }
                        BCryptCloseAlgorithmProvider(hAlg, 0);
                    }
                }

                certCursor += cTotalLen;
                certRem -= cTotalLen;
            }
        }

        cursor += totalLen;
        rem -= totalLen;
    }

    return STATUS_NOT_FOUND;
}







//hashes driver and checks if it is blacklisted. returns true if driver is whitelisted
BOOLEAN IsDrivrDangerous(_In_ PUNICODE_STRING DriverFilePath)
{
    NTSTATUS status;
    HANDLE fileHandle = NULL;
    OBJECT_ATTRIBUTES objAttr;
    IO_STATUS_BLOCK ioStatus = { 0 };
    FILE_STANDARD_INFORMATION fileInfo = { 0 };
    PUCHAR fileBuffer = NULL;
    UCHAR authHash[SHA256_LEN] = { 0 };
    BOOLEAN isBlocked = FALSE;
    UCHAR tbsHash[SHA256_LEN] = { 0 };

    if (policyBuffer == NULL || DriverFilePath == NULL) {
        KdPrint(("[Anticheat] [ImageScan] policyBuffer or DriverFilePath == NULL\n"));
        return FALSE;
    }

    InitializeObjectAttributes(&objAttr, DriverFilePath, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

    status = ZwCreateFile(
        &fileHandle,
        GENERIC_READ | SYNCHRONIZE,
        &objAttr,
        &ioStatus,
        NULL,
        FILE_ATTRIBUTE_NORMAL,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        FILE_OPEN,
        FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE,
        NULL,
        0
    );

    if (!NT_SUCCESS(status)) {
        KdPrint(("[Anticheat] [ImageScan] ZwCreateFile failed for %wZ. Err: 0x%08X\n", DriverFilePath, status));
        return FALSE;
    }

    status = ZwQueryInformationFile(fileHandle, &ioStatus, &fileInfo, sizeof(fileInfo), FileStandardInformation);
    if (!NT_SUCCESS(status) || fileInfo.EndOfFile.QuadPart <= 0 || fileInfo.EndOfFile.QuadPart > MAXULONG) {
        KdPrint(("[Anticheat] [ImageScan] ZwQueryInformationFile failed: 0x%08X\n", status));
        ZwClose(fileHandle);
        return FALSE;
    }

    SIZE_T fileSize = (SIZE_T)fileInfo.EndOfFile.QuadPart;
    fileBuffer = (PUCHAR)ExAllocatePool2(POOL_FLAG_PAGED, fileSize, DRIVER_TAG);
    if (fileBuffer == NULL) {
        ZwClose(fileHandle);
        return FALSE;
    }

    LARGE_INTEGER offset = { 0 };
    status = ZwReadFile(fileHandle, NULL, NULL, NULL, &ioStatus, fileBuffer, (ULONG)fileSize, &offset, NULL);
    ZwClose(fileHandle);

    if (NT_SUCCESS(status)) {

        if (NT_SUCCESS(GetAuthenticodeSha256(fileBuffer, fileSize, authHash))) {
            isBlocked = HashInPolicy(authHash);
            if (isBlocked)
            {
                CHAR hexHash[65] = { 0 };
                for (ULONG i = 0; i < 32; i++) {
                    RtlStringCbPrintfA(&hexHash[i * 2], 3, "%02X", authHash[i]);
                }

                KdPrint(("[Anticheat] [ImageScan] IsHashInCachedPolicy detected: %s\n", hexHash));
            }
        }

        if (!isBlocked) {
            
            NTSTATUS tbsStatus = GetTbsSha256(fileBuffer, fileSize, tbsHash);

            if (NT_SUCCESS(tbsStatus)) {
                if (HashInPolicy(tbsHash)) {

                    CHAR hexHash[65] = { 0 };
                    for (ULONG i = 0; i < 32; i++) {
                        RtlStringCbPrintfA(&hexHash[i * 2], 3, "%02X", tbsHash[i]);
                    }

                    CHAR hexHash2[65] = { 0 };
                    for (ULONG i = 0; i < 32; i++) {
                        RtlStringCbPrintfA(&hexHash2[i * 2], 3, "%02X", authHash[i]);
                    }



                    KdPrint(("[Anticheat] [ImageScan] blocked TBS hash: %wZ tbsHash: %s authHash: %s\n", DriverFilePath, hexHash, hexHash2));
                    isBlocked = TRUE;
                }
            }
            else if (tbsStatus != STATUS_NOT_FOUND) {

            }
        }
    }


    //if authHash is in whitelist isBlocked is set to false
    if (isBlocked)
    {
        for (ULONG i = 0; i < driverWhitelistCount; i++) {
            if (RtlCompareMemory(authHash, driverWhitelist[i], SHA256_LEN) == SHA256_LEN)
            {
                KdPrint(("[Anticheat] [ImageScan] whitelisted driver: %wZ\n", DriverFilePath));
                isBlocked = FALSE;
                break;
            }
        }

    }
    else
    {
        for (ULONG i = 0; i < driverBlacklistCount; i++) {
            if (RtlCompareMemory(authHash, driverBlacklist[i], SHA256_LEN) == SHA256_LEN)
            {
                KdPrint(("[Anticheat] [ImageScan] blacklisted driver: %wZ\n", DriverFilePath));
                isBlocked = TRUE;
                break;
            }
        }
    }


    ExFreePoolWithTag(fileBuffer, DRIVER_TAG);
    return isBlocked;
}



BOOLEAN IsDrivrDangerous2(_In_ PUNICODE_STRING DriverFilePath)
{
    NTSTATUS status;
    HANDLE fileHandle = NULL;
    OBJECT_ATTRIBUTES objAttr;
    IO_STATUS_BLOCK ioStatus = { 0 };
    FILE_STANDARD_INFORMATION fileInfo = { 0 };
    PUCHAR fileBuffer = NULL;
    UCHAR authHash[SHA256_LEN] = { 0 };
    BOOLEAN isBlocked = FALSE;
    UCHAR tbsHash[SHA256_LEN] = { 0 };

    InitializeObjectAttributes(&objAttr, DriverFilePath, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

    status = ZwCreateFile(
        &fileHandle,
        GENERIC_READ | SYNCHRONIZE,
        &objAttr,
        &ioStatus,
        NULL,
        FILE_ATTRIBUTE_NORMAL,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        FILE_OPEN,
        FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE,
        NULL,
        0
    );

    if (!NT_SUCCESS(status)) {
        KdPrint(("[Anticheat] [ImageScan] ZwCreateFile failed for %wZ. Err: 0x%08X\n", DriverFilePath, status));
        return FALSE;
    }

    status = ZwQueryInformationFile(fileHandle, &ioStatus, &fileInfo, sizeof(fileInfo), FileStandardInformation);
    if (!NT_SUCCESS(status) || fileInfo.EndOfFile.QuadPart <= 0 || fileInfo.EndOfFile.QuadPart > MAXULONG) {
        KdPrint(("[Anticheat] [ImageScan] ZwQueryInformationFile failed: 0x%08X\n", status));
        ZwClose(fileHandle);
        return FALSE;
    }

    SIZE_T fileSize = (SIZE_T)fileInfo.EndOfFile.QuadPart;
    fileBuffer = (PUCHAR)ExAllocatePool2(POOL_FLAG_PAGED, fileSize, DRIVER_TAG);
    if (fileBuffer == NULL) {
        ZwClose(fileHandle);
        return FALSE;
    }

    LARGE_INTEGER offset = { 0 };
    status = ZwReadFile(fileHandle, NULL, NULL, NULL, &ioStatus, fileBuffer, (ULONG)fileSize, &offset, NULL);
    ZwClose(fileHandle);

    if (NT_SUCCESS(status)) {

        if (NT_SUCCESS(GetAuthenticodeSha256(fileBuffer, fileSize, authHash))) {
            isBlocked = DriverPolicyInfo_Sha256(authHash) == HashDenied;

            CHAR hexHash[65] = { 0 };
            for (ULONG i = 0; i < 32; i++) {
                RtlStringCbPrintfA(&hexHash[i * 2], 3, "%02X", authHash[i]);
            }

            if (isBlocked)
            {
                KdPrint(("[Anticheat] [ImageScan] Blocked by authenticode hash: %wZ %s\n", DriverFilePath, hexHash));
            }

        }

        if (!isBlocked) {

            NTSTATUS tbsStatus = GetTbsSha256(fileBuffer, fileSize, tbsHash);

            if (NT_SUCCESS(tbsStatus)) 
            {
                SIG_RESULT sigCheck = SignerPolicyInfo_Sha256(tbsHash, sizeof(tbsHash));
                if (sigCheck == SignerDenied)
                {


                    CHAR hexHash[65] = { 0 };
                    for (ULONG i = 0; i < 32; i++) {
                        RtlStringCbPrintfA(&hexHash[i * 2], 3, "%02X", tbsHash[i]);
                    }

                    CHAR hexHash2[65] = { 0 };
                    for (ULONG i = 0; i < 32; i++) {
                        RtlStringCbPrintfA(&hexHash2[i * 2], 3, "%02X", authHash[i]);
                    }



                    KdPrint(("[Anticheat] [ImageScan] Blocked by signer TBS hash: %wZ tbsHash: %s authHash: %s\n", DriverFilePath, hexHash, hexHash2));
                    isBlocked = TRUE;
                }
            }
            else if (tbsStatus != STATUS_NOT_FOUND) {

            }
        }




    }



    //if authHash is in whitelist isBlocked is set to false
    if (isBlocked)
    {
        for (ULONG i = 0; i < driverWhitelistCount; i++) {
            if (RtlCompareMemory(authHash, driverWhitelist[i], SHA256_LEN) == SHA256_LEN)
            {
                KdPrint(("[Anticheat] [ImageScan] Whitelisted driver: %wZ\n", DriverFilePath));
                isBlocked = FALSE;
                break;
            }
        }

    }
    else
    {
        for (ULONG i = 0; i < driverBlacklistCount; i++) {
            if (RtlCompareMemory(authHash, driverBlacklist[i], SHA256_LEN) == SHA256_LEN)
            {
                KdPrint(("[Anticheat] [ImageScan] Blacklisted driver: %wZ\n", DriverFilePath));
                isBlocked = TRUE;
                break;
            }
        }
    }


    ExFreePoolWithTag(fileBuffer, DRIVER_TAG);
    return isBlocked;
}


