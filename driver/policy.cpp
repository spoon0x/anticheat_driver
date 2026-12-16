#include "policy.h"


const UCHAR driverPolicyGuid[16] = {
    0x82, 0xA9, 0xBD, 0xD2, 0xF6, 0xCC, 0x44, 0x43,
    0xAC, 0x5B, 0x0B, 0x44, 0x42, 0x7B, 0x68, 0x16
};
POLICY_DB policyDB = {};



//helper functions

//checks if offset is in bounds
BOOLEAN IsInRange(_In_ SIZE_T Offset, _In_ SIZE_T Size, _In_ SIZE_T TotalLen)
{
    return (Offset <= TotalLen) && (Offset + Size) <= TotalLen;
}


BOOLEAN PolicyReadUlong(_Inout_ POLICY_DATA* PolData, _Out_ ULONG* Out)
{
    if (!IsInRange(PolData->offset, sizeof(ULONG), PolData->length))
        return FALSE;

    *Out = *(UNALIGNED ULONG*)(PolData->data + PolData->offset);
    PolData->offset += sizeof(ULONG);

    return TRUE;
}


BOOLEAN SkipPolBytes(_Inout_ POLICY_DATA* PolData, SIZE_T Count)
{
    if (!IsInRange(PolData->offset, Count, PolData->length)) {
        return FALSE;
    }
        
    PolData->offset += Count;
    return TRUE;
}


VOID FreeDB(_Inout_ POLICY_DB* DB)
{
    if (DB->allowedList)
    {
        ExFreePoolWithTag(DB->allowedList, POLICY_POOL_TAG);
    }
        

    if (DB->deniedList) {
        ExFreePoolWithTag(DB->deniedList, POLICY_POOL_TAG);
    }
        



    if (DB->signers) {
        ExFreePoolWithTag(DB->signers, POLICY_POOL_TAG);
    }

    RtlSecureZeroMemory(DB, sizeof(*DB));
}

//validates that the policy fits the expected structure and version
BOOLEAN IsHeaderValid(_In_ UCHAR* Policy, _In_ SIZE_T PolLen, _Out_ ULONG* VerOut, _Out_ ULONG* EkuCOut, _Out_ ULONG* RuleCOut)
{
    if (PolLen < 68)
        return FALSE; 
     
    ULONG version = (*(UNALIGNED ULONG*)(Policy + 0));
    ULONG options = (*(UNALIGNED ULONG*)(Policy + 36));
    ULONG eku = (*(UNALIGNED ULONG*)(Policy + 40));
    ULONG ruleCount = (*(UNALIGNED ULONG*)(Policy + 44));
    ULONG headerLen = (*(UNALIGNED ULONG*)(Policy + 64));

    if (version < 1 || version > 8) {
        return FALSE;
    }

        

    if (RtlCompareMemory(Policy + 4, driverPolicyGuid, 16) != 16) {
        return FALSE;
    }




    if ((options & 0x80000000) == 0 || headerLen != 0x40 || ruleCount > MAX_POLICY_RULES || eku > MAX_POLICY_RULES) {
        return FALSE;
    }
        
    *VerOut = version;
    *EkuCOut = eku;
    *RuleCOut = ruleCount;
    return TRUE;
}







//main logic


//reads entry with a 4 byte padding
BOOLEAN ReadWithPadding(_Inout_ POLICY_DATA* PolData, _Out_ const UCHAR** Out, _Out_ ULONG* OutSize, _In_ BOOLEAN CheckTerminator)
{
    ULONG size = 0;
    if (!PolicyReadUlong(PolData, &size))
        return FALSE;

    if (size > MAX_POLICY_SIZE || !IsInRange(PolData->offset, size, PolData->length)) {

        return FALSE;
    }
        

    *Out = PolData->data + PolData->offset;
    *OutSize = size;
    PolData->offset += size;

    SIZE_T padding = (4 - (size % 4)) % 4;

    if (!SkipPolBytes(PolData, padding))
        return FALSE;

    if (CheckTerminator)
    {
        ULONG terminator = MAXULONG;
        if (!PolicyReadUlong(PolData, &terminator) || terminator != 0)
        {
            return FALSE;
        }
            
    }
    return TRUE;
}


//finds tag, value and length inside db
BOOLEAN ReadTLV(_In_ UCHAR* Data, _In_ SIZE_T Length, _Inout_ SIZE_T* Offset, _Out_ UCHAR* Tag, _Out_ UCHAR** Value, _Out_ SIZE_T* ValueLength)
{
    if (!IsInRange(*Offset, 2, Length))
        return FALSE;

    SIZE_T offsetL = *Offset;
    *Tag = Data[offsetL++];
    UCHAR firstB = Data[offsetL++];
    SIZE_T size = 0;

    if (firstB < 128)
    {
        size = firstB;
    }
    else 
    {

        UCHAR count = firstB & 0x7F; //clear top bit

        if (count == 0 || count > sizeof(SIZE_T) || !IsInRange(offsetL, count, Length)) {
            return FALSE;
        }
            

        for (UCHAR i = 0; i < count; ++i) 
        {
            if (size > (MAXULONG_PTR >> 8))
                return FALSE;
            size = (size << 8) | Data[offsetL++];
        }

        if (size < 128)
            return FALSE;
    }

    if (!IsInRange(offsetL, size, Length))
        return FALSE;

    *Value = Data + offsetL;
    *ValueLength = size;
    *Offset = offsetL + size;
    return TRUE;
}





//searches for octet string. must begin with a supported version and length
BOOLEAN FindOctetInPolicy(_In_ UCHAR* Data, _In_ SIZE_T Length, _In_ ULONG Depth, _Out_ UCHAR** Policy, _Out_ SIZE_T* PolicyLength)
{
    //assumes not found if deeper than 16
    if (Depth > 16)
        return FALSE;

    SIZE_T offset = 0;
    while (offset < Length) 
    {
        SIZE_T offsetOld = offset;
        UCHAR type = 0;
        UCHAR* valuePtr = NULL;
        SIZE_T valueLen = 0;

        if (!ReadTLV(Data, Length, &offset, &type, &valuePtr, &valueLen))
            return FALSE;



        //needs the octet type and valid length
        if (type == 0x04 && valueLen >= 68)
        {
            ULONG version = *(UNALIGNED const ULONG*)valuePtr;
            if (version >= 1 && version <= 8 && RtlCompareMemory(valuePtr + 4, driverPolicyGuid, 16) == 16)
            {
                *Policy = valuePtr;
                *PolicyLength = valueLen;
                return TRUE;
            }
        }

        //search deeper if not found 
        if ((type & 0x20) != 0) 
        {
            if (FindOctetInPolicy(valuePtr, valueLen, Depth + 1, Policy, PolicyLength))
                return TRUE;
        }

        if (offset <= offsetOld)
            return FALSE;
    }
    return FALSE;
}







//reads sig at policy data location. StrOut must hold at least 256
BOOLEAN ReadSigStr(_Inout_ POLICY_DATA* PolData, _Out_ WCHAR* StrOut)
{
    const UCHAR* readData = NULL;
    ULONG readSize = 0;



    RtlSecureZeroMemory(StrOut, MAX_STR_SIZE * sizeof(WCHAR));

    if (!ReadWithPadding(PolData, &readData, &readSize, TRUE))
        return FALSE;



    //UTF-16LE strings
    if ((readSize & 1) != 0 || readSize > (MAX_STR_SIZE - 1) * sizeof(WCHAR))
        return FALSE;



    if (readSize != 0)
    {
        RtlCopyMemory(StrOut, readData, readSize);
    }
        

    StrOut[readSize / sizeof(WCHAR)] = L'\0';
    return TRUE;
}








//search file for tbs cert hashes
NTSTATUS ParseTbsSigEntries(_Inout_ POLICY_DATA* PolData, _In_ ULONG SigCount, _Inout_ POLICY_DB* DB)
{
    if (SigCount > 4096)
        return STATUS_UNSUCCESSFUL;

    DB->sigCount = SigCount;

    //assumes block list is empty
    if (SigCount == 0)
        return STATUS_SUCCESS;



    //will be accessed by integrity.c
    SIZE_T poolSize = (SIZE_T)SigCount * sizeof(SIG_INFO);


    DB->signers = (SIG_INFO*)ExAllocatePool2(POOL_FLAG_NON_PAGED, poolSize, POLICY_POOL_TAG);

    if (DB->signers == NULL)
        return STATUS_INSUFFICIENT_RESOURCES;


    //loop through every entry in db
    for (ULONG i = 0; i < SigCount; ++i)
    {
        SIG_INFO* sigEntry = &DB->signers[i];

        if (!PolicyReadUlong(PolData, &sigEntry->type))
            return STATUS_UNSUCCESSFUL;


        if (sigEntry->type == 0)
        {
            //tbs cert hash
            const UCHAR* tbsHash = NULL;
            if (!ReadWithPadding(PolData, &tbsHash, &sigEntry->length, FALSE))
                return STATUS_UNSUCCESSFUL;
              
            if (sigEntry->length == 0 || sigEntry->length > 64)
                return STATUS_UNSUCCESSFUL;



            RtlCopyMemory(sigEntry->root, tbsHash, sigEntry->length);
        }
        else if (sigEntry->type == 1)
        {
            //wellknown
            sigEntry->length = sizeof(ULONG);



            if (!IsInRange(PolData->offset, sizeof(ULONG), PolData->length))
                return STATUS_UNSUCCESSFUL;



            RtlCopyMemory(sigEntry->root, PolData->data + PolData->offset, sizeof(ULONG));
            PolData->offset += sizeof(ULONG);
        }
        else 
        {
            return STATUS_UNSUCCESSFUL;
        }



        //skip EKU
        ULONG ekuCount = 0;
        if (!PolicyReadUlong(PolData, &ekuCount) || ekuCount > MAX_POLICY_RULES || !SkipPolBytes(PolData, (SIZE_T)ekuCount * sizeof(ULONG)))
            return STATUS_UNSUCCESSFUL;



        //sig data read
        if (!ReadSigStr(PolData, sigEntry->issuer) || !ReadSigStr(PolData, sigEntry->publisher) || !ReadSigStr(PolData, sigEntry->oemID))
            return STATUS_UNSUCCESSFUL;


        
        //FileAttribRef count
        ULONG attribCount = 0;
        if (!PolicyReadUlong(PolData, &attribCount) || attribCount > MAX_POLICY_RULES || !SkipPolBytes(PolData, (SIZE_T)attribCount * sizeof(ULONG)))
            return STATUS_UNSUCCESSFUL;


        if (attribCount == 0)
        {
            /*KdPrint(("[Anticheat] sigEntry->issuer %ws sigEntry->publisher %ws\n", sigEntry->issuer, sigEntry->publisher));

            PULONG d = (PULONG)sigEntry->root;
            DbgPrint("[Anticheat] Root (20): %08X%08X%08X%08X%08X\n",
                _byteswap_ulong(d[0]), _byteswap_ulong(d[1]),
                _byteswap_ulong(d[2]), _byteswap_ulong(d[3]), _byteswap_ulong(d[4]));*/
        }
            

        sigEntry->attribCount = attribCount;
    }

    return STATUS_SUCCESS;
}





//extract raw policy data into database
NTSTATUS ParsePolicy(_In_ UCHAR* Policy, _In_ SIZE_T PolicyLength, _Out_ POLICY_DB* NewDb)
{
    
    ULONG version = 0;
    ULONG ekuCount = 0;
    ULONG ruleCount = 0; 

    //header must fit expected structure
    if (!IsHeaderValid(Policy, PolicyLength, &version, &ekuCount, &ruleCount))
        return STATUS_UNSUCCESSFUL;

    POLICY_DATA policyData = {};
    policyData.data = Policy;
    policyData.length = PolicyLength;
    policyData.offset = 68; //skips header


    ULONG signerCount = 0;
    RtlCopyMemory(&signerCount, Policy + 0x30, sizeof(signerCount));


    //skipping EKU
    for (ULONG i = 0; i < ekuCount; ++i) 
    {
        const UCHAR* ignored = NULL;
        ULONG ignoredLen = 0;
        if (!ReadWithPadding(&policyData, &ignored, &ignoredLen, FALSE))
            return STATUS_UNSUCCESSFUL;
    }


    //alloc db pools
    SIZE_T maxEntries = ruleCount;
    if (maxEntries != 0) 
    {

        if (maxEntries > ((SIZE_T)-1) / SHA256_SIZE)
            return STATUS_UNSUCCESSFUL;


        SIZE_T allocSize = maxEntries * SHA256_SIZE;
        NewDb->allowedList = (UCHAR*)ExAllocatePool2(POOL_FLAG_NON_PAGED, allocSize, POLICY_POOL_TAG);
        NewDb->deniedList = (UCHAR*)ExAllocatePool2(POOL_FLAG_NON_PAGED, allocSize, POLICY_POOL_TAG);


        if (!NewDb->allowedList || !NewDb->deniedList) {
            FreeDB(NewDb);
            return STATUS_UNSUCCESSFUL;
        }
    }



    for (ULONG i = 0; i < ruleCount; ++i)
    {
        //getting type of rule (denied/allowed)
        ULONG ruleType = 0;
        if (!PolicyReadUlong(&policyData, &ruleType))
            return STATUS_UNSUCCESSFUL;


        //skipping through filename
        const UCHAR* filename = NULL;
        ULONG filenameSize = 0;
        if (!ReadWithPadding(&policyData, &filename, &filenameSize, TRUE))
            return STATUS_UNSUCCESSFUL;


        //skipping MinimumFileVersion
        if (!SkipPolBytes(&policyData, 8))
            return STATUS_UNSUCCESSFUL;



        const UCHAR* hash = NULL;
        ULONG hashLen = 0;


        if (!ReadWithPadding(&policyData, &hash, &hashLen, FALSE))
            return STATUS_UNSUCCESSFUL;
        if (hashLen == 0)
            continue;



        if (hashLen != SHA256_SIZE) 
        {
            //skip if hashLen is too low. could mean a different format
            ++NewDb->ignoredCount;    
            continue;
        }

        if (ruleType == 0) 
        {
            RtlCopyMemory(NewDb->deniedList + (SIZE_T)NewDb->deniedCount * SHA256_SIZE, hash, hashLen);
            ++NewDb->deniedCount;
        }
        else if (ruleType == 1) 
        {
            RtlCopyMemory(NewDb->allowedList + (SIZE_T)NewDb->allowedCount * SHA256_SIZE, hash, hashLen);
            ++NewDb->allowedCount;
        }
        else if (ruleType != 2) 
            return STATUS_UNSUCCESSFUL;
    }

    //parse tbs cert sigs
    NTSTATUS signerStatus = ParseTbsSigEntries(&policyData, signerCount, NewDb);
    if (!NT_SUCCESS(signerStatus))
        return signerStatus;



    NewDb->dbVer = version;
    NewDb->ruleCount = ruleCount;
    return STATUS_SUCCESS;
}


//reads policy data into database
NTSTATUS LoadPolicyDB(_In_ PCUNICODE_STRING Path)
{
    PAGED_CODE();

    if (Path == NULL || Path->Buffer == NULL || Path->Length == 0 || (Path->Length & 1))
        return STATUS_INVALID_PARAMETER;

    if (InterlockedCompareExchange(&policyDB.loaded, 0, 0) != 0)
        return STATUS_ALREADY_INITIALIZED;




    OBJECT_ATTRIBUTES objAttr;
    IO_STATUS_BLOCK ioStatus = {};
    HANDLE policyFileH = NULL;
    FILE_STANDARD_INFORMATION zwStandardInfo = {};
    UCHAR* policyLocal = NULL;
    SIZE_T policyLength = 0;




    InitializeObjectAttributes(&objAttr, (PUNICODE_STRING)Path, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
    NTSTATUS status = ZwCreateFile(&policyFileH, GENERIC_READ, &objAttr, &ioStatus, NULL, FILE_ATTRIBUTE_NORMAL,
        FILE_SHARE_READ | FILE_SHARE_DELETE, FILE_OPEN, FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);



    if (!NT_SUCCESS(status))
        return status;




    //get file info
    status = ZwQueryInformationFile(policyFileH, &ioStatus, &zwStandardInfo, sizeof(zwStandardInfo), FileStandardInformation);

    if (!NT_SUCCESS(status) || zwStandardInfo.EndOfFile.QuadPart < 1 || zwStandardInfo.EndOfFile.QuadPart > MAX_POLICY_SIZE) 
    {
        ZwClose(policyFileH);
        return status;
    }





    SIZE_T fileSize = (SIZE_T)zwStandardInfo.EndOfFile.QuadPart;
    UCHAR* fileData = (UCHAR*)ExAllocatePool2(POOL_FLAG_PAGED, fileSize, POLICY_POOL_TAG);
    if (!fileData)
    {
        ZwClose(policyFileH);
        return STATUS_UNSUCCESSFUL;
    }



    status = ZwReadFile(policyFileH, NULL, NULL, NULL, &ioStatus, fileData, (ULONG)fileSize, NULL, NULL);
    ZwClose(policyFileH);

    if (!NT_SUCCESS(status))
    {
        ExFreePoolWithTag(fileData, POLICY_POOL_TAG);
        return status;
    }
        




    if (ioStatus.Information != fileSize)
    {
        ExFreePoolWithTag(fileData, POLICY_POOL_TAG);
        return STATUS_UNSUCCESSFUL;
    }






    //should add PKCS validation
    //check for ASN.1 start
    if (fileData[0] == 0x30) 
    {
        SIZE_T offset = 0;
        UCHAR tag = 0;
        UCHAR* value = NULL;
        SIZE_T valueLen = 0;
        if (ReadTLV(fileData, fileSize, &offset, &tag, &value, &valueLen) && tag == 0x30)
        {
            FindOctetInPolicy(value, valueLen, 0, &policyLocal, &policyLength);
        }
    }
    else {
        policyLocal = fileData;
        policyLength = fileSize;
    }

    if (!policyLocal) {
        ExFreePoolWithTag(fileData, POLICY_POOL_TAG);
        return STATUS_UNSUCCESSFUL;
    }





    POLICY_DB parsedOut = {};
    status = ParsePolicy(policyLocal, policyLength, &parsedOut);
    ExFreePoolWithTag(fileData, POLICY_POOL_TAG);

    if (!NT_SUCCESS(status)) 
    {
        FreeDB(&parsedOut);
        return status;
    }





    //write to global db
    policyDB.sigCount = parsedOut.sigCount;
    policyDB.signers = parsedOut.signers;
    policyDB.dbVer = parsedOut.dbVer;
    policyDB.ruleCount = parsedOut.ruleCount;
    policyDB.allowedCount = parsedOut.allowedCount;
    policyDB.deniedCount = parsedOut.deniedCount;
    policyDB.ignoredCount = parsedOut.ignoredCount;
    policyDB.allowedList = parsedOut.allowedList;
    policyDB.deniedList = parsedOut.deniedList;
    InterlockedExchange(&policyDB.loaded, 1);
    return STATUS_SUCCESS;
}


//looks for tbs hash inside policy
SIG_RESULT SignerPolicyInfo_Sha256(_In_ UCHAR* TbsHash, _In_ ULONG TbsHashLength)
{
    if (TbsHash == NULL || (TbsHashLength != 20 && TbsHashLength != 32))
        return SignerNotFound;

    if (InterlockedCompareExchange(&policyDB.loaded, 0, 0) == 0)
        return SignerNotFound;



    //tbs search loop
    for (ULONG i = 0; i < policyDB.sigCount; ++i)
    {
        SIG_INFO* signer = &policyDB.signers[i];

        if (signer->type != 0 || signer->length != TbsHashLength)
            continue;

        if (RtlCompareMemory(signer->root, TbsHash, TbsHashLength) == TbsHashLength)
        {
            //FileAttribRef count of 0 means all drivers signed by this are blocked
            if (signer->attribCount == 0)
            {
                return SignerDenied;
            }
            else
                return SignerAllowed; //signer is allowed but certain drivers are blocked

        }
    }

    return SignerNotFound;
}



HASH_RESULT DriverPolicyInfo_Sha256(_In_ UCHAR Hash[32])
{
    if (!Hash || InterlockedCompareExchange(&policyDB.loaded, 0, 0) == 0)
        return HashNotFound;

    for (ULONG i = 0; i < policyDB.deniedCount; ++i) 
    {
        if (RtlCompareMemory(policyDB.deniedList + (SIZE_T)i * 32, Hash, 32) == 32)
            return HashDenied;
    }

    for (ULONG i = 0; i < policyDB.allowedCount; ++i) 
    {
        if (RtlCompareMemory(policyDB.allowedList + (SIZE_T)i * 32, Hash, 32) == 32)
            return HashAllowed;
    }

    return HashNotFound;
}



VOID UnloadPolicyDB(VOID)
{
    PAGED_CODE();

    InterlockedExchange(&policyDB.loaded, 0);

    FreeDB(&policyDB);
}
