#pragma once

#include <ntddk.h>
#include <ntimage.h>
#include <bcrypt.h>
#include <ntstrsafe.h>

#define DRIVER_TAG 'kclB' //Blck
#define SHA1_LEN 20
#define SHA256_LEN 32

NTSTATUS LoadDrvBlocklistPolicy(VOID);
VOID FreeDrvBlocklistPolicy(VOID);
//BOOLEAN IsDrivrDangerous(_In_ PUNICODE_STRING DriverFilePath);
BOOLEAN IsDrivrDangerous2(_In_ PUNICODE_STRING DriverFilePath);