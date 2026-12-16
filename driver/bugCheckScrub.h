#pragma once
#include <ntifs.h>
#include "maindefs.h"

#define MAX_SCRUB_REGIONS 4

typedef struct _SCRUB_REGION {
    PMDL  mdl;
    PVOID sysAddy;
    SIZE_T size;
} SCRUB_REGION, * PSCRUB_REGION;

VOID CleanupMdlRegions(VOID);
VOID BugcheckScrubCb(_In_ PVOID Buffer, _In_ ULONG Length);
VOID BugcheckScrubCb_Reason(_In_ KBUGCHECK_CALLBACK_REASON Reason, _In_ PKBUGCHECK_REASON_CALLBACK_RECORD Record,
    _Inout_ PVOID ReasonSpecificData, _In_ ULONG ReasonSpecificDataLength);
NTSTATUS LockScrubRegion(_In_ ULONG Index, _In_ PVOID UMAddy, _In_ SIZE_T Size, _In_ LOCK_OPERATION Operation);
