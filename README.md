# Kernel anticheat and usermode game

A windows anticheat driver paired with a usermode game. Kernel driver uses different cheat detection methods and anti dynamic analysis, the game includes a small custom vm and anti static analysis methods. Some detection methods used here are inspired by older versions of battleye and eac.

# Environment
**OS:** Windows 10 x64 Build 2004 and Windows 11 x64 with `BLOCK_WIN_VERSION_SPECIFIC_FUNCTIONS`

**Device:** VirtualBox

**Config:** VBS disabled, Test-Signing enabled for tests

# VS settings
**Driver:**
* Mode: X64 Debug
* PlatformToolset: Windows Kernel Mode Driver 10.0
* Linker: /INTEGRITYCHECK
* AdditionalDependencies: `$(DDK_LIB_PATH)cng.lib;$(DDK_LIB_PATH)fltMgr.lib;`
* Signing: SHA256
* Entry: DriverEntry

**Game:**
* Mode: X64 Release
* Language: stdcpp20
* Optimization: both /O2 and /GL should work, disable if it doesn't
* GenerateDebugInformation: off
* PostBuildEvent Command: `py "$(ProjectDir)encrypt_vm.py" "$(OutDir)antiGame.exe" "$(OutDir)antiGame_unencrypted.exe"`


# Features
**BSOD dump memory scrubbing**

Removes sensitive data inside the game when a BugCheck is triggered

**VM detection**

Detects virtual machines using `__cpuid` bit checks, timing checks, core counts and synthetic MSRs

**Driver blocklist**

Validates driver authenticode and signature against `DriverSiPolicy.p7b` as well as a custom black/whitelist

**Manually mapped driver detection and PoolBigPageTable scanning**

Checks system (PID 4) threads for execution outside of valid driver space with stack walking. Enumerates `PoolBigPageTable` entries for PE headers, wiped PE headers and .pdata sections. Scans sections of loaded drivers for potential mapped drivers

**DLL injection prevention**

Monitors image loading and prevents DLLs from loading using a filter (`Data->IoStatus.Status = 0xC000009A;`) and a physical memory patch as backup (`xor eax, eax; ret;`)

**Handle stripping**

Intercepts handles opened on the game and removes dangerous privileges

**Direct memory communication**

Avoids IOCTLs, finds the location of communication payload by searching for magic bytes

**System and game integrity checks**

Verifies that there are no kernel debuggers active or enabled, that test signing is disabled (inactive for testing) and that standard code integrity is enabled, HVCI is allowed to be off. Hashes and rechecks `.text`, `.dprot`, `.vmexec` and `DriverPayload` of the game using FNV-1a

**Game encryption and VM**

The main logic in the game runs inside a VM, the encrypted instructions for this vm and the decryption keys are passed by the driver to usermode using `DriverPayload`, instructions are encrypted using a randomly generated session key. This VM secton (`.vmexec`) is encrypted on disk using python after compilation and decrypted then reencrypted inside the game using vm_section_key


# Anticheat driver:

## maindefs.h

Contains all the hardcoded variables (`GOBOOL_START`, `GAME_NAME`, `UM_KEY`), definitions (`ALLOW_TESTSIGN`, `BLOCK_WIN_VERSION_SPECIFIC_FUNCTIONS`) and settings (`black/whitelists`, `signatures for scans`, `ops passed to usermode`) are defined here. Most of these should be moved to a server if ever implemented


## Initialization and unload (Driver.c):
Load initializes all security measures, scans for the game and sets up communication with it. Each step rolls back the previous steps if it fails
**Steps:**
* 1\. Loads blocklist (`LoadDrvBlocklistPolicy`)
* 2\. Starts callback for driver and dll image load (`LoadImageNotifyRoutine`)
* 3\. Registers a filter for blocking dlls (`RegisterDllFilter`/`DllFilterMain`)
* 4\. Scans already loaded drivers and validates them with the blocklist (`ScanLoadedDrivers`)
* 5\. Registers handle stripping (`RegisterObCallback`)
* 6\. Starts system and game integrity monitor thread (`StartIntegrityThread`)
* 7\. Starts callback which scans for the game, sets up communication with usermode. It refuses to load game if system integrity is not safe (`ProcessNotifyCallback`)
* 8\. Starts callbacks which clear game memory during BSOD (`KeRegisterBugCheckReasonCallback` and `KeRegisterBugCheckCallback`)

Unload terminates the game, stops integrity monitor and unregisters all callbacks, clears blocklist memory


## Driver blocklist (driverBlocklist.c and policy.cpp)
Blocks normal vulnerable/malicious driver loads. It parses `DriverSiPolicy.p7b` to create a blocklist and whitelist, also supports a blacklist and whitelist set in `maindefs.h` which ignores the policy

`IsDriverDangerous_2` computes the authenticode SHA256 hash and the TBScertificate hash and looks for them in the policy. If SHA256 fails it falls back to SHA1 (used for old drivers).


## Manually mapped driver detection (mappedDrivers.c)
`DetectMMDriverThreads` uses `SystemProcessInformation` to get a list of all PID 4 system threads, enumeration skips threads marked as suspended.

It checks if those threads have a StartAddress belonging to a valid driver, if they do not the driver assumes this is a manually mapped driver.

If StartAddress is valid or NULL an APC is queued to call `RtlCaptureStackBackTrace`, which forces the thread to run, this is done to avoid stale/spoofed info.

The stack is then walked through, each return address (frame) is checked, if it's located outside a valid driver it's treated as a manually mapped driver



## Handle stripping and blocking DLL loading (stripHandles.c)

### Main DLL filter

`IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION` minifilter intercepts DLL mapping before it happens.

If the request comes from the game, the newly created section will be executable and has a valid DOS header the filter calls `TrustedDllPath`. If the path is trusted it allow the dll to load otherwise it blocks it by setting the status to `Data->IoStatus.Status = STATUS_INSUFFICIENT_RESOURCES;`

This filter requires registry keys to work

```
reg add "HKLM\SYSTEM\CurrentControlSet\Services\anticheat_driver\Instances" /v "DefaultInstance" /t REG_SZ /d "DefaultInstance" /f
reg add "HKLM\SYSTEM\CurrentControlSet\Services\anticheat_driver\Instances\DefaultInstance" /v "Altitude" /t REG_SZ /d "370030" /f
reg add "HKLM\SYSTEM\CurrentControlSet\Services\anticheat_driver\Instances\DefaultInstance" /v "Flags" /t REG_DWORD /d 0 /f
```

### Handle stripping

Prevents process and thread handles with dangerous priviages from being opened on the game, monitors drivers and dlls as they load with a callback.

Process and thread callbacks allow kernel callers, whitelisted processes signed by windows and cmd.exe if the parent PID belongs to the game.

If the caller is considered dangerous the handle it creates is stripped of:
* Memory access (`PROCESS_VM_READ`, `PROCESS_VM_WRITE`, `PROCESS_VM_OPERATION`)
* Thread control (`PROCESS_CREATE_THREAD`, `PROCESS_SUSPEND_RESUME`, `THREAD_SUSPEND_RESUME`, `PROCESS_TERMINATE`, `THREAD_TERMINATE`)
* Context control (`THREAD_GET_CONTEXT`, `THREAD_SET_CONTEXT`)
* Handle duplication and impersonation (`PROCESS_DUP_HANDLE`, `THREAD_IMPERSONATE`, `THREAD_DIRECT_IMPERSONATION`)
* Information access (`PROCESS_SET_INFORMATION`, `THREAD_SET_INFORMATION`)

`LoadImageNotifyRoutine` catches drivers and DLLs before loading. When a driver is being loaded this callback calls `IsDriverDangerous` (from `driverBlocklist.c`), if the driver is considered dangerous `allowGameLoad` is set to FALSE and the game is terminated.

When a DLL is loading into the game its path is checked, if it belongs to a system path the DLL is allowed through, otherwise it's blocked from loading by patching the entry with MDL. This could be improved by verifying signatures or creating a whitelist

MDL patching works by calling `IoAllocateMdl` and `MmProbeAndLockPages` on the entry address and patching the first bytes with `xor eax, eax` and `ret` or `ret 0x0c` on 32 bit DLLs. This could also be improved since this method blocks the DLL from being loaded at all until system reboot/file change due to the system cache. Other methods i've tried fail with page protection/access violation errors.


## Scrubbing the game in case of BSOD dump (bugCheckScrub.c)
Initialized in `Driver.c` by registering callbacks. `processScan.c` locks sections inside the game using MDL when the game is launched.

When the system hits a BugCheck (BSOD) it triggers callbacks `BugcheckScrubCb_Reason` and `BugcheckScrubCb`. These callbacks overwrite all locked sections, currently these are `.vmexec` and `DriverPayload`. This is done to prevent static analysis using memory dumped by intentional crashes. It could be improved by also clearing sensitive data from the driver. Tested with `NotMyFault` high IRQL fault (kernel-mode)


## Finding the game and setting up communication (processScan.c)
`ProcessNotifyCallback` triggers when a new process is created. When that happens it checks whether the driver already holds a `gamePID` and performs an atomic exchange then checks if `allowGameLoad` is set to true, if it's not it forces `CreateInfo->CreationStatus = STATUS_ACCESS_DENIED`.

If the game is allowed to load, the driver finds the communication payload inside the game by scanning for `PAYLOAD_MAGIC (ANTIGAME)`. It  creates a payload with a randomly generated `session_key`, the static `vm_section_key (UM_KEY 0xDEADBEEFDEADBEEF)`, opcodes used for the usermode VM which are encrypted with the `session_key`, opcode lenght and function pointers which are resolved from usermode provided anchors and then encrypted with `session_key`. This payload is then written to the game, after a `KeMemoryBarrier` call the goBool part of the payload is written to signal the game to start.

This payload and the `.vmexec` section are also locked with mdl for `bugCheckScrub.c` callbacks

Function pointers are resolved by checking `anchor1 location` and `anchor2 location` doubling the difference and adding it to `anchor1`

Order in game disassembly is `anchor1` `anchor2` `realFunction`.

This callback also hashes the encrypted `.vmexec` and `localPayload` (ignoring goBool) state which will be used in `integrity.c` and triggers an immediate integrity check

Note: `goBool is a UINT64`

On exit it clears `gamePID` and `parentPID` if they match the process and unlocks locked mdl pages


## System and game integrity validation (integrity.c, systemInteg.c and vmChecks.c)
### System
`integrityMonitorThread` runs immediately on first loop and then every 2 seconds

`SystemEnvTrusted` checks whether the system is safe to run in, it determines this by checking that there is no kernel debugger attached, that kernel debugging is disabled, code integrity signature enforcement is enabled and that testsigning is disabled (testsigning check is disabled for testing). HVCI could also be added.

`InsideVM` is called from `SystemEnvTrusted` and checks for:
* `InsideVM_cpuidBits` calls `__cpuid` to read vendorName, hypervisor and hypervisor feature bits. If any of these don't match what is expected they are flagged.
* `InsideVM_cpuCount` counts physical cpu cores, l1 and l2 caches. If any of these dont match the expected size or there is a count mismatch this function flags it.
* `InsideVM_cpuidTiming` checks machine speed by measuring how long a single `__cpuid` call takes. It takes the lowest of `CPUID_TIMING_SAMPLES` samples. If the fastest execution time is higher than `CPUID_VM_MAX_TIMING` it gets flagged.
* `InsideVM_syntheticMsr` checks for known synthetic msr values by calling `__readmsr` on them and checking if error `STATUS_PRIVILEGED_INSTRUCTION ` occurs. If it doesn't it means the driver is inside a VM

Runs a `PoolBigPageTable` scan.

Checks for manually mapped driver threads (from `mappedDrivers.c`).

Checks for PiDDB tampering and blacklisted unloaded driver timestamps (`piddb.c`).

These checks happen even while the game isn't running

### Game
Sections of the game and the payload are hashed (`.text`, `.dprot`, `.vmexec`, `DriverPayload`). The game is terminated immediately if any of them do not match the baseline.

`.vmexec` is allowed to have 2 states, encrypted (found during launch) and decrypted (captured when `goBool` is set to 1). the driver uses it to determine which state it should check `goBool == 1` is decrypted, `goBool == GOBOOL_START` is encrypted.

If `goBool` is not either of those `stallTicks` gets incremented. If this mismatch happens again the program is terminated. This could happen accidentally if the driver caught it in a decrypting state 2 times in a row but the chances of that are extremely low

## PiDDBCacheTable, MmUnloadedDrivers and PoolBigPageTable enumeration (piddb.c)
Optional and version specific. Define `BLOCK_WIN_VERSION_SPECIFIC_FUNCTIONS` in `maindefs.h` to disable.

`BigPoolEnum` enumerates `PoolBigPageTable` entires with a size over 0x1010 bytes. It finds this table and size using a signature scan, loops though these entries and inspects non paged pools with execute permissions. 3 checks are perfomed on each entry:
* Valid PE header detection: This is done by checking if the first 2 bytes match `'MZ'` then checking if bytes at `e_lfanew` match `'PE\0\0'`
* Wiped PE header detection: If the first 0x1000 bytes of the pool are all zero and one of the next 10 bytes is non zero the pool is flagged as having a wiped header
* `.pdata` section detection: The pool is scanned for anything resembling a valid pdata section. `BeginAddress` and `EndAddress` must both be inside the pool, `EndAddress` must be higher than `BeginAddress` and the size of the function must be lower than 0x40000 bytes. Each entry must have a `BeginAddress` that is bigger than the last, `UNWIND_INFO` header version must be 1 or 2 and flags must be <= 4. If all of these are true for at least 6 consecutive fields the pool is flagged as having a valid `.pdata` section

`EnumUnloadedDrivers` finds `PiDDBCacheTable`, `MmUnloadedDrivers` and `PiDDBLock` using signature scanning.

It locks `PiDDBCacheTable` and `MmUnloadedDrivers` (`PsLoadedModuleResource` and `PiDDBLock`) then performs these checks:

**First unloaded check**
* Checks `MmUnloadedDrivers` for StartAddress and EndAddress mismatches. Creates a `PiDDBCacheTable` snapshot if one doesn't already exist, size limit for it is `NumberGenericTableElements + 128`.

**Inside the AVL loop**
* Loops over the live cache table using the AVL tree, it validates that these entries are in the snapshot using TimeDateStamp and NameLength and DriverName. This is done to detect table spoofing.
* If an entry is not found it is added to the snapshot. If the number of found entries is lower than the original snapshot count it is treated as an attempt to spoof the PiDDB table. (`foundInSnapCount < prevSnapCount`)
* Detects empty names, 0 or `MAXULONG` timestamps and developer defined blacklisted timestamps

**Inside the LIST_ENTRY loop**
* Manually loops over the list entries and checks for invalid entry addresses or Flinks
* Validates that the Blink of the next entry leads back to current entry
* Checks if the number of entries is above `NumberGenericTableElements + 64`

**PsLoadedModuleList loop**
* Walks through all loaded module sections.
* If a section is executable and the `Characteristics` field doesn't have `IMAGE_SCN_MEM_EXECUTE` bits the section gets scanned for a PE header and a wiped PE header. This is done by checking if the first 0x1000 bytes are all set to 0 and bytes 0x1000 to 0x1010 are non zero

**Final check**
* Compares all counts `(rtlTableCount != expectedCount || listEntryCount != expectedCount || rtlTableCount != listEntryCount || foundInLoadedCound != loadedTotalCount)` to detect any incomplete cleears of entries

I also added a check for drivers sharing timestamps and a check that compares `MmUnloadedDrivers` with `PiDDBCacheTable` but these were removed because they triggered too many false positives. Same issue with `PsLoadedModuleList`
You can see other detection ideas in the comment above `EnumUnloadedDrivers`


## Game termination (terminate.c)
When a problem is detected in system or game integrity this function is called

It tries to exit the process with `ZwTerminateProcess`. If that doesn't work it tries to corrupt `.text` and `.vmexec` sections by filling them with 0xFF. A bsod or server report could also be added




## Limitations
* Some parts of the driver can break with different windows versions
* Not virtualized or obfuscated at all, hardcoded values
* No server implementation
* Unfinished PIDDB and MmUnloadedDrivers detection. Check piddb.c for more info
* Not protected against syscall or driver hooks, if a dangerous driver is loaded or mapped it can defeat this driver
* Does not check if patchguard works
* Marks all threads running outside valid address space as manually mapped
* Blindly blocks all DLLs not in system paths and blindly allows all DLLs in those directories
* Finds the game using a filename. Should check for a signature




# Usermode game:

## Game and VM implementation
Kernel and usermode share a payload inside the game's memory. Kernel finds this payload by scanning for a MAGIC ID, this is done to avoid IOCTLs

All functions called by the VM are done through indirect calls, the game provides 2 anchors per function during initialization, these are then translated by the driver into the actual function address and encrypted before being written to the game. This is explained more in `processScan.c`. Once these functions are called they dynamically resolve their DLL imports

The VM uses custom opcodes, each instruction calls a different function, they are encrypted and provided by the driver. These instructions as well as the functions they call are decrypted using the randomly generated `session_key`

The VM section `.vmexec` is also encrypted after compilation using a python script `encrypt_vm.py`. The script encrypts it using a known key hardcoded in the driver (could be obtained from a server) called `vm_section_key` and randomizes padding bytes. Section encryption uses SplitMix64 to try and prevent known plaintext attacks

`goBool` provided by the driver is used as an initalization signal. It's decremented inside the decryption loop, if `goBool != 1` the game refuses to run, if it is 1 it quickly completes the first run and re-encrypts itself

The main loop for the game is: decrypt VM, run VM with opcode bytes, encrypt VM

Strings are also obfuscated at compile time using a SplitMix64 with `vm_section_key`. This could make the section key weaker in a bruteforce attack where an attacker knows what the string holds

All of these features are used as an attempt to make static analysis harder and confuse disassemblers

You can use `vars.h` for testing and setting the keys/MAGIC


## Limitations:
* Very weak to dynamic analysis on its own, driver attempts to prevent this
* Once the logic behind indirect calls and anchors is known it becomes easy to reverse
* `.vmexec` changes require driver updates due to changed section size (since `GOBOOL_START` is hardcoded in driver and there is no external server)
* Only the main vm logic is encrypted, functions called by opcodes are visible in IDA
* `vm_section_key stays` visible in memory after initialization
* No usermode checks checks inside the game, it relies only on the driver




## Overall limitations

In its current form this driver could easily be emulated by a memory editor that knows the keys and goBool like the `TESTRUN` already does or have its .data section, where `allowGameLoad` is patched. If a server was implemented and all sensitive data like keys and variables were fetched from there it would make it more difficult but communications could still be spoofed. Virtualization like the one inside usermode could be used to make this more difficult. A server interface would also add another attack surface and all of these methods could still be bypassed in the end, which is expected when the attacker owns the system



## Commands
```
sc stop anticheat_driver
sc delete anticheat_driver
sc create anticheat_driver binPath= "C:\anticheat_driver\anticheat_driver.sys" type= filesys group= "FSFilter Activity Monitor"
reg add "HKLM\SYSTEM\CurrentControlSet\Services\anticheat_driver\Instances" /v "DefaultInstance" /t REG_SZ /d "DefaultInstance" /f
reg add "HKLM\SYSTEM\CurrentControlSet\Services\anticheat_driver\Instances\DefaultInstance" /v "Altitude" /t REG_SZ /d "370030" /f
reg add "HKLM\SYSTEM\CurrentControlSet\Services\anticheat_driver\Instances\DefaultInstance" /v "Flags" /t REG_DWORD /d 0 /f
sc start anticheat_driver

timeout /t 5 /nobreak >nul
"C:/anticheat_driver/antiGame.exe"
```
