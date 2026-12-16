#pragma once
#include <ntifs.h>
#include <intrin.h>

//increase to reduce false positives
#define CPUID_VM_MAX_TIMING 500
#define CPUID_TIMING_SAMPLES 32

//synthetic msrs
//hyperv
#define HV_MSR_ID  0x40000000
#define HV_MSR_HYPERCALL 0x40000001
//KVM
#define KVM_MSR_WALL_CLOCK  0x4B564D00
#define KVM_MSR_SYSTEM_TIME 0x4B564D01


BOOLEAN InsideVM(VOID);
