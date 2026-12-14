#pragma once
#include <iostream>

#define MAGIC 0x414E544947414D45

//also needs to be set in python
constexpr uint64_t userKeyCpl = 0xDEADBEEFDEADBEEF;



//TEST DEFINITIONS
//used for testing without driver. testrun emulates driver init

//#define TESTRUN
//#define TESTSECTIONPROT
//#define TESTDLL_LLA

constexpr uint64_t sessionKeyForTests = 0x12345678;
constexpr uint64_t goBoolTest = 0x1ED;
