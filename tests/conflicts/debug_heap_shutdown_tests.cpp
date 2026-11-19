// SPDX-FileCopyrightText: 2026 Sally Authors
// SPDX-License-Identifier: GPL-2.0-or-later
#include <windows.h>
#include <crtdbg.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>

void Initialize__Heap();
void AddModuleWithPossibleMemoryLeaks(const wchar_t* fileName);
void PreallocateMessagesDiagnosticStorage() {}

namespace
{
bool ExpectLeak = false;
bool Warned = false;
bool ReportedLeak = false;
void* Live = nullptr;
wchar_t ReportPath[32768] = {};

void VerifyShutdown()
{
    bool passed = Warned == ExpectLeak && (!Warned || ReportedLeak);
    if (ExpectLeak)
    {
        HANDLE file = CreateFileW(ReportPath, GENERIC_READ, FILE_SHARE_READ, nullptr,
                                  OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        char report[16384] = {};
        DWORD length = 0;
        passed = passed && file != INVALID_HANDLE_VALUE;
        if (file != INVALID_HANDLE_VALUE)
        {
            passed = passed && ReadFile(file, report, sizeof(report) - 1, &length, nullptr);
            CloseHandle(file);
            passed = passed && strstr(report, "debug_heap_shutdown_tests.cpp") != nullptr &&
                     strstr(report, "4096 bytes long") != nullptr;
            DeleteFileW(ReportPath);
        }
    }
    if (Live != nullptr) _free_dbg(Live, _NORMAL_BLOCK);
    if (!passed)
    {
        fputs("FAIL: production shutdown detector or saved allocation report\n", stderr);
        ExitProcess(1);
    }
    puts("PASS: production shutdown detector and allocation report");
}
}

int __MessagesShowW(HWND, const WCHAR* text, const WCHAR*, UINT)
{
    Warned = true;
    ReportedLeak = wcsstr(text, L"Detected memory leaks!") != nullptr;
    const wchar_t* path = wcsstr(text, L"Allocation report:\n");
    if (path != nullptr) wcscpy_s(ReportPath, path + wcslen(L"Allocation report:\n"));
    return IDOK;
}

int wmain(int argc, wchar_t** argv)
{
    if (argc != 3) return 2;
    SetEnvironmentVariableW(L"TEMP", argv[2]);
    SetEnvironmentVariableW(L"TMP", argv[2]);
    const bool freed = wcscmp(argv[1], L"freed") == 0;
    const bool balanced = wcscmp(argv[1], L"balanced") == 0;
    ExpectLeak = balanced || wcscmp(argv[1], L"live") == 0;
    void* baseline = (freed || balanced) ? _malloc_dbg(4096, _NORMAL_BLOCK, __FILE__, __LINE__) : nullptr;
    // Registered first, this verifier runs after the production detector's destructor.
    atexit(VerifyShutdown);
    Initialize__Heap();
    AddModuleWithPossibleMemoryLeaks(L"kernel32.dll");
    AddModuleWithPossibleMemoryLeaks(L"KERNEL32.DLL");
    if (ExpectLeak) Live = _malloc_dbg(4096, _NORMAL_BLOCK, __FILE__, __LINE__);
    if (baseline != nullptr) _free_dbg(baseline, _NORMAL_BLOCK);
    return 0;
}
