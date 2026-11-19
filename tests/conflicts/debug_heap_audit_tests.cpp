// SPDX-FileCopyrightText: 2026 Sally Authors
// SPDX-License-Identifier: GPL-2.0-or-later
#include "common/DebugHeapAudit.h"
#include <cstdio>
#include <cstring>
#include <stdexcept>

using namespace sally::debug_heap;
namespace
{
void Require(bool condition, const char* message)
{
    if (!condition) throw std::runtime_error(message);
}
int __cdecl ExistingHook(int, char*, int* result)
{
    *result = 0;
    return TRUE;
}
struct Transcript
{
    char Text[32768] = {};
    size_t Used = 0;
    static void Append(const char* message, void* context)
    {
        auto& self = *static_cast<Transcript*>(context);
        size_t length = strlen(message);
        if (length > sizeof(self.Text) - self.Used - 1) length = sizeof(self.Text) - self.Used - 1;
        memcpy(self.Text + self.Used, message, length);
        self.Used += length;
    }
};
}

int wmain(int argc, wchar_t** argv)
{
    try
    {
        Require(argc == 2, "report fixture directory required");
        const auto originalHook = _CrtSetReportHook(ExistingHook);
        {
            Checkpoint baseline;
            Require(baseline.Capture(), "capture empty baseline");
            const auto result = Collect(baseline);
            Require(result.Complete && result.Blocks == 0, "empty audit must be clean");
        }
        {
            void* older = _malloc_dbg(4096, _NORMAL_BLOCK, __FILE__, __LINE__);
            Checkpoint baseline;
            Require(baseline.Capture(), "capture before freeing baseline object");
            _CrtMemState before = {}, after = {}, difference = {};
            _CrtMemCheckpoint(&before);
            _free_dbg(older, _NORMAL_BLOCK);
            _CrtMemCheckpoint(&after);
            const auto result = Collect(baseline);
            Require(_CrtMemDifference(&difference, &before, &after) != 0, "legacy detector reports the baseline free");
            Require(result.Complete && result.Blocks == 0, "freeing baseline memory is not a leak");
        }
        {
            void* older = _malloc_dbg(4096, _NORMAL_BLOCK, __FILE__, __LINE__);
            Checkpoint baseline;
            Require(baseline.Capture(), "capture balanced baseline");
            _CrtMemState before = {}, after = {}, difference = {};
            _CrtMemCheckpoint(&before);
            void* live = _malloc_dbg(4096, _NORMAL_BLOCK, __FILE__, __LINE__);
            _free_dbg(older, _NORMAL_BLOCK);
            _CrtMemCheckpoint(&after);
            Transcript transcript;
            const auto result = Collect(baseline, Transcript::Append, &transcript);
            _free_dbg(live, _NORMAL_BLOCK);
            Require(_CrtMemDifference(&difference, &before, &after) == 0, "legacy detector misses the balanced live block");
            Require(result.Complete && result.Blocks == 1, "balanced totals must not hide a live allocation");
            Require(strstr(transcript.Text, "debug_heap_audit_tests.cpp") && strstr(transcript.Text, "4096 bytes long"), "preserve the allocation source and size");
            Require(Collect(baseline).Blocks == 0, "freeing the reported allocation restores a clean audit");
        }
        {
            Checkpoint baseline;
            Require(baseline.Capture(), "capture client baseline");
            void* normal = _malloc_dbg(0, _NORMAL_BLOCK, __FILE__, __LINE__);
            void* client = _malloc_dbg(128, _CLIENT_BLOCK | (23 << 16), __FILE__, __LINE__);
            const auto result = Collect(baseline);
            _free_dbg(normal, _NORMAL_BLOCK);
            _free_dbg(client, _CLIENT_BLOCK | (23 << 16));
            Require(result.Complete && result.Blocks == 2, "count zero-size and client blocks");
            Require(Collect(baseline).Blocks == 0, "client allocations were released");
        }
        {
            Checkpoint baseline;
            Require(baseline.Capture(), "capture report baseline");
            wchar_t name[32768];
            {
                ReportFile report;
                Require(report.Open(argv[1]), "open persistent report");
                lstrcpyW(name, report.Name());
                void* live = _malloc_dbg(64, _NORMAL_BLOCK, __FILE__, __LINE__);
                const auto result = Collect(baseline, ReportFile::Write, &report);
                _free_dbg(live, _NORMAL_BLOCK);
                Require(result.Complete && result.Blocks == 1, "report collection is allocation-free");
            }
            HANDLE file = CreateFileW(name, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
            Require(file != INVALID_HANDLE_VALUE, "leak report survives close");
            char text[8192] = {};
            DWORD read = 0;
            const bool readable = ReadFile(file, text, sizeof(text) - 1, &read, nullptr) != FALSE;
            CloseHandle(file);
            Require(readable && strstr(text, "64 bytes long") && strstr(text, "debug_heap_audit_tests.cpp"), "saved report contains allocation details");
            {
                ReportFile clean;
                Require(clean.Open(argv[1]), "open clean report");
                lstrcpyW(name, clean.Name());
                clean.Discard();
            }
            Require(GetFileAttributesW(name) == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_FILE_NOT_FOUND, "clean audit discards only its own report");
        }
        Require(_CrtSetReportHook(originalHook) == ExistingHook, "restore previous report hook after every audit");
        Require(_CrtCheckMemory() != FALSE, "CRT heap remains consistent");
        puts("PASS: empty and freed baselines, balanced live allocation, zero-size/client blocks, persistent reports, clean-report cleanup and report-hook restoration");
        return 0;
    }
    catch (const std::exception& error)
    {
        fprintf(stderr, "%s (Windows error %lu)\n", error.what(), GetLastError());
        return 1;
    }
}
