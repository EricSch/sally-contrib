// SPDX-FileCopyrightText: 2026 Sally Authors
// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once

#if defined(_MSC_VER) && defined(_DEBUG)
#include <windows.h>
#include <crtdbg.h>
#include <stddef.h>

namespace sally::debug_heap
{
// The CRT's checkpoint stores a pointer to the newest block, not an allocation
// sequence number. Keep that block alive so freeing baseline allocations cannot
// invalidate the stopping point of _CrtMemDumpAllObjectsSince.
class Checkpoint
{
public:
    Checkpoint() = default;
    Checkpoint(const Checkpoint&) = delete;
    Checkpoint& operator=(const Checkpoint&) = delete;
    ~Checkpoint() { if (Marker != nullptr) _free_dbg(Marker, _NORMAL_BLOCK); }

    bool Capture()
    {
        if (Marker != nullptr)
            _free_dbg(Marker, _NORMAL_BLOCK);
        Marker = _malloc_dbg(1, _NORMAL_BLOCK, __FILE__, __LINE__);
        if (Marker == nullptr)
            return false;
        _CrtMemCheckpoint(&State);
        return true;
    }
    const _CrtMemState* Get() const { return Marker != nullptr ? &State : nullptr; }

private:
    void* Marker = nullptr;
    _CrtMemState State = {};
};

using ReportSink = void (*)(const char* message, void* context);
struct Result
{
    size_t Blocks = 0;
    bool Complete = false;
};

namespace detail
{
struct Dump
{
    ReportSink Sink;
    void* Context;
    _CRT_REPORT_HOOK Previous = nullptr;
    size_t Requests = 0, BlockHeaders = 0;
    bool Started = false, Finished = false;
};
inline SRWLOCK DumpLock = SRWLOCK_INIT;
inline thread_local Dump* CurrentDump = nullptr;
inline PVOID volatile OtherThreadHook = nullptr;

inline bool StartsWith(const char* value, const char* prefix)
{
    while (*prefix != '\0')
        if (*value++ != *prefix++) return false;
    return true;
}

inline int __cdecl Report(int type, char* message, int* result)
{
    Dump* dump = CurrentDump;
    if (dump == nullptr)
    {
        const auto previous = reinterpret_cast<_CRT_REPORT_HOOK>(
            InterlockedCompareExchangePointer(&OtherThreadHook, nullptr, nullptr));
        return previous != nullptr ? previous(type, message, result) : FALSE;
    }
    if (type != _CRT_WARN)
        return dump->Previous != nullptr ? dump->Previous(type, message, result) : FALSE;

    // These are the MSVC CRT's allocation-record fragments, not the formatted
    // user data (which starts with " Data:"). The native regression exercises
    // normal and client blocks against the installed CRT, including zero-size blocks.
    if (message[0] == '{')
    {
        const char* p = message + 1;
        if (*p == '-') ++p;
        const char* first = p;
        while (*p >= '0' && *p <= '9') ++p;
        if (p != first && *p == '}' && (p[1] == ' ' || p[1] == '\0'))
            ++dump->Requests;
    }
    if (StartsWith(message, "normal block at ") || StartsWith(message, "client block at ") ||
        StartsWith(message, "crt block at "))
        ++dump->BlockHeaders;
    if (StartsWith(message, "Dumping objects ->")) dump->Started = true;
    if (StartsWith(message, "Object dump complete.")) dump->Finished = true;
    if (dump->Sink != nullptr) dump->Sink(message, dump->Context);
    *result = 0;
    return TRUE;
}
} // namespace detail

// Call after worker threads have stopped. The sink must not allocate CRT memory
// or re-enter this audit: the CRT invokes it while holding its heap lock.
inline Result Collect(const Checkpoint& checkpoint, ReportSink sink = nullptr, void* context = nullptr)
{
    if (checkpoint.Get() == nullptr)
        return {};
    AcquireSRWLockExclusive(&detail::DumpLock);
    detail::Dump dump{sink, context};
    detail::CurrentDump = &dump;
    dump.Previous = _CrtSetReportHook(detail::Report);
    InterlockedExchangePointer(&detail::OtherThreadHook, reinterpret_cast<PVOID>(dump.Previous));
    _CrtMemDumpAllObjectsSince(checkpoint.Get());
    _CrtSetReportHook(dump.Previous);
    detail::CurrentDump = nullptr;
    InterlockedExchangePointer(&detail::OtherThreadHook, nullptr);
    ReleaseSRWLockExclusive(&detail::DumpLock);
    return {dump.Requests > dump.BlockHeaders ? dump.Requests : dump.BlockHeaders,
            dump.Started && dump.Finished};
}

// Win32-only storage keeps diagnostics usable after Trace's C++ singleton has
// been destroyed, without introducing tracked allocations during the audit.
class ReportFile
{
public:
    ReportFile() = default;
    ReportFile(const ReportFile&) = delete;
    ReportFile& operator=(const ReportFile&) = delete;
    ~ReportFile() { if (File != INVALID_HANDLE_VALUE) CloseHandle(File); }

    bool Open(const wchar_t* directory = nullptr)
    {
        if (File != INVALID_HANDLE_VALUE) return false;
        wchar_t temp[32768];
        DWORD length = directory != nullptr ? static_cast<DWORD>(lstrlenW(directory)) : GetTempPathW(32768, temp);
        if (length == 0 || length >= 32600) return false;
        if (directory != nullptr) CopyMemory(temp, directory, (length + 1) * sizeof(wchar_t));
        if (temp[length - 1] != L'\\') temp[length++] = L'\\';
        temp[length] = L'\0';
        for (unsigned attempt = 0; attempt < 16; ++attempt)
        {
            wchar_t suffix[96];
            wsprintfW(suffix, L"sally-heap-%lu-%lu-%u.log", GetCurrentProcessId(), GetTickCount(), attempt);
            CopyMemory(Path, temp, length * sizeof(wchar_t));
            CopyMemory(Path + length, suffix, (lstrlenW(suffix) + 1) * sizeof(wchar_t));
            File = CreateFileW(Path, GENERIC_WRITE | DELETE, FILE_SHARE_READ, nullptr, CREATE_NEW,
                               FILE_ATTRIBUTE_NORMAL, nullptr);
            if (File != INVALID_HANDLE_VALUE) return true;
            if (GetLastError() != ERROR_FILE_EXISTS && GetLastError() != ERROR_ALREADY_EXISTS) break;
        }
        Path[0] = L'\0';
        return false;
    }
    const wchar_t* Name() const { return Path; }
    static void Write(const char* message, void* context)
    {
        ReportFile* self = static_cast<ReportFile*>(context);
        if (self->File != INVALID_HANDLE_VALUE)
        {
            DWORD written = 0;
            const char* p = message;
            DWORD left = static_cast<DWORD>(lstrlenA(message));
            while (left != 0)
            {
                if (!WriteFile(self->File, p, left, &written, nullptr) || written == 0) break;
                p += written;
                left -= written;
            }
        }
        OutputDebugStringA(message);
    }
    void Discard()
    {
        if (File != INVALID_HANDLE_VALUE)
        {
            FILE_DISPOSITION_INFO disposition = {TRUE};
            SetFileInformationByHandle(File, FileDispositionInfo, &disposition, sizeof(disposition));
            CloseHandle(File);
            File = INVALID_HANDLE_VALUE;
        }
    }

private:
    HANDLE File = INVALID_HANDLE_VALUE;
    wchar_t Path[32768] = {};
};
} // namespace sally::debug_heap
#endif
