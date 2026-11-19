// SPDX-FileCopyrightText: 2026 Sally Authors
// SPDX-License-Identifier: GPL-2.0-or-later
#define NOMINMAX
#include "common/WorkerCoreStandalone.h"
#include "worker.h"
#include "common/HeadlessWorkerObserver.h"
#include "common/HeadlessFileOperationExecutor.h"

#include "common/DebugHeapAudit.h"
#include <filesystem>
#include <iostream>
#include <stdexcept>

namespace
{
void Require(bool ok, const char* message)
{
    if (!ok)
        throw std::runtime_error(message);
}

std::wstring IoPath(const std::wstring& path)
{
    if (path.compare(0, 4, L"\\\\?\\") == 0)
        return path;
    return path.compare(0, 2, L"\\\\") == 0 ? L"\\\\?\\UNC\\" + path.substr(2) : L"\\\\?\\" + path;
}

void Write(const std::wstring& path, const std::string& content)
{
    HANDLE h = ::CreateFileW(IoPath(path).c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, 0, nullptr);
    Require(h != INVALID_HANDLE_VALUE, "fixture file must not already exist");
    DWORD written = 0;
    const bool ok = ::WriteFile(h, content.data(), static_cast<DWORD>(content.size()), &written, nullptr) && written == content.size();
    ::CloseHandle(h);
    Require(ok, "write fixture");
}

std::string Read(const std::wstring& path)
{
    HANDLE h = ::CreateFileW(IoPath(path).c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    Require(h != INVALID_HANDLE_VALUE, "read fixture");
    char data[128] = {};
    DWORD count = 0;
    const bool ok = ::ReadFile(h, data, sizeof(data), &count, nullptr) != FALSE;
    ::CloseHandle(h);
    Require(ok, "read contents");
    return std::string(data, count);
}

class NativeFiles : public IFileSystem
{
public:
    std::wstring RaceTarget, DeniedPath;
    bool RaceInjected = false, ForceCopyMove = false, FailTransfer = false;
    bool FileExists(const wchar_t* p) override { return GetFileAttributes(p) != INVALID_FILE_ATTRIBUTES; }
    bool DirectoryExists(const wchar_t* p) override { const auto a = GetFileAttributes(p); return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY); }
    FileResult GetFileInfo(const wchar_t* p, FileInfo& info) override
    {
        info.attributes = GetFileAttributes(p);
        return info.attributes != INVALID_FILE_ATTRIBUTES ? FileResult::Ok() : FileResult::Error(GetLastError());
    }
    DWORD GetFileAttributes(const wchar_t* p) override
    {
        if (DeniedPath == p)
        {
            SetLastError(ERROR_ACCESS_DENIED);
            return INVALID_FILE_ATTRIBUTES;
        }
        return ::GetFileAttributesW(IoPath(p).c_str());
    }
    FileResult SetFileAttributes(const wchar_t* p, DWORD a) override { return Result(::SetFileAttributesW(IoPath(p).c_str(), a)); }
    FileResult DeleteFile(const wchar_t* p) override { return Result(::DeleteFileW(IoPath(p).c_str())); }
    FileResult MoveFile(const wchar_t* s, const wchar_t* t) override { return Result(::MoveFileW(IoPath(s).c_str(), IoPath(t).c_str())); }
    FileResult CopyFile(const wchar_t* s, const wchar_t* t, bool exclusive) override
    {
        Race(t);
        if (FailTransfer)
            return FileResult::Error(ERROR_DISK_FULL);
        return Result(::CopyFileW(IoPath(s).c_str(), IoPath(t).c_str(), exclusive));
    }
    FileResult MoveFileWithFlags(const wchar_t* s, const wchar_t* t, MoveFlags flags) override
    {
        Race(t);
        if (FailTransfer)
            return FileResult::Error(ERROR_DISK_FULL);
        if (ForceCopyMove)
        {
            Require(HasFlag(flags, MoveFlags::CopyAllowed), "cross-volume copy must be allowed");
            const auto copied = CopyFile(s, t, !HasFlag(flags, MoveFlags::ReplaceExisting));
            return copied.success ? DeleteFile(s) : copied;
        }
        const DWORD native = (HasFlag(flags, MoveFlags::CopyAllowed) ? MOVEFILE_COPY_ALLOWED : 0) |
                             (HasFlag(flags, MoveFlags::ReplaceExisting) ? MOVEFILE_REPLACE_EXISTING : 0);
        return Result(::MoveFileExW(IoPath(s).c_str(), IoPath(t).c_str(), native));
    }
    FileResult CreateDirectory(const wchar_t* p) override { return Result(::CreateDirectoryW(IoPath(p).c_str(), nullptr)); }
    FileResult RemoveDirectory(const wchar_t* p) override { return Result(::RemoveDirectoryW(IoPath(p).c_str())); }
    HANDLE CreateFile(const wchar_t* p, DWORD a, DWORD s, LPSECURITY_ATTRIBUTES sa, DWORD d, DWORD f, HANDLE h) override
    { return ::CreateFileW(IoPath(p).c_str(), a, s, sa, d, f, h); }
    HANDLE FindFirstFile(const wchar_t* p, WIN32_FIND_DATAW* d) override { return ::FindFirstFileW(IoPath(p).c_str(), d); }
    BOOL FindNextFile(HANDLE h, WIN32_FIND_DATAW* d) override { return ::FindNextFileW(h, d); }
    HANDLE OpenFileForRead(const wchar_t* p, DWORD s) override { return CreateFile(p, GENERIC_READ, s, nullptr, OPEN_EXISTING, 0, nullptr); }
    HANDLE CreateFileForWrite(const wchar_t* p, bool e) override { return CreateFile(p, GENERIC_WRITE, 0, nullptr, e ? CREATE_NEW : CREATE_ALWAYS, 0, nullptr); }
    FileResult CloseFileHandle(HANDLE h) override { return Result(::CloseHandle(h)); }
private:
    static FileResult Result(BOOL ok) { return ok ? FileResult::Ok() : FileResult::Error(::GetLastError()); }
    void Race(const wchar_t* target)
    {
        if (!RaceInjected && !RaceTarget.empty() && RaceTarget == target)
        {
            Write(RaceTarget, "competing transfer");
            RaceInjected = true;
        }
    }
};

NativeFiles files;
class Observer : public CHeadlessWorkerObserver
{
public:
    std::wstring Preview;
    int CancelAfter = 0, Waits = 0;
    void WaitIfSuspended() override { if (CancelAfter && ++Waits >= CancelAfter) Cancel(); }
    int AskOverwriteWithRename(const wchar_t* a, const wchar_t* b, const wchar_t* c, const wchar_t* d, const wchar_t* preview) override
    {
        Preview = preview != nullptr ? preview : L"";
        return AskOverwrite(a, b, c, d);
    }
};
} // namespace

IFileSystem* gFileSystem = &files;
IFileSystem* GetWin32FileSystem() { return &files; }

int wmain(int argc, wchar_t** argv)
{
    using namespace sally::operation_executor;
    using sally::conflicts::NumberedName;
    try
    {
        Require(argc == 2, "fixture base directory required");
        const std::wstring root = std::filesystem::absolute(argv[1]).wstring() + L"\\run-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64());
        std::filesystem::create_directories(root);
        auto folder = [&](const std::wstring& name) { auto p = root + L"\\" + name; Require(files.CreateDirectory(p.c_str()).success, "new fixture directory"); return p; };
        Require(NumberedName(L"C:\\dir.with.dot\\README", 1) == L"C:\\dir.with.dot\\README-1", "extensionless name");
        Require(NumberedName(L"C:\\.gitignore", 2) == L"C:\\.gitignore-2", "dotfile");
        Require(NumberedName(L"C:\\archive.tar.gz", 1) == L"C:\\archive.tar-1.gz", "last extension retained");
        Require(NumberedName(L"C:\\file-1.txt", 1) == L"C:\\file-1-1.txt", "original basename retained");

        const auto sourceDir = folder(L"source"), targetDir = folder(L"target");
        const auto source = sourceDir + L"\\report.pdf", target = targetDir + L"\\report.pdf";
        Write(source, "incoming"); Write(target, "existing");
        Write(targetDir + L"\\REPORT-1.PDF", "occupied case-insensitive name");
        Require(files.CreateDirectory((targetDir + L"\\report-2.pdf").c_str()).success, "occupied directory");
        files.SetFileAttributes(target.c_str(), FILE_ATTRIBUTE_READONLY);
        Observer one; one.OverwriteResponse = IDB_RENAMECONFLICT;
        CFileOperationExecutionState oneState;
        auto result = ExecuteCopyFileW(one, source, target, oneState);
        Require(result.success && !result.skipped && result.TargetPathW == targetDir + L"\\report-3.pdf", "copy chooses first unused name");
        Require(one.Preview == result.TargetPathW && Read(source) == "incoming" && Read(target) == "existing", "preview and both originals preserved");
        Require((files.GetFileAttributes(target.c_str()) & FILE_ATTRIBUTE_READONLY) != 0, "original attributes preserved");
        result = ExecuteCopyFileW(one, source, target, oneState);
        Require(result.success && result.TargetPathW == targetDir + L"\\report-4.pdf" && one.CountLogEntriesOfType("AskOverwrite") == 2, "one-file action asks again");

        Observer all; all.OverwriteResponse = IDB_RENAMEALLCONFLICTS;
        CFileOperationExecutionState allState;
        result = ExecuteCopyFileW(all, source, target, allState);
        Require(result.success && result.TargetPathW == targetDir + L"\\report-5.pdf", "all first conflict");
        result = ExecuteCopyFileW(all, source, target, allState);
        Require(result.success && result.TargetPathW == targetDir + L"\\report-6.pdf" && all.CountLogEntriesOfType("AskOverwrite") == 1, "all skips later prompts");
        const auto fresh = targetDir + L"\\fresh.pdf";
        result = ExecuteCopyFileW(all, source, fresh, allState);
        Require(result.success && result.TargetPathW == fresh, "non-conflicts keep original name");

        for (bool move : {false, true})
        {
            const auto d = folder(move ? L"move-race" : L"copy-race");
            const auto input = d + L"\\input.txt", output = d + L"\\output.txt";
            Write(input, "race incoming"); Write(output, "race original");
            files.RaceTarget = d + L"\\output-1.txt"; files.RaceInjected = false;
            Observer obs; obs.OverwriteResponse = IDB_RENAMECONFLICT;
            CFileOperationExecutionState state;
            result = move ? ExecuteMoveFileW(obs, input, output, state) : ExecuteCopyFileW(obs, input, output, state);
            Require(result.success && files.RaceInjected && result.TargetPathW == d + L"\\output-2.txt", "atomic collision retry");
            Require(Read(output) == "race original" && Read(files.RaceTarget) == "competing transfer" && Read(result.TargetPathW) == "race incoming", "race preserves every other file");
            Require(files.FileExists(input.c_str()) == !move, "move removes source only on success");
            Require(obs.CountLogEntriesOfType("AskOverwrite") == 1, "race does not ask rename twice");
        }
        files.RaceTarget.clear();

        const auto cross = folder(L"cross-volume-path"), crossSource = cross + L"\\source.txt", crossTarget = cross + L"\\target.txt";
        Write(crossSource, "cross-volume input"); Write(crossTarget, "cross-volume existing");
        files.ForceCopyMove = true;
        Observer crossObserver; crossObserver.OverwriteResponse = IDB_RENAMECONFLICT;
        CFileOperationExecutionState crossState;
        result = ExecuteMoveFileW(crossObserver, crossSource, crossTarget, crossState);
        Require(result.success && !files.FileExists(crossSource.c_str()) && Read(crossTarget) == "cross-volume existing", "copy-delete move success");
        Write(crossSource, "preserve failed source"); files.FailTransfer = true;
        result = ExecuteMoveFileW(crossObserver, crossSource, crossTarget, crossState);
        Require(result.skipped && Read(crossSource) == "preserve failed source", "failed copy-delete move keeps source");
        files.FailTransfer = files.ForceCopyMove = false;

        files.DeniedPath = targetDir + L"\\report-7.pdf";
        result = ExecuteCopyFileW(all, source, target, allState);
        Require(result.skipped && !files.FileExists((targetDir + L"\\report-8.pdf").c_str()), "access errors are not treated as free names");
        files.DeniedPath.clear();
        Observer cancelled; cancelled.CancelAfter = 2;
        sally::conflicts::NumberedTarget numbered(target);
        std::wstring candidate;
        Require(numbered.FindAvailable(files, cancelled, candidate).errorCode == ERROR_CANCELLED, "number search is cancellable");

        auto deep = folder(L"long-unicode");
        for (int i = 0; i < 6; ++i)
        {
            deep += L"\\" + std::wstring(45, L'界');
            Require(files.CreateDirectory(deep.c_str()).success, "long path directory");
        }
        const auto unicodeSource = deep + L"\\秘密-😀.txt", unicodeTarget = deep + L"\\資料-😀.txt";
        Write(unicodeSource, "unicode input"); Write(unicodeTarget, "unicode existing");
        Observer unicode; unicode.OverwriteResponse = IDB_RENAMECONFLICT;
        CFileOperationExecutionState unicodeState;
        result = ExecuteCopyFileW(unicode, unicodeSource, unicodeTarget, unicodeState);
        Require(result.success && Read(deep + L"\\資料-😀-1.txt") == "unicode input" && Read(unicodeTarget) == "unicode existing", "Unicode and long path transfer");
        const auto stressDir = folder(L"allocation-stress");
        const auto stressInput = stressDir + L"\\input.txt", stressTarget = stressDir + L"\\target.txt";
        Write(stressInput, "stress input"); Write(stressTarget, "stress original");
        DWORD handlesBefore = 0, handlesAfter = 0;
        Require(GetProcessHandleCount(GetCurrentProcess(), &handlesBefore) != FALSE, "capture handle baseline");
#ifdef _DEBUG
        sally::debug_heap::Checkpoint stressCheckpoint;
        Require(stressCheckpoint.Capture(), "capture stress allocation baseline");
#endif
        {
            NativeFiles stressFiles;
            struct RestoreFileSystem
            {
                IFileSystem* Previous;
                ~RestoreFileSystem() { gFileSystem = Previous; }
            } restore{gFileSystem};
            gFileSystem = &stressFiles;
            stressFiles.RaceTarget = stressDir + L"\\target-1.txt";
            for (int iteration = 0; iteration < 1000; ++iteration)
            {
                Observer observer;
                observer.OverwriteResponse = iteration % 2 ? IDB_RENAMECONFLICT : IDB_RENAMEALLCONFLICTS;
                CFileOperationExecutionState state;
                stressFiles.RaceInjected = iteration % 4 != 0;
                const auto copied = ExecuteCopyFileW(observer, stressInput, stressTarget, state);
                Require(copied.success && !copied.skipped && Read(copied.TargetPathW) == "stress input", "stress copy completed");
                Require(stressFiles.DeleteFile(copied.TargetPathW.c_str()).success, "remove owned stress copy");
                if (iteration % 4 == 0)
                    Require(stressFiles.DeleteFile(stressFiles.RaceTarget.c_str()).success, "remove owned competing-copy fixture");
                if (iteration % 10 == 0)
                {
                    stressFiles.FailTransfer = true;
                    const auto failed = ExecuteCopyFileW(observer, stressInput, stressTarget, state);
                    Require(failed.skipped && stressFiles.FileExists(stressInput.c_str()), "stress failure retains source");
                    stressFiles.FailTransfer = false;
                    Observer cancelledObserver;
                    cancelledObserver.Cancel();
                    Require(!ExecuteMoveFileW(cancelledObserver, stressInput, stressTarget, state).success, "stress cancellation");
                }
                stressFiles.RaceInjected = iteration % 4 != 0;
                stressFiles.ForceCopyMove = iteration % 3 == 0;
                const auto moved = ExecuteMoveFileW(observer, stressInput, stressTarget, state);
                Require(moved.success && !moved.skipped && !stressFiles.FileExists(stressInput.c_str()), "stress move completed");
                Require(stressFiles.DeleteFile(moved.TargetPathW.c_str()).success, "remove owned stress move");
                if (iteration % 4 == 0)
                    Require(stressFiles.DeleteFile(stressFiles.RaceTarget.c_str()).success, "remove owned competing-move fixture");
                Write(stressInput, "stress input");
            }
        }
#ifdef _DEBUG
        const auto stressAudit = sally::debug_heap::Collect(stressCheckpoint);
        Require(stressAudit.Complete && stressAudit.Blocks == 0, "conflict stress must leave no live CRT allocations");
        Require(_CrtCheckMemory() != FALSE, "stress leaves the CRT heap consistent");
#endif
        Require(GetProcessHandleCount(GetCurrentProcess(), &handlesAfter) != FALSE && handlesBefore == handlesAfter,
                "conflict stress must leave no open handles");
        Require(Read(stressTarget) == "stress original", "stress preserves existing destination");
        std::cout << "PASS: 2,000 copy/move transfers plus failure/cancellation/race paths; no net handle growth";
#ifdef _DEBUG
        std::cout << " and no live CRT allocations";
#endif
        std::cout << "\n";
        std::cout << "PASS: numbered names, one/all scope, case-insensitive and directory collisions, races, copy/move, copy-delete failure, read-only originals, cancellation, access errors, Unicode and long paths\n";
        return 0;
    }
    catch (const std::exception& error)
    {
        std::cerr << error.what() << " (Windows error " << GetLastError() << ")\n";
        return 1;
    }
}
