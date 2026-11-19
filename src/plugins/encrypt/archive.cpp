// SPDX-License-Identifier: GPL-2.0-or-later
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include "archive.h"
#include "unicodepath.h"
#include <bcrypt.h>
#include <sddl.h>
#include <memory>
#include <stdexcept>
#include <cstring>

namespace salcrypt
{
    namespace
    {
        void Check(bool value, const char* error)
        {
            if (!value)
                throw std::runtime_error(error);
        }
        std::wstring Extended(const std::wstring& p)
        {
            std::wstring v;
            Check(salamander::unicode::ExtendedPath(p, v), "Invalid archive path.");
            return v;
        }
        struct Handle
        {
            HANDLE h = nullptr;
            ~Handle()
            {
                if (h && h != INVALID_HANDLE_VALUE)
                    CloseHandle(h);
            }
        };
        void Poll(const Progress& p)
        {
            if (p && !p(0, 0))
                throw std::runtime_error("Operation cancelled.");
        }
        void Publish(const std::wstring& source, const std::wstring& destination, const Progress& p)
        {
            // Antivirus/indexers can briefly hold freshly closed archive outputs.
            // A retry never permits replacing another file or directory.
            for (unsigned attempt = 0;; ++attempt)
            {
                Poll(p);
                if (MoveFileExW(source.c_str(), destination.c_str(), MOVEFILE_WRITE_THROUGH))
                    return;
                const DWORD error = GetLastError();
                if (attempt == 39 || (error != ERROR_SHARING_VIOLATION && error != ERROR_LOCK_VIOLATION && error != ERROR_ACCESS_DENIED))
                    throw std::runtime_error("Cannot publish output (Windows error " + std::to_string(error) + "). Destination may already exist. Originals were preserved.");
                Sleep(50);
            }
        }
        // Private workspace lives on the destination volume. Cleanup never follows links.
        void RemoveTree(const std::wstring& directory)
        {
            WIN32_FIND_DATAW data{};
            HANDLE search = FindFirstFileW((directory + L"\\*").c_str(), &data);
            if (search != INVALID_HANDLE_VALUE)
            {
                do
                {
                    if (!wcscmp(data.cFileName, L".") || !wcscmp(data.cFileName, L".."))
                        continue;
                    const auto path = directory + L"\\" + data.cFileName;
                    if (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
                    {
                        if (!(data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT))
                            RemoveTree(path);
                        else
                            RemoveDirectoryW(path.c_str());
                    }
                    else
                    {
                        SetFileAttributesW(path.c_str(), FILE_ATTRIBUTE_NORMAL);
                        DeleteFileW(path.c_str());
                    }
                } while (FindNextFileW(search, &data));
                FindClose(search);
            }
            RemoveDirectoryW(directory.c_str());
        }
        struct Workspace
        {
            std::wstring directory;
            explicit Workspace(const std::wstring& destination)
            {
                auto slash = destination.find_last_of(L'\\');
                Check(slash != std::wstring::npos, "Output needs an absolute directory.");
                unsigned char random[16];
                Check(BCryptGenRandom(nullptr, random, sizeof random, BCRYPT_USE_SYSTEM_PREFERRED_RNG) >= 0, "Random generator failed.");
                directory = destination.substr(0, slash + 1) + L".salcrypt-";
                for (auto b : random)
                {
                    directory += L"0123456789abcdef"[b >> 4];
                    directory += L"0123456789abcdef"[b & 15];
                }
                PSECURITY_DESCRIPTOR sd = nullptr;
                Check(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;OW)", SDDL_REVISION_1, &sd, nullptr) != FALSE, "Cannot create private archive permissions.");
                SECURITY_ATTRIBUTES sa{sizeof sa, sd, FALSE};
                BOOL created = CreateDirectoryW(directory.c_str(), &sa);
                LocalFree(sd);
                Check(created != FALSE, "Cannot create private archive workspace.");
            }
            ~Workspace() { RemoveTree(directory); }
        };
        void WriteAll(HANDLE h, const void* data, DWORD n)
        {
            const auto* p = static_cast<const char*>(data);
            while (n)
            {
                DWORD done = 0;
                Check(WriteFile(h, p, n, &done, nullptr) != FALSE && done, "Cannot supply archive input.");
                n -= done;
                p += done;
            }
        }
        void Run(const std::wstring& executable, const std::wstring& args, const std::wstring& cwd, const Secret& pw, const Progress& p)
        {
            Poll(p);
            // The explicit inherited handle list prevents leaking Salamander's other handles.
            SECURITY_ATTRIBUTES sa{sizeof sa, nullptr, TRUE};
            Handle input, write, log, diagnostics;
            Check(CreatePipe(&input.h, &write.h, &sa, 8192) != FALSE, "Cannot create private password pipe.");
            SetHandleInformation(write.h, HANDLE_FLAG_INHERIT, 0);
            Check(CreatePipe(&diagnostics.h, &log.h, &sa, 8192) != FALSE, "Cannot create archive diagnostic pipe.");
            SetHandleInformation(diagnostics.h, HANDLE_FLAG_INHERIT, 0);
            SIZE_T bytes = 0;
            InitializeProcThreadAttributeList(nullptr, 1, 0, &bytes);
            std::vector<unsigned char> storage(bytes);
            auto attributes = reinterpret_cast<PPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
            Check(InitializeProcThreadAttributeList(attributes, 1, 0, &bytes) != FALSE, "Cannot initialize archive process.");
            struct Attributes
            {
                PPROC_THREAD_ATTRIBUTE_LIST p;
                ~Attributes() { DeleteProcThreadAttributeList(p); }
            } attributeGuard{attributes};
            HANDLE inherited[] = {input.h, log.h};
            Check(UpdateProcThreadAttribute(attributes, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherited, sizeof inherited, nullptr, nullptr) != FALSE, "Cannot restrict archive process handles.");
            STARTUPINFOEXW si{};
            si.StartupInfo.cb = sizeof si;
            si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
            si.StartupInfo.hStdInput = input.h;
            si.StartupInfo.hStdOutput = log.h;
            si.StartupInfo.hStdError = log.h;
            si.lpAttributeList = attributes;
            PROCESS_INFORMATION pi{};
            std::wstring command = Quote(executable) + L" " + args + L" -sccUTF-8 -bso0 -bsp0 -bse1";
            Check(CreateProcessW(executable.c_str(), command.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT, nullptr, cwd.empty() ? nullptr : cwd.c_str(), &si.StartupInfo, &pi) != FALSE,
                  "Cannot start 7-Zip. Install the encryption archive runtime.");
            Handle process, thread;
            process.h = pi.hProcess;
            thread.h = pi.hThread;
            CloseHandle(input.h);
            input.h = nullptr;
            CloseHandle(log.h);
            log.h = nullptr;
            try
            {
                // 7-Zip -p prompts through stdin. -sccUTF-8 also selects input encoding.
                // Two lines cover password confirmation; passwords never enter argv or disk.
                WriteAll(write.h, pw.bytes.data(), static_cast<DWORD>(pw.bytes.size()));
                WriteAll(write.h, "\n", 1);
                WriteAll(write.h, pw.bytes.data(), static_cast<DWORD>(pw.bytes.size()));
                WriteAll(write.h, "\n", 1);
                CloseHandle(write.h);
                write.h = nullptr;
                std::string diagnostic;
                auto drain = [&]
                {
                    DWORD available = 0;
                    while (PeekNamedPipe(diagnostics.h, nullptr, 0, nullptr, &available, nullptr) && available)
                    {
                        char buffer[2048];
                        DWORD n = 0;
                        if (!ReadFile(diagnostics.h, buffer, (std::min)(available, static_cast<DWORD>(sizeof buffer)), &n, nullptr) || !n)
                            break;
                        if (diagnostic.size() < 16384)
                            diagnostic.append(buffer, (std::min)(static_cast<size_t>(n), 16384 - diagnostic.size()));
                    }
                };
                while (WaitForSingleObject(process.h, 100) == WAIT_TIMEOUT)
                {
                    drain();
                    Poll(p);
                }
                drain();
                DWORD exit = 1;
                if (!GetExitCodeProcess(process.h, &exit) || exit != 0)
                    throw std::runtime_error("7-Zip operation " + std::string(1, static_cast<char>(args[0])) + " failed (exit " + std::to_string(exit) + "). Originals were preserved.\n" + diagnostic);
            }
            catch (...)
            {
                TerminateProcess(process.h, 2);
                WaitForSingleObject(process.h, 5000);
                throw;
            }
        }
    } // namespace
    Fingerprint Archive(const std::wstring& executable, const std::wstring& sourceDirectory, const std::vector<std::wstring>& names,
                        const std::wstring& destination, const Secret& pw, Method method, const Progress& p, const Selection* originals)
    {
        Check(!names.empty() && !pw.bytes.empty() && (method == Method::SevenZip || method == Method::Zip), "Select files and enter a password.");
        if (method == Method::Zip)
        {
            Check(pw.bytes.size() <= 99, "ZIP AES passwords are limited to 99 ASCII characters by this archive engine. Use 7z for longer or Unicode passwords.");
            for (auto c : pw.bytes)
                Check(static_cast<unsigned char>(c) >= 32 && static_cast<unsigned char>(c) <= 126, "ZIP AES requires an ASCII password in this archive engine. Use 7z for Unicode passwords.");
        }
        const auto target = Extended(destination);
        auto collected = originals ? Selection() : Collect(sourceDirectory, names, p);
        const auto& entries = originals ? *originals : collected;
        ValidateDestination(entries, target.substr(0, target.find_last_of(L'\\') + 1));
        Check(GetFileAttributesW(target.c_str()) == INVALID_FILE_ATTRIBUTES, "Output archive already exists. Choose a new name.");
        Workspace workspace(target);
        const auto snapshot = workspace.directory + L"\\input";
        MakePrivateDirectory(snapshot);
        const auto list = workspace.directory + L"\\files.txt";
        Handle file;
        file.h = CreateFileW(list.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
        Check(file.h != INVALID_HANDLE_VALUE, "Cannot write archive file list.");
        for (const auto& entry : entries)
        {
            Poll(p);
            const auto path = snapshot + L"\\" + entry.relative;
            if (entry.directory)
            {
                MakePrivateDirectory(path);
                continue;
            }
            Handle source, copy;
            source.h = CreateFileW(Extended(sourceDirectory + L"\\" + entry.relative).c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
            copy.h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
            Check(source.h != INVALID_HANDLE_VALUE && copy.h != INVALID_HANDLE_VALUE, "Cannot create private archive snapshot.");
            struct CopyBuffer : std::vector<unsigned char>
            {
                using std::vector<unsigned char>::vector;
                ~CopyBuffer() { SecureZeroMemory(data(), size()); }
            } buffer(1024 * 1024);
            unsigned long long done = 0, total = (static_cast<unsigned long long>(entry.identity.info.nFileSizeHigh) << 32) | entry.identity.info.nFileSizeLow;
            for (;;)
            {
                if (p && !p(done, total))
                    throw std::runtime_error("Operation cancelled.");
                DWORD n = 0;
                Check(ReadFile(source.h, buffer.data(), static_cast<DWORD>(buffer.size()), &n, nullptr) != FALSE, "Cannot read archive input.");
                if (!n)
                    break;
                WriteAll(copy.h, buffer.data(), n);
                done += n;
                SecureZeroMemory(buffer.data(), n);
            }
            FILETIME created{}, accessed{}, modified{};
            Check(GetFileTime(source.h, &created, &accessed, &modified) && SetFileTime(copy.h, &created, &accessed, &modified), "Cannot preserve input file timestamps.");
            CloseHandle(copy.h);
            copy.h = nullptr;
            const auto actual = Identify(path, p);
            Check(memcmp(actual.hash, entry.identity.hash, 32) == 0, "Selected file changed while creating the snapshot. Originals were preserved.");
        }
        for (const auto& name : names)
        {
            std::string utf8;
            // Absolute operands retain each selected root's basename in 7z/ZIP.
            // Avoid making the long snapshot path a process current directory:
            // CreateProcess rejects long current directories even for Unicode.
            Check(salamander::unicode::WideToUtf8(snapshot + L"\\" + name, utf8), "Invalid Unicode file name.");
            WriteAll(file.h, utf8.data(), static_cast<DWORD>(utf8.size()));
            WriteAll(file.h, "\n", 1);
        }
        CloseHandle(file.h);
        file.h = nullptr;
        const bool zip = method == Method::Zip;
        const auto archive = workspace.directory + (zip ? L"\\encrypted.zip" : L"\\encrypted.7z");
        const std::wstring args = zip ? L"a -tzip -mem=AES256 -mx=5 -mcu=on " : L"a -t7z -mhe=on -mx=5 ";
        Run(executable, args + L"-p -scsUTF-8 -spd " + Quote(archive) + L" " + Quote(L"@" + list), L"", pw, p);
        // In read mode, bare -p means an explicitly empty password. Omit it to
        // request the password from stdin when the archive requires one.
        Run(executable, L"t " + Quote(archive), L"", pw, p);
        if (originals)
        {
            const auto extracted = workspace.directory + L"\\verify";
            Run(executable, L"x -y -o" + Quote(extracted) + L" " + Quote(archive), L"", pw, p);
            for (const auto& entry : entries)
            {
                const auto path = extracted + L"\\" + entry.relative;
                if (entry.directory)
                    Check((GetFileAttributesW(path.c_str()) & FILE_ATTRIBUTE_DIRECTORY) != 0 && GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES, "Archive lost a selected directory. Originals were preserved.");
                else
                {
                    const auto actual = Identify(path, p);
                    Check(memcmp(actual.hash, entry.identity.hash, 32) == 0, "Archive contents differ from the original. Originals were preserved.");
                }
            }
        }
        // Never replace an existing output, including one created while compression ran.
        auto fingerprint = Identify(archive, p);
        Poll(p);
        Publish(archive, target, p);
        return fingerprint;
    }
    void ExtractArchive(const std::wstring& executable, const std::wstring& source, const std::wstring& destination, const Secret& pw, const Progress& p)
    {
        const auto target = Extended(destination);
        Check(GetFileAttributesW(target.c_str()) == INVALID_FILE_ATTRIBUTES, "Extraction directory already exists. Choose a new output directory.");
        Workspace workspace(target);
        const auto extracted = workspace.directory + L"\\files";
        Run(executable, L"x -y -o" + Quote(extracted) + L" " + Quote(Extended(source)), L"", pw, p);
        Poll(p);
        Publish(extracted, target, p);
    }
} // namespace salcrypt
