// SPDX-License-Identifier: GPL-2.0-or-later
#include "session.h"
#include <algorithm>
#include <cstdio>
#include <stdexcept>
#include <thread>
#include "common/DebugHeapAudit.h"

using namespace sally::sftp;

void Require(bool condition, const char* message)
{
    if (!condition) throw std::runtime_error(message);
}

struct Runtime
{
    WSADATA data{};
    Runtime()
    {
        Require(WSAStartup(MAKEWORD(2, 2), &data) == 0, "WSAStartup failed");
        if (libssh2_init(0) != 0)
        {
            WSACleanup();
            throw std::runtime_error("libssh2_init failed");
        }
    }
    ~Runtime() { libssh2_exit(); WSACleanup(); }
};

int wmain(int argc, wchar_t** argv)
{
    if (argc != 5) return 2;
#if defined(_MSC_VER) && defined(_DEBUG)
    _CrtSetReportMode(_CRT_ASSERT, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_ASSERT, _CRTDBG_FILE_STDERR);
#endif
    try
    {
        Runtime runtime;
        const Endpoint endpoint{L"127.0.0.1", L"sally", static_cast<unsigned>(wcstoul(argv[1], nullptr, 10))};
        const std::wstring destination = argv[2];
        std::atomic<bool> cancel{false};
        Session session;
        Require(session.Handshake(endpoint, cancel) == argv[3], "Unexpected server fingerprint");
        session.Authenticate(endpoint, L"loopback-only-test", L"", cancel);
        Require(session.Home(cancel) == L"/", "Unexpected home directory");
        const auto entries = session.List(L"/", cancel);
        const std::wstring filename = L"Sally-\u6d4b\u8bd5.txt";
        Require(entries.size() == 4 && std::any_of(entries.begin(), entries.end(),
            [&](const Entry& item) { return item.name == filename && item.size > 0 && !item.directory; }), "Unicode listing failed");
        Require(session.List(L"/bulk", cancel).size() == 3000, "Large listing lost entries");
        session.Download(L"/" + filename, destination + L"\\" + filename, cancel);
        bool refused = false;
        try { session.Download(L"/slow.txt", destination + L"\\" + filename, cancel); }
        catch (const std::runtime_error&) { refused = true; }
        Require(refused, "Replaced an existing local file");
        refused = false;
        try { session.Download(L"/link", destination + L"\\forbidden", cancel); }
        catch (const std::runtime_error&) { refused = true; }
        Require(refused, "Followed a remote link as a download");
        Require(!ValidLocalName(L"..") && !ValidLocalName(L"a\\b") && !ValidLocalName(L"a:b") &&
                !ValidLocalName(L"COM1.txt") && ValidLocalName(filename), "Windows filename guard failed");

        Session keySession;
        Require(keySession.Handshake(endpoint, cancel) == argv[3], "Unexpected fingerprint before key authentication");
        keySession.Authenticate(endpoint, L"", argv[4], cancel);
        Require(keySession.List(L"/", cancel).size() == 4, "Private-key login failed");

#if defined(_MSC_VER) && defined(_DEBUG)
        // The CRT initializes process-wide thread support on first use.
        std::thread([] {}).join();
        sally::debug_heap::Checkpoint checkpoint;
        Require(checkpoint.Capture(), "Could not capture the Debug heap baseline");
#endif
        {
            Session cancelledSession;
            Require(cancelledSession.Handshake(endpoint, cancel) == argv[3], "Unexpected fingerprint");
            cancelledSession.Authenticate(endpoint, L"loopback-only-test", L"", cancel);
            std::thread stop([&] { std::this_thread::sleep_for(std::chrono::milliseconds(120)); cancel = true; });
            bool cancelled = false;
            try { cancelledSession.Download(L"/slow.txt", destination + L"\\cancelled.txt", cancel); }
            catch (const std::runtime_error&) { cancelled = true; }
            stop.join();
            Require(cancelled && cancel && !cancelledSession.Ready(), "Cancellation failed");
        }
#if defined(_MSC_VER) && defined(_DEBUG)
        const auto audit = sally::debug_heap::Collect(checkpoint, [](const char* report, void*)
        {
            DWORD written = 0;
            WriteFile(GetStdHandle(STD_ERROR_HANDLE), report, static_cast<DWORD>(strlen(report)), &written, nullptr);
        });
        Require(audit.Complete && audit.Blocks == 0, "Cancellation left live Debug CRT allocations");
#endif
        puts("SFTP fingerprint, password/key authentication, Unicode listing, 3000 entries, download, no overwrite and cancellation passed.");
        return 0;
    }
    catch (const std::exception& e)
    {
        fprintf(stderr, "%s\n", e.what());
        return 1;
    }
}
