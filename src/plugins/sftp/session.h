// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once
#include <winsock2.h>
#include <windows.h>
#include <libssh2.h>
#include <libssh2_sftp.h>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <string>
#include <vector>

namespace sally::sftp
{
using Cancel = const std::atomic<bool>&;
struct Endpoint
{
    std::wstring host, user;
    unsigned port = 22;
    std::wstring Authority() const;
};

struct Entry
{
    std::wstring name;
    std::uint64_t size = 0;
    std::uint32_t modified = 0;
    bool directory = false;
    bool link = false;
};

std::string Utf8(const std::wstring& value);
std::wstring Wide(const std::string& value);
bool ValidLocalName(const std::wstring& name);
std::wstring RemoteJoin(const std::wstring& directory, const std::wstring& name);

class Session
{
public:
    Session() = default;
    Session(const Session&) = delete;
    Session& operator=(const Session&) = delete;
    ~Session();

    std::wstring Handshake(const Endpoint& endpoint, Cancel cancel);
    void Authenticate(const Endpoint& endpoint, const std::wstring& password,
                      const std::wstring& keyFile, Cancel cancel);
    std::wstring Home(Cancel cancel);
    std::vector<Entry> List(const std::wstring& path, Cancel cancel);
    void Download(const std::wstring& remote, const std::wstring& local, Cancel cancel);
    bool Ready() const noexcept { return Sftp != nullptr; }

private:
    using Deadline = std::chrono::steady_clock::time_point;
    SOCKET Socket = INVALID_SOCKET;
    LIBSSH2_SESSION* Ssh = nullptr;
    LIBSSH2_SFTP* Sftp = nullptr;
    LIBSSH2_SFTP_HANDLE* ActiveHandle = nullptr;
    void Wait(Cancel cancel, Deadline deadline);
    void Check(int result, const char* action);
    void CloseRemoteHandle(Cancel cancel);
    void Reset() noexcept;
};
}
