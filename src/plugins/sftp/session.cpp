// SPDX-License-Identifier: GPL-2.0-or-later
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include "session.h"
#include <ws2tcpip.h>
#include <objbase.h>
#include <array>
#include <memory>
#include <stdexcept>

namespace sally::sftp
{
namespace
{
using Clock = std::chrono::steady_clock;
auto Timeout() { return Clock::now() + std::chrono::seconds(30); }
void CheckCancel(Cancel cancel)
{
    if (cancel)
        throw std::runtime_error("Cancelled.");
}

struct File
{
    HANDLE handle = INVALID_HANDLE_VALUE;
    ~File() { if (handle != INVALID_HANDLE_VALUE) ::CloseHandle(handle); }
};
struct SecretBytes
{
    std::string value;
    ~SecretBytes() { if (!value.empty()) SecureZeroMemory(value.data(), value.size()); }
};

std::wstring LocalPath(const std::wstring& path)
{
    if (path.compare(0, 4, L"\\\\?\\") == 0)
        return path;
    if (path.compare(0, 2, L"\\\\") == 0)
        return L"\\\\?\\UNC\\" + path.substr(2);
    return L"\\\\?\\" + path;
}
}

std::string Utf8(const std::wstring& value)
{
    if (value.empty()) return {};
    const int count = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
        static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    if (!count) throw std::runtime_error("Invalid Unicode text.");
    std::string result(count, '\0');
    WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
        static_cast<int>(value.size()), result.data(), count, nullptr, nullptr);
    return result;
}

std::wstring Wide(const std::string& value)
{
    if (value.empty()) return {};
    const int count = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(),
        static_cast<int>(value.size()), nullptr, 0);
    if (!count) throw std::runtime_error("The server returned a name that is not valid UTF-8.");
    std::wstring result(count, L'\0');
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(),
        static_cast<int>(value.size()), result.data(), count);
    return result;
}

std::wstring Endpoint::Authority() const
{
    return L"//" + user + L"@" + (host.find(L':') == std::wstring::npos ? host : L"[" + host + L"]") +
           L":" + std::to_wstring(port);
}

std::wstring RemoteJoin(const std::wstring& directory, const std::wstring& name)
{
    return directory + (directory.back() == L'/' ? L"" : L"/") + name;
}

bool ValidLocalName(const std::wstring& name)
{
    if (name.empty() || name.size() > 255 || name.back() == L'.' || name.back() == L' ' ||
        name.find_first_of(L"\\/:*?\"<>|") != std::wstring::npos)
        return false;
    for (wchar_t c : name)
        if (c < 32) return false;
    std::wstring stem = name.substr(0, name.find(L'.'));
    while (!stem.empty() && stem.back() == L' ') stem.pop_back();
    if (!_wcsicmp(stem.c_str(), L"CON") || !_wcsicmp(stem.c_str(), L"PRN") ||
        !_wcsicmp(stem.c_str(), L"AUX") || !_wcsicmp(stem.c_str(), L"NUL") ||
        !_wcsicmp(stem.c_str(), L"CONIN$") || !_wcsicmp(stem.c_str(), L"CONOUT$"))
        return false;
    return !(stem.size() == 4 && (!_wcsnicmp(stem.c_str(), L"COM", 3) ||
            !_wcsnicmp(stem.c_str(), L"LPT", 3)) &&
            ((stem[3] >= L'0' && stem[3] <= L'9') || wcschr(L"\u00b9\u00b2\u00b3", stem[3])));
}

Session::~Session() { Reset(); }

void Session::Reset() noexcept
{
    if (Socket != INVALID_SOCKET)
        shutdown(Socket, SD_BOTH);
    // libssh2_sftp_shutdown() does not release open file or directory handles.
    if (ActiveHandle)
    {
        libssh2_sftp_close_handle(ActiveHandle);
        ActiveHandle = nullptr;
    }
    if (Sftp) { libssh2_sftp_shutdown(Sftp); Sftp = nullptr; }
    if (Ssh) { libssh2_session_free(Ssh); Ssh = nullptr; }
    if (Socket != INVALID_SOCKET)
    {
        closesocket(Socket);
        Socket = INVALID_SOCKET;
    }
}

void Session::Wait(Cancel cancel, Deadline deadline)
{
    if (cancel)
    {
        Reset();
        CheckCancel(cancel);
    }
    if (Clock::now() >= deadline)
    {
        Reset();
        throw std::runtime_error("The server timed out.");
    }
    const int directions = libssh2_session_block_directions(Ssh);
    fd_set read{}, write{};
    if (!directions || (directions & LIBSSH2_SESSION_BLOCK_INBOUND)) FD_SET(Socket, &read);
    if (!directions || (directions & LIBSSH2_SESSION_BLOCK_OUTBOUND)) FD_SET(Socket, &write);
    timeval time{0, 100000};
    if (select(0, &read, &write, nullptr, &time) == SOCKET_ERROR)
    {
        Reset();
        throw std::runtime_error("Waiting for the SSH socket failed.");
    }
}

void Session::Check(int result, const char* action)
{
    if (result < 0)
        throw std::runtime_error(std::string(action) + " (SSH error " + std::to_string(result) +
            (Sftp && result == LIBSSH2_ERROR_SFTP_PROTOCOL ?
             ", SFTP status " + std::to_string(libssh2_sftp_last_error(Sftp)) : "") + ").");
}

std::wstring Session::Handshake(const Endpoint& endpoint, Cancel cancel)
{
    ADDRINFOW hints{};
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    ADDRINFOW* raw = nullptr;
    if (GetAddrInfoW(endpoint.host.c_str(), std::to_wstring(endpoint.port).c_str(), &hints, &raw))
        throw std::runtime_error("Could not resolve the SSH host.");
    const std::unique_ptr<ADDRINFOW, decltype(&FreeAddrInfoW)> addresses(raw, FreeAddrInfoW);
    const auto deadline = Timeout();
    for (const ADDRINFOW* address = raw; address; address = address->ai_next)
    {
        CheckCancel(cancel);
        if (Clock::now() >= deadline) break;
        Socket = socket(address->ai_family, address->ai_socktype, address->ai_protocol);
        if (Socket == INVALID_SOCKET) continue;
        u_long enabled = 1;
        bool connected = false;
        if (ioctlsocket(Socket, FIONBIO, &enabled) == 0)
        {
            connected = connect(Socket, address->ai_addr, static_cast<int>(address->ai_addrlen)) == 0;
            if (!connected && WSAGetLastError() == WSAEWOULDBLOCK)
            {
                while (Clock::now() < deadline)
                {
                    CheckCancel(cancel);
                    fd_set write{}, errors{};
                    FD_SET(Socket, &write);
                    FD_SET(Socket, &errors);
                    timeval time{0, 100000};
                    const int ready = select(0, nullptr, &write, &errors, &time);
                    if (ready == 0) continue;
                    int error = 0, length = sizeof(error);
                    connected = ready > 0 && FD_ISSET(Socket, &write) &&
                        getsockopt(Socket, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&error), &length) == 0 && error == 0;
                    break;
                }
            }
        }
        if (connected) break;
        closesocket(Socket);
        Socket = INVALID_SOCKET;
    }
    if (Socket == INVALID_SOCKET)
        throw std::runtime_error("Could not connect to the SSH host.");

    Ssh = libssh2_session_init();
    if (!Ssh) throw std::runtime_error("Could not initialize SSH.");
    libssh2_session_set_blocking(Ssh, 0);
    auto prefer = [&](int kind, const char* algorithms)
    { Check(libssh2_session_method_pref(Ssh, kind, algorithms), "Could not configure SSH algorithms"); };
    prefer(LIBSSH2_METHOD_HOSTKEY, "ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,rsa-sha2-512,rsa-sha2-256");
    // libssh2 1.11.1's WinCNG ECDH replaces an allocated bignum when deriving
    // the shared secret. Use SHA-2 DH key exchange until the backend is upgraded.
    prefer(LIBSSH2_METHOD_KEX, "diffie-hellman-group16-sha512,diffie-hellman-group14-sha256");
    for (const int direction : {LIBSSH2_METHOD_CRYPT_CS, LIBSSH2_METHOD_CRYPT_SC})
        prefer(direction, "aes256-ctr,aes192-ctr,aes128-ctr");
    for (const int direction : {LIBSSH2_METHOD_MAC_CS, LIBSSH2_METHOD_MAC_SC})
        prefer(direction, "hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha2-256,hmac-sha2-512");
    int result;
    while ((result = libssh2_session_handshake(Ssh, Socket)) == LIBSSH2_ERROR_EAGAIN)
        Wait(cancel, deadline);
    Check(result, "SSH handshake failed");
    const auto* hash = reinterpret_cast<const unsigned char*>(libssh2_hostkey_hash(Ssh, LIBSSH2_HOSTKEY_HASH_SHA256));
    if (!hash) throw std::runtime_error("Could not fingerprint the server host key.");
    std::wstring fingerprint;
    constexpr wchar_t hex[] = L"0123456789ABCDEF";
    for (unsigned i = 0; i < 32; ++i)
    {
        fingerprint += hex[hash[i] >> 4];
        fingerprint += hex[hash[i] & 15];
    }
    return fingerprint;
}

void Session::Authenticate(const Endpoint& endpoint, const std::wstring& password,
                           const std::wstring& keyFile, Cancel cancel)
{
    const auto user = Utf8(endpoint.user);
    const SecretBytes secret{Utf8(password)};
    SecretBytes key;
    if (!keyFile.empty())
    {
        File file;
        file.handle = CreateFileW(keyFile.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        LARGE_INTEGER size{};
        if (file.handle == INVALID_HANDLE_VALUE || !GetFileSizeEx(file.handle, &size) ||
            size.QuadPart < 1 || size.QuadPart > 1024 * 1024)
            throw std::runtime_error("Could not open the private key file.");
        key.value.resize(static_cast<size_t>(size.QuadPart));
        DWORD read = 0;
        if (!ReadFile(file.handle, key.value.data(), static_cast<DWORD>(key.value.size()), &read, nullptr) ||
            read != key.value.size())
            throw std::runtime_error("Could not read the private key file.");
    }
    const auto deadline = Timeout();
    int result;
    do
    {
        CheckCancel(cancel);
        result = keyFile.empty()
            ? libssh2_userauth_password_ex(Ssh, user.data(), static_cast<unsigned>(user.size()),
                secret.value.data(), static_cast<unsigned>(secret.value.size()), nullptr)
            : libssh2_userauth_publickey_frommemory(Ssh, user.data(), user.size(), nullptr, 0,
                key.value.data(), key.value.size(), secret.value.c_str());
        if (result == LIBSSH2_ERROR_EAGAIN) Wait(cancel, deadline);
    } while (result == LIBSSH2_ERROR_EAGAIN);
    Check(result, "Authentication failed");
    while (!(Sftp = libssh2_sftp_init(Ssh)))
    {
        result = libssh2_session_last_errno(Ssh);
        if (result != LIBSSH2_ERROR_EAGAIN)
            throw std::runtime_error("The server could not open an SFTP session.");
        Wait(cancel, deadline);
    }
}

std::wstring Session::Home(Cancel cancel)
{
    std::array<char, 32768> path{};
    const auto deadline = Timeout();
    int result;
    while ((result = libssh2_sftp_realpath(Sftp, ".", path.data(), static_cast<unsigned>(path.size()))) == LIBSSH2_ERROR_EAGAIN)
        Wait(cancel, deadline);
    Check(result, "Could not resolve the remote home directory");
    if (!result || path[0] != '/') throw std::runtime_error("The server returned an invalid home directory.");
    return Wide(std::string(path.data(), result));
}

void Session::CloseRemoteHandle(Cancel cancel)
{
    const auto deadline = Timeout();
    int result;
    while ((result = libssh2_sftp_close_handle(ActiveHandle)) == LIBSSH2_ERROR_EAGAIN)
        Wait(cancel, deadline);
    ActiveHandle = nullptr;
    Check(result, "Could not close the remote file");
}

std::vector<Entry> Session::List(const std::wstring& path, Cancel cancel)
{
    const auto remote = Utf8(path);
    const auto deadline = Timeout();
    while (!(ActiveHandle = libssh2_sftp_opendir(Sftp, remote.c_str())))
    {
        const int error = libssh2_session_last_errno(Ssh);
        if (error != LIBSSH2_ERROR_EAGAIN) Check(error < 0 ? error : LIBSSH2_ERROR_SFTP_PROTOCOL, "Could not list the directory");
        Wait(cancel, deadline);
    }
    try
    {
        std::vector<Entry> entries;
        std::array<char, 32768> name{};
        for (;;)
        {
            CheckCancel(cancel);
            LIBSSH2_SFTP_ATTRIBUTES attrs{};
            const auto readDeadline = Timeout();
            int count;
            while ((count = libssh2_sftp_readdir_ex(ActiveHandle, name.data(), name.size(), nullptr, 0, &attrs)) == LIBSSH2_ERROR_EAGAIN)
                Wait(cancel, readDeadline);
            if (count == 0) break;
            Check(count, "Reading the SFTP listing failed");
            const std::string raw(name.data(), count);
            if (raw == "." || raw == "..") continue;
            if (raw.find_first_of(std::string("/\0", 2)) != std::string::npos)
                throw std::runtime_error("The server returned an invalid directory entry.");
            if (!(attrs.flags & LIBSSH2_SFTP_ATTR_PERMISSIONS))
                throw std::runtime_error("The server omitted the remote file type.");
            entries.push_back({Wide(raw), attrs.filesize, attrs.mtime,
                LIBSSH2_SFTP_S_ISDIR(attrs.permissions) != 0, LIBSSH2_SFTP_S_ISLNK(attrs.permissions) != 0});
        }
        CloseRemoteHandle(cancel);
        return entries;
    }
    catch (...)
    {
        // A cancelled nonblocking request may still own the session's packet state.
        if (ActiveHandle) Reset();
        throw;
    }
}

void Session::Download(const std::wstring& remotePath, const std::wstring& local, Cancel cancel)
{
    CheckCancel(cancel);
    const auto target = LocalPath(local);
    if (GetFileAttributesW(target.c_str()) != INVALID_FILE_ATTRIBUTES)
        throw std::runtime_error("A destination with this name already exists.");
    const auto remote = Utf8(remotePath);
    const auto deadline = Timeout();
    LIBSSH2_SFTP_ATTRIBUTES attrs{};
    int result;
    while ((result = libssh2_sftp_lstat(Sftp, remote.c_str(), &attrs)) == LIBSSH2_ERROR_EAGAIN)
        Wait(cancel, deadline);
    Check(result, "Could not inspect remote file");
    if (!(attrs.flags & LIBSSH2_SFTP_ATTR_PERMISSIONS) || !LIBSSH2_SFTP_S_ISREG(attrs.permissions))
        throw std::runtime_error("Only regular files can be downloaded.");
    GUID id{};
    wchar_t guid[40]{};
    if (FAILED(CoCreateGuid(&id)) || !StringFromGUID2(id, guid, _countof(guid)))
        throw std::runtime_error("Could not reserve a temporary file name.");
    const auto temp = target.substr(0, target.find_last_of(L'\\') + 1) + L".sally-sftp-" + guid;
    File file;
    file.handle = CreateFileW(temp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file.handle == INVALID_HANDLE_VALUE)
        throw std::runtime_error("Could not create a temporary file in the destination.");
    try
    {
        const auto openDeadline = Timeout();
        while (!(ActiveHandle = libssh2_sftp_open(Sftp, remote.c_str(), LIBSSH2_FXF_READ, 0)))
        {
            const int error = libssh2_session_last_errno(Ssh);
            if (error != LIBSSH2_ERROR_EAGAIN) Check(error < 0 ? error : LIBSSH2_ERROR_SFTP_PROTOCOL, "Could not open the remote file");
            Wait(cancel, openDeadline);
        }
        std::array<char, 65536> bytes{};
        std::uint64_t received = 0;
        for (;;)
        {
            CheckCancel(cancel);
            const auto readDeadline = Timeout();
            ssize_t count;
            while ((count = libssh2_sftp_read(ActiveHandle, bytes.data(), bytes.size())) == LIBSSH2_ERROR_EAGAIN)
                Wait(cancel, readDeadline);
            if (count == 0) break;
            Check(static_cast<int>(count), "Download failed");
            DWORD written = 0;
            if (!WriteFile(file.handle, bytes.data(), static_cast<DWORD>(count), &written, nullptr) || written != count)
                throw std::runtime_error("Writing the local file failed.");
            received += written;
        }
        if ((attrs.flags & LIBSSH2_SFTP_ATTR_SIZE) && received != attrs.filesize)
            throw std::runtime_error("The remote file size changed during download.");
        CloseRemoteHandle(cancel);
        CheckCancel(cancel);
        ::CloseHandle(file.handle);
        file.handle = INVALID_HANDLE_VALUE;
        if (!MoveFileExW(temp.c_str(), target.c_str(), MOVEFILE_WRITE_THROUGH))
            throw std::runtime_error("Could not publish the downloaded file. Existing files are never overwritten.");
    }
    catch (...)
    {
        if (ActiveHandle) Reset();
        if (file.handle != INVALID_HANDLE_VALUE)
        {
            ::CloseHandle(file.handle);
            file.handle = INVALID_HANDLE_VALUE;
        }
        DeleteFileW(temp.c_str());
        throw;
    }
}
}
