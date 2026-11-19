// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once
#include <windows.h>
#include <atomic>
#include <functional>
#include <string>
#include <vector>

namespace salcrypt
{
    enum class Method
    {
        AesGcm = 1,
        ChaCha = 2,
        SevenZip = 3,
        Zip = 4
    };
    // Passwords are never stored in configuration or sent on process command lines.
    struct Secret
    {
        std::vector<char> bytes;
        ~Secret()
        {
            if (!bytes.empty())
                SecureZeroMemory(bytes.data(), bytes.size());
        }
        Secret() = default;
        Secret(const Secret&) = delete;
        Secret& operator=(const Secret&) = delete;
    };
    using Progress = std::function<bool(unsigned long long, unsigned long long)>;
    void Transform(const std::wstring& cryptoDll, const std::wstring& source,
                   const std::wstring& destination, const Secret& password,
                   Method method, bool decrypt, const Progress& progress);
    // Decrypts to a discard sink, checking every tag and the terminal record.
    void Verify(const std::wstring& cryptoDll, const std::wstring& source,
                const Secret& password, const Progress& progress, const unsigned char* expectedHash = nullptr);
    struct Fingerprint
    {
        BY_HANDLE_FILE_INFORMATION info{};
        unsigned char hash[32]{};
    };
    Fingerprint Identify(const std::wstring& path, const Progress& progress);
    // Locks against writers, compares file identity/content, then deletes by handle.
    void DeleteVerifiedOriginal(const std::wstring& path, const Fingerprint& original,
                                const Progress& progress);
    void DeleteVerifiedDirectory(const std::wstring& path, const Fingerprint& original);
    std::wstring Quote(const std::wstring& argument);
} // namespace salcrypt
