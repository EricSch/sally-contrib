// SPDX-FileCopyrightText: 2026 Open Salamander Authors
// SPDX-License-Identifier: GPL-2.0-or-later

#pragma once

// precomp.h replaces new with the CRT debug allocator. Do not let that macro
// rewrite allocation expressions inside standard-library headers.
#pragma push_macro("new")
#undef new
#include <windows.h>
#include <limits.h>
#include <string>
#include <vector>
#pragma pop_macro("new")

// Explicit UTF-8/UTF-16 boundaries for code being migrated from ANSI Win32.
// Lengths are code units, not bytes or user-perceived characters. Output is
// cleared on failure and GetLastError() describes the failure.
namespace salamander
{
namespace unicode
{
inline bool Utf8ToWide(const std::string& input, std::wstring& output)
{
    output.clear();
    if (input.empty())
        return true;
    if (input.size() > INT_MAX)
    {
        SetLastError(ERROR_ARITHMETIC_OVERFLOW);
        return false;
    }
    const int length = static_cast<int>(input.size());
    const int required = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, input.data(), length, NULL, 0);
    if (required == 0)
        return false;
    std::wstring converted(required, L'\0');
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, input.data(), length, &converted[0], required) == 0)
        return false;
    output.swap(converted);
    return true;
}

inline bool WideToUtf8(const std::wstring& input, std::string& output)
{
    output.clear();
    if (input.empty())
        return true;
    if (input.size() > INT_MAX)
    {
        SetLastError(ERROR_ARITHMETIC_OVERFLOW);
        return false;
    }
    const int length = static_cast<int>(input.size());
    const int required = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, input.data(), length, NULL, 0, NULL, NULL);
    if (required == 0)
        return false;
    std::string converted(required, '\0');
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, input.data(), length, &converted[0], required, NULL, NULL) == 0)
        return false;
    output.swap(converted);
    return true;
}

// Resolve relative paths before adding the extended-length prefix. Callers
// must use the result only with Unicode filesystem APIs, not shell/UI APIs.
// Already extended paths retain their literal Win32 namespace semantics.
inline bool ExtendedPath(const std::wstring& input, std::wstring& output)
{
    // Permit input and output to refer to the same string.
    const std::wstring path(input);
    output.clear();
    if (path.empty() || path.find(L'\0') != std::wstring::npos)
    {
        SetLastError(ERROR_INVALID_NAME);
        return false;
    }
    if (path.compare(0, 4, L"\\\\?\\") == 0)
    {
        output = path;
        return true;
    }
    if (path.compare(0, 4, L"\\\\.\\") == 0)
    {
        SetLastError(ERROR_INVALID_NAME);
        return false;
    }
    DWORD capacity = GetFullPathNameW(path.c_str(), 0, NULL, NULL);
    if (capacity == 0)
        return false;
    for (;;)
    {
        std::vector<wchar_t> buffer(capacity);
        const DWORD length = GetFullPathNameW(path.c_str(), capacity, buffer.data(), NULL);
        if (length == 0)
            return false;
        if (length >= capacity)
        {
            capacity = length;
            continue;
        }
        const std::wstring absolute(buffer.data(), length);
        // A relative path resolved under an extended current directory may
        // already carry a namespace prefix in GetFullPathNameW's result.
        if (absolute.compare(0, 4, L"\\\\?\\") == 0)
            output = absolute;
        else if (absolute.compare(0, 2, L"\\\\") == 0)
            output = L"\\\\?\\UNC\\" + absolute.substr(2);
        else
            output = L"\\\\?\\" + absolute;
        return true;
    }
}

inline bool GetModulePath(HMODULE module, std::wstring& output)
{
    output.clear();
    DWORD capacity = 256;
    for (;;)
    {
        std::vector<wchar_t> buffer(capacity);
        const DWORD length = GetModuleFileNameW(module, buffer.data(), capacity);
        if (length == 0)
            return false;
        if (length < capacity)
        {
            output.assign(buffer.data(), length);
            return true;
        }
        if (capacity > MAXDWORD / 2)
        {
            SetLastError(ERROR_ARITHMETIC_OVERFLOW);
            return false;
        }
        capacity *= 2;
    }
}
} // namespace unicode
} // namespace salamander
