// SPDX-FileCopyrightText: 2026 Sally Authors
// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once

#include "IFileSystem.h"
#include "IWorkerObserver.h"

#include <cstdint>
#include <limits>
#include <new>
#include <stdexcept>
#include <string>

namespace sally::conflicts
{
inline bool IsNameCollision(DWORD error)
{
    return error == ERROR_FILE_EXISTS || error == ERROR_ALREADY_EXISTS;
}

inline std::wstring NumberedName(const std::wstring& path, std::uint64_t number)
{
    const auto slash = path.find_last_of(L"\\/");
    const auto first = slash == std::wstring::npos ? 0 : slash + 1;
    const auto dot = path.find_last_of(L'.');
    const auto insert = dot != std::wstring::npos && dot > first ? dot : path.size();
    return path.substr(0, insert) + L"-" + std::to_wstring(number) + path.substr(insert);
}

// A preview is not a reservation. The caller must create with CREATE_NEW, or move
// without replacement, and call again if another process claims this candidate.
class NumberedTarget
{
public:
    explicit NumberedTarget(const std::wstring& original) : Original(original) {}

    FileResult FindAvailable(IFileSystem& files, IWorkerObserver& observer, std::wstring& candidate)
    {
        try
        {
            for (;;)
            {
                observer.WaitIfSuspended();
                if (observer.IsCancelled())
                    return FileResult::Error(ERROR_CANCELLED);
                std::wstring next = NumberedName(Original, Number);
                const DWORD attrs = files.GetFileAttributes(next.c_str());
                if (attrs == INVALID_FILE_ATTRIBUTES)
                {
                    const DWORD error = GetLastError();
                    if (error != ERROR_FILE_NOT_FOUND && error != ERROR_PATH_NOT_FOUND)
                        return FileResult::Error(error != ERROR_SUCCESS ? error : ERROR_ACCESS_DENIED);
                    candidate.swap(next);
                    return FileResult::Ok();
                }
                if (Number == (std::numeric_limits<std::uint64_t>::max)())
                    return FileResult::Error(ERROR_TOO_MANY_NAMES);
                ++Number;
            }
        }
        catch (const std::bad_alloc&)
        {
            return FileResult::Error(ERROR_NOT_ENOUGH_MEMORY);
        }
        catch (const std::length_error&)
        {
            return FileResult::Error(ERROR_FILENAME_EXCED_RANGE);
        }
    }

private:
    std::wstring Original;
    std::uint64_t Number = 1;
};
} // namespace sally::conflicts
