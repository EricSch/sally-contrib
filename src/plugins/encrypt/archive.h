// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once
#include "crypto.h"
#include "tree.h"
namespace salcrypt
{
    // Snapshot selected files and folder trees. Output must not exist.
    Fingerprint Archive(const std::wstring& executable, const std::wstring& sourceDirectory,
                        const std::vector<std::wstring>& names, const std::wstring& destination,
                        const Secret& password, Method method, const Progress& progress,
                        const Selection* originals = nullptr);
    // Extracts to a new directory; publishes only after successful completion.
    void ExtractArchive(const std::wstring& executable, const std::wstring& source,
                        const std::wstring& destination, const Secret& password, const Progress& progress);
} // namespace salcrypt
