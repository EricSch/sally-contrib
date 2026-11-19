// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once
#include "crypto.h"
#include <memory>

namespace salcrypt
{
    struct TreeEntry
    {
        std::wstring relative;
        bool directory = false;
        Fingerprint identity;
        std::shared_ptr<void> lock;
        std::wstring canonicalDirectory;
    };
    using Selection = std::vector<TreeEntry>;
    Selection Collect(const std::wstring& sourceDirectory, const std::vector<std::wstring>& names, const Progress& progress);
    void ValidateDestination(const Selection& selection, const std::wstring& directory);
    void MakePrivateDirectory(const std::wstring& directory);
    // Creates a new mirrored tree; decrypt reverses the .salenc suffix on files.
    void TransformTree(const std::wstring& dll, const std::wstring& sourceDirectory,
                       const Selection& selection, const std::wstring& destinationDirectory,
                       const Secret& password, Method method, bool decrypt, const Progress& progress,
                       const std::function<void(const std::wstring&, const TreeEntry&)>& verified = {});
    void DeleteSelection(const std::wstring& sourceDirectory, Selection& selection, const Progress& progress,
                         const std::function<void()>& deleted = {});
} // namespace salcrypt
