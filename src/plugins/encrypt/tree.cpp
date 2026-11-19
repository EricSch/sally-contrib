// SPDX-License-Identifier: GPL-2.0-or-later
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include "tree.h"
#include "unicodepath.h"
#include <sddl.h>
#include <set>
#include <stdexcept>

namespace salcrypt
{
    namespace
    {
        void Check(bool ok, const char* message)
        {
            if (!ok)
                throw std::runtime_error(message);
        }
        void Poll(const Progress& p)
        {
            if (p && !p(0, 0))
                throw std::runtime_error("Operation cancelled.");
        }
        std::wstring Full(const std::wstring& path)
        {
            std::wstring out;
            Check(salamander::unicode::ExtendedPath(path, out), "Invalid path.");
            return out;
        }
        std::shared_ptr<void> Open(const std::wstring& path, bool followDirectoryLink = false)
        {
            HANDLE h = CreateFileW(Full(path).c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | (followDirectoryLink ? 0 : FILE_FLAG_OPEN_REPARSE_POINT), nullptr);
            Check(h != INVALID_HANDLE_VALUE, "Cannot read or lock a selected file or folder. Check permissions and active writers.");
            return std::shared_ptr<void>(h, [](void* handle)
                                         { CloseHandle(handle); });
        }
        std::wstring Canonical(HANDLE h)
        {
            DWORD size = GetFinalPathNameByHandleW(h, nullptr, 0, FILE_NAME_NORMALIZED);
            Check(size != 0, "Cannot resolve a selected directory.");
            for (;;)
            {
                std::vector<wchar_t> text(size + 1);
                DWORD n = GetFinalPathNameByHandleW(h, text.data(), static_cast<DWORD>(text.size()), FILE_NAME_NORMALIZED);
                Check(n != 0, "Cannot resolve a selected directory.");
                if (n < text.size())
                    return std::wstring(text.data(), n);
                size = n;
            }
        }
        struct Less
        {
            bool operator()(const std::wstring& a, const std::wstring& b) const
            {
                return CompareStringOrdinal(a.c_str(), -1, b.c_str(), -1, TRUE) == CSTR_LESS_THAN;
            }
        };
        bool Within(const std::wstring& child, std::wstring parent)
        {
            while (!parent.empty() && parent.back() == L'\\')
                parent.pop_back();
            return child.size() >= parent.size() && CompareStringOrdinal(child.data(), static_cast<int>(parent.size()), parent.data(), static_cast<int>(parent.size()), TRUE) == CSTR_EQUAL &&
                   (child.size() == parent.size() || child[parent.size()] == L'\\');
        }
    } // namespace
    Selection Collect(const std::wstring& base, const std::vector<std::wstring>& names, const Progress& p)
    {
        Check(!names.empty(), "Select at least one file or folder.");
        for (const auto& name : names)
            Check(!name.empty() && name != L"." && name != L".." && name.find_first_of(L"\\/:\r\n") == std::wstring::npos, "Invalid selected item name.");
        Selection result;
        std::set<std::wstring, Less> seen;
        std::vector<std::wstring> pending(names.rbegin(), names.rend());
        while (!pending.empty())
        {
            Poll(p);
            TreeEntry entry;
            entry.relative = std::move(pending.back());
            pending.pop_back();
            Check(seen.insert(entry.relative).second, "Duplicate or overlapping selection.");
            const auto path = Full(base + L"\\" + entry.relative);
            entry.lock = Open(path);
            Check(GetFileInformationByHandle(entry.lock.get(), &entry.identity.info) != FALSE, "Cannot identify selected item.");
            Check(!(entry.identity.info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT), "Links, junctions and other reparse points are not supported. Originals were preserved.");
            entry.directory = (entry.identity.info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
            if (entry.directory)
            {
                entry.canonicalDirectory = Canonical(entry.lock.get());
                WIN32_FIND_DATAW data{};
                HANDLE search = FindFirstFileW((path + L"\\*").c_str(), &data);
                if (search == INVALID_HANDLE_VALUE)
                    Check(GetLastError() == ERROR_FILE_NOT_FOUND, "Cannot enumerate a selected folder.");
                else
                {
                    struct Search
                    {
                        HANDLE h;
                        ~Search() { FindClose(h); }
                    } guard{search};
                    std::vector<std::wstring> children;
                    do
                    {
                        Poll(p);
                        if (wcscmp(data.cFileName, L".") && wcscmp(data.cFileName, L".."))
                            children.push_back(entry.relative + L"\\" + data.cFileName);
                    } while (FindNextFileW(search, &data));
                    Check(GetLastError() == ERROR_NO_MORE_FILES, "Selected folder enumeration failed.");
                    pending.insert(pending.end(), children.rbegin(), children.rend());
                }
            }
            else
                entry.identity = Identify(path, p);
            result.push_back(std::move(entry));
        }
        return result;
    }
    void ValidateDestination(const Selection& selection, const std::wstring& directory)
    {
        // Resolve through junctions in the output's ancestor path as well.
        auto handle = Open(directory, true);
        const auto destination = Canonical(handle.get());
        for (const auto& entry : selection)
            if (entry.directory && Within(destination, entry.canonicalDirectory))
                throw std::runtime_error("Choose an output folder outside the selected folder trees.");
    }
    void MakePrivateDirectory(const std::wstring& directory)
    {
        PSECURITY_DESCRIPTOR sd = nullptr;
        Check(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;OW)", SDDL_REVISION_1, &sd, nullptr) != FALSE, "Cannot set private directory permissions.");
        SECURITY_ATTRIBUTES sa{sizeof sa, sd, FALSE};
        BOOL ok = CreateDirectoryW(Full(directory).c_str(), &sa);
        LocalFree(sd);
        Check(ok != FALSE, "Cannot create output directory. Existing outputs are never merged or overwritten.");
    }
    void TransformTree(const std::wstring& dll, const std::wstring& source, const Selection& entries, const std::wstring& destination,
                       const Secret& password, Method method, bool decrypt, const Progress& p,
                       const std::function<void(const std::wstring&, const TreeEntry&)>& verified)
    {
        ValidateDestination(entries, destination);
        // Validate all names and collisions before creating any output.
        std::set<std::wstring, Less> outputs;
        for (const auto& entry : entries)
        {
            auto name = entry.relative;
            if (!entry.directory)
            {
                if (decrypt)
                {
                    Check(name.size() > 7 && _wcsicmp(name.c_str() + name.size() - 7, L".salenc") == 0, "Folder decryption accepts .salenc files only. Extract archive files separately.");
                    name.resize(name.size() - 7);
                    auto slash = name.find_last_of(L'\\');
                    const auto leaf = name.substr(slash == std::wstring::npos ? 0 : slash + 1);
                    Check(!leaf.empty() && leaf != L"." && leaf != L"..", "Invalid decrypted filename.");
                }
                else
                    name += L".salenc";
            }
            Check(outputs.insert(name).second && GetFileAttributesW(Full(destination + L"\\" + name).c_str()) == INVALID_FILE_ATTRIBUTES, "Output already exists or transformed paths collide. Choose a new output folder.");
        }
        for (const auto& entry : entries)
        {
            Poll(p);
            auto output = destination + L"\\" + entry.relative;
            if (entry.directory)
            {
                MakePrivateDirectory(output);
                continue;
            }
            if (decrypt)
                output.resize(output.size() - 7);
            else
                output += L".salenc";
            Transform(dll, source + L"\\" + entry.relative, output, password, method, decrypt, p);
            if (verified)
                verified(output, entry);
            else if (!decrypt)
                Verify(dll, output, password, p, entry.identity.hash);
        }
    }
    void DeleteSelection(const std::wstring& source, Selection& entries, const Progress& p, const std::function<void()>& deleted)
    {
        // Reopen each item for deletion and recheck its original identity.
        // Keep directory handles pinned while deleting their children. Releasing
        // the whole tree first would allow a directory to be swapped for a
        // junction between verification and reopening a descendant for deletion.
        for (auto& entry : entries)
            if (!entry.directory) entry.lock.reset();
        for (auto it = entries.rbegin(); it != entries.rend(); ++it)
        {
            Poll(p);
            if (it->directory)
            {
                it->lock.reset();
                DeleteVerifiedDirectory(source + L"\\" + it->relative, it->identity);
            }
            else
                DeleteVerifiedOriginal(source + L"\\" + it->relative, it->identity, p);
            if (deleted)
                deleted();
        }
    }
} // namespace salcrypt
