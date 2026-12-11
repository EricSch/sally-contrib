// SPDX-License-Identifier: GPL-2.0-or-later
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include "session.h"
#include "resource.h"
#include <commctrl.h>
#include <commdlg.h>
#include "../shared/spl_com.h"
#include "../shared/spl_base.h"
#include "../shared/spl_gen.h"
#include "../shared/spl_fs.h"
#include "../shared/spl_vers.h"
#include <algorithm>
#include <array>
#include <functional>
#include <map>
#include <memory>
#include <stdexcept>
#include <thread>

int SalamanderVersion = 0;

namespace
{
using namespace sally::sftp;
HINSTANCE Instance = nullptr;
CSalamanderGeneralAbstract* General = nullptr;
std::wstring FSName;
std::map<std::wstring, std::wstring> TrustedKeys;
bool TrustStoreValid = true;
constexpr UINT_PTR WorkTimer = 1;

BOOL Put(CSalamanderStringBuffer* destination, const std::wstring& value)
{
    return destination && sally::plugin_abi::WriteStringBuffer(*destination, value);
}

void Error(HWND parent, const wchar_t* message)
{
    MessageBoxW(parent, message, L"SFTP", MB_OK | MB_ICONERROR);
}

struct Credentials
{
    Endpoint endpoint;
    std::wstring password, keyFile;
    ~Credentials() { if (!password.empty()) SecureZeroMemory(password.data(), password.size() * sizeof(wchar_t)); }
};

bool ParsePort(const std::wstring& text, unsigned& port)
{
    if (text.empty() || text.size() > 5 || text.find_first_not_of(L"0123456789") != std::wstring::npos)
        return false;
    const auto value = wcstoul(text.c_str(), nullptr, 10);
    if (value < 1 || value > 65535) return false;
    port = static_cast<unsigned>(value);
    return true;
}

bool ValidEndpoint(const Endpoint& endpoint)
{
    return !endpoint.host.empty() && endpoint.host.size() <= 253 &&
        endpoint.host.find_first_not_of(L"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._:%") == std::wstring::npos &&
        !endpoint.user.empty() && endpoint.user.size() <= 256 &&
        endpoint.user.find_first_of(L"@:/\\\r\n\t") == std::wstring::npos;
}

bool Parse(const std::wstring& value, Endpoint& endpoint, std::wstring& path)
{
    if (value.compare(0, 2, L"//") != 0) return false;
    const auto slash = value.find(L'/', 2);
    const auto authority = value.substr(2, slash == std::wstring::npos ? slash : slash - 2);
    const auto at = authority.find(L'@');
    if (at == std::wstring::npos) return false;
    endpoint.user = authority.substr(0, at);
    const auto host = authority.substr(at + 1);
    const bool bracketed = !host.empty() && host.front() == L'[';
    const auto end = bracketed ? host.find(L']') : host.find(L':');
    if (bracketed && end == std::wstring::npos) return false;
    endpoint.host = bracketed ? host.substr(1, end - 1) : host.substr(0, end);
    const auto port = bracketed ? end + 1 : end;
    endpoint.port = 22;
    if (port != std::wstring::npos && port < host.size() &&
        (host[port] != L':' || !ParsePort(host.substr(port + 1), endpoint.port)))
        return false;
    path = slash == std::wstring::npos ? L"" : value.substr(slash);
    return ValidEndpoint(endpoint);
}

bool SameEndpoint(const Endpoint& a, const Endpoint& b)
{
    return a.port == b.port && a.user == b.user && _wcsicmp(a.host.c_str(), b.host.c_str()) == 0;
}

std::wstring Normalize(const std::wstring& path)
{
    std::wstring result;
    size_t begin = 0;
    while (begin < path.size())
    {
        const auto end = path.find(L'/', begin);
        const auto part = path.substr(begin, end == std::wstring::npos ? end : end - begin);
        if (part == L"..")
        {
            const auto slash = result.find_last_of(L'/');
            if (slash != std::wstring::npos) result.resize(slash);
        }
        else if (!part.empty() && part != L".")
        {
            result += L'/';
            result += part;
        }
        if (end == std::wstring::npos) break;
        begin = end + 1;
    }
    return result.empty() ? L"/" : result;
}

INT_PTR CALLBACK ConnectProc(HWND window, UINT message, WPARAM wParam, LPARAM lParam)
{
    auto* data = reinterpret_cast<Credentials*>(GetWindowLongPtrW(window, DWLP_USER));
    if (message == WM_INITDIALOG)
    {
        data = reinterpret_cast<Credentials*>(lParam);
        SetWindowLongPtrW(window, DWLP_USER, lParam);
        SetDlgItemTextW(window, IDC_SFTP_HOST, data->endpoint.host.c_str());
        SetDlgItemInt(window, IDC_SFTP_PORT, data->endpoint.port, FALSE);
        SetDlgItemTextW(window, IDC_SFTP_USER, data->endpoint.user.c_str());
        SendDlgItemMessageW(window, IDC_SFTP_HOST, EM_SETLIMITTEXT, 253, 0);
        SendDlgItemMessageW(window, IDC_SFTP_PORT, EM_SETLIMITTEXT, 5, 0);
        SendDlgItemMessageW(window, IDC_SFTP_USER, EM_SETLIMITTEXT, 256, 0);
        SendDlgItemMessageW(window, IDC_SFTP_PASSWORD, EM_SETLIMITTEXT, 4096, 0);
        SendDlgItemMessageW(window, IDC_SFTP_KEY, EM_SETLIMITTEXT, 32760, 0);
        return TRUE;
    }
    if (message == WM_COMMAND && LOWORD(wParam) == IDOK)
    {
        try
        {
            auto read = [&](int id)
            {
                const int size = GetWindowTextLengthW(GetDlgItem(window, id));
                std::wstring value(size + 1, L'\0');
                value.resize(GetDlgItemTextW(window, id, value.data(), size + 1));
                return value;
            };
            Endpoint endpoint;
            endpoint.host = read(IDC_SFTP_HOST);
            endpoint.user = read(IDC_SFTP_USER);
            if (!ParsePort(read(IDC_SFTP_PORT), endpoint.port) || !ValidEndpoint(endpoint))
            {
                Error(window, L"Enter a host, username and a port from 1 to 65535.");
                return TRUE;
            }
            if (!data->endpoint.host.empty() && !SameEndpoint(endpoint, data->endpoint))
            {
                Error(window, L"Open a new SFTP connection to change the host, port or username.");
                return TRUE;
            }
            data->endpoint = std::move(endpoint);
            data->keyFile = read(IDC_SFTP_KEY);
            data->password = read(IDC_SFTP_PASSWORD);
            SetDlgItemTextW(window, IDC_SFTP_PASSWORD, L"");
            EndDialog(window, IDOK);
        }
        catch (...) { Error(window, L"Could not read the connection settings."); }
        return TRUE;
    }
    if (message == WM_CLOSE || (message == WM_COMMAND && LOWORD(wParam) == IDCANCEL))
    {
        SetDlgItemTextW(window, IDC_SFTP_PASSWORD, L"");
        EndDialog(window, IDCANCEL);
        return TRUE;
    }
    return FALSE;
}

struct Work
{
    const wchar_t* status;
    std::function<void(Cancel)> action;
    std::atomic<bool> cancel{false}, done{false};
    std::exception_ptr failure;
    std::thread worker;
};

INT_PTR CALLBACK WorkProc(HWND window, UINT message, WPARAM wParam, LPARAM lParam)
{
    auto* work = reinterpret_cast<Work*>(GetWindowLongPtrW(window, DWLP_USER));
    if (message == WM_INITDIALOG)
    {
        work = reinterpret_cast<Work*>(lParam);
        SetWindowLongPtrW(window, DWLP_USER, lParam);
        SetDlgItemTextW(window, IDC_SFTP_STATUS, work->status);
        if (!SetTimer(window, WorkTimer, 50, nullptr))
        {
            EndDialog(window, IDCANCEL);
            return TRUE;
        }
        try
        {
            work->worker = std::thread([work]
            {
                try { work->action(work->cancel); }
                catch (...) { work->failure = std::current_exception(); }
                work->done = true;
            });
        }
        catch (...)
        {
            work->failure = std::current_exception();
            EndDialog(window, IDCANCEL);
        }
        return TRUE;
    }
    if (message == WM_TIMER && wParam == WorkTimer && work->done)
    {
        EndDialog(window, work->cancel ? IDCANCEL : IDOK);
        return TRUE;
    }
    if (message == WM_CLOSE || (message == WM_COMMAND && LOWORD(wParam) == IDCANCEL))
    {
        work->cancel = true;
        SetDlgItemTextW(window, IDC_SFTP_STATUS, L"Cancelling...");
        EnableWindow(GetDlgItem(window, IDCANCEL), FALSE);
        return TRUE;
    }
    return FALSE;
}

bool Run(HWND parent, const wchar_t* status, std::function<void(Cancel)> action)
{
    Work work{status, std::move(action)};
    const auto result = DialogBoxParamW(Instance, MAKEINTRESOURCEW(IDD_SFTP_WORK), parent,
                                       WorkProc, reinterpret_cast<LPARAM>(&work));
    if (work.worker.joinable())
    {
        if (!work.done) work.cancel = true;
        work.worker.join();
    }
    if (work.failure && !work.cancel)
    {
        try { std::rethrow_exception(work.failure); }
        catch (const std::exception& e) { Error(parent, Wide(e.what()).c_str()); }
        catch (...) { Error(parent, L"The SFTP operation failed."); }
        return false;
    }
    if (!work.done && !work.cancel)
        Error(parent, L"Could not start the SFTP operation.");
    return result == IDOK && !work.cancel;
}

bool VerifyHost(HWND parent, const Endpoint& endpoint, const std::wstring& fingerprint)
{
    std::wstring key = endpoint.host + L":" + std::to_wstring(endpoint.port);
    for (auto& ch : key) if (ch >= L'A' && ch <= L'Z') ch += L'a' - L'A';
    if (!TrustStoreValid)
    {
        Error(parent, L"The saved SFTP host key store could not be loaded.");
        return false;
    }
    const auto known = TrustedKeys.find(key);
    if (known != TrustedKeys.end())
    {
        if (known->second == fingerprint) return true;
        const std::wstring message = L"The SSH host key changed. Connection refused.\n\nExpected SHA-256: " +
            known->second + L"\nReceived SHA-256: " + fingerprint;
        Error(parent, message.c_str());
        return false;
    }
    const std::wstring message = L"Verify this fingerprint with the server administrator before trusting " +
        key + L".\n\nSHA-256 (hex): " + fingerprint + L"\n\nTrust this host key?";
    if (MessageBoxW(parent, message.c_str(), L"SFTP host key", MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2) != IDYES)
        return false;
    TrustedKeys.emplace(key, fingerprint);
    return true;
}

class Pane final : public CPluginFSInterfaceAbstract
{
    Endpoint Server;
    std::wstring Path = L"/";
    std::vector<Entry> Listing;
    std::unique_ptr<Session> Connection;

public:
    BOOL WINAPI GetCurrentPath(CSalamanderStringBuffer* out) override { return Put(out, Server.Authority() + Path); }
    BOOL WINAPI GetRootPath(CSalamanderStringBuffer* out) override { return Put(out, Server.Authority() + L"/"); }
    BOOL WINAPI GetFullName(CFileData& file, int, CSalamanderStringBuffer* out) override
    { return Put(out, Server.Authority() + Normalize(RemoteJoin(Path, file.Name))); }
    BOOL WINAPI GetFullFSPath(HWND, const wchar_t* fsName, CSalamanderStringBuffer* path, BOOL& success) override
    {
        std::wstring relative;
        success = path && sally::plugin_abi::ReadStringBuffer(*path, relative);
        if (success)
            success = Put(path, std::wstring(fsName) + L":" + Server.Authority() +
                Normalize(relative.empty() || relative.front() != L'/' ? RemoteJoin(Path, relative) : relative));
        return TRUE;
    }
    BOOL WINAPI IsOurPath(int, int, const wchar_t* value) override
    {
        Endpoint endpoint;
        std::wstring path;
        return value && Parse(value, endpoint, path) && SameEndpoint(Server, endpoint);
    }
    BOOL WINAPI IsCurrentPath(int, int, const wchar_t* value) override
    {
        Endpoint endpoint;
        std::wstring path;
        return value && Parse(value, endpoint, path) && SameEndpoint(Server, endpoint) &&
            !path.empty() && Normalize(path) == Path;
    }
    BOOL WINAPI ChangePath(int, CSalamanderStringBuffer* name, int, const wchar_t* value,
                           CSalamanderStringBuffer* cutName, BOOL* wasCut, BOOL, int) override
    {
        const HWND parent = General->GetMainWindowHWND();
        try
        {
            if (wasCut) *wasCut = FALSE;
            if (cutName && !Put(cutName, L"")) return FALSE;
            Credentials credentials;
            std::wstring requested;
            if (value && *value && !Parse(value, credentials.endpoint, requested))
            {
                Error(parent, L"Use sftp://username@host:port/path or open SFTP from the drive menu.");
                return FALSE;
            }
            if (requested.empty() && value && *value && SameEndpoint(Server, credentials.endpoint))
                requested = Path;
            std::unique_ptr<Session> fresh;
            Session* active = Connection.get();
            if (!active || !active->Ready())
            {
                if (DialogBoxParamW(Instance, MAKEINTRESOURCEW(IDD_SFTP_CONNECT), parent,
                                    ConnectProc, reinterpret_cast<LPARAM>(&credentials)) != IDOK)
                    return FALSE;
                fresh = std::make_unique<Session>();
                active = fresh.get();
                std::wstring fingerprint;
                if (!Run(parent, L"Connecting to SSH...", [&](Cancel cancel)
                    { fingerprint = active->Handshake(credentials.endpoint, cancel); }) ||
                    !VerifyHost(parent, credentials.endpoint, fingerprint))
                    return FALSE;
                if (!Run(parent, L"Authenticating...", [&](Cancel cancel)
                    { active->Authenticate(credentials.endpoint, credentials.password, credentials.keyFile, cancel); }))
                    return FALSE;
            }
            else if (!SameEndpoint(Server, credentials.endpoint))
                return FALSE;

            std::vector<Entry> listing;
            if (!Run(parent, L"Reading remote directory...", [&](Cancel cancel)
            {
                requested = Normalize(requested.empty() ? active->Home(cancel) : requested);
                listing = active->List(requested, cancel);
            }))
            {
                if (!fresh && !active->Ready()) Connection.reset();
                return FALSE;
            }
            if (!Put(name, FSName)) return FALSE;
            if (fresh)
            {
                Server = std::move(credentials.endpoint);
                Connection = std::move(fresh);
            }
            Path = std::move(requested);
            Listing.swap(listing);
            return TRUE;
        }
        catch (...) { Error(parent, L"Could not open the SFTP directory."); return FALSE; }
    }
    BOOL WINAPI ListCurrentPath(CSalamanderDirectoryAbstract* dir,
                                CPluginDataInterfaceAbstract*& data, int& icons, BOOL) override
    {
        data = nullptr;
        icons = pitFromRegistry;
        dir->SetValidData(VALID_DATA_EXTENSION | VALID_DATA_SIZE | VALID_DATA_DATE |
                          VALID_DATA_TIME | VALID_DATA_ATTRIBUTES | VALID_DATA_ISLINK);
        auto add = [&](const Entry& entry)
        {
            CFileData file{};
            file.Name = General->DupStr(entry.name.c_str());
            if (!file.Name) return FALSE;
            file.NameLen = static_cast<DWORD>(entry.name.size());
            wchar_t* extension = entry.directory ? nullptr : wcsrchr(file.Name, L'.');
            file.Ext = extension ? extension + 1 : file.Name + file.NameLen;
            file.Size = CQuadWord(static_cast<DWORD>(entry.size), static_cast<DWORD>(entry.size >> 32));
            file.Attr = entry.directory ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_NORMAL;
            file.IsLink = entry.link;
            const auto stamp = (11644473600ULL + entry.modified) * 10000000ULL;
            file.LastWrite = {static_cast<DWORD>(stamp), static_cast<DWORD>(stamp >> 32)};
            const BOOL result = entry.directory ? dir->AddDir(nullptr, file, nullptr) : dir->AddFile(nullptr, file, nullptr);
            if (!result) General->Free(file.Name);
            return result;
        };
        if (Path != L"/" && !add({L"..", 0, 0, true, false})) return FALSE;
        for (const auto& entry : Listing)
            if (!add(entry)) return FALSE;
        return TRUE;
    }
    BOOL WINAPI CopyOrMoveFromFS(BOOL copy, int mode, const wchar_t*, HWND parent, int panel,
                                 int selectedFiles, int selectedDirs, CSalamanderStringBuffer* target,
                                 BOOL& mask, BOOL& cancel, HWND) override
    {
        mask = FALSE;
        cancel = mode == 2;
        if (mode == 1 || mode == 2 || mode == 4) return FALSE;
        cancel = TRUE;
        if (!copy || !Connection || !Connection->Ready() || !target) return TRUE;
        try
        {
            if (selectedDirs)
            {
                Error(parent, L"Select files to download. Folder downloads are not available yet.");
                return TRUE;
            }
            std::wstring directory;
            if (!sally::plugin_abi::ReadStringBuffer(*target, directory))
                return TRUE;
            const auto separator = directory.find(L'\0');
            if (separator != std::wstring::npos)
                directory.resize(separator);
            if (!(directory.compare(0, 2, L"\\\\") == 0 ||
                  (directory.size() >= 3 && directory[1] == L':' && directory[2] == L'\\')))
            {
                Error(parent, L"Choose an existing Windows destination folder.");
                return TRUE;
            }
            if (directory.back() != L'\\') directory += L'\\';
            std::vector<std::wstring> names;
            auto add = [&](const CFileData* file, BOOL isDir)
            {
                if (!file || isDir || file->IsLink || !ValidLocalName(file->Name))
                    throw std::runtime_error("Only regular files with valid Windows filenames can be downloaded.");
                names.emplace_back(file->Name);
            };
            BOOL isDir = FALSE;
            if (selectedFiles)
            {
                int index = 0;
                while (const auto* file = General->GetPanelSelectedItem(panel, &index, &isDir))
                    add(file, isDir);
            }
            else
            {
                const auto* file = General->GetPanelFocusedItem(panel, &isDir);
                add(file, isDir);
            }
            if (names.empty()) return TRUE;
            cancel = !Run(parent, L"Downloading files...", [&](Cancel stop)
            {
                for (const auto& name : names)
                    Connection->Download(RemoteJoin(Path, name), directory + name, stop);
            });
            General->PostChangeOnPathNotification(directory.c_str(), FALSE);
            if (!cancel) Put(target, L"");
        }
        catch (const std::exception& e) { Error(parent, Wide(e.what()).c_str()); }
        catch (...) { Error(parent, L"Could not download the selected files."); }
        return TRUE;
    }

    BOOL WINAPI TryCloseOrDetach(BOOL, BOOL, BOOL& detach, int) override { detach = FALSE; return TRUE; }
    void WINAPI Event(int, DWORD) override {}
    void WINAPI ReleaseObject(HWND) override { Connection.reset(); }
    DWORD WINAPI GetSupportedServices() override { return FS_SERVICE_COPYFROMFS; }
    BOOL WINAPI GetChangeDriveOrDisconnectItem(const wchar_t*, wchar_t*&, HICON&, BOOL&) override { return FALSE; }
    HICON WINAPI GetFSIcon(BOOL& destroy) override { destroy = FALSE; return nullptr; }
    void WINAPI GetDropEffect(const wchar_t*, const wchar_t*, DWORD, DWORD, DWORD* effect) override { *effect = DROPEFFECT_NONE; }
    void WINAPI GetFSFreeSpace(CQuadWord* size) override { *size = CQuadWord(-1, -1); }
    BOOL WINAPI GetNextDirectoryLineHotPath(const wchar_t* text, int length, int& offset) override
    {
        const auto authority = FSName.size() + 1 + Server.Authority().size();
        int next = (std::max)(offset + 1, static_cast<int>(authority));
        while (next < length && text[next] != L'/') ++next;
        offset = (std::min)(next, length);
        return TRUE;
    }
    BOOL WINAPI CompleteDirectoryLineHotPath(CSalamanderStringBuffer*) override { return TRUE; }
    BOOL WINAPI GetPathForMainWindowTitle(const wchar_t*, int, CSalamanderStringBuffer*) override { return FALSE; }
    void WINAPI ShowInfoDialog(const wchar_t*, HWND) override {}
    BOOL WINAPI ExecuteCommandLine(HWND, CSalamanderStringBuffer*, int&, int&) override { return FALSE; }
    BOOL WINAPI QuickRename(const wchar_t*, int, HWND, CFileData&, BOOL, CSalamanderStringBuffer*, BOOL&) override { return FALSE; }
    void WINAPI AcceptChangeOnPathNotification(const wchar_t*, const wchar_t*, BOOL) override {}
    BOOL WINAPI CreateDir(const wchar_t*, int, HWND, CSalamanderStringBuffer*, BOOL&) override { return FALSE; }
    void WINAPI ViewFile(const wchar_t*, HWND, CSalamanderForViewFileOnFSAbstract*, CFileData&) override {}
    BOOL WINAPI Delete(const wchar_t*, int, HWND, int, int, int, BOOL&) override { return FALSE; }
    BOOL WINAPI CopyOrMoveFromDiskToFS(BOOL, int, const wchar_t*, HWND, const wchar_t*, SalEnumSelection2, void*, int, int,
                                      CSalamanderStringBuffer*, BOOL*) override { return FALSE; }
    BOOL WINAPI ChangeAttributes(const wchar_t*, HWND, int, int, int) override { return FALSE; }
    void WINAPI ShowProperties(const wchar_t*, HWND, int, int, int) override {}
    void WINAPI ContextMenu(const wchar_t*, HWND, int, int, int, int, int, int) override {}
    BOOL WINAPI HandleMenuMsg(UINT, WPARAM, LPARAM, LRESULT*) override { return FALSE; }
    BOOL WINAPI OpenFindDialog(const wchar_t*, int) override { return FALSE; }
    void WINAPI OpenActiveFolder(const wchar_t*, HWND) override {}
    void WINAPI GetAllowedDropEffects(int, const wchar_t*, DWORD* effects) override { *effects = DROPEFFECT_NONE; }
    BOOL WINAPI GetNoItemsInPanelText(CSalamanderStringBuffer*) override { return FALSE; }
    void WINAPI ShowSecurityInfo(HWND) override {}
};

class FileSystem final : public CPluginInterfaceForFSAbstract
{
    CPluginFSInterfaceAbstract* WINAPI OpenFS(const wchar_t*, int) override { return new (std::nothrow) Pane; }
    void WINAPI CloseFS(CPluginFSInterfaceAbstract* fs) override { delete static_cast<Pane*>(fs); }
    void WINAPI ExecuteChangeDriveMenuItem(int panel) override
    { General->ChangePanelPathToPluginFS(panel, FSName.c_str(), L"", nullptr); }
    BOOL WINAPI ChangeDriveMenuItemContextMenu(HWND, int, int, int, CPluginFSInterfaceAbstract*, const wchar_t*, int,
                                               BOOL, BOOL&, BOOL&, int&, void*&) override { return FALSE; }
    void WINAPI ExecuteChangeDrivePostCommand(int, int, void*) override {}
    void WINAPI ExecuteOnFS(int panel, CPluginFSInterfaceAbstract* fs, const wchar_t* fsName, int, CFileData& file, int isDir) override
    {
        if (isDir)
        {
            CSalamanderStringBufferOwner path;
            if (fs->GetFullName(file, isDir, path.Buffer()))
                General->ChangePanelPathToPluginFS(panel, fsName, path.Buffer()->Data, nullptr);
        }
    }
    BOOL WINAPI DisconnectFS(HWND parent, BOOL inPanel, int panel, CPluginFSInterfaceAbstract* fs, const wchar_t*, int) override
    {
        if (!inPanel) return General->CloseDetachedFS(parent, fs);
        General->DisconnectFSFromPanel(parent, panel);
        return General->GetPanelPluginFS(panel) != fs;
    }
    BOOL WINAPI ConvertPathToInternal(const wchar_t*, int, CSalamanderStringBuffer*) override { return TRUE; }
    BOOL WINAPI ConvertPathToExternal(const wchar_t*, int, CSalamanderStringBuffer*) override { return TRUE; }
    void WINAPI EnsureShareExistsOnServer(int, const wchar_t*, const wchar_t*) override {}
} SftpFS;

class Plugin final : public CPluginInterfaceAbstract
{
    void WINAPI About(HWND parent) override
    { MessageBoxW(parent, L"Sally SFTP\nSecure browsing and file downloads over SSH using libssh2.", L"SFTP", MB_OK); }
    BOOL WINAPI Release(HWND, BOOL) override
    { TrustedKeys.clear(); libssh2_exit(); WSACleanup(); return TRUE; }
    void WINAPI LoadConfiguration(HWND, HKEY key, CSalamanderRegistryAbstract* registry) override
    {
        TrustedKeys.clear();
        TrustStoreValid = true;
        DWORD bytes = 0;
        if (!key || !registry->GetSize(key, L"HostKeys", REG_SZ, bytes)) return;
        TrustStoreValid = false;
        if (bytes < sizeof(wchar_t) || bytes % sizeof(wchar_t) || bytes > 1024 * 1024) return;
        try
        {
            std::vector<wchar_t> buffer(bytes / sizeof(wchar_t) + 1);
            if (!registry->GetValue(key, L"HostKeys", REG_SZ, buffer.data(), bytes)) return;
            const std::wstring records(buffer.data());
            size_t begin = 0;
            while (begin < records.size())
            {
                const auto end = records.find(L'\n', begin);
                const auto separator = records.find(L'\t', begin);
                if (end == std::wstring::npos || separator == std::wstring::npos ||
                    separator == begin || separator >= end || end - separator != 65)
                    return;
                const auto fingerprint = records.substr(separator + 1, 64);
                if (fingerprint.find_first_not_of(L"0123456789ABCDEF") != std::wstring::npos ||
                    !TrustedKeys.emplace(records.substr(begin, separator - begin), fingerprint).second)
                    return;
                begin = end + 1;
            }
            TrustStoreValid = true;
        }
        catch (...) { TrustedKeys.clear(); }
    }
    void WINAPI SaveConfiguration(HWND, HKEY key, CSalamanderRegistryAbstract* registry) override
    {
        if (!key || !TrustStoreValid) return;
        try
        {
            std::wstring records;
            for (const auto& item : TrustedKeys)
                records += item.first + L"\t" + item.second + L"\n";
            registry->SetValue(key, L"HostKeys", REG_SZ, records.c_str(),
                               static_cast<DWORD>((records.size() + 1) * sizeof(wchar_t)));
        }
        catch (...) {}
    }
    void WINAPI Configuration(HWND) override {}
    void WINAPI Connect(HWND, CSalamanderConnectAbstract* connect) override { connect->SetChangeDriveMenuItem(L"SFTP...", -1); }
    void WINAPI ReleasePluginDataInterface(CPluginDataInterfaceAbstract*) override {}
    CPluginInterfaceForArchiverAbstract* WINAPI GetInterfaceForArchiver() override { return nullptr; }
    CPluginInterfaceForViewerAbstract* WINAPI GetInterfaceForViewer() override { return nullptr; }
    CPluginInterfaceForMenuExtAbstract* WINAPI GetInterfaceForMenuExt() override { return nullptr; }
    CPluginInterfaceForFSAbstract* WINAPI GetInterfaceForFS() override { return &SftpFS; }
    CPluginInterfaceForThumbLoaderAbstract* WINAPI GetInterfaceForThumbLoader() override { return nullptr; }
    void WINAPI Event(int, DWORD) override {}
    void WINAPI ClearHistory(HWND) override {}
    void WINAPI AcceptChangeOnPathNotification(const wchar_t*, BOOL) override {}
    void WINAPI PasswordManagerEvent(HWND, int) override {}
} SftpPlugin;
}

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, void*)
{
    if (reason == DLL_PROCESS_ATTACH) Instance = instance;
    return TRUE;
}

extern "C" int WINAPI SalamanderPluginGetReqVer() { return LAST_VERSION_OF_SALAMANDER; }
extern "C" CPluginInterfaceAbstract* WINAPI SalamanderPluginEntry(CSalamanderPluginEntryAbstract* entry)
{
    if (entry->GetVersion() < LAST_VERSION_OF_SALAMANDER) return nullptr;
    WSADATA winsock{};
    if (WSAStartup(MAKEWORD(2, 2), &winsock) != 0) return nullptr;
    if (libssh2_init(0) != 0) { WSACleanup(); return nullptr; }
    General = entry->GetSalamanderGeneral();
    SalamanderVersion = entry->GetVersion();
    if (General && entry->SetBasicPluginData(L"SFTP Client", FUNCTION_FILESYSTEM | FUNCTION_LOADSAVECONFIGURATION,
        L"0.1", L"Sally Authors", L"Browse and download files over SSH", L"SFTP", nullptr, L"sftp"))
    {
        FSName = SPLGetPluginFSNameOwned(General, 0);
        if (!FSName.empty()) return &SftpPlugin;
    }
    libssh2_exit();
    WSACleanup();
    return nullptr;
}
