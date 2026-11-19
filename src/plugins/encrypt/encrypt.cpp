// SPDX-License-Identifier: GPL-2.0-or-later
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <commctrl.h>
#include <commdlg.h>
#include <string>
#include <vector>
#include <thread>
#include <mutex>
#include <stdexcept>
#include <memory>
#include <cstring>
#include "crypto.h"
#include "archive.h"
#include "resource.h"
#include "unicodepath.h"
#include "../shared/spl_com.h"
#include "../shared/spl_base.h"
#include "../shared/spl_gen.h"
#include "../shared/spl_menu.h"
#include "../shared/spl_gui.h"
#include "../shared/spl_vers.h"

int SalamanderVersion = 0;
namespace
{
    HINSTANCE instance = nullptr;
    CSalamanderGeneralAbstract* general = nullptr;
    CSalamanderGUIAbstract* gui = nullptr;
    using namespace salcrypt;
    std::wstring Wide(const std::string& v)
    {
        std::wstring w;
        if (!salamander::unicode::Utf8ToWide(v, w))
            throw std::runtime_error("Invalid UTF-8 text.");
        return w;
    }
    std::string Utf8(const std::wstring& v)
    {
        std::string s;
        if (!salamander::unicode::WideToUtf8(v, s))
            throw std::runtime_error("Invalid Unicode text.");
        return s;
    }
    void Error(HWND w, const std::string& e) { MessageBoxW(w, Wide(e).c_str(), L"File Encryption", MB_OK | MB_ICONERROR); }
    std::wstring Join(const std::wstring& dir, const std::wstring& name)
    {
        return dir + ((!dir.empty() && dir.back() == L'\\') ? L"" : L"\\") + name;
    }
    std::wstring Text(HWND w, int id)
    {
        HWND c = GetDlgItem(w, id);
        int n = GetWindowTextLengthW(c);
        std::vector<wchar_t> b(n + 1);
        GetWindowTextW(c, b.data(), n + 1);
        return std::wstring(b.data(), n);
    }
    void ReadSecret(HWND w, int id, Secret& s)
    {
        std::vector<wchar_t> b(1025, 0);
        int n = GetDlgItemTextW(w, id, b.data(), static_cast<int>(b.size()));
        int count = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, b.data(), n, nullptr, 0, nullptr, nullptr);
        if (!s.bytes.empty())
            SecureZeroMemory(s.bytes.data(), s.bytes.size());
        s.bytes.resize(count);
        if (count)
            WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, b.data(), n, s.bytes.data(), count, nullptr, nullptr);
        SecureZeroMemory(b.data(), b.size() * sizeof(wchar_t));
    }
    struct Options
    {
        bool decrypt = false, remove = false, hasFolders = false;
        Method method = Method::SevenZip;
        std::wstring sourceFolder, otherFolder, folder, archive;
        Secret password;
    };
    constexpr Method Methods[] = {Method::SevenZip, Method::Zip, Method::AesGcm, Method::ChaCha};

    const wchar_t* ArchiveExtension(Method method)
    {
        switch (method)
        {
        case Method::SevenZip: return L".7z";
        case Method::Zip: return L".zip";
        default: return L"";
        }
    }

    bool EndsWithExtension(const std::wstring& name, const wchar_t* extension)
    {
        const size_t length = wcslen(extension);
        return name.size() >= length && _wcsicmp(name.c_str() + name.size() - length, extension) == 0;
    }

    void SetArchiveMethod(HWND dialog, Options& options, Method method)
    {
        const wchar_t* oldExtension = ArchiveExtension(options.method);
        const wchar_t* newExtension = ArchiveExtension(method);
        if (*oldExtension)
        {
            options.archive = Text(dialog, IDC_ARCHIVE);
            if (EndsWithExtension(options.archive, oldExtension))
                options.archive.resize(options.archive.size() - wcslen(oldExtension));
        }
        options.method = method;
        const bool archive = *newExtension != 0;
        SetDlgItemTextW(dialog, IDC_ARCHIVE,
                        archive && !options.archive.empty() ? (options.archive + newExtension).c_str() : L"");
        EnableWindow(GetDlgItem(dialog, IDC_ARCHIVE), archive);
    }

    INT_PTR CALLBACK OptionsProc(HWND w, UINT m, WPARAM a, LPARAM b)
    {
        auto o = reinterpret_cast<Options*>(GetWindowLongPtrW(w, DWLP_USER));
        if (m == WM_INITDIALOG)
        {
            o = reinterpret_cast<Options*>(b);
            SetWindowLongPtrW(w, DWLP_USER, b);
            SendMessageW(w, WM_SETICON, ICON_SMALL, reinterpret_cast<LPARAM>(LoadImageW(instance, MAKEINTRESOURCEW(IDI_ENCRYPT), IMAGE_ICON, 16, 16, LR_SHARED)));
            const wchar_t* names[] = {L"7z - AES-256, encrypted filenames (recommended)", L"ZIP - AES-256 (WinZip compatible)", L"AES-256-GCM - authenticated .salenc files", L"ChaCha20-Poly1305 - authenticated .salenc files"};
            for (auto s : names)
                SendDlgItemMessageW(w, IDC_METHOD, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(s));
            SendDlgItemMessageW(w, IDC_METHOD, CB_SETCURSEL, 0, 0);
            SetDlgItemTextW(w, IDC_FOLDER, o->folder.c_str());
            SetDlgItemTextW(w, IDC_ARCHIVE, o->archive.c_str());
            SendDlgItemMessageW(w, IDC_FOLDER, EM_SETLIMITTEXT, 32760, 0);
            SendDlgItemMessageW(w, IDC_ARCHIVE, EM_SETLIMITTEXT, 255, 0);
            SendDlgItemMessageW(w, IDC_PASSWORD, EM_SETLIMITTEXT, 256, 0);
            SendDlgItemMessageW(w, IDC_CONFIRM, EM_SETLIMITTEXT, 256, 0);
            if (o->decrypt)
            {
                SetWindowTextW(w, L"Decrypt files / extract archives");
                ShowWindow(GetDlgItem(w, IDC_SOURCE_FOLDER), SW_HIDE);
                ShowWindow(GetDlgItem(w, IDC_OTHER_FOLDER), SW_HIDE);
                EnableWindow(GetDlgItem(w, IDC_METHOD), FALSE);
                EnableWindow(GetDlgItem(w, IDC_CONFIRM), FALSE);
                EnableWindow(GetDlgItem(w, IDC_ARCHIVE), FALSE);
                EnableWindow(GetDlgItem(w, IDC_DELETE), FALSE);
            }
            else
            {
                CheckRadioButton(w, IDC_SOURCE_FOLDER, IDC_OTHER_FOLDER, IDC_SOURCE_FOLDER);
                EnableWindow(GetDlgItem(w, IDC_OTHER_FOLDER), !o->otherFolder.empty());
                SendDlgItemMessageW(w, IDC_FOLDER, EM_SETREADONLY, TRUE, 0);
            }
            return TRUE;
        }
        if (m == WM_COMMAND && o != nullptr && !o->decrypt)
        {
            if (LOWORD(a) == IDC_METHOD && HIWORD(a) == CBN_SELCHANGE)
            {
                const LRESULT index = SendDlgItemMessageW(w, IDC_METHOD, CB_GETCURSEL, 0, 0);
                if (index >= 0 && index < _countof(Methods))
                    SetArchiveMethod(w, *o, Methods[index]);
                return TRUE;
            }
            if (HIWORD(a) == BN_CLICKED && (LOWORD(a) == IDC_SOURCE_FOLDER || LOWORD(a) == IDC_OTHER_FOLDER))
            {
                SetDlgItemTextW(w, IDC_FOLDER, LOWORD(a) == IDC_OTHER_FOLDER ?
                               o->otherFolder.c_str() : o->sourceFolder.c_str());
                return TRUE;
            }
        }
        if (m == WM_COMMAND && LOWORD(a) == IDOK)
        {
            try
            {
                ReadSecret(w, IDC_PASSWORD, o->password);
                Secret confirm;
                ReadSecret(w, IDC_CONFIRM, confirm);
                if (o->password.bytes.empty())
                    throw std::runtime_error("Enter a password.");
                if (!o->decrypt && o->password.bytes != confirm.bytes)
                    throw std::runtime_error("Passwords do not match.");
                if (!o->decrypt && GetWindowTextLengthW(GetDlgItem(w, IDC_PASSWORD)) < 12)
                    throw std::runtime_error("Use at least 12 characters; a long, unique passphrase is recommended.");
                for (char c : o->password.bytes)
                    if (c == '\r' || c == '\n' || c == 0)
                        throw std::runtime_error("Passwords cannot contain line breaks or NUL characters.");
                o->folder = o->decrypt ? Text(w, IDC_FOLDER) :
                    IsDlgButtonChecked(w, IDC_OTHER_FOLDER) == BST_CHECKED ? o->otherFolder : o->sourceFolder;
                std::wstring extended;
                if (o->folder.empty() || !(o->folder.size() > 2 && ((o->folder[1] == L':' && (o->folder[2] == L'\\' || o->folder[2] == L'/')) || o->folder.substr(0, 2) == L"\\\\")) || !salamander::unicode::ExtendedPath(o->folder, extended))
                    throw std::runtime_error("Enter an absolute existing output folder.");
                DWORD attrs = GetFileAttributesW(extended.c_str());
                if (attrs == INVALID_FILE_ATTRIBUTES || !(attrs & FILE_ATTRIBUTE_DIRECTORY))
                    throw std::runtime_error("Output folder does not exist.");
                if (!o->decrypt && o->method == Method::Zip)
                {
                    if (o->password.bytes.size() > 99)
                        throw std::runtime_error("ZIP AES passwords are limited to 99 ASCII characters. Use 7z for longer or Unicode passwords.");
                    for (auto c : o->password.bytes)
                        if (static_cast<unsigned char>(c) < 32 || static_cast<unsigned char>(c) > 126)
                            throw std::runtime_error("ZIP AES requires an ASCII password in this engine. Choose 7z for Unicode passwords.");
                }
                const wchar_t* extension = ArchiveExtension(o->method);
                if (!o->decrypt && *extension)
                {
                    o->archive = Text(w, IDC_ARCHIVE);
                    if (o->archive.empty() || o->archive == L"." || o->archive == L".." ||
                        o->archive.find_first_of(L"\\/:*?\"<>|\r\n") != std::wstring::npos ||
                        o->archive.back() == L'.' || o->archive.back() == L' ')
                        throw std::runtime_error("Enter a valid archive filename without a directory.");
                    if (!EndsWithExtension(o->archive, extension))
                        o->archive += extension;
                    if (o->archive.size() > 255)
                        throw std::runtime_error("Shorten the archive filename to 255 characters or fewer, including the extension.");
                }
                o->remove = !o->decrypt && IsDlgButtonChecked(w, IDC_DELETE) == BST_CHECKED;
                if (o->remove && MessageBoxW(w, L"Permanently delete the selected original files and folders after encryption and content verification?\n\nDeletion cannot guarantee secure erasure on SSDs, snapshots or backups.", L"Delete originals", MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES)
                    return TRUE;
                SetDlgItemTextW(w, IDC_PASSWORD, L"");
                SetDlgItemTextW(w, IDC_CONFIRM, L"");
                EndDialog(w, IDOK);
            }
            catch (const std::exception& e)
            {
                Error(w, e.what());
            }
            return TRUE;
        }
        if ((m == WM_COMMAND && LOWORD(a) == IDCANCEL) || m == WM_CLOSE)
        {
            SetDlgItemTextW(w, IDC_PASSWORD, L"");
            SetDlgItemTextW(w, IDC_CONFIRM, L"");
            EndDialog(w, IDCANCEL);
            return TRUE;
        }
        return FALSE;
    }
    struct Job
    {
        Options* options = nullptr;
        std::wstring source, dll, engine;
        std::vector<std::wstring> names;
        std::atomic<bool> cancel{false}, done{false};
        std::atomic<unsigned> percent{0};
        std::mutex mutex;
        std::wstring status;
        std::string error;
        std::thread worker;
        unsigned completed = 0, deleted = 0;
        void Status(const std::wstring& v)
        {
            std::lock_guard<std::mutex> lock(mutex);
            status = v;
        }
        void Run()
        {
            try
            {
                const auto& o = *options;
                auto progress = [this](unsigned long long n, unsigned long long total)
                { percent=total?static_cast<unsigned>(100*n/total):0; return !cancel.load(); };
                struct OutputLock
                {
                    HANDLE handle = INVALID_HANDLE_VALUE;
                    explicit OutputLock(const std::wstring& path)
                    {
                        std::wstring full;
                        if (!salamander::unicode::ExtendedPath(path, full))
                            throw std::runtime_error("Invalid encrypted output path.");
                        handle = CreateFileW(full.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
                        if (handle == INVALID_HANDLE_VALUE)
                            throw std::runtime_error("Cannot protect encrypted output during verification. Originals were preserved.");
                    }
                    ~OutputLock()
                    {
                        if (handle != INVALID_HANDLE_VALUE)
                            CloseHandle(handle);
                    }
                };
                std::vector<std::unique_ptr<OutputLock>> outputLocks;
                Selection selection;
                if (!o.decrypt || o.hasFolders)
                {
                    Status(L"Scanning and fingerprinting selected files and folders...");
                    selection = Collect(source, names, progress);
                    ValidateDestination(selection, o.folder);
                }
                if (!o.decrypt && (o.method == Method::SevenZip || o.method == Method::Zip))
                {
                    Status(L"Creating and verifying encrypted archive...");
                    auto output = Join(o.folder, o.archive);
                    const auto verified = Archive(engine, source, names, output, o.password, o.method, progress, &selection);
                    if (o.remove)
                    {
                        outputLocks.emplace_back(new OutputLock(output));
                        const auto current = Identify(output, progress);
                        if (memcmp(current.hash, verified.hash, 32) != 0 || current.info.dwVolumeSerialNumber != verified.info.dwVolumeSerialNumber || current.info.nFileIndexHigh != verified.info.nFileIndexHigh || current.info.nFileIndexLow != verified.info.nFileIndexLow)
                            throw std::runtime_error("Encrypted archive changed after verification. Originals were preserved.");
                    }
                    completed = static_cast<unsigned>(selection.size());
                }
                else if (o.hasFolders)
                {
                    Status(o.decrypt ? L"Decrypting folder tree..." : L"Encrypting folder tree...");
                    TransformTree(dll, source, selection, o.folder, o.password, o.method, o.decrypt, progress,
                                  [&](const std::wstring& output, const TreeEntry& entry)
                                  {
                                      if (!o.decrypt)
                                      {
                                          std::unique_ptr<OutputLock> lock(new OutputLock(output));
                                          Verify(dll, output, o.password, progress, entry.identity.hash);
                                          if (o.remove)
                                              outputLocks.push_back(std::move(lock));
                                      }
                                      ++completed;
                                  });
                    for (const auto& entry : selection)
                        if (entry.directory)
                            ++completed;
                }
                else
                {
                    for (size_t i = 0; i < names.size(); ++i)
                    {
                        const auto& name = names[i];
                        Status((o.decrypt ? L"Decrypting: " : L"Encrypting: ") + name);
                        const auto input = Join(source, name);
                        const auto dot = name.find_last_of(L'.');
                        std::wstring ext = dot == std::wstring::npos ? L"" : name.substr(dot);
                        if (o.decrypt && (!_wcsicmp(ext.c_str(), L".7z") || !_wcsicmp(ext.c_str(), L".zip")))
                            ExtractArchive(engine, input, Join(o.folder, name + L".decrypted"), o.password, progress);
                        else
                        {
                            if (o.decrypt && _wcsicmp(ext.c_str(), L".salenc"))
                                throw std::runtime_error("Select .salenc, .7z or .zip files to decrypt.");
                            const auto output = Join(o.folder, o.decrypt ? name.substr(0, dot) : name + L".salenc");
                            Transform(dll, input, output, o.password, o.method, o.decrypt, progress);
                            if (!o.decrypt)
                            {
                                std::unique_ptr<OutputLock> outputLock(new OutputLock(output));
                                Status(L"Verifying encrypted output: " + name);
                                Verify(dll, output, o.password, progress, selection[i].identity.hash);
                                if (o.remove)
                                    outputLocks.push_back(std::move(outputLock));
                            }
                        }
                        ++completed;
                    }
                }
                // No originals are removed until the entire batch has succeeded.
                if (o.remove)
                    DeleteSelection(source, selection, progress, [&]
                                    { ++deleted; });
            }
            catch (const std::exception& e)
            {
                error = e.what();
            }
            catch (...)
            {
                error = "Unexpected encryption failure. Check output and original files.";
            }
            done = true;
        }
    };
    INT_PTR CALLBACK ProgressProc(HWND w, UINT m, WPARAM a, LPARAM b)
    {
        auto job = reinterpret_cast<Job*>(GetWindowLongPtrW(w, DWLP_USER));
        if (m == WM_INITDIALOG)
        {
            job = reinterpret_cast<Job*>(b);
            SetWindowLongPtrW(w, DWLP_USER, b);
            SendMessageW(w, WM_SETICON, ICON_SMALL, reinterpret_cast<LPARAM>(LoadImageW(instance, MAKEINTRESOURCEW(IDI_ENCRYPT), IMAGE_ICON, 16, 16, LR_SHARED)));
            SendDlgItemMessageW(w, IDC_BAR, PBM_SETRANGE32, 0, 100);
            SetTimer(w, 1, 100, nullptr);
            try
            {
                job->worker = std::thread([job]
                                          { job->Run(); });
            }
            catch (...)
            {
                job->error = "Cannot start encryption worker.";
                job->done = true;
            }
            return TRUE;
        }
        if (m == WM_TIMER)
        {
            {
                std::lock_guard<std::mutex> lock(job->mutex);
                SetDlgItemTextW(w, IDC_STATUS, job->status.c_str());
            }
            SendDlgItemMessageW(w, IDC_BAR, PBM_SETPOS, job->percent.load(), 0);
            if (job->done)
            {
                KillTimer(w, 1);
                if (job->worker.joinable())
                    job->worker.join();
                EndDialog(w, IDOK);
            }
            return TRUE;
        }
        if ((m == WM_COMMAND && LOWORD(a) == IDCANCEL) || m == WM_CLOSE)
        {
            job->cancel = true;
            EnableWindow(GetDlgItem(w, IDCANCEL), FALSE);
            SetWindowTextW(w, L"Cancelling safely...");
            return TRUE;
        }
        return FALSE;
    }
    class Menu : public CPluginInterfaceForMenuExtAbstract
    {
    public:
        DWORD WINAPI GetMenuItemState(int, DWORD) override { return 0; }
        BOOL WINAPI ExecuteMenuItem(CSalamanderForOperationsAbstract*, HWND parent, int id, DWORD) override
        {
            try
            {
                Job job;
                Options options;
                options.decrypt = id == 2;
                job.options = &options;
                std::wstring path;
                int type = 0;
                if (!SPLGetPanelPathOwned(general, PANEL_SOURCE, path, &type) || type != PATH_TYPE_WINDOWS)
                    throw std::runtime_error("Select files or folders in a disk or network directory.");
                job.source = path;
                options.sourceFolder = job.source;
                options.folder = job.source;
                if (SPLGetPanelPathOwned(general, PANEL_TARGET, path, &type) && type == PATH_TYPE_WINDOWS)
                {
                    options.otherFolder = path;
                    if (options.decrypt)
                        options.folder = path;
                }
                int files = 0, dirs = 0, index = 0;
                BOOL isDir = FALSE;
                general->GetPanelSelection(PANEL_SOURCE, &files, &dirs);
                if (files || dirs)
                {
                    while (const auto* item = general->GetPanelSelectedItem(PANEL_SOURCE, &index, &isDir))
                    {
                        options.hasFolders = options.hasFolders || isDir;
                        job.names.push_back(item->Name);
                    }
                }
                else
                {
                    const auto* item = general->GetPanelFocusedItem(PANEL_SOURCE, &isDir);
                    if (item && wcscmp(item->Name, L".."))
                    {
                        options.hasFolders = isDir != FALSE;
                        job.names.push_back(item->Name);
                    }
                }
                if (job.names.empty())
                    throw std::runtime_error("Select one or more files or folders.");
                if (!options.decrypt)
                {
                    options.archive = job.names.size() == 1 ? job.names.front() : L"Encrypted";
                    if (job.names.size() == 1 && !options.hasFolders)
                    {
                        const auto extension = options.archive.find_last_of(L'.');
                        if (extension != std::wstring::npos && extension != 0)
                            options.archive.resize(extension);
                    }
                    options.archive += ArchiveExtension(options.method);
                }
                std::wstring module;
                if (!salamander::unicode::GetModulePath(nullptr, module))
                    throw std::runtime_error("Cannot locate application directory.");
                module.resize(module.find_last_of(L'\\') + 1);
                job.dll = module + L"utils\\" SALCRYPT_CRYPTO_DLL;
                std::wstring plugin;
                if (!salamander::unicode::GetModulePath(instance, plugin))
                    throw std::runtime_error("Cannot locate plugin directory.");
                plugin.resize(plugin.find_last_of(L'\\') + 1);
                job.engine = plugin + L"engine\\7z.exe";
                if (DialogBoxParamW(instance, MAKEINTRESOURCEW(IDD_OPTIONS), parent, OptionsProc, reinterpret_cast<LPARAM>(&options)) != IDOK)
                    return FALSE;
                general->SetUserWorkedOnPanelPath(PANEL_SOURCE);
                DialogBoxParamW(instance, MAKEINTRESOURCEW(IDD_PROGRESS), parent, ProgressProc, reinterpret_cast<LPARAM>(&job));
                if (job.worker.joinable())
                {
                    job.cancel = true;
                    job.worker.join();
                }
                general->PostChangeOnPathNotification(options.folder.c_str(), TRUE);
                general->PostChangeOnPathNotification(job.source.c_str(), FALSE);
                std::string report = std::to_string(job.completed) + " item(s) completed. " + std::to_string(job.deleted) + " original item(s) deleted.";
                if (!job.error.empty())
                {
                    report += "\n\n" + job.error;
                    Error(parent, report);
                }
                else
                    MessageBoxW(parent, Wide(report).c_str(), L"File Encryption", MB_OK | MB_ICONINFORMATION);
            }
            catch (const std::exception& e)
            {
                Error(parent, e.what());
            }
            return FALSE;
        }
        BOOL WINAPI HelpForMenuItem(HWND parent, int) override
        {
            MessageBoxW(parent, L"Select files or folders, then choose Encrypt or Decrypt from Plugins > File Encryption.\n\n7z / ZIP preserve complete folder trees in a standard AES-256 archive. 7z hides filenames; ZIP does not.\nGCM / ChaCha preserve the directory layout and encrypt each file as .salenc. Select the encrypted folder to decrypt its tree. Folder and file names remain visible in these modes.\nLinks and junctions are rejected. Choose an output outside the selected folders.\nExisting outputs are never overwritten. Passwords cannot be recovered.\n\nDelete originals runs only after verification. Secure erasure on SSDs or backups cannot be guaranteed.", L"File Encryption", MB_OK | MB_ICONINFORMATION);
            return TRUE;
        }
        void WINAPI BuildMenu(HWND, CSalamanderBuildMenuAbstract*) override {}
    } menu;
    class Plugin : public CPluginInterfaceAbstract
    {
    public:
        void WINAPI About(HWND p) override { menu.HelpForMenuItem(p, 0); }
        BOOL WINAPI Release(HWND, BOOL) override { return TRUE; }
        void WINAPI LoadConfiguration(HWND, HKEY, CSalamanderRegistryAbstract*) override {}
        void WINAPI SaveConfiguration(HWND, HKEY, CSalamanderRegistryAbstract*) override {}
        void WINAPI Configuration(HWND) override {}
        void WINAPI Connect(HWND, CSalamanderConnectAbstract* s) override
        {
            int iconIndex = -1;
            if (gui)
            {
                auto* icons = gui->CreateIconList();
                HICON icon = static_cast<HICON>(LoadImageW(instance, MAKEINTRESOURCEW(IDI_ENCRYPT), IMAGE_ICON, 16, 16, LR_SHARED));
                if (icons && icons->Create(16, 16, 1) && icon && icons->ReplaceIcon(0, icon))
                {
                    s->SetIconListForGUI(icons);
                    s->SetPluginIcon(0);
                    s->SetPluginMenuAndToolbarIcon(0);
                    iconIndex = 0;
                }
                else if (icons)
                    gui->DestroyIconList(icons);
            }
            s->AddMenuItem(iconIndex, L"&Encrypt files and folders...", 0, 1, FALSE, MENU_EVENT_TRUE, MENU_EVENT_DISK, MENU_SKILLLEVEL_ALL);
            s->AddMenuItem(iconIndex, L"&Decrypt files and folders / extract archives...", 0, 2, FALSE, MENU_EVENT_TRUE, MENU_EVENT_DISK, MENU_SKILLLEVEL_ALL);
        }
        void WINAPI ReleasePluginDataInterface(CPluginDataInterfaceAbstract*) override {}
        CPluginInterfaceForArchiverAbstract* WINAPI GetInterfaceForArchiver() override { return nullptr; }
        CPluginInterfaceForViewerAbstract* WINAPI GetInterfaceForViewer() override { return nullptr; }
        CPluginInterfaceForMenuExtAbstract* WINAPI GetInterfaceForMenuExt() override { return &menu; }
        CPluginInterfaceForFSAbstract* WINAPI GetInterfaceForFS() override { return nullptr; }
        CPluginInterfaceForThumbLoaderAbstract* WINAPI GetInterfaceForThumbLoader() override { return nullptr; }
        void WINAPI Event(int, DWORD) override {}
        void WINAPI ClearHistory(HWND) override {}
        void WINAPI AcceptChangeOnPathNotification(const wchar_t*, BOOL) override {}
        void WINAPI PasswordManagerEvent(HWND, int) override {}
    } plugin;
} // namespace
BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, void*)
{
    if (reason == DLL_PROCESS_ATTACH)
    {
        instance = h;
        DisableThreadLibraryCalls(h);
    }
    return TRUE;
}
extern "C" int WINAPI SalamanderPluginGetReqVer() { return LAST_VERSION_OF_SALAMANDER; }
extern "C" CPluginInterfaceAbstract* WINAPI SalamanderPluginEntry(CSalamanderPluginEntryAbstract* s)
{
    if (s->GetVersion() < LAST_VERSION_OF_SALAMANDER)
        return nullptr;
    INITCOMMONCONTROLSEX controls{sizeof controls, ICC_PROGRESS_CLASS};
    if (!InitCommonControlsEx(&controls))
        return nullptr;
    SalamanderVersion = s->GetVersion();
    general = s->GetSalamanderGeneral();
    gui = s->GetSalamanderGUI();
    if (!s->SetBasicPluginData(L"File Encryption", 0, L"1.1", L"Open Salamander Authors", L"AES-256 archives and authenticated file/folder encryption", L"FileEncryption"))
        return nullptr;
    return &plugin;
}
