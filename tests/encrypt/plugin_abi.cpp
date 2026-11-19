// SPDX-License-Identifier: GPL-2.0-or-later
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <commdlg.h>
#include <cstdio>
#include <cstring>
#include "../../src/plugins/shared/spl_com.h"
#include "../../src/plugins/shared/spl_base.h"
#include "../../src/plugins/shared/spl_menu.h"
#include "../../src/plugins/shared/spl_vers.h"

struct Entry : CSalamanderPluginEntryAbstract
{
    int version = LAST_VERSION_OF_SALAMANDER;
    bool metadata = false;
    int WINAPI GetVersion() override { return version; }
    HWND WINAPI GetParentWindow() override { return nullptr; }
    CSalamanderDebugAbstract* WINAPI GetSalamanderDebug() override { return nullptr; }
    BOOL WINAPI SetBasicPluginData(const wchar_t* name, DWORD, const wchar_t*, const wchar_t*, const wchar_t*, const wchar_t*, const wchar_t*, const wchar_t*) override
    {
        metadata = !wcscmp(name, L"File Encryption");
        return metadata;
    }
    CSalamanderGeneralAbstract* WINAPI GetSalamanderGeneral() override { return nullptr; }
    DWORD WINAPI GetLoadInformation() override { return 0; }
    WORD WINAPI GetCurrentSalamanderLanguageID() override { return 0x409; }
    CSalamanderGUIAbstract* WINAPI GetSalamanderGUI() override { return nullptr; }
    CSalamanderSafeFileAbstract* WINAPI GetSalamanderSafeFile() override { return nullptr; }
    void WINAPI SetPluginHomePageURL(const wchar_t*) override {}
    BOOL WINAPI AddFSName(const wchar_t*, int*) override { return FALSE; }
};
struct Connect : CSalamanderConnectAbstract
{
    unsigned menuMask = 0;
    void WINAPI AddCustomPacker(const wchar_t*, const wchar_t*, BOOL) override {}
    void WINAPI AddCustomUnpacker(const wchar_t*, const wchar_t*, BOOL) override {}
    void WINAPI AddPanelArchiver(const wchar_t*, BOOL, BOOL) override {}
    void WINAPI ForceRemovePanelArchiver(const wchar_t*) override {}
    void WINAPI AddViewer(const wchar_t*, BOOL) override {}
    void WINAPI ForceRemoveViewer(const wchar_t*) override {}
    void WINAPI AddMenuItem(int, const wchar_t*, DWORD, int id, BOOL, DWORD, DWORD, DWORD) override
    {
        if (id == 1 || id == 2)
            menuMask |= 1u << id;
    }
    void WINAPI AddSubmenuStart(int, const wchar_t*, int, BOOL, DWORD, DWORD, DWORD) override {}
    void WINAPI AddSubmenuEnd() override {}
    void WINAPI SetChangeDriveMenuItem(const wchar_t*, int) override {}
    void WINAPI SetThumbnailLoader(const wchar_t*) override {}
    void WINAPI SetBitmapWithIcons(HBITMAP) override {}
    void WINAPI SetPluginIcon(int) override {}
    void WINAPI SetPluginMenuAndToolbarIcon(int) override {}
    void WINAPI SetIconListForGUI(CGUIIconListAbstract*) override {}
};
int wmain(int argc, wchar_t** argv)
{
    if (argc != 2)
        return 2;
    HMODULE module = LoadLibraryExW(argv[1], nullptr, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!module)
        return 3;
    auto required = reinterpret_cast<int(WINAPI*)()>(GetProcAddress(module, "SalamanderPluginGetReqVer"));
    auto load = reinterpret_cast<CPluginInterfaceAbstract*(WINAPI*)(CSalamanderPluginEntryAbstract*)>(GetProcAddress(module, "SalamanderPluginEntry"));
    if (!required || !load || required() != LAST_VERSION_OF_SALAMANDER)
        return 4;
    Entry entry;
    entry.version = 103;
    if (load(&entry))
        return 5;
    entry.version = LAST_VERSION_OF_SALAMANDER;
    auto* plugin = load(&entry);
    if (!plugin || !entry.metadata || !plugin->GetInterfaceForMenuExt())
        return 6;
    Connect connect;
    plugin->Connect(nullptr, &connect);
    if (connect.menuMask != 6 || !FindResourceW(module, MAKEINTRESOURCEW(101), MAKEINTRESOURCEW(5)) || !FindResourceW(module, MAKEINTRESOURCEW(102), MAKEINTRESOURCEW(5)) || !FindResourceW(module, MAKEINTRESOURCEW(103), MAKEINTRESOURCEW(14)))
        return 7;
    if (!plugin->Release(nullptr, FALSE))
        return 8;
    FreeLibrary(module);
    puts("Plugin ABI: version gate, entry, metadata, both menu commands, dialog resources, unload: PASS");
    return 0;
}
