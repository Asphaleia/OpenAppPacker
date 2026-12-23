/*
 * test_dialogfilter.c -- hide store-only names from a standard file dialog
 * (container header bit 2).
 *
 * The measurement this suite is built around: a directory on disk that holds
 * one real file and one embedded (virtual) file is enumerated twice through
 * the Windows shell namespace -- IShellFolder::EnumObjects, the same COM path
 * the file dialog's view uses to fill its list. With the flag off the shell
 * sees the virtual name; with the flag on, inside the dialog scope the stub
 * brackets around a dialog, the virtual name is gone and the real one stays.
 * FindFirstFile outside a dialog scope keeps seeing both, because the payload
 * must not lose its own files.
 *
 * Also covered: the detours exist (comdlg32 + ole32, installed lazily when the
 * module loads), the IFileDialog::Show slot is redirected on an object created
 * through CoCreateInstance, and turning the flag off restores the old listing.
 */

#include <windows.h>
#include <objbase.h>
#include <shlobj.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "cagent/cag.h"
#include "cagent/engine.h"
#include "cagent/vfs.h"

static int g_checks;
static int g_fail;

static void chk(BOOL condition, const char *fmt, ...)
{
    va_list ap;

    g_checks++;
    if (condition) {
        printf("PASS ");
        va_start(ap, fmt);
        vprintf(fmt, ap);
        va_end(ap);
        printf("\n");
    } else {
        g_fail++;
        printf("FAIL ");
        va_start(ap, fmt);
        vprintf(fmt, ap);
        va_end(ap);
        printf("\n");
    }
    fflush(stdout);
}

static void info(const char *fmt, ...)
{
    va_list ap;

    printf("      ");
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    printf("\n");
    fflush(stdout);
}

/* ------------------------------------------------------------------ */
/* Listings                                                            */
/* ------------------------------------------------------------------ */

#define MAX_NAMES 32

static int find_list(const wchar_t *dir, wchar_t names[MAX_NAMES][64])
{
    wchar_t pattern[MAX_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE find;
    int n = 0;

    if (swprintf_s(pattern, MAX_PATH, L"%s\\*", dir) <= 0)
        return -1;
    find = FindFirstFileW(pattern, &fd);
    if (find == INVALID_HANDLE_VALUE)
        return -1;
    do {
        if (n < MAX_NAMES) {
            wcsncpy(names[n], fd.cFileName, 63);
            names[n][63] = L'\0';
            n++;
        }
    } while (FindNextFileW(find, &fd));
    FindClose(find);
    return n;
}

/*
 * IShellFolder::EnumObjects on `dir`. This is the enumeration the file dialog
 * performs to populate its list, not a file-system shortcut: the item names
 * come back as PIDLs from the shell namespace.
 */
static int shell_list(const wchar_t *dir, wchar_t names[MAX_NAMES][64])
{
    PIDLIST_ABSOLUTE pidl = NULL;
    LPITEMIDLIST child = NULL;
    IShellFolder *parent = NULL;
    IShellFolder *folder = NULL;
    IEnumIDList *items = NULL;
    int n = 0;

    if (FAILED(SHParseDisplayName(dir, NULL, &pidl, 0, NULL)))
        return -1;
    if (FAILED(SHBindToParent(pidl, &IID_IShellFolder, (void **)&parent, &child)))
        goto done;
    if (FAILED(parent->lpVtbl->BindToObject(parent, child, NULL, &IID_IShellFolder,
                                            (void **)&folder)))
        goto done;
    if (FAILED(folder->lpVtbl->EnumObjects(folder, NULL,
                                           SHCONTF_FOLDERS | SHCONTF_NONFOLDERS, &items)))
        goto done;
    for (;;) {
        LPITEMIDLIST item = NULL;
        ULONG fetched = 0;
        LPWSTR name = NULL;

        if (items->lpVtbl->Next(items, 1, &item, &fetched) != S_OK || fetched != 1)
            break;
        if (SUCCEEDED(SHGetNameFromIDList(item, SIGDN_PARENTRELATIVE, &name)) && name &&
            n < MAX_NAMES) {
            wcsncpy(names[n], name, 63);
            names[n][63] = L'\0';
            n++;
        }
        if (name)
            CoTaskMemFree(name);
        CoTaskMemFree(item);
    }

done:
    if (items)
        items->lpVtbl->Release(items);
    if (folder)
        folder->lpVtbl->Release(folder);
    if (parent)
        parent->lpVtbl->Release(parent);
    if (pidl)
        ILFree(pidl);
    return n;
}

static BOOL has_name(wchar_t names[MAX_NAMES][64], int count, const wchar_t *name)
{
    int i;

    for (i = 0; i < count; i++)
        if (_wcsicmp(names[i], name) == 0)
            return TRUE;
    return FALSE;
}

static void print_names(const char *label, wchar_t names[MAX_NAMES][64], int count)
{
    char line[1024];
    size_t used = 0;
    int i;

    used += (size_t)snprintf(line + used, sizeof(line) - used, "%s (%d):", label, count);
    for (i = 0; i < count && used < sizeof(line) - 80; i++) {
        char narrow[128];

        WideCharToMultiByte(CP_UTF8, 0, names[i], -1, narrow, sizeof(narrow), NULL, NULL);
        used += (size_t)snprintf(line + used, sizeof(line) - used, " %s", narrow);
    }
    info("%s", line);
}

/* ------------------------------------------------------------------ */
/* Fixtures                                                            */
/* ------------------------------------------------------------------ */

static BOOL write_file(const wchar_t *path, const char *text)
{
    HANDLE file = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD written = 0;
    BOOL ok;

    if (file == INVALID_HANDLE_VALUE)
        return FALSE;
    ok = WriteFile(file, text, (DWORD)strlen(text), &written, NULL) &&
         written == strlen(text);
    CloseHandle(file);
    return ok;
}

/* The class the modern dialog uses; declared locally so the test needs no
 * uuid.lib symbol for it. */
static const GUID test_clsid_file_open = {
    0xDC1C5A9C, 0xE88A, 0x4DDE, { 0xA5, 0xA1, 0x60, 0xF8, 0x2A, 0x20, 0xAE, 0xF7 }
};
static const GUID test_iid_file_dialog = {
    0x42F85136, 0xDB7E, 0x439C, { 0x85, 0xF1, 0xE4, 0x07, 0x5D, 0x13, 0x5F, 0xC8 }
};

int main(void)
{
    wchar_t temp[MAX_PATH];
    wchar_t dir[MAX_PATH];
    wchar_t real_file[MAX_PATH];
    wchar_t virt_file[MAX_PATH];
    wchar_t virt_dir[MAX_PATH];
    wchar_t nested[MAX_PATH];
    wchar_t names[MAX_NAMES][64];
    int n;
    cag_vfs *vfs = NULL;
    BOOL engine = FALSE;
    BOOL com_ready = FALSE;
    BOOL dir_ready = FALSE;
    int hooks;
    int shell_off = -1;
    int shell_scope = -1;

    printf("test_dialogfilter: store-only names vs. a shell file dialog\n");

    if (CoInitializeEx(NULL, COINIT_APARTMENTTHREADED) == S_OK)
        com_ready = TRUE;

    if (GetTempPathW((DWORD)(sizeof(temp) / sizeof(temp[0])), temp) == 0)
        temp[0] = L'\0';
    if (temp[0] &&
        swprintf_s(dir, MAX_PATH, L"%scagent-dialog-%lu-%llu", temp,
                   (unsigned long)GetCurrentProcessId(),
                   (unsigned long long)GetTickCount64()) > 0 &&
        (CreateDirectoryW(dir, NULL) || GetLastError() == ERROR_ALREADY_EXISTS)) {
        dir_ready = TRUE;
    }
    chk(dir_ready, "fixture: real directory created under %ls", temp);
    if (!dir_ready)
        goto cleanup;

    swprintf_s(real_file, MAX_PATH, L"%s\\real.txt", dir);
    swprintf_s(virt_file, MAX_PATH, L"%s\\virtual.txt", dir);
    swprintf_s(virt_dir, MAX_PATH, L"%s\\virtual_dir", dir);
    swprintf_s(nested, MAX_PATH, L"%s\\inner.txt", virt_dir);
    chk(write_file(real_file, "real\n"), "fixture: real.txt on disk");

    vfs = cag_vfs_create();
    chk(vfs != NULL, "vfs created");
    if (!vfs)
        goto cleanup;

    {
        wchar_t volume[3];

        volume[0] = dir[0];
        volume[1] = L':';
        volume[2] = L'\0';
        chk(cag_vfs_add_root_ex(vfs, volume, CAG_VFS_ROOT_OVERLAY) == CAG_OK,
            "fixture: %ls is an overlay root", volume);
    }
    chk(cag_vfs_add_file(vfs, virt_file, "embedded\n", 9, FILE_ATTRIBUTE_NORMAL) == CAG_OK,
        "fixture: virtual.txt embedded in the real directory");
    chk(cag_vfs_add_file(vfs, nested, "nested\n", 7, FILE_ATTRIBUTE_NORMAL) == CAG_OK,
        "fixture: virtual_dir\\inner.txt embedded too");

    /* Flag off is the historical behaviour and the baseline measurement. */
    cag_vfs_set_file_dialog_filter(FALSE);
    chk(cag_engine_install(vfs, NULL, NULL) == CAG_OK, "engine installed");
    engine = TRUE;

    n = find_list(dir, names);
    print_names("FindFirstFile, flag off", names, n);
    chk(n > 0 && has_name(names, n, L"real.txt") && has_name(names, n, L"virtual.txt") &&
            has_name(names, n, L"virtual_dir"),
        "flag off: the payload's listing has the real and the virtual names");

    shell_off = shell_list(dir, names);
    print_names("shell enumeration, flag off", names, shell_off);
    chk(shell_off > 0 && has_name(names, shell_off, L"real.txt") &&
            has_name(names, shell_off, L"virtual.txt") &&
            has_name(names, shell_off, L"virtual_dir"),
        "flag off: the shell enumeration sees the store-only names (the leak)");

    /* Flag on, but no dialog is open: nothing changes. */
    cag_vfs_set_file_dialog_filter(TRUE);
    chk(cag_vfs_file_dialog_filter_enabled(), "flag on");
    n = shell_list(dir, names);
    print_names("shell enumeration, flag on, no dialog", names, n);
    chk(n > 0 && has_name(names, n, L"virtual.txt") &&
            has_name(names, n, L"real.txt"),
        "flag on outside a dialog scope: the listing is unchanged");

    /* Inside the scope a dialog establishes, the store-only names disappear. */
    cag_vfs_dialog_scope_begin();
    chk(cag_vfs_dialog_scope_active(), "dialog scope active");
    shell_scope = shell_list(dir, names);
    print_names("shell enumeration, flag on, dialog scope", names, shell_scope);
    chk(shell_scope > 0 && has_name(names, shell_scope, L"real.txt"),
        "flag on: the real file is still offered");
    chk(!has_name(names, shell_scope, L"virtual.txt"),
        "flag on: virtual.txt is absent from the dialog's listing");
    chk(!has_name(names, shell_scope, L"virtual_dir"),
        "flag on: virtual_dir is absent from the dialog's listing");

    /* A listing the payload performs inside that scope is filtered too: the
     * scope means "a dialog is enumerating", and the dialog owns the thread. */
    n = find_list(dir, names);
    chk(!has_name(names, n, L"virtual.txt"), "flag on inside scope: FindFirstFile is filtered");
    cag_vfs_dialog_scope_end();
    chk(!cag_vfs_dialog_scope_active(), "dialog scope ended");

    n = find_list(dir, names);
    print_names("FindFirstFile, flag on, dialog closed", names, n);
    chk(has_name(names, n, L"virtual.txt") && has_name(names, n, L"virtual_dir"),
        "flag on after the dialog: the payload sees its own files again");

    /* The dialog entry points really are detoured: comdlg32 is loaded after the
     * engine went in, so this also exercises the lazy install path. */
    chk(LoadLibraryW(L"comdlg32.dll") != NULL, "comdlg32 loaded");
    hooks = cag_vfs_dialog_hook_count();
    chk(hooks == 6, "all six standard-dialog entry points detoured (got %d)", hooks);

    /* A real IFileOpenDialog object gets its Show slot redirected. */
    {
        IFileDialog *dialog = NULL;
        HRESULT hr = CoCreateInstance(&test_clsid_file_open, NULL, CLSCTX_INPROC_SERVER,
                                      &test_iid_file_dialog, (void **)&dialog);

        chk(SUCCEEDED(hr) && dialog != NULL, "CoCreateInstance(CLSID_FileOpenDialog) (0x%08lx)",
            (unsigned long)hr);
        if (dialog) {
            chk(cag_vfs_dialog_object_wrapped(dialog),
                "IFileDialog::Show is routed through the dialog scope");
            dialog->lpVtbl->Release(dialog);
        }
    }

    /* Turning the flag off restores the old listing even inside a scope. */
    cag_vfs_set_file_dialog_filter(FALSE);
    cag_vfs_dialog_scope_begin();
    n = shell_list(dir, names);
    print_names("shell enumeration, flag off, dialog scope", names, n);
    chk(has_name(names, n, L"virtual.txt"),
        "flag off: the dialog scope no longer filters");
    cag_vfs_dialog_scope_end();

cleanup:
    if (engine) {
        cag_engine_uninstall();
        chk(cag_engine_vfs() == NULL, "engine uninstalled");
    }
    if (vfs)
        cag_vfs_destroy(vfs);
    if (dir_ready) {
        DeleteFileW(real_file);
        DeleteFileW(nested);
        RemoveDirectoryW(virt_dir);
        RemoveDirectoryW(dir);
    }
    if (com_ready)
        CoUninitialize();

    printf("\n%d checks, %d failure(s)\n", g_checks, g_fail);
    if (g_fail == 0)
        printf("PASS\n");
    else
        printf("FAIL\n");
    return g_fail == 0 ? 0 : 1;
}
