/*
 * vfs_dialog.c -- keep store-only names out of a standard file dialog's
 * listing (container header bit 2).
 *
 * Why this exists
 * ---------------
 * An embedded file never exists on the real disk, so a dialog that lists a
 * purely real directory cannot show it. But a directory that holds an embedded
 * entry -- or that the payload created a file in through write redirection --
 * is a store node, and opening it for FILE_LIST_DIRECTORY is answered from the
 * store, whose enumeration merges the real children with the virtual ones.
 * FindFirstFile (and every shell folder enumeration behind IFileOpenDialog)
 * then sees the virtual name. A file dialog offering a file that cannot be
 * opened by an unrelated program is wrong, so the flag has to hide those names
 * from the dialog.
 *
 * Where the interception sits
 * ---------------------------
 * Names enter every enumeration through NtQueryDirectoryFile(Ex), which is
 * already detoured (hooks_ntfile.c). The filter is therefore applied in
 * cag_info_query_directory's scan builder -- the single place the store turns
 * a directory into a name list -- but only while a dialog scope is active on
 * the current thread. Nothing about the payload's own FindFirstFile changes.
 *
 * Scopes come from the narrowest places a standard dialog starts:
 *   - comdlg32 GetOpenFileName/GetSaveFileName (A and W), the classic API;
 *   - ole32 CoCreateInstance(Ex) for CLSID_FileOpenDialog/FileSaveDialog,
 *     whose IFileDialog::Show is the modern API. The class's Show vtable slot
 *     is redirected once, when the first such object is created.
 * Both are installed lazily, when the module is loaded, so a packed exe that
 * never opens a dialog never loads comdlg32 or ole32 on the stub's behalf.
 *
 *
 */

#include <windows.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "cagent/vfs.h"
#include "cagent/cag_alloc.h"
#include "vfs_internal.h"
#include "MinHook.h"

/* ------------------------------------------------------------------ */
/* State                                                               */
/* ------------------------------------------------------------------ */

static BOOL g_filter_enabled = FALSE;
static __declspec(thread) int t_scope_depth = 0;

/* GUIDs, defined here so the stub never links uuid.lib/ole32.lib. */
static const GUID g_clsid_file_open = {
    0xDC1C5A9C, 0xE88A, 0x4DDE, { 0xA5, 0xA1, 0x60, 0xF8, 0x2A, 0x20, 0xAE, 0xF7 }
};
static const GUID g_clsid_file_save = {
    0xC0B4E2F3, 0xBA21, 0x4773, { 0x8D, 0xBA, 0x33, 0x5E, 0xC9, 0x46, 0xEB, 0x8B }
};
static const GUID g_iid_file_dialog = {
    0x42F85136, 0xDB7E, 0x439C, { 0x85, 0xF1, 0xE4, 0x07, 0x5D, 0x13, 0x5F, 0xC8 }
};
static const GUID g_iid_file_open_dialog = {
    0xD57C7288, 0xD4AD, 0x4768, { 0xBE, 0x02, 0x9D, 0x96, 0x95, 0x32, 0xD9, 0x60 }
};
static const GUID g_iid_file_save_dialog = {
    0x84BCCD23, 0x5FDE, 0x4CDB, { 0xAE, 0xA4, 0xAF, 0x64, 0xB8, 0x3D, 0x78, 0xAB }
};
static const GUID g_iid_file_dialog2 = {
    0x61744FC7, 0x85B5, 0x4791, { 0xA9, 0xB0, 0x27, 0x22, 0x76, 0x30, 0x9B, 0x13 }
};

void cag_vfs_set_file_dialog_filter(BOOL enabled)
{
    g_filter_enabled = enabled ? TRUE : FALSE;
}

BOOL cag_vfs_file_dialog_filter_enabled(void)
{
    return g_filter_enabled;
}

void cag_vfs_dialog_scope_begin(void)
{
    t_scope_depth++;
}

void cag_vfs_dialog_scope_end(void)
{
    if (t_scope_depth > 0)
        t_scope_depth--;
}

BOOL cag_vfs_dialog_scope_active(void)
{
    return t_scope_depth > 0;
}

BOOL cag_dialog_hides_name(cag_vfs *vfs, const wchar_t *dir_path, const wchar_t *name)
{
    wchar_t *full;
    size_t dl;
    size_t nl;
    cag_real_stat st;
    BOOL hidden;

    if (!g_filter_enabled || t_scope_depth <= 0 || !vfs || !vfs->real_query)
        return FALSE;
    if (!dir_path || !name || !name[0])
        return FALSE;

    dl = wcslen(dir_path);
    nl = wcslen(name);
    full = (wchar_t *)cag_malloc((dl + nl + 2) * sizeof(wchar_t));
    if (!full)
        return FALSE;
    memcpy(full, dir_path, dl * sizeof(wchar_t));
    if (dl && full[dl - 1] != L'\\')
        full[dl++] = L'\\';
    memcpy(full + dl, name, (nl + 1) * sizeof(wchar_t));

    memset(&st, 0, sizeof(st));
    hidden = !(vfs->real_query(vfs->real_user, full, &st) && st.exists);
    free(full);
    return hidden;
}

/* ------------------------------------------------------------------ */
/* comdlg32                                                            */
/* ------------------------------------------------------------------ */

typedef BOOL(WINAPI *PFN_GetOpenFileNameW)(void *);
typedef BOOL(WINAPI *PFN_GetOpenFileNameA)(void *);

static PFN_GetOpenFileNameW orig_GetOpenFileNameW;
static PFN_GetOpenFileNameA orig_GetOpenFileNameA;
static PFN_GetOpenFileNameW orig_GetSaveFileNameW;
static PFN_GetOpenFileNameA orig_GetSaveFileNameA;

static BOOL WINAPI DetourGetOpenFileNameW(void *params)
{
    BOOL result;

    cag_vfs_dialog_scope_begin();
    result = orig_GetOpenFileNameW(params);
    cag_vfs_dialog_scope_end();
    return result;
}

static BOOL WINAPI DetourGetOpenFileNameA(void *params)
{
    BOOL result;

    cag_vfs_dialog_scope_begin();
    result = orig_GetOpenFileNameA(params);
    cag_vfs_dialog_scope_end();
    return result;
}

static BOOL WINAPI DetourGetSaveFileNameW(void *params)
{
    BOOL result;

    cag_vfs_dialog_scope_begin();
    result = orig_GetSaveFileNameW(params);
    cag_vfs_dialog_scope_end();
    return result;
}

static BOOL WINAPI DetourGetSaveFileNameA(void *params)
{
    BOOL result;

    cag_vfs_dialog_scope_begin();
    result = orig_GetSaveFileNameA(params);
    cag_vfs_dialog_scope_end();
    return result;
}

/* ------------------------------------------------------------------ */
/* IFileDialog::Show                                                   */
/* ------------------------------------------------------------------ */

/*
 * IFileDialog derives from IUnknown; Show is vtable slot 3. The class vtable
 * lives in read-only data owned by the shell, so it is made writable for the
 * one pointer write and protected again. Every object of the class then routes
 * Show through the thunk, which brackets the modal dialog -- and with it every
 * shell enumeration the dialog performs -- in a scope. No per-object state is
 * needed, so there is nothing to leak if the caller never releases the object.
 */
typedef HRESULT(WINAPI *PFN_Show)(void *);
typedef HRESULT(WINAPI *PFN_CoCreateInstance)(const GUID *, void *, DWORD, const GUID *,
                                              void **);

typedef struct cag_show_patch {
    void **slot;
    void *original;
} cag_show_patch;

#define CAG_MAX_SHOW_PATCHES 4
static cag_show_patch g_show_patches[CAG_MAX_SHOW_PATCHES];
static int g_show_patch_count;
static SRWLOCK g_patch_lock = SRWLOCK_INIT;

static HRESULT WINAPI dialog_show_thunk(void *self)
{
    int i;
    PFN_Show original = NULL;
    HRESULT hr;

    for (i = 0; i < g_show_patch_count; i++) {
        if (g_show_patches[i].original &&
            g_show_patches[i].slot == &((void **)*(void ***)self)[3]) {
            original = (PFN_Show)g_show_patches[i].original;
            break;
        }
    }
    if (!original)
        return E_FAIL;

    cag_vfs_dialog_scope_begin();
    hr = original(self);
    cag_vfs_dialog_scope_end();
    return hr;
}

/* Patches the Show slot of the class `object` belongs to, once. */
static BOOL patch_object_show(void *object)
{
    void **vtbl;
    void **slot;
    void *original;
    DWORD old_protect;
    int i;

    if (!object)
        return FALSE;
    vtbl = *(void ***)object;
    if (!vtbl || !vtbl[3])
        return FALSE;
    slot = &vtbl[3];

    AcquireSRWLockExclusive(&g_patch_lock);
    for (i = 0; i < g_show_patch_count; i++) {
        if (g_show_patches[i].slot == slot) {
            ReleaseSRWLockExclusive(&g_patch_lock);
            return TRUE;
        }
    }
    if (g_show_patch_count >= CAG_MAX_SHOW_PATCHES ||
        slot[0] == (void *)dialog_show_thunk) {
        ReleaseSRWLockExclusive(&g_patch_lock);
        return FALSE;
    }

    original = (void *)slot[0];
    /* Publish the mapping before the slot can reach the thunk, so a Show on
     * another thread always finds its original. */
    g_show_patches[g_show_patch_count].slot = slot;
    g_show_patches[g_show_patch_count].original = original;
    g_show_patch_count++;

    if (!VirtualProtect(slot, sizeof(void *), PAGE_EXECUTE_READWRITE, &old_protect)) {
        g_show_patch_count--;
        ReleaseSRWLockExclusive(&g_patch_lock);
        return FALSE;
    }
    slot[0] = (void *)dialog_show_thunk;
    VirtualProtect(slot, sizeof(void *), old_protect, &old_protect);
    FlushInstructionCache(GetCurrentProcess(), slot, sizeof(void *));
    ReleaseSRWLockExclusive(&g_patch_lock);
    return TRUE;
}

BOOL cag_vfs_dialog_object_wrapped(const void *object)
{
    void **vtbl;
    int i;
    BOOL wrapped = FALSE;

    if (!object)
        return FALSE;
    vtbl = *(void ***)object;
    if (!vtbl)
        return FALSE;
    for (i = 0; i < g_show_patch_count; i++) {
        if (g_show_patches[i].slot == &vtbl[3]) {
            wrapped = TRUE;
            break;
        }
    }
    return wrapped;
}

static void guide_patch(void *object, const GUID *iid)
{
    /* The vtable layout is the same for every IFileDialog-derived interface;
     * patch when the caller asked for one of the interfaces we know. */
    if (!iid)
        return;
    if (memcmp(iid, &g_iid_file_dialog, sizeof(GUID)) == 0 ||
        memcmp(iid, &g_iid_file_open_dialog, sizeof(GUID)) == 0 ||
        memcmp(iid, &g_iid_file_save_dialog, sizeof(GUID)) == 0 ||
        memcmp(iid, &g_iid_file_dialog2, sizeof(GUID)) == 0)
        (void)patch_object_show(object);
}

static PFN_CoCreateInstance orig_CoCreateInstance;

typedef struct cag_multi_qi {
    const GUID *pIID;
    void *pItf;
    HRESULT hr;
} cag_multi_qi;

typedef HRESULT(WINAPI *PFN_CoCreateInstanceEx)(const GUID *, void *, DWORD, void *, ULONG,
                                                cag_multi_qi *);

static PFN_CoCreateInstanceEx orig_CoCreateInstanceEx;

static HRESULT WINAPI DetourCoCreateInstance(const GUID *rclsid, void *outer, DWORD clsctx,
                                             const GUID *riid, void **out)
{
    HRESULT hr = orig_CoCreateInstance(rclsid, outer, clsctx, riid, out);

    if (SUCCEEDED(hr) && out && *out && rclsid &&
        (memcmp(rclsid, &g_clsid_file_open, sizeof(GUID)) == 0 ||
         memcmp(rclsid, &g_clsid_file_save, sizeof(GUID)) == 0))
        guide_patch(*out, riid);
    return hr;
}

static HRESULT WINAPI DetourCoCreateInstanceEx(const GUID *rclsid, void *outer, DWORD clsctx,
                                               void *server, ULONG count, cag_multi_qi *qis)
{
    HRESULT hr = orig_CoCreateInstanceEx(rclsid, outer, clsctx, server, count, qis);
    ULONG i;

    if (SUCCEEDED(hr) && rclsid &&
        (memcmp(rclsid, &g_clsid_file_open, sizeof(GUID)) == 0 ||
         memcmp(rclsid, &g_clsid_file_save, sizeof(GUID)) == 0)) {
        for (i = 0; qis && i < count; i++) {
            if (SUCCEEDED(qis[i].hr) && qis[i].pItf)
                guide_patch(qis[i].pItf, qis[i].pIID);
        }
    }
    return hr;
}

/* ------------------------------------------------------------------ */
/* Lazy installation                                                   */
/* ------------------------------------------------------------------ */

typedef struct cag_dialog_hook {
    const wchar_t *module;
    const char *name;
    void *detour;
    void **original;
    void *target;
    BOOL created;
} cag_dialog_hook;

static cag_dialog_hook g_dialog_hooks[] = {
    { L"comdlg32.dll", "GetOpenFileNameW", (void *)DetourGetOpenFileNameW,
      (void **)&orig_GetOpenFileNameW, NULL, FALSE },
    { L"comdlg32.dll", "GetOpenFileNameA", (void *)DetourGetOpenFileNameA,
      (void **)&orig_GetOpenFileNameA, NULL, FALSE },
    { L"comdlg32.dll", "GetSaveFileNameW", (void *)DetourGetSaveFileNameW,
      (void **)&orig_GetSaveFileNameW, NULL, FALSE },
    { L"comdlg32.dll", "GetSaveFileNameA", (void *)DetourGetSaveFileNameA,
      (void **)&orig_GetSaveFileNameA, NULL, FALSE },
    { L"ole32.dll", "CoCreateInstance", (void *)DetourCoCreateInstance,
      (void **)&orig_CoCreateInstance, NULL, FALSE },
    { L"ole32.dll", "CoCreateInstanceEx", (void *)DetourCoCreateInstanceEx,
      (void **)&orig_CoCreateInstanceEx, NULL, FALSE },
};

static BOOL module_matches(HMODULE module, const wchar_t *name)
{
    wchar_t path[MAX_PATH];
    const wchar_t *leaf;

    if (!module || !name)
        return FALSE;
    if (GetModuleFileNameW(module, path, (DWORD)(sizeof(path) / sizeof(path[0]))) == 0)
        return FALSE;
    leaf = wcsrchr(path, L'\\');
    leaf = leaf ? leaf + 1 : path;
    return _wcsicmp(leaf, name) == 0;
}

/* Installs the hooks for one module, once. Safe to call repeatedly. */
static void install_module_hooks(HMODULE module, const wchar_t *module_name)
{
    size_t i;
    size_t count = sizeof(g_dialog_hooks) / sizeof(g_dialog_hooks[0]);

    if (!module)
        return;

    for (i = 0; i < count; i++) {
        cag_dialog_hook *hook = &g_dialog_hooks[i];
        FARPROC proc;

        if (hook->created || _wcsicmp(hook->module, module_name) != 0)
            continue;
        proc = GetProcAddress(module, hook->name);
        if (!proc)
            continue;
        if (MH_CreateHook((LPVOID)proc, hook->detour, hook->original) != MH_OK)
            continue;
        if (MH_EnableHook((LPVOID)proc) != MH_OK) {
            MH_RemoveHook((LPVOID)proc);
            continue;
        }
        hook->target = (LPVOID)proc;
        hook->created = TRUE;
    }
}

void cag_dialog_on_module_loaded(HMODULE module)
{
    static const wchar_t *names[] = { L"comdlg32.dll", L"ole32.dll" };
    size_t i;

    if (!module)
        return;
    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        if (module_matches(module, names[i]))
            install_module_hooks(module, names[i]);
    }
}

void cag_dialog_hooks_install(void)
{
    HMODULE module;

    module = GetModuleHandleW(L"comdlg32.dll");
    if (module)
        install_module_hooks(module, L"comdlg32.dll");
    module = GetModuleHandleW(L"ole32.dll");
    if (module)
        install_module_hooks(module, L"ole32.dll");
}

void cag_dialog_hooks_uninstall(void)
{
    size_t i;
    size_t count = sizeof(g_dialog_hooks) / sizeof(g_dialog_hooks[0]);

    /* Stop bracketing before the slots are restored. The container flag itself
     * is left alone: a later install sees the same container. */
    t_scope_depth = 0;

    for (i = 0; i < count; i++) {
        if (g_dialog_hooks[i].created && g_dialog_hooks[i].target) {
            MH_RemoveHook(g_dialog_hooks[i].target);
            g_dialog_hooks[i].created = FALSE;
            g_dialog_hooks[i].target = NULL;
        }
    }

    AcquireSRWLockExclusive(&g_patch_lock);
    for (i = 0; i < (size_t)g_show_patch_count; i++) {
        DWORD old_protect;

        if (g_show_patches[i].slot && g_show_patches[i].original &&
            VirtualProtect(g_show_patches[i].slot, sizeof(void *), PAGE_EXECUTE_READWRITE,
                           &old_protect)) {
            g_show_patches[i].slot[0] = g_show_patches[i].original;
            VirtualProtect(g_show_patches[i].slot, sizeof(void *), old_protect, &old_protect);
        }
    }
    g_show_patch_count = 0;
    ReleaseSRWLockExclusive(&g_patch_lock);
}

int cag_vfs_dialog_hook_count(void)
{
    size_t i;
    int live = 0;

    for (i = 0; i < sizeof(g_dialog_hooks) / sizeof(g_dialog_hooks[0]); i++)
        if (g_dialog_hooks[i].created)
            live++;
    return live;
}
