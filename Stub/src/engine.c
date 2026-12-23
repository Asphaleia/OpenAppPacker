/*
 * Engine lifecycle: installs the interception layer over an existing store and
 * exposes the store to the hook module.
 */

#include <stdlib.h>

#include "cagent/engine.h"
#include "vfs_internal.h"

static cag_vfs *g_vfs;
static cag_virtual_dll_loader_fn g_loader;
static void *g_loader_user;
static BOOL g_installed;

/* CAG_DISABLE_LOADLIB_HOOK=1: leave LoadLibraryW/ExW alone so a virtual path
 * reaches the real loader (pair it with the SEC_IMAGE section substitution). */
static BOOL env_flag(const wchar_t *name)
{
    wchar_t value[8];
    DWORD n = GetEnvironmentVariableW(name, value, (DWORD)(sizeof(value) / sizeof(value[0])));

    return n == 1 && value[0] == L'1';
}

cag_result cag_engine_install(cag_vfs *vfs, cag_virtual_dll_loader_fn dll_loader, void *user)
{
    if (!vfs)
        return CAG_ERR_INVALID_ARG;
    if (g_installed)
        return CAG_ERR_INVALID_ARG;

    /* Publish the store before the hooks go live so a racing open already sees
     * a consistent engine. */
    g_vfs = vfs;
    g_loader = dll_loader;
    g_loader_user = user;

    cag_hooks_set_loadlib_hook(!env_flag(L"CAG_DISABLE_LOADLIB_HOOK"));

    if (cag_hooks_install_all() != CAG_OK) {
        g_vfs = NULL;
        g_loader = NULL;
        g_loader_user = NULL;
        cag_hooks_set_loadlib_hook(TRUE);
        return CAG_ERR_HOOK;
    }

    g_installed = TRUE;
    return CAG_OK;
}

void cag_engine_uninstall(void)
{
    if (!g_installed)
        return;

    /* Remove the detours first: from here on every file API is the real one. */
    cag_hooks_uninstall_all();

    /* Any token still open at this point is leaked plumbing; close it so the
     * kernel handle table and the store stay consistent. */
    cag_handles_close_all(g_vfs);

    g_vfs = NULL;
    g_loader = NULL;
    g_loader_user = NULL;
    g_installed = FALSE;
}

cag_vfs *cag_engine_vfs(void)
{
    return g_vfs;
}

/* ------------------------------------------------------------------ */
/* Internal accessors used by the hook module                          */
/* ------------------------------------------------------------------ */

cag_vfs *cag_engine_vfs_internal(void)
{
    return g_vfs;
}

cag_virtual_dll_loader_fn cag_engine_loader_internal(void **user_out)
{
    if (user_out)
        *user_out = g_loader_user;
    return g_loader;
}
