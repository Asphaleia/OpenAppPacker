/*
 * stub.c -- the stub entry point.
 *
 * Wires the four subsystems (VFS, manual-map loader, virtual registry, CLR
 * host) around a payload that exists only in memory, runs it, and tears the
 * hooks down again. See include/cagent/stub.h for the contract.
 */

#include <windows.h>
#include <stdlib.h>
#include <string.h>

#include "cagent/stub.h"
#include "cagent/engine.h"
#include "cagent/loader.h"
#include "cagent/ldrmod.h"
#include "cagent/clr.h"
#include "cagent/debuglog.h"
#include "cagent/proc_host.h"
#include "cag_internal.h"

#define CAG_STUB_MAX_DLLS 64

typedef struct cag_stub_dll {
    HMODULE module;
} cag_stub_dll;

typedef struct cag_stub_ctx {
    cag_vfs *vfs;
    cag_stub_dll dlls[CAG_STUB_MAX_DLLS];
    size_t dll_count;
} cag_stub_ctx;

/* --------------------------------------------------------------- PE parsing */

static const IMAGE_NT_HEADERS *stub_nt_headers(const void *image, size_t size)
{
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)image;
    const IMAGE_NT_HEADERS *nt;
    size_t off;

    if (!image || size < sizeof(IMAGE_DOS_HEADER))
        return NULL;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0)
        return NULL;
    off = (size_t)dos->e_lfanew;
    if (off + sizeof(IMAGE_NT_HEADERS) > size)
        return NULL;

    nt = (const IMAGE_NT_HEADERS *)((const BYTE *)image + off);
    if (nt->Signature != IMAGE_NT_SIGNATURE)
        return NULL;
    return nt;
}

BOOL cag_stub_image_is_managed(const void *image, size_t size)
{
    const IMAGE_NT_HEADERS *nt = stub_nt_headers(image, size);

    if (!nt)
        return FALSE;
    if (nt->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR)
        return FALSE;
    return nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR].VirtualAddress != 0;
}

/* ------------------------------------------------------------- DLL callback */

static HMODULE stub_dll_loader(void *user, const wchar_t *virtual_path)
{
    cag_stub_ctx *ctx = (cag_stub_ctx *)user;
    const void *data = NULL;
    size_t size = 0;
    HMODULE module = NULL;

    if (!ctx || !ctx->vfs || !virtual_path)
        return NULL;
    if (!cag_vfs_lookup_file(ctx->vfs, virtual_path, &data, &size) || !data || !size) {
        cag_log("stub: LoadLibraryW(%ls): not in the virtual store", virtual_path);
        return NULL;
    }

    if (cag_dll_load(data, size, virtual_path, &module) != CAG_OK || !module) {
        cag_log("stub: cag_dll_load(%ls) failed", virtual_path);
        return NULL;
    }

    if (ctx->dll_count < CAG_STUB_MAX_DLLS) {
        ctx->dlls[ctx->dll_count].module = module;
        ctx->dll_count++;
    }
    return module;
}

/* ------------------------------------------------------------------- run */

cag_result cag_stub_run(const cag_stub_opts *opts)
{
    cag_stub_ctx ctx;
    cag_result rc = CAG_OK;
    BOOL loader_installed = FALSE;
    BOOL engine_installed = FALSE;
    BOOL reg_installed = FALSE;
    cag_splash *splash = NULL;
    BOOL managed;
    BOOL command_applied = FALSE;
    BOOL identity_filters = FALSE;
    BOOL share_installed = FALSE;
    int code = -1;

    if (!opts || !opts->vfs || !opts->exe_image || opts->exe_size == 0 ||
        !opts->exe_virtual_path || !opts->exe_virtual_path[0])
        return CAG_ERR_INVALID_ARG;

    memset(&ctx, 0, sizeof(ctx));
    ctx.vfs = opts->vfs;
    managed = cag_stub_image_is_managed(opts->exe_image, opts->exe_size);

    cag_log("stub: %ls (%s)", opts->exe_virtual_path,
            managed ? "managed image" : "native image");
    cag_dbglog_write(L"stub    : %ls (%s image)", opts->exe_virtual_path,
                     managed ? L"managed" : L"native");

    /* 1. put the splash screen up first: it covers the hook installation and
     * the payload's own load, and its thread does all of the work, so nothing
     * below waits for it. Best effort too: a caller that cannot show it still
     * gets its payload. */
    if (opts->splash && cag_splash_show(opts->splash, &splash) != CAG_OK)
        cag_log("stub: the splash screen could not be started");

    /* 2. module identity / GetCommandLine / PEB fixups */
    rc = cag_loader_install_hooks();
    if (rc != CAG_OK)
        goto done;
    loader_installed = TRUE;
    cag_dbglog_write(L"hooks   : loader install ok (module identity + GetCommandLine/PEB)");

    /* 3. file detours, with virtual DLL loads mapped from the store */
    rc = cag_engine_install(opts->vfs, stub_dll_loader, &ctx);
    if (rc != CAG_OK)
        goto done;
    engine_installed = TRUE;
    cag_dbglog_write(L"hooks   : engine install ok (ntdll file detours)");

    /* 4. registry detours (optional) */
    if (opts->reg) {
        rc = cag_reg_install(opts->reg);
        if (rc != CAG_OK)
            goto done;
        reg_installed = TRUE;
        cag_dbglog_write(L"hooks   : registry install ok (ntdll key detours)");
    } else {
        cag_dbglog_write(L"hooks   : registry install skipped (no store)");
    }

    /* 4a. the spawn detour (container bit 5). Installed only when the container
     * asked for it: with the bit clear this process never touches a
     * CreateProcess entry point. A failure is not fatal -- the packed app must
     * still run, only without sharing its environment with its children. */
    if (opts->share_env) {
        cag_result share_rc = cag_prochooks_install(opts->vfs, opts->reg, opts->host_image,
                                                    opts->host_image_size,
                                                    opts->host_container,
                                                    opts->spawn_depth);

        if (share_rc == CAG_OK) {
            share_installed = TRUE;
        } else {
            cag_log("stub: cannot install the spawn detour (%d); children keep the real "
                    "environment", (int)share_rc);
            cag_dbglog_write(L"hooks   : spawn detour FAILED (%d); children stay untouched",
                             (int)share_rc);
        }
    }

    /* 4b. the overridden command line. The hooks above are already in place:
     * this changes what the payload sees, never whether it sees its virtual
     * environment. */
    if (opts->command_line && opts->command_line[0]) {
        cag_result cmd_rc = cag_peb_set_command_line(opts->command_line);

        if (cmd_rc == CAG_OK) {
            command_applied = TRUE;
            cag_dbglog_write(L"cmdline : override applied: %ls", opts->command_line);
        } else {
            cag_log("stub: cannot apply the overridden command line (%d); using the payload's",
                    (int)cmd_rc);
            cag_dbglog_write(L"cmdline : override FAILED (%d); payload keeps its own", (int)cmd_rc);
        }
    } else {
        cag_dbglog_write(L"cmdline : none (payload keeps its own)");
    }

    /* 5. run the payload */
    if (managed) {
        const wchar_t *bootstrap = opts->bootstrap_virtual_path && opts->bootstrap_virtual_path[0]
                                       ? opts->bootstrap_virtual_path
                                       : CAG_STUB_DEFAULT_BOOTSTRAP;
        DWORD clr_exit = 0;

        if (opts->adopt_main_module) {
            /* A managed payload runs through the CLR host, which has no mapped
             * EXE to adopt: the process reports the host's image identity. The
             * virtual process itself (its own PID, its own store) is still the
             * point of the mode. */
            cag_log("stub: managed payload: no EXE image to adopt as the main module");
            cag_dbglog_write(L"ldr     : main module adoption skipped (managed payload)");
        }
        rc = cag_clr_execute(bootstrap, L"CagClr.Bootstrap", L"Run",
                             opts->exe_virtual_path, &clr_exit);
        if (rc == CAG_OK)
            code = (int)clr_exit;
        else
            code = -1;
    } else {
        cag_exe *exe = NULL;

        rc = cag_exe_load(opts->exe_image, opts->exe_size, opts->exe_virtual_path, &exe);
        if (rc == CAG_OK) {
            if (opts->adopt_main_module) {
                cag_result adopt = cag_ldr_adopt_main_module(
                    cag_exe_module_base(exe), cag_exe_module_size(exe),
                    cag_exe_entry(exe), opts->exe_virtual_path);

                if (adopt != CAG_OK) {
                    cag_log("stub: cannot adopt the Ldr main module (%d); the payload "
                            "stays invisible to module walks", (int)adopt);
                    cag_dbglog_write(L"ldr     : main module adoption failed (%d)", (int)adopt);
                } else {
                    cag_dbglog_write(L"ldr     : main module adopted: %ls @ 0x%p",
                                     opts->exe_virtual_path, (void *)cag_exe_module_base(exe));
                }
                /* Fail-closed, not best effort: the install either returns
                 * CAG_OK or terminates with the reason (ldrmod.c). The check
                 * stays so a future recoverable path cannot be mistaken for
                 * success and leave the identity half-installed. */
                if (cag_ldr_identity_filters_install(cag_exe_module_base(exe),
                                                     cag_exe_module_size(exe),
                                                     opts->exe_virtual_path) == CAG_OK)
                    identity_filters = TRUE;
            }
            code = cag_exe_run(exe);
            cag_exe_free(exe);
            if (opts->adopt_main_module)
                cag_ldr_restore_main_module();
        }
    }

done:
    /* 6. Unwind. State the payload could still observe goes first: the
     * command-line override, then the spawn detour. The splash is UI and may
     * outlive the payload (its own timeout is independent), so it is closed
     * next. Every hook must be gone before this function returns: the caller
     * may run another stub (or an unrelated test) in the same process. */
    cag_dbglog_write(L"stub    : result %d (%ls), payload exit %d", (int)rc,
                     rc == CAG_OK ? L"CAG_OK" : L"error", code);
    if (command_applied)
        cag_peb_clear_command_line();
    if (share_installed)
        cag_prochooks_uninstall();
    cag_splash_close(splash);
    if (identity_filters)
        cag_ldr_identity_filters_uninstall();
    if (reg_installed)
        cag_reg_uninstall();
    if (engine_installed)
        cag_engine_uninstall();
    if (loader_installed)
        cag_loader_uninstall_hooks();

    /* Native payloads are finished: release the DLLs we mapped. Managed
     * assemblies keep CLR references, so those mappings stay until process
     * exit (the CLR cannot unload an assembly either). */
    if (!managed) {
        size_t i;

        for (i = 0; i < ctx.dll_count; i++)
            cag_dll_free(ctx.dlls[i].module);
        ctx.dll_count = 0;
    }

    if (opts->exit_code)
        *opts->exit_code = code;
    return rc;
}
