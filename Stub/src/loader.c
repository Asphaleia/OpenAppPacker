/*
 * loader.c -- public loader API: in-memory EXE execution and DLL mapping.
 *
 * EXEs are manual-mapped by tlsmap.c into this process (no process creation, no
 * hollowing, no remote threads) and executed on a dedicated thread while
 * ExitProcess is detoured, so the payload's CRT exit ends that thread and not
 * the host.
 *
 * DLLs are mapped by the bundled MemoryModule (fancycode + LiquidFox
 * extensions) so packed DLLs never touch the disk.
 *
 * Every mapped module is registered with modhooks.c so the module-identity
 * hooks can answer GetModuleHandle/GetModuleFileName queries for it.
 */

#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cagent/cag.h"
#include "cagent/loader.h"
#include "cagent/tlsmap.h"
#include "cagent/cmdline.h"
#include "MemoryModule.h"
#include "cag_internal.h"

/* How long cag_exe_run() waits for the payload before giving up. */
#define CAG_EXE_RUN_TIMEOUT_MS 120000

struct cag_exe {
    cag_tlsmap *map;
    HMODULE     base;
    size_t      size;
    wchar_t    *virtual_path;
    int         identity_set;
};

/* ------------------------------------------------------------- DLL registry */

#define CAG_MAX_MAPPED_DLLS 64

typedef struct {
    HMODULE       base;
    HMEMORYMODULE impl;
} cag_dll_slot;

static cag_dll_slot g_dlls[CAG_MAX_MAPPED_DLLS];
static SRWLOCK      g_dlls_lock = SRWLOCK_INIT;

static HMEMORYMODULE dll_impl_by_base(HMODULE module)
{
    HMEMORYMODULE impl = NULL;
    int i;

    AcquireSRWLockShared(&g_dlls_lock);
    for (i = 0; i < CAG_MAX_MAPPED_DLLS; i++) {
        if (g_dlls[i].base == module) {
            impl = g_dlls[i].impl;
            break;
        }
    }
    ReleaseSRWLockShared(&g_dlls_lock);
    return impl;
}

/* ------------------------------------------------------------------- DLLs */

cag_result cag_dll_load(const void *image, size_t size,
                        const wchar_t *virtual_path, HMODULE *out)
{
    HMEMORYMODULE impl;
    HMODULE base;
    size_t image_size;
    cag_result rc;
    int slot = -1, i;

    if (out)
        *out = NULL;
    if (!image || size == 0 || !virtual_path || !*virtual_path || !out)
        return CAG_ERR_INVALID_ARG;

    /*
     * Default MemoryModule resolvers: dependencies come from the host process
     * (LoadLibrary/GetProcAddress), which is correct because system DLLs are
     * mapped at the same base in every process.
     */
    impl = MemoryLoadLibraryEx(image, size,
                               MemoryDefaultAlloc, MemoryDefaultFree,
                               MemoryDefaultLoadLibrary, MemoryDefaultGetProcAddress,
                               MemoryDefaultFreeLibrary, NULL);
    if (!impl) {
        cag_log("loader: MemoryLoadLibraryEx failed for %ls (error %lu)",
                virtual_path, GetLastError());
        return CAG_ERR_LOAD;
    }

    base = (HMODULE)MemoryGetImageBase(impl);
    image_size = MemoryGetImageSize(impl);
    if (!base || image_size == 0) {
        cag_log("loader: mapped DLL %ls has no image base/size", virtual_path);
        MemoryFreeLibrary(impl);
        return CAG_ERR_LOAD;
    }

    AcquireSRWLockExclusive(&g_dlls_lock);
    for (i = 0; i < CAG_MAX_MAPPED_DLLS; i++) {
        if (g_dlls[i].base == NULL) {
            slot = i;
            break;
        }
    }
    if (slot >= 0) {
        g_dlls[slot].base = base;
        g_dlls[slot].impl = impl;
    }
    ReleaseSRWLockExclusive(&g_dlls_lock);
    if (slot < 0) {
        cag_log("loader: mapped DLL table full (%d entries)", CAG_MAX_MAPPED_DLLS);
        MemoryFreeLibrary(impl);
        return CAG_ERR_OUT_OF_MEMORY;
    }

    rc = cag_module_register(base, image_size, virtual_path);
    if (rc != CAG_OK) {
        AcquireSRWLockExclusive(&g_dlls_lock);
        g_dlls[slot].base = NULL;
        g_dlls[slot].impl = NULL;
        ReleaseSRWLockExclusive(&g_dlls_lock);
        MemoryFreeLibrary(impl);
        return rc;
    }

    cag_log("loader: mapped DLL %ls at 0x%p (SizeOfImage 0x%zX)",
            virtual_path, (void *)base, image_size);
    *out = base;
    return CAG_OK;
}

void *cag_dll_get_proc_internal(HMODULE module, const char *name)
{
    HMEMORYMODULE impl;

    if (!module || !name)
        return NULL;
    impl = dll_impl_by_base(module);
    if (!impl)
        return NULL;
    return (void *)MemoryGetProcAddress(impl, name);
}

void *cag_dll_get_proc(HMODULE module, const char *name)
{
    void *proc = cag_dll_get_proc_internal(module, name);

    if (proc)
        return proc;

    /* Not one of ours: behave like GetProcAddress for real modules. */
    return (void *)GetProcAddress(module, name);
}

void cag_dll_free(HMODULE module)
{
    HMEMORYMODULE impl = NULL;
    int i;

    if (!module)
        return;

    AcquireSRWLockExclusive(&g_dlls_lock);
    for (i = 0; i < CAG_MAX_MAPPED_DLLS; i++) {
        if (g_dlls[i].base == module) {
            impl = g_dlls[i].impl;
            g_dlls[i].base = NULL;
            g_dlls[i].impl = NULL;
            break;
        }
    }
    ReleaseSRWLockExclusive(&g_dlls_lock);

    if (!impl) {
        cag_log("loader: 0x%p is not a memory-mapped DLL; ignoring free", (void *)module);
        return;
    }

    /* Unregister first so no hook can hand out a base we are about to release. */
    cag_module_unregister(module);
    MemoryFreeLibrary(impl);
    cag_log("loader: unmapped DLL 0x%p", (void *)module);
}

/* -------------------------------------------------------------------- EXEs */

cag_result cag_exe_load(const void *image, size_t size,
                        const wchar_t *virtual_path, cag_exe **out)
{
    cag_tlsmap *map = NULL;
    cag_exe *exe;
    cag_result rc;

    if (out)
        *out = NULL;
    if (!image || size == 0 || !virtual_path || !*virtual_path || !out)
        return CAG_ERR_INVALID_ARG;

    rc = cag_tlsmap_load(image, size, virtual_path, &map);
    if (rc != CAG_OK)
        return rc;

    if (cag_tlsmap_is_dll(map)) {
        cag_log("loader: cag_exe_load got a DLL image; use cag_dll_load instead");
        cag_tlsmap_free(map);
        return CAG_ERR_INVALID_ARG;
    }

    exe = (cag_exe *)calloc(1, sizeof(*exe));
    if (!exe) {
        cag_tlsmap_free(map);
        return CAG_ERR_OUT_OF_MEMORY;
    }

    exe->map = map;
    exe->base = (HMODULE)cag_tlsmap_base(map);
    exe->size = cag_tlsmap_size(map);
    exe->virtual_path = _wcsdup(virtual_path);
    if (!exe->virtual_path) {
        cag_tlsmap_free(map);
        free(exe);
        return CAG_ERR_OUT_OF_MEMORY;
    }

    rc = cag_module_register(exe->base, exe->size, virtual_path);
    if (rc != CAG_OK) {
        free(exe->virtual_path);
        cag_tlsmap_free(map);
        free(exe);
        return rc;
    }

    rc = cag_peb_set_identity(exe->base, virtual_path);
    if (rc != CAG_OK) {
        cag_module_unregister(exe->base);
        free(exe->virtual_path);
        cag_tlsmap_free(map);
        free(exe);
        return rc;
    }
    exe->identity_set = 1;

    cag_log("loader: loaded EXE %ls at 0x%p (SizeOfImage 0x%zX)",
            virtual_path, (void *)exe->base, exe->size);
    *out = exe;
    return CAG_OK;
}

void cag_exe_free(cag_exe *exe)
{
    if (!exe)
        return;

    if (exe->identity_set) {
        cag_peb_restore_identity();
        exe->identity_set = 0;
    }
    cag_module_unregister(exe->base);
    cag_tlsmap_free(exe->map);
    free(exe->virtual_path);
    free(exe);
}

HMODULE cag_exe_module_base(cag_exe *exe)
{
    return exe ? exe->base : NULL;
}

size_t cag_exe_module_size(cag_exe *exe)
{
    return exe ? exe->size : 0;
}

void *cag_exe_entry(cag_exe *exe)
{
    return exe ? cag_tlsmap_entry(exe->map) : NULL;
}

typedef struct {
    cag_tlsmap *map;
    int         result;
    int         argc;
    char      **argv;
} cag_run_ctx;

static DWORD WINAPI cag_exe_thread(void *param)
{
    cag_run_ctx *ctx = (cag_run_ctx *)param;

    ctx->result = cag_tlsmap_call_entry(ctx->map, ctx->argc, ctx->argv);
    return (DWORD)ctx->result;
}

static char *arg_to_ansi(const wchar_t *text)
{
    int bytes = WideCharToMultiByte(CP_ACP, 0, text, -1, NULL, 0, NULL, NULL);
    char *out;

    if (bytes <= 0)
        return NULL;
    out = (char *)malloc((size_t)bytes);
    if (!out)
        return NULL;
    if (WideCharToMultiByte(CP_ACP, 0, text, -1, out, bytes, NULL, NULL) <= 0) {
        free(out);
        return NULL;
    }
    return out;
}

/*
 * argv for a mapped EXE entry that consumes argc/argv itself. The process's
 * command line already carries the payload identity (virtual path + the packed
 * exe's own arguments, or the kind 8 override), so splitting it yields exactly
 * the elements the payload's CRT will parse for itself. argv[0] is forced to
 * the virtual path even if the override names something else.
 */
static int build_argv(const wchar_t *virtual_path, int *argc_out, char ***argv_out)
{
    const wchar_t *command_line = cag_peb_reported_command_line();
    wchar_t **wargv = NULL;
    int wargc = 0;
    char **argv;
    int i;

    *argc_out = 0;
    *argv_out = NULL;

    if (!cag_cmdline_split(command_line, &wargc, &wargv) || wargc <= 0) {
        cag_cmdline_free_split(wargc, wargv);
        wargv = NULL;
        wargc = 1;
    }

    argv = (char **)calloc((size_t)wargc + 1, sizeof(char *));
    if (!argv) {
        cag_cmdline_free_split(wargc, wargv);
        return 0;
    }
    for (i = 0; i < wargc; i++) {
        const wchar_t *text = (i == 0 || !wargv) ? virtual_path : wargv[i];

        argv[i] = arg_to_ansi(text);
        if (!argv[i]) {
            int j;

            for (j = 0; j < i; j++)
                free(argv[j]);
            free(argv);
            cag_cmdline_free_split(wargc, wargv);
            return 0;
        }
    }
    cag_cmdline_free_split(wargc, wargv);
    *argc_out = wargc;
    *argv_out = argv;
    return wargc;
}

int cag_exe_run(cag_exe *exe)
{
    cag_run_ctx ctx;
    HANDLE thread;
    DWORD thread_id = 0;
    DWORD wait_status;
    DWORD exit_code = (DWORD)-1;
    int result;
    int i;

    if (!exe)
        return -1;

    if (cag_exit_hooks_install() != CAG_OK) {
        cag_log("loader: cannot install ExitProcess hooks; refusing to run %ls",
                exe->virtual_path);
        return -1;
    }

    memset(&ctx, 0, sizeof(ctx));
    ctx.map = exe->map;
    if (!build_argv(exe->virtual_path, &ctx.argc, &ctx.argv) || ctx.argc == 0) {
        cag_log("loader: out of memory preparing argv for %ls", exe->virtual_path);
        return -1;
    }

    fflush(NULL);
    thread = CreateThread(NULL, 0, cag_exe_thread, &ctx, CREATE_SUSPENDED, &thread_id);
    if (!thread) {
        cag_log("loader: CreateThread failed (error %lu)", GetLastError());
        for (i = 0; i < ctx.argc; i++)
            free(ctx.argv[i]);
        free(ctx.argv);
        return -1;
    }

    /* Arm before the thread runs so an immediate ExitProcess is intercepted. */
    cag_exit_hooks_arm(thread_id);
    ResumeThread(thread);

    wait_status = WaitForSingleObject(thread, CAG_EXE_RUN_TIMEOUT_MS);
    if (wait_status == WAIT_OBJECT_0) {
        if (!GetExitCodeThread(thread, &exit_code))
            exit_code = (DWORD)-1;
    } else {
        cag_log("loader: payload thread did not finish within %u ms (wait %lu); terminating",
                (unsigned)CAG_EXE_RUN_TIMEOUT_MS, wait_status);
        TerminateThread(thread, (DWORD)-1);
        exit_code = (DWORD)-1;
    }

    cag_exit_hooks_disarm();
    CloseHandle(thread);
    for (i = 0; i < ctx.argc; i++)
        free(ctx.argv[i]);
    free(ctx.argv);

    result = (int)exit_code;
    cag_log("loader: EXE %ls returned %d", exe->virtual_path, result);
    return result;
}
