/*
 * prochooks.c -- the CreateProcess detour behind container flag bit 5
 * ("share the virtual environment with child processes", stage 1).
 *
 * The decision is deliberately narrow: a child is attached only when its image
 * is one of the container's own EXE entries. That is the set of images the
 * child can rebuild from the container it is handed, it is the dominant use
 * case (a packed app launching its own tool or helper out of the package), and
 * it means a packed app's children that are ordinary system binaries -- cmd,
 * msiexec, a browser -- are created exactly as they were before this feature
 * existed. A real-disk image is never re-hosted in stage 1: that is a bigger
 * compatibility step, and the shared-environment design stages it
 * separately.
 *
 * Everything else is "pass": an image the container does not carry, a name on
 * the deny list, an image whose bytes are not a PE, a thread that is already
 * inside our own spawn, a generation at CAG_SPAWN_MAX_DEPTH, a store we do not
 * have, a canonicalisation failure. CAG_SPAWN_PASS means the original
 * CreateProcess is called with the caller's arguments, untouched.
 *
 * Fail-open is structural, not a policy: the detour has exactly one path to a
 * successful return and it is either "the plan said attach and
 * cag_proc_spawn_attached returned CAG_OK" or "the original function ran". Any
 * error from the attach path falls through to the original.
 *
 * The recursion guard is a thread-local: while this thread is inside our own
 * CreateProcess (the one that creates the child stub) the plan refuses, so the
 * re-exec cannot re-enter itself. The depth counter bounds a chain of packed
 * payloads spawning each other.
 */

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "MinHook.h"

#include "cagent/cag.h"
#include "cagent/debuglog.h"
#include "cagent/proc_host.h"
#include "cagent/vfs.h"
#include "cag_internal.h"
#include "vfs_internal.h"

#define CAG_ATTACH_MAX_NAMES 32
#define CAG_ATTACH_NAME_CHARS 96

/* --------------------------------------------------------------- the state */

typedef struct spawn_image {
    wchar_t *canon;       /* canonical form of the container entry's path */
} spawn_image;

typedef struct spawn_state {
    BOOL installed;
    cag_vfs *vfs;
    const void *host_image;
    size_t host_image_size;
    uint32_t container_flags;
    uint32_t depth;
    spawn_image *images;
    size_t image_count;
} spawn_state;

static spawn_state g_state;

/* Thread-local: this thread is inside a CreateProcess of ours. */
static __declspec(thread) int g_in_spawn;

static wchar_t g_deny[CAG_ATTACH_MAX_NAMES][CAG_ATTACH_NAME_CHARS];
static int g_deny_count;

/* Consulted before anything else. These either break under redirection or are
 * created before a hook of ours could matter. Matched on the file name only. */
static const wchar_t *const g_builtin_deny[] = {
    L"conhost.exe", L"dllhost.exe", L"rundll32.exe",
    L"WerFault.exe", L"csrss.exe", L"smss.exe"
};

/* ------------------------------------------------------------- name helpers */

static const wchar_t *leaf_name(const wchar_t *path)
{
    const wchar_t *leaf = path;
    const wchar_t *p;

    if (!path)
        return L"";
    for (p = path; *p; p++) {
        if ((*p == L'\\' || *p == L'/') && p[1])
            leaf = p + 1;
    }
    return leaf;
}

static void name_fold(const wchar_t *name, wchar_t *out, size_t cch)
{
    size_t i;
    const wchar_t *leaf = leaf_name(name);

    for (i = 0; leaf[i] && i + 1 < cch; i++)
        out[i] = cag_wcs_upper(leaf[i]);
    out[i] = L'\0';
}

static BOOL name_in_list(const wchar_t *list, int count, const wchar_t *name)
{
    wchar_t folded[CAG_ATTACH_NAME_CHARS];
    int i;

    if (!name || !name[0])
        return FALSE;
    name_fold(name, folded, CAG_ATTACH_NAME_CHARS);
    for (i = 0; i < count; i++) {
        if (wcscmp(list + (size_t)i * CAG_ATTACH_NAME_CHARS, folded) == 0)
            return TRUE;
    }
    return FALSE;
}

static BOOL name_is_denied(const wchar_t *name)
{
    wchar_t folded[CAG_ATTACH_NAME_CHARS];
    size_t i;

    if (!name || !name[0])
        return FALSE;
    if (name_in_list(&g_deny[0][0], g_deny_count, name))
        return TRUE;
    /* The built-in names are literals, not folded slots. */
    name_fold(name, folded, CAG_ATTACH_NAME_CHARS);
    for (i = 0; i < sizeof(g_builtin_deny) / sizeof(g_builtin_deny[0]); i++) {
        if (_wcsicmp(g_builtin_deny[i], folded) == 0)
            return TRUE;
    }
    return FALSE;
}

cag_result cag_proc_attach_deny_add(const wchar_t *exe_name)
{
    wchar_t folded[CAG_ATTACH_NAME_CHARS];
    int i;

    if (!exe_name || !exe_name[0])
        return CAG_ERR_INVALID_ARG;
    name_fold(exe_name, folded, CAG_ATTACH_NAME_CHARS);
    if (!folded[0])
        return CAG_ERR_INVALID_ARG;
    if (name_in_list(&g_deny[0][0], g_deny_count, folded))
        return CAG_OK;
    for (i = 0; i < g_deny_count; i++) {
        if (g_deny[i][0] == L'\0') {
            wcscpy_s(g_deny[i], CAG_ATTACH_NAME_CHARS, folded);
            return CAG_OK;
        }
    }
    if (g_deny_count >= CAG_ATTACH_MAX_NAMES)
        return CAG_ERR_OUT_OF_MEMORY;
    wcscpy_s(g_deny[g_deny_count], CAG_ATTACH_NAME_CHARS, folded);
    g_deny_count++;
    return CAG_OK;
}

cag_result cag_proc_attach_deny_remove(const wchar_t *exe_name)
{
    wchar_t folded[CAG_ATTACH_NAME_CHARS];
    int i;

    if (!exe_name || !exe_name[0])
        return CAG_ERR_INVALID_ARG;
    name_fold(exe_name, folded, CAG_ATTACH_NAME_CHARS);
    for (i = 0; i < g_deny_count; i++) {
        if (wcscmp(g_deny[i], folded) == 0) {
            g_deny[i][0] = L'\0';
            return CAG_OK;
        }
    }
    return CAG_ERR_NOT_FOUND;
}

BOOL cag_proc_attach_is_denied(const wchar_t *exe_name)
{
    return name_is_denied(exe_name);
}

/* ----------------------------------------------------------- the plan bits */

/* argv[0] of a command line, CommandLineToArgvW's rules: a leading quote runs
 * to the next quote, otherwise the token ends at the first space or tab. Hand
 * parsed on purpose -- CommandLineToArgvW would add a shell32 import. */
static BOOL first_token(const wchar_t *cmd, wchar_t *out, size_t cch)
{
    size_t n = 0;
    BOOL quoted = FALSE;

    if (!cmd)
        return FALSE;
    while (*cmd == L' ' || *cmd == L'\t')
        cmd++;
    if (*cmd == L'"') {
        quoted = TRUE;
        cmd++;
    }
    while (*cmd) {
        if (quoted ? *cmd == L'"' : (*cmd == L' ' || *cmd == L'\t'))
            break;
        if (n + 1 >= cch)
            return FALSE;
        out[n++] = *cmd++;
    }
    out[n] = L'\0';
    return n > 0;
}

static BOOL image_is_pe(const void *data, size_t size)
{
    const unsigned char *bytes = (const unsigned char *)data;
    const IMAGE_DOS_HEADER *dos;
    size_t off;

    if (!bytes || size < sizeof(IMAGE_DOS_HEADER))
        return FALSE;
    dos = (const IMAGE_DOS_HEADER *)bytes;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0)
        return FALSE;
    off = (size_t)dos->e_lfanew;
    if (off + sizeof(DWORD) > size)
        return FALSE;
    if (*(const DWORD *)(bytes + off) != IMAGE_NT_SIGNATURE)
        return FALSE;
    return TRUE;
}

static const spawn_image *find_image(const wchar_t *canon)
{
    size_t i;

    for (i = 0; i < g_state.image_count; i++) {
        if (g_state.images[i].canon && _wcsicmp(g_state.images[i].canon, canon) == 0)
            return &g_state.images[i];
    }
    return NULL;
}

cag_spawn_decision cag_proc_spawn_plan(const wchar_t *app, const wchar_t *cmd,
                                       wchar_t *canon, size_t canon_cch)
{
    wchar_t token[CAG_SPAWN_PATH_CHARS];
    const wchar_t *image;
    wchar_t *canonical = NULL;
    cag_path_kind kind;
    const spawn_image *hit;

    if (!g_state.installed || !g_state.vfs || !g_state.host_image)
        return CAG_SPAWN_PASS;
    if (g_in_spawn != 0)
        return CAG_SPAWN_PASS;
    if (g_state.depth >= CAG_SPAWN_MAX_DEPTH)
        return CAG_SPAWN_PASS;
    if (!canon || canon_cch == 0)
        return CAG_SPAWN_PASS;

    image = app && app[0] ? app : NULL;
    if (!image) {
        if (!first_token(cmd, token, CAG_SPAWN_PATH_CHARS))
            return CAG_SPAWN_PASS;
        image = token;
    }

    /* Deny before anything else: a child left outside is degraded, a wrongly
     * attached child is broken. */
    if (name_is_denied(image))
        return CAG_SPAWN_PASS;

    kind = cag_path_canonicalize(g_state.vfs, image, &canonical);
    if (kind != CAG_PATH_VIRTUAL || !canonical) {
        free(canonical);
        return CAG_SPAWN_PASS;
    }
    if (wcslen(canonical) + 1 > canon_cch) {
        free(canonical);
        return CAG_SPAWN_PASS;
    }

    hit = find_image(canonical);
    if (!hit) {
        free(canonical);
        return CAG_SPAWN_PASS;
    }
    {
        /* The bytes decide, not the entry's stored form: a compressed EXE is
         * still an EXE, and the store inflates it on this lookup. */
        const void *data = NULL;
        size_t size = 0;

        if (!cag_vfs_lookup_file(g_state.vfs, canonical, &data, &size) ||
            !image_is_pe(data, size)) {
            free(canonical);
            return CAG_SPAWN_PASS;
        }
    }
    wcscpy_s(canon, canon_cch, canonical);
    free(canonical);
    return CAG_SPAWN_ATTACH;
}

/* ------------------------------------------------------------- detours */

typedef BOOL(WINAPI *fn_CreateProcessW)(LPCWSTR, LPWSTR, LPSECURITY_ATTRIBUTES,
                                        LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID,
                                        LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION);
typedef BOOL(WINAPI *fn_CreateProcessA)(LPCSTR, LPSTR, LPSECURITY_ATTRIBUTES,
                                        LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID,
                                        LPCSTR, LPSTARTUPINFOA, LPPROCESS_INFORMATION);
typedef UINT(WINAPI *fn_WinExec)(LPCSTR, UINT);

static fn_CreateProcessW g_real_create_w;
static fn_CreateProcessA g_real_create_a;
static fn_WinExec g_real_win_exec;

/* One attempt to attach; TRUE when the caller's process was satisfied. */
static BOOL try_attach(const wchar_t *app, const wchar_t *cmd, const wchar_t *cwd,
                       const STARTUPINFOW *si, BOOL inherit,
                       LPPROC_THREAD_ATTRIBUTE_LIST attrs, DWORD flags,
                       PROCESS_INFORMATION *pi_out, BOOL *created)
{
    wchar_t canon[CAG_SPAWN_PATH_CHARS];
    cag_spawn_params params;
    PROCESS_INFORMATION pi;
    cag_result rc;

    *created = FALSE;
    if (cag_proc_spawn_plan(app, cmd, canon, CAG_SPAWN_PATH_CHARS) != CAG_SPAWN_ATTACH)
        return FALSE;

    memset(&params, 0, sizeof(params));
    params.image_path = canon;
    params.command_line = cmd;
    params.cwd = cwd;
    params.si = si;
    params.create_flags = flags;
    params.inherit_handles = inherit;
    params.attribute_list = attrs;
    params.depth = g_state.depth;

    g_in_spawn++;
    rc = cag_proc_spawn_attached(&params, &pi);
    g_in_spawn--;

    if (rc != CAG_OK) {
        cag_dbglog_write(L"spawn   : fallback %ls (attach failed: %d)", canon, (int)rc);
        return FALSE;
    }
    cag_dbglog_write(L"spawn   : attach %ls (pid %lu%s)", canon, (unsigned long)pi.dwProcessId,
                     attrs ? L", caller's attribute list" : L"");
    if (pi_out) {
        *pi_out = pi;
    } else {
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }
    *created = TRUE;
    return TRUE;
}

static BOOL WINAPI det_CreateProcessW(LPCWSTR app, LPWSTR cmd, LPSECURITY_ATTRIBUTES process_attrs,
                                      LPSECURITY_ATTRIBUTES thread_attrs, BOOL inherit,
                                      DWORD flags, LPVOID environment, LPCWSTR cwd,
                                      LPSTARTUPINFOW si, LPPROCESS_INFORMATION pi)
{
    if (g_real_create_w && cmd) {
        LPPROC_THREAD_ATTRIBUTE_LIST attrs = NULL;
        BOOL usable = TRUE;
        BOOL created = FALSE;

        if (si && (flags & EXTENDED_STARTUPINFO_PRESENT)) {
            /* EXTENDED_STARTUPINFO_PRESENT says the pointer is a STARTUPINFOEXW.
             * A cb that does not cover that struct is the caller's own error,
             * and the caller's own call is the one that should report it. */
            if (si->cb < sizeof(STARTUPINFOEXW))
                usable = FALSE;
            else
                attrs = ((const STARTUPINFOEXW *)si)->lpAttributeList;
        }
        if (usable &&
            try_attach(app, cmd, cwd, si, inherit, attrs, flags, pi, &created))
            return TRUE;
    }
    return g_real_create_w(app, cmd, process_attrs, thread_attrs, inherit, flags,
                           environment, cwd, si, pi);
}

/* ANSI -> wide; NULL in, NULL out. */
static wchar_t *ansi_dup(const char *text)
{
    wchar_t *out;
    int chars;

    if (!text)
        return NULL;
    chars = MultiByteToWideChar(CP_ACP, 0, text, -1, NULL, 0);
    if (chars <= 0)
        return NULL;
    out = (wchar_t *)malloc((size_t)chars * sizeof(wchar_t));
    if (!out)
        return NULL;
    if (MultiByteToWideChar(CP_ACP, 0, text, -1, out, chars) <= 0) {
        free(out);
        return NULL;
    }
    return out;
}

/*
 * STARTUPINFOA -> STARTUPINFOW with every field the caller set: the show state,
 * the console geometry and the two ANSI strings, which are converted into
 * buffers the caller owns and must free after the call. A child started on a
 * caller-named desktop or with the caller's title is part of what was asked
 * for, so none of it is dropped.
 */
static BOOL wide_startup(const STARTUPINFOA *a, STARTUPINFOW *w, wchar_t **desktop,
                         wchar_t **title)
{
    memset(w, 0, sizeof(*w));
    w->cb = sizeof(*w);
    *desktop = NULL;
    *title = NULL;
    if (!a)
        return TRUE;

    w->dwFlags = a->dwFlags;
    w->wShowWindow = a->wShowWindow;
    w->dwX = a->dwX;
    w->dwY = a->dwY;
    w->dwXSize = a->dwXSize;
    w->dwYSize = a->dwYSize;
    w->dwXCountChars = a->dwXCountChars;
    w->dwYCountChars = a->dwYCountChars;
    w->dwFillAttribute = a->dwFillAttribute;
    w->hStdInput = a->hStdInput;
    w->hStdOutput = a->hStdOutput;
    w->hStdError = a->hStdError;

    if (a->lpDesktop && a->lpDesktop[0]) {
        *desktop = ansi_dup(a->lpDesktop);
        if (!*desktop)
            return FALSE;
        w->lpDesktop = *desktop;
    }
    if (a->lpTitle && a->lpTitle[0]) {
        *title = ansi_dup(a->lpTitle);
        if (!*title) {
            free(*desktop);
            *desktop = NULL;
            return FALSE;
        }
        w->lpTitle = *title;
    }
    return TRUE;
}

static BOOL WINAPI det_CreateProcessA(LPCSTR app, LPSTR cmd, LPSECURITY_ATTRIBUTES process_attrs,
                                      LPSECURITY_ATTRIBUTES thread_attrs, BOOL inherit,
                                      DWORD flags, LPVOID environment, LPCSTR cwd,
                                      LPSTARTUPINFOA si, LPPROCESS_INFORMATION pi)
{
    BOOL handled = FALSE;

    if (g_real_create_a && cmd) {
        wchar_t *wide_app = ansi_dup(app);
        wchar_t *wide_cmd = ansi_dup(cmd);
        wchar_t *wide_cwd = ansi_dup(cwd);

        if (wide_cmd) {
            STARTUPINFOW wide_si;
            wchar_t *wide_desktop = NULL;
            wchar_t *wide_title = NULL;
            LPPROC_THREAD_ATTRIBUTE_LIST attrs = NULL;
            BOOL usable = TRUE;
            BOOL created = FALSE;

            if (!wide_startup(si, &wide_si, &wide_desktop, &wide_title)) {
                usable = FALSE;
            } else if (si && (flags & EXTENDED_STARTUPINFO_PRESENT)) {
                /* STARTUPINFOEXA and STARTUPINFOEXW differ only in the two
                 * string pointers; the attribute list is the same kind of
                 * buffer and is used by the same process. */
                if (si->cb < sizeof(STARTUPINFOEXA))
                    usable = FALSE;
                else
                    attrs = ((const STARTUPINFOEXA *)si)->lpAttributeList;
            }
            if (usable)
                handled = try_attach(wide_app, wide_cmd, wide_cwd, &wide_si, inherit, attrs,
                                     flags, pi, &created);
            free(wide_desktop);
            free(wide_title);
        }
        free(wide_app);
        free(wide_cmd);
        free(wide_cwd);
    }
    if (handled)
        return TRUE;
    if (!g_real_create_a)
        return FALSE;

    /* Guard the trampoline too: kernelbase's ANSI path may reach the exported
     * wide entry point, which is hooked. */
    g_in_spawn++;
    {
        BOOL rc = g_real_create_a(app, cmd, process_attrs, thread_attrs, inherit, flags,
                                  environment, cwd, si, pi);
        g_in_spawn--;
        return rc;
    }
}

static UINT WINAPI det_WinExec(LPCSTR cmdline, UINT show)
{
    if (g_real_win_exec && cmdline) {
        wchar_t *wide = ansi_dup(cmdline);

        if (wide) {
            STARTUPINFOW si;
            BOOL created = FALSE;

            memset(&si, 0, sizeof(si));
            si.cb = sizeof(si);
            si.dwFlags = STARTF_USESHOWWINDOW;
            si.wShowWindow = (WORD)show;
            /* WinExec has no out-parameter: try_attach closes the handles. */
            if (try_attach(NULL, wide, NULL, &si, FALSE, NULL, 0, NULL, &created)) {
                free(wide);
                return 33; /* > 31 means success, the documented contract */
            }
            free(wide);
        }
    }
    if (!g_real_win_exec)
        return 0;
    g_in_spawn++;
    {
        UINT rc = g_real_win_exec(cmdline, show);

        g_in_spawn--;
        return rc;
    }
}

/* --------------------------------------------------------- the target table */

typedef struct spawn_target {
    const char *module;
    const char *name;
    void *detour;
    void **original;
    BOOL optional;
    const char *note;
    void *address;
    BOOL hooked;
} spawn_target;

static spawn_target g_targets[] = {
    { "kernel32.dll", "CreateProcessW", (void *)det_CreateProcessW,
      (void **)&g_real_create_w, FALSE, "the common spelling", NULL, FALSE },
    { "kernel32.dll", "CreateProcessA", (void *)det_CreateProcessA,
      (void **)&g_real_create_a, FALSE, "converted to wide, attaches once", NULL, FALSE },
    { "kernel32.dll", "WinExec", (void *)det_WinExec, (void **)&g_real_win_exec,
      TRUE, "legacy callers; WinExec's >31 success contract is preserved", NULL, FALSE },
    { "kernel32.dll", "CreateProcessAsUserW", NULL, NULL, TRUE,
      "not hooked: the child would run under another token", NULL, FALSE },
    { "kernel32.dll", "CreateProcessWithTokenW", NULL, NULL, TRUE,
      "not hooked: the child would run under another token", NULL, FALSE },
    { "advapi32.dll", "CreateProcessWithLogonW", NULL, NULL, TRUE,
      "not hooked: runs as another user through seclogon", NULL, FALSE },
};

#define CAG_TARGET_COUNT ((int)(sizeof(g_targets) / sizeof(g_targets[0])))

int cag_prochooks_target_count(void)
{
    return CAG_TARGET_COUNT;
}

const char *cag_prochooks_target_name(int index)
{
    if (index < 0 || index >= CAG_TARGET_COUNT)
        return NULL;
    return g_targets[index].name;
}

BOOL cag_prochooks_target_hooked(int index)
{
    if (index < 0 || index >= CAG_TARGET_COUNT)
        return FALSE;
    return g_targets[index].hooked;
}

const char *cag_prochooks_target_note(int index)
{
    if (index < 0 || index >= CAG_TARGET_COUNT)
        return NULL;
    return g_targets[index].note;
}

/* --------------------------------------------------------------- install */

static void free_images(void)
{
    size_t i;

    for (i = 0; i < g_state.image_count; i++)
        free(g_state.images[i].canon);
    free(g_state.images);
    g_state.images = NULL;
    g_state.image_count = 0;
}

static void remove_all_hooks(void)
{
    int i;

    for (i = 0; i < CAG_TARGET_COUNT; i++) {
        spawn_target *target = &g_targets[i];

        if (!target->address)
            continue;
        if (target->hooked)
            MH_DisableHook(target->address);
        MH_RemoveHook(target->address);
        target->hooked = FALSE;
        target->address = NULL;
        if (target->original)
            *target->original = NULL;
    }
}

static BOOL collect_images(const cag_container *container)
{
    size_t count = cag_container_entry_count(container);
    size_t i;
    size_t room = 0;

    g_state.images = NULL;
    g_state.image_count = 0;
    for (i = 0; i < count; i++) {
        if (cag_container_entry_at(container, i)->kind == CAG_CONTAINER_KIND_EXE)
            room++;
    }
    if (!room)
        return TRUE;
    g_state.images = (spawn_image *)calloc(room, sizeof(*g_state.images));
    if (!g_state.images)
        return FALSE;

    for (i = 0; i < count; i++) {
        const cag_container_entry *entry = cag_container_entry_at(container, i);
        wchar_t *canonical = NULL;

        if (entry->kind != CAG_CONTAINER_KIND_EXE || !entry->path)
            continue;
        if (cag_path_canonicalize(g_state.vfs, entry->path, &canonical) != CAG_PATH_VIRTUAL ||
            !canonical) {
            free(canonical);
            continue;
        }
        g_state.images[g_state.image_count].canon = canonical;
        g_state.image_count++;
    }
    return TRUE;
}

cag_result cag_prochooks_install(cag_vfs *vfs, cag_reg *reg,
                                 const void *host_image, size_t host_image_size,
                                 const cag_container *container, uint32_t depth)
{
    int i;
    char message[256];
    wchar_t fault[32];

    if (g_state.installed)
        return CAG_OK;
    if (!vfs || !host_image || host_image_size == 0 || !container)
        return CAG_ERR_INVALID_ARG;

    /* The fail-open test seams. Nothing in the product sets these; a value here
     * only ever degrades a spawn -- to the original CreateProcess, or to a
     * child that is deliberately not acknowledged. */
    fault[0] = L'\0';
    if (GetEnvironmentVariableW(L"CAG_SPAWN_FAULT", fault, 32)) {
        if (_wcsicmp(fault, L"header") == 0)
            cag_proc_spawn_fault_for_test(CAG_SPAWN_FAULT_HEADER_SIZE);
        else if (_wcsicmp(fault, L"version") == 0)
            cag_proc_spawn_fault_for_test(CAG_SPAWN_FAULT_VERSION);
        else if (_wcsicmp(fault, L"noack") == 0)
            cag_proc_spawn_fault_for_test(CAG_SPAWN_FAULT_NOACK);
        else if (_wcsicmp(fault, L"kill") == 0)
            cag_proc_spawn_fault_for_test(CAG_SPAWN_FAULT_KILL_CHILD);
    }
    if (GetEnvironmentVariableW(L"CAG_SPAWN_ACK_MS", fault, 32))
        cag_proc_spawn_ack_timeout_for_test((uint32_t)_wtoi(fault));

    memset(&g_state, 0, sizeof(g_state));
    g_state.vfs = vfs;
    g_state.host_image = host_image;
    g_state.host_image_size = host_image_size;
    g_state.container_flags = cag_container_flags(container);
    g_state.depth = depth;

    if (!collect_images(container)) {
        free_images();
        return CAG_ERR_OUT_OF_MEMORY;
    }

    if (cag_mh_acquire() != CAG_OK) {
        free_images();
        return CAG_ERR_HOOK;
    }

    for (i = 0; i < CAG_TARGET_COUNT; i++) {
        spawn_target *target = &g_targets[i];
        HMODULE module;
        void *address;

        target->hooked = FALSE;
        target->address = NULL;
        if (!target->detour)
            continue;
        module = GetModuleHandleA(target->module);
        if (!module) {
            if (target->optional)
                continue;
            goto fail;
        }
        address = (void *)GetProcAddress(module, target->name);
        if (!address) {
            if (target->optional)
                continue;
            goto fail;
        }
        if (MH_CreateHook(address, target->detour, target->original) != MH_OK) {
            if (target->optional)
                continue;
            goto fail;
        }
        target->address = address;
    }

    for (i = 0; i < CAG_TARGET_COUNT; i++) {
        spawn_target *target = &g_targets[i];

        if (!target->address)
            continue;
        if (MH_EnableHook(target->address) != MH_OK) {
            if (target->optional) {
                MH_RemoveHook(target->address);
                target->address = NULL;
                continue;
            }
            goto fail;
        }
        target->hooked = TRUE;
    }

    cag_proc_spawn_set_host(host_image, host_image_size, g_state.container_flags, vfs, reg);
    g_state.installed = TRUE;

    sprintf_s(message, sizeof(message),
              "prochooks: %d entry point(s) hooked (%d image(s) attachable)", CAG_TARGET_COUNT,
              (int)g_state.image_count);
    cag_log("%s", message);
    cag_dbglog_write(L"hooks   : spawn detour installed (%d entry points, %d attachable image(s))",
                     CAG_TARGET_COUNT, (int)g_state.image_count);
    for (i = 0; i < CAG_TARGET_COUNT; i++) {
        cag_dbglog_write(L"hooks   :   %hs%hs %hs", g_targets[i].name,
                         g_targets[i].hooked ? L" (hooked)" : L" (not hooked)",
                         g_targets[i].note ? g_targets[i].note : "");
    }
    return CAG_OK;

fail:
    remove_all_hooks();
    free_images();
    cag_mh_release();
    memset(&g_state, 0, sizeof(g_state));
    cag_log("prochooks: cannot hook every CreateProcess entry point; sharing stays off");
    return CAG_ERR_HOOK;
}

void cag_prochooks_uninstall(void)
{
    if (!g_state.installed)
        return;
    remove_all_hooks();
    free_images();
    cag_proc_spawn_set_host(NULL, 0, 0, NULL, NULL);
    g_state.installed = FALSE;
    memset(&g_state, 0, sizeof(g_state));
    cag_mh_release();
}

BOOL cag_prochooks_installed(void)
{
    return g_state.installed;
}
