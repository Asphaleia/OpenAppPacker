/* CAgent virtual registry - lifecycle and public API. */
#include "reg_internal.h"

#include <sddl.h>
#include <stdlib.h>
#include "cagent/cag_alloc.h"
#include <string.h>

static cag_reg *g_current;

static wchar_t *dup_w(const wchar_t *s)
{
    size_t n;
    wchar_t *p;

    if (!s)
        return NULL;
    n = wcslen(s) + 1;
    p = (wchar_t *)cag_malloc(n * sizeof(wchar_t));
    if (p)
        memcpy(p, s, n * sizeof(wchar_t));
    return p;
}

/* HKCU must resolve to \Registry\User\<current user SID>. */
static BOOL resolve_user_sid(cag_reg *reg)
{
    HANDLE tok = NULL;
    BYTE stackbuf[256];
    BYTE *buf = stackbuf;
    DWORD len = 0;
    PTOKEN_USER user;
    LPWSTR sidstr = NULL;
    BOOL ok = FALSE;

    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok))
        return FALSE;

    if (!GetTokenInformation(tok, TokenUser, stackbuf, sizeof(stackbuf), &len)) {
        if (GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
            CloseHandle(tok);
            return FALSE;
        }
        buf = (BYTE *)cag_malloc(len);
        if (!buf) {
            CloseHandle(tok);
            return FALSE;
        }
        if (!GetTokenInformation(tok, TokenUser, buf, len, &len)) {
            free(buf);
            CloseHandle(tok);
            return FALSE;
        }
    }
    CloseHandle(tok);

    user = (PTOKEN_USER)buf;
    if (ConvertSidToStringSidW(user->User.Sid, &sidstr)) {
        size_t n = wcslen(sidstr) + 32;

        reg->sid = dup_w(sidstr);
        reg->user_root = (wchar_t *)cag_malloc(n * sizeof(wchar_t));
        if (reg->sid && reg->user_root) {
            wcscpy(reg->user_root, L"\\Registry\\User\\");
            wcscat(reg->user_root, reg->sid);
            ok = TRUE;
        }
        LocalFree(sidstr);
    }
    if (buf != stackbuf)
        free(buf);
    return ok;
}

cag_reg *cag_reg_create(void)
{
    cag_reg *reg = (cag_reg *)cag_calloc(1, sizeof(*reg));

    if (!reg)
        return NULL;

    InitializeCriticalSection(&reg->cs);
    cag_ntapi_resolve();
    cag_store_init(reg);

    if (!reg->root[0] || !reg->root[1] || !reg->buckets || !resolve_user_sid(reg)) {
        cag_store_free(reg);
        DeleteCriticalSection(&reg->cs);
        free(reg);
        return NULL;
    }

    return reg;
}

void cag_reg_destroy(cag_reg *reg)
{
    if (!reg)
        return;
    if (g_current == reg)
        cag_reg_uninstall();

    EnterCriticalSection(&reg->cs);
    cag_token_free_all(reg);
    cag_store_free(reg);
    LeaveCriticalSection(&reg->cs);
    DeleteCriticalSection(&reg->cs);
    free(reg);
}

static cag_result add_key_locked(cag_reg *reg, const wchar_t *key_path, DWORD view)
{
    wchar_t nt[CAG_REG_MAX_PATH];
    cag_path p;
    cag_key *k;

    if (!cag_reg_canonicalize(reg, key_path, nt, CAG_REG_MAX_PATH))
        return CAG_ERR_INVALID_ARG;
    if (!cag_path_parse(nt, &p) || !p.is_registry || p.count < 1)
        return CAG_ERR_INVALID_ARG;
    /* A hive root is an ordinary key: HKLM and HKU can be anchored like any
     * other path. Only "\Registry" itself, which is not a key, is refused. */
    k = cag_key_ensure(reg, view, &p);
    if (!k)
        return CAG_ERR_OUT_OF_MEMORY;
    cag_notify_fire(k->parent, REG_NOTIFY_CHANGE_NAME);
    return CAG_OK;
}

cag_reg *cag_reg_current(void)
{
    return g_current;
}

cag_result cag_reg_enable_write_virtualization(cag_reg *reg, BOOL enable)
{
    if (!reg)
        return CAG_ERR_INVALID_ARG;
    EnterCriticalSection(&reg->cs);
    reg->write_virtual = enable ? TRUE : FALSE;
    LeaveCriticalSection(&reg->cs);
    return CAG_OK;
}

BOOL cag_reg_write_virtualization_enabled(cag_reg *reg)
{
    BOOL on = FALSE;

    if (!reg)
        return FALSE;
    EnterCriticalSection(&reg->cs);
    on = reg->write_virtual;
    LeaveCriticalSection(&reg->cs);
    return on;
}

BOOL cag_reg_is_virtual_key(HKEY h)
{
    cag_reg *reg = g_current;
    BOOL found;

    if (!reg || !h)
        return FALSE;
    EnterCriticalSection(&reg->cs);
    found = cag_token_find(reg, (HANDLE)h) != NULL;
    LeaveCriticalSection(&reg->cs);
    return found;
}

cag_result cag_reg_add_key(cag_reg *reg, const wchar_t *key_path, DWORD wow64_view)
{
    BOOL ok = FALSE;
    DWORD view;
    cag_result r;

    if (!reg || !key_path)
        return CAG_ERR_INVALID_ARG;
    view = cag_view_from_selector(wow64_view, &ok);
    if (!ok)
        return CAG_ERR_INVALID_ARG;

    EnterCriticalSection(&reg->cs);
    r = add_key_locked(reg, key_path, view);
    LeaveCriticalSection(&reg->cs);
    return r;
}

cag_result cag_reg_add_value(cag_reg *reg, const wchar_t *key_path, const wchar_t *value_name,
                             DWORD type, const void *data, DWORD size, DWORD wow64_view)
{
    BOOL ok = FALSE;
    DWORD view;
    cag_result r = CAG_OK;
    wchar_t nt[CAG_REG_MAX_PATH];
    cag_path p;

    if (!reg || !key_path || (size && !data))
        return CAG_ERR_INVALID_ARG;
    view = cag_view_from_selector(wow64_view, &ok);
    if (!ok)
        return CAG_ERR_INVALID_ARG;

    EnterCriticalSection(&reg->cs);
    if (!cag_reg_canonicalize(reg, key_path, nt, CAG_REG_MAX_PATH) ||
        !cag_path_parse(nt, &p) || !p.is_registry || p.count < 1) {
        r = CAG_ERR_INVALID_ARG;
    } else {
        cag_key *k = cag_key_ensure(reg, view, &p);

        if (!k)
            r = CAG_ERR_OUT_OF_MEMORY;
        else if (!cag_value_set(k, value_name ? value_name : L"", type, data, size))
            r = CAG_ERR_OUT_OF_MEMORY;
        else
            cag_notify_fire(k, REG_NOTIFY_CHANGE_LAST_SET);
    }
    LeaveCriticalSection(&reg->cs);
    return r;
}

/* Marks one key (and its subtree) as hidden. Lock held. */
static cag_result delete_key_locked(cag_reg *reg, DWORD view, const cag_path *p)
{
    cag_key *k = cag_key_ensure_raw(reg, view, p);

    if (!k)
        return CAG_ERR_OUT_OF_MEMORY;
    /* Nothing below a deleted key is reachable, so drop the virtual values it
     * may carry; the tombstone itself is what hides the real key. */
    cag_key_clear_values(k);
    k->flags |= CAG_KEY_DELETED;
    cag_notify_key_deleted(k);
    return CAG_OK;
}

cag_result cag_reg_add_deleted_key(cag_reg *reg, const wchar_t *key_path)
{
    wchar_t nt[CAG_REG_MAX_PATH];
    cag_path p;
    cag_result r;
    int view;

    if (!reg || !key_path || !key_path[0])
        return CAG_ERR_INVALID_ARG;
    if (!cag_reg_canonicalize(reg, key_path, nt, CAG_REG_MAX_PATH) ||
        !cag_path_parse(nt, &p) || !p.is_registry || p.count < 2)
        return CAG_ERR_INVALID_ARG;   /* a hive root is never hidden: native refuses too */

    EnterCriticalSection(&reg->cs);
    r = CAG_OK;
    for (view = 0; view < 2 && r == CAG_OK; view++)
        r = delete_key_locked(reg, (DWORD)view, &p);
    LeaveCriticalSection(&reg->cs);
    return r;
}

/* Marks one value of a key as hidden. Lock held. */
static cag_result delete_value_locked(cag_reg *reg, DWORD view, const cag_path *p,
                                      const wchar_t *name)
{
    cag_key *k = cag_key_ensure_raw(reg, view, p);
    BOOL key_hidden;

    if (!k)
        return CAG_ERR_OUT_OF_MEMORY;
    /* A value tombstone must not revive a key that another entry hid. */
    key_hidden = (k->flags & CAG_KEY_DELETED) != 0;
    if (!cag_value_tombstone(k, name ? name : L""))
        return CAG_ERR_OUT_OF_MEMORY;
    if (key_hidden)
        k->flags |= CAG_KEY_DELETED;
    cag_notify_fire(k, REG_NOTIFY_CHANGE_LAST_SET);
    return CAG_OK;
}

cag_result cag_reg_add_deleted_value(cag_reg *reg, const wchar_t *key_path,
                                     const wchar_t *value_name)
{
    wchar_t nt[CAG_REG_MAX_PATH];
    cag_path p;
    cag_result r;
    int view;

    if (!reg || !key_path || !key_path[0])
        return CAG_ERR_INVALID_ARG;
    if (!cag_reg_canonicalize(reg, key_path, nt, CAG_REG_MAX_PATH) ||
        !cag_path_parse(nt, &p) || !p.is_registry || p.count < 1)
        return CAG_ERR_INVALID_ARG;

    EnterCriticalSection(&reg->cs);
    r = CAG_OK;
    for (view = 0; view < 2 && r == CAG_OK; view++)
        r = delete_value_locked(reg, (DWORD)view, &p, value_name);
    LeaveCriticalSection(&reg->cs);
    return r;
}

cag_result cag_reg_install(cag_reg *reg)
{
    cag_result r;

    if (!reg)
        return CAG_ERR_INVALID_ARG;
    if (g_current && g_current != reg)
        return CAG_ERR_INVALID_ARG;
    if (reg->installed && g_current == reg)
        return CAG_OK;

    g_current = reg;
    r = cag_hooks_install();
    if (r != CAG_OK) {
        g_current = NULL;
        return r;
    }
    reg->installed = TRUE;
    return CAG_OK;
}

void cag_reg_uninstall(void)
{
    cag_reg *reg = g_current;

    /* Clear the active store first so any detour still in flight forwards to
     * the original instead of dereferencing a store that is going away. */
    g_current = NULL;
    cag_hooks_uninstall();
    if (reg) {
        reg->installed = FALSE;
        /* Nothing can fire a watch once the detours are gone, so close every
         * pending one (and its duplicated event) rather than leaking the pair
         * until the store is destroyed. VReg drops pending watches when its
         * hive goes away for the same reason. */
        cag_notify_drop_all(reg);
    }
}
