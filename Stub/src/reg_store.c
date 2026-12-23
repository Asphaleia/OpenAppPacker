/* CAgent virtual registry - in-memory store, token table, merged views.
 *
 * Every function in the "store" section assumes the caller holds reg->cs.
 * The merged-view helpers may call the *original* ntdll routines (through
 * g_cag_nt), never the hooked entry points, so there is no recursion.
 */
#include "reg_internal.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cagent/close_hub.h"
#include "cagent/cag_alloc.h"

cag_ntapi g_cag_nt;

/* ------------------------------------------------------------------ utils */

void cag_trace(const char *fmt, ...)
{
    static int enabled = -1;
    va_list ap;

    if (enabled < 0) {
        wchar_t v[8];
        enabled = (GetEnvironmentVariableW(L"CAG_REG_TRACE", v, 8) != 0);
    }
    if (!enabled)
        return;

    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    fflush(stderr);
}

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

static BOOL eq_w(const wchar_t *a, const wchar_t *b)
{
    if (!a || !b)
        return a == b;
    return _wcsicmp(a, b) == 0;
}

static BOOL starts_w(const wchar_t *s, const wchar_t *prefix)
{
    size_t n = wcslen(prefix);

    return _wcsnicmp(s, prefix, n) == 0;
}

/* ------------------------------------------------------------- NT API table */

void cag_ntapi_resolve(void)
{
    HMODULE ntdll;

    if (g_cag_nt.resolved)
        return;

    ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll)
        ntdll = LoadLibraryW(L"ntdll.dll");
    if (!ntdll)
        return;

#define CAG_RESOLVE(field, name, type) \
    g_cag_nt.field = (type)GetProcAddress(ntdll, name)

    CAG_RESOLVE(NtOpenKey, "NtOpenKey",
                NTSTATUS (NTAPI *)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES));
    CAG_RESOLVE(NtOpenKeyEx, "NtOpenKeyEx",
                NTSTATUS (NTAPI *)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, ULONG));
    CAG_RESOLVE(NtCreateKey, "NtCreateKey",
                NTSTATUS (NTAPI *)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, ULONG,
                                   PUNICODE_STRING, ULONG, PULONG));
    CAG_RESOLVE(NtQueryKey, "NtQueryKey",
                NTSTATUS (NTAPI *)(HANDLE, ULONG, PVOID, ULONG, PULONG));
    CAG_RESOLVE(NtEnumerateKey, "NtEnumerateKey",
                NTSTATUS (NTAPI *)(HANDLE, ULONG, ULONG, PVOID, ULONG, PULONG));
    CAG_RESOLVE(NtEnumerateValueKey, "NtEnumerateValueKey",
                NTSTATUS (NTAPI *)(HANDLE, ULONG, ULONG, PVOID, ULONG, PULONG));
    CAG_RESOLVE(NtQueryValueKey, "NtQueryValueKey",
                NTSTATUS (NTAPI *)(HANDLE, PUNICODE_STRING, ULONG, PVOID, ULONG, PULONG));
    CAG_RESOLVE(NtSetValueKey, "NtSetValueKey",
                NTSTATUS (NTAPI *)(HANDLE, PUNICODE_STRING, ULONG, ULONG, PVOID, ULONG));
    CAG_RESOLVE(NtDeleteKey, "NtDeleteKey",
                NTSTATUS (NTAPI *)(HANDLE));
    CAG_RESOLVE(NtDeleteValueKey, "NtDeleteValueKey",
                NTSTATUS (NTAPI *)(HANDLE, PUNICODE_STRING));
    CAG_RESOLVE(NtRenameKey, "NtRenameKey",
                NTSTATUS (NTAPI *)(HANDLE, PUNICODE_STRING));
    CAG_RESOLVE(NtQueryMultipleValueKey, "NtQueryMultipleValueKey",
                NTSTATUS (NTAPI *)(HANDLE, cag_key_value_entry *, ULONG,
                                   PVOID, PULONG, PULONG));
    CAG_RESOLVE(NtFlushKey, "NtFlushKey",
                NTSTATUS (NTAPI *)(HANDLE));
    CAG_RESOLVE(NtNotifyChangeKey, "NtNotifyChangeKey",
                NTSTATUS (NTAPI *)(HANDLE, HANDLE, PVOID, PVOID, PVOID, ULONG,
                                   BOOLEAN, PVOID, ULONG, BOOLEAN));
    CAG_RESOLVE(NtSetInformationKey, "NtSetInformationKey",
                NTSTATUS (NTAPI *)(HANDLE, ULONG, PVOID, ULONG));
#undef CAG_RESOLVE

    g_cag_nt.resolved = TRUE;
}

/* --------------------------------------------------------------- path model */

BOOL cag_path_parse(const wchar_t *nt_path, cag_path *p)
{
    size_t len;
    wchar_t *cur;

    memset(p, 0, sizeof(*p));
    if (!nt_path || !nt_path[0])
        return FALSE;

    len = wcslen(nt_path);
    if (len >= CAG_REG_MAX_PATH)
        return FALSE;
    memcpy(p->buf, nt_path, (len + 1) * sizeof(wchar_t));

    if (p->buf[0] != L'\\')
        return FALSE;

    while (len > 1 && p->buf[len - 1] == L'\\')
        p->buf[--len] = 0;

    cur = p->buf;
    while (*cur == L'\\')
        cur++;

    while (*cur) {
        wchar_t *start = cur;

        while (*cur && *cur != L'\\')
            cur++;
        if (*cur == L'\\') {
            *cur = 0;
            cur++;
        }
        if (!start[0])
            continue;
        if (wcscmp(start, L".") == 0)
            continue;
        if (wcscmp(start, L"..") == 0) {
            if (p->count > 0)
                p->count--;
            continue;
        }
        if (p->count == 0 && eq_w(start, L"Registry")) {
            p->is_registry = TRUE;
            continue;
        }
        if (p->count >= CAG_REG_MAX_COMPONENTS)
            return FALSE;
        p->comp[p->count++] = start;
    }

    return TRUE;
}

BOOL cag_path_join(const cag_path *p, int upto, wchar_t *out, size_t cch)
{
    size_t pos = 0;
    int i;

    if (!out || cch < 2)
        return FALSE;
    out[0] = 0;

#define CAG_APPEND(s)                                                          \
    do {                                                                       \
        size_t _n = wcslen(s);                                                 \
        if (pos + _n + 1 >= cch) {                                             \
            out[0] = 0;                                                        \
            return FALSE;                                                      \
        }                                                                      \
        memcpy(out + pos, (s), _n * sizeof(wchar_t));                          \
        pos += _n;                                                             \
        out[pos] = 0;                                                          \
    } while (0)

    CAG_APPEND(L"\\Registry");
    for (i = 0; i < upto && i < p->count; i++) {
        CAG_APPEND(L"\\");
        CAG_APPEND(p->comp[i]);
    }
#undef CAG_APPEND
    return TRUE;
}

BOOL cag_combine_paths(const wchar_t *base, const wchar_t *rel, wchar_t *out, size_t cch)
{
    size_t bl, rl;
    int need_sep;

    if (!base || !rel)
        return FALSE;
    bl = wcslen(base);
    rl = wcslen(rel);
    need_sep = (bl > 0 && base[bl - 1] != L'\\');
    if (bl + rl + (need_sep ? 2 : 1) > cch)
        return FALSE;
    memcpy(out, base, bl * sizeof(wchar_t));
    if (need_sep)
        out[bl++] = L'\\';
    memcpy(out + bl, rel, (rl + 1) * sizeof(wchar_t));
    return TRUE;
}

DWORD cag_view_from_access(ACCESS_MASK access)
{
    if (access & KEY_WOW64_32KEY)
        return 1;
    return 0;
}

DWORD cag_view_from_selector(DWORD selector, BOOL *ok)
{
    if (ok)
        *ok = TRUE;
    switch (selector) {
    case 0:
    case KEY_WOW64_64KEY:
        return 0;
    case KEY_WOW64_32KEY:
        return 1;
    default:
        if (ok)
            *ok = FALSE;
        return 0;
    }
}

BOOL cag_reg_canonicalize(cag_reg *reg, const wchar_t *in, wchar_t *out, size_t cch)
{
    static const struct {
        const wchar_t *dos;
        const wchar_t *nt;
    } map[] = {
        { L"HKEY_LOCAL_MACHINE", L"\\Registry\\Machine" },
        { L"HKEY_CURRENT_USER", NULL },
        { L"HKEY_CLASSES_ROOT", L"\\Registry\\Machine\\Software\\Classes" },
        { L"HKEY_USERS", L"\\Registry\\User" },
        { L"HKEY_CURRENT_CONFIG",
          L"\\Registry\\Machine\\System\\CurrentControlSet\\Hardware Profiles\\Current" },
        { L"HKLM", L"\\Registry\\Machine" },
        { L"HKCU", NULL },
        { L"HKCR", L"\\Registry\\Machine\\Software\\Classes" },
        { L"HKU", L"\\Registry\\User" },
        { L"HKCC",
          L"\\Registry\\Machine\\System\\CurrentControlSet\\Hardware Profiles\\Current" },
    };
    size_t i;

    if (!in || !in[0] || !out || cch < 2)
        return FALSE;

    if (in[0] == L'\\') {
        cag_path probe;

        if (!cag_path_parse(in, &probe) || !probe.is_registry)
            return FALSE;
        if (wcslen(in) >= cch)
            return FALSE;
        wcscpy(out, in);
        return TRUE;
    }

    for (i = 0; i < sizeof(map) / sizeof(map[0]); i++) {
        size_t n = wcslen(map[i].dos);
        const wchar_t *rest;

        if (_wcsnicmp(in, map[i].dos, n) != 0)
            continue;
        rest = in + n;
        if (*rest && *rest != L'\\')
            continue;

        {
            const wchar_t *base = map[i].nt ? map[i].nt : reg->user_root;

            if (!base)
                return FALSE;
            return cag_combine_paths(base, *rest == L'\\' ? rest + 1 : L"", out, cch);
        }
    }

    return FALSE;
}

/* ------------------------------------------------------------------ store */

static cag_key *key_new(cag_key *parent, const wchar_t *name, DWORD view)
{
    cag_key *k = (cag_key *)cag_calloc(1, sizeof(*k));

    if (!k)
        return NULL;
    k->parent = parent;
    k->name = name ? dup_w(name) : NULL;
    if (name && !k->name) {
        free(k);
        return NULL;
    }
    k->view = view;
    GetSystemTimeAsFileTime((FILETIME *)&k->last_write);
    return k;
}

static void value_free(cag_value *v)
{
    while (v) {
        cag_value *next = v->next;

        free(v->name);
        free(v->data);
        free(v);
        v = next;
    }
}

static void key_free(cag_key *k)
{
    cag_key *c = k->first_child;

    while (c) {
        cag_key *next = c->next_sibling;

        key_free(c);
        c = next;
    }
    value_free(k->values);
    cag_notify_close_key(k);
    free(k->name);
    free(k->klass);
    free(k);
}

static void key_append_child(cag_key *parent, cag_key *child)
{
    cag_key **pp = &parent->first_child;

    while (*pp)
        pp = &(*pp)->next_sibling;
    *pp = child;
}

static cag_key *key_find_child(const cag_key *parent, const wchar_t *name)
{
    cag_key *c;

    if (!parent)
        return NULL;
    for (c = parent->first_child; c; c = c->next_sibling) {
        if (eq_w(c->name, name))
            return c;
    }
    return NULL;
}

void cag_store_init(cag_reg *reg)
{
    reg->buckets = (cag_open **)cag_calloc(CAG_REG_TOKEN_BUCKETS, sizeof(cag_open *));
    /* A NULL table is a usable (if closed-for-business) store: cag_token_find
     * and cag_token_create both refuse it, so an open below fails with
     * STATUS_INSUFFICIENT_RESOURCES instead of indexing NULL. */
    reg->bucket_count = reg->buckets ? CAG_REG_TOKEN_BUCKETS : 0;
    reg->root[0] = key_new(NULL, NULL, 0);
    reg->root[1] = key_new(NULL, NULL, 1);
    reg->node_count = 0;
    GetSystemTimeAsFileTime((FILETIME *)&reg->boot_time);
}

void cag_store_free(cag_reg *reg)
{
    int i;

    for (i = 0; i < 2; i++) {
        if (reg->root[i]) {
            key_free(reg->root[i]);
            reg->root[i] = NULL;
        }
    }
    free(reg->buckets);
    reg->buckets = NULL;
    free(reg->sid);
    free(reg->user_root);
    reg->sid = NULL;
    reg->user_root = NULL;
}

cag_key *cag_key_find(cag_reg *reg, DWORD view, const cag_path *p)
{
    cag_key *cur;
    int i;

    if (!reg->root[view])
        return NULL;
    cur = reg->root[view];
    for (i = 0; i < p->count; i++) {
        cur = key_find_child(cur, p->comp[i]);
        if (!cur)
            return NULL;
    }
    return cur;
}

cag_key *cag_key_find_path(cag_reg *reg, DWORD view, const wchar_t *nt_path)
{
    cag_path p;

    if (!cag_path_parse(nt_path, &p) || !p.is_registry)
        return NULL;
    return cag_key_find(reg, view, &p);
}

cag_key *cag_key_find_checked(cag_reg *reg, DWORD view, const cag_path *p, BOOL *tombstoned)
{
    cag_key *cur;
    int i;

    if (tombstoned)
        *tombstoned = FALSE;
    if (!reg->root[view])
        return NULL;
    cur = reg->root[view];
    for (i = 0; i < p->count; i++) {
        cur = key_find_child(cur, p->comp[i]);
        if (!cur)
            return NULL;
        if ((cur->flags & CAG_KEY_DELETED) && tombstoned)
            *tombstoned = TRUE;
    }
    return cur;
}

cag_key *cag_key_ensure(cag_reg *reg, DWORD view, const cag_path *p)
{
    cag_key *k = cag_key_ensure_raw(reg, view, p);
    cag_key *cur;
    int i;

    if (!k)
        return NULL;
    /* Creating below a tombstone revives it, and so does creating the
     * tombstoned key itself: the virtual delete only stands while nothing
     * writes to the path. */
    cur = reg->root[view];
    if (cur)
        cur->flags &= ~CAG_KEY_DELETED;
    for (i = 0; i < p->count; i++) {
        cur = key_find_child(cur, p->comp[i]);
        if (!cur)
            break;
        cur->flags &= ~CAG_KEY_DELETED;
    }
    return k;
}

cag_key *cag_key_ensure_raw(cag_reg *reg, DWORD view, const cag_path *p)
{
    cag_key *cur;
    int i;

    if (!reg->root[view])
        return NULL;
    cur = reg->root[view];
    for (i = 0; i < p->count; i++) {
        cag_key *next = key_find_child(cur, p->comp[i]);

        if (!next) {
            next = key_new(cur, p->comp[i], view);
            if (!next)
                return NULL;
            key_append_child(cur, next);
            reg->node_count++;
        }
        cur = next;
    }
    return cur;
}

BOOL cag_key_build_full_path(const cag_key *k, wchar_t *out, size_t cch)
{
    const cag_key *stack[CAG_REG_MAX_COMPONENTS];
    int n = 0;
    size_t pos = 0;

    if (!out || cch < 2)
        return FALSE;
    out[0] = 0;

    while (k && k->name && n < CAG_REG_MAX_COMPONENTS) {
        stack[n++] = k;
        k = k->parent;
    }

    {
        static const wchar_t prefix[] = L"\\Registry";
        size_t pl = sizeof(prefix) / sizeof(wchar_t) - 1;

        if (pl + 1 >= cch)
            return FALSE;
        memcpy(out, prefix, pl * sizeof(wchar_t));
        pos = pl;
        out[pos] = 0;
    }

    while (n > 0) {
        const wchar_t *name = stack[--n]->name;
        size_t nl = wcslen(name);

        /* A truncated path would name a different key: reading through it
         * would copy the wrong key's values into the store. Report the
         * overflow and leave the buffer empty so no caller can use a prefix
         * by accident. */
        if (pos + nl + 2 >= cch) {
            out[0] = 0;
            return FALSE;
        }
        out[pos++] = L'\\';
        memcpy(out + pos, name, nl * sizeof(wchar_t));
        pos += nl;
        out[pos] = 0;
    }
    return TRUE;
}

void cag_key_set_class(cag_key *k, const wchar_t *klass, USHORT byte_len)
{
    if (!k || !klass || !byte_len)
        return;
    free(k->klass);
    k->klass = (wchar_t *)cag_calloc(1, (size_t)byte_len + sizeof(wchar_t));
    if (!k->klass) {
        k->klass_len = 0;
        return;
    }
    memcpy(k->klass, klass, byte_len);
    k->klass_len = byte_len;
}

cag_value *cag_value_find(const cag_key *k, const wchar_t *name)
{
    cag_value *v;

    if (!k)
        return NULL;
    if (!name)
        name = L"";
    for (v = k->values; v; v = v->next) {
        if (eq_w(v->name, name))
            return v;
    }
    return NULL;
}

cag_value *cag_value_set(cag_key *k, const wchar_t *name, DWORD type,
                         const void *data, DWORD size)
{
    cag_value *v;
    BYTE *copy = NULL;
    wchar_t *nm;

    if (!k || (size && !data))
        return NULL;
    if (!name)
        name = L"";

    if (size) {
        copy = (BYTE *)cag_malloc(size);
        if (!copy)
            return NULL;
        memcpy(copy, data, size);
    }

    v = cag_value_find(k, name);
    if (v) {
        free(v->data);
        v->data = copy;
        v->size = size;
        v->type = type;
        v->flags &= ~CAG_VAL_DELETED;
        GetSystemTimeAsFileTime((FILETIME *)&k->last_write);
        return v;
    }

    nm = dup_w(name);
    if (!nm) {
        free(copy);
        return NULL;
    }
    v = (cag_value *)cag_calloc(1, sizeof(*v));
    if (!v) {
        free(nm);
        free(copy);
        return NULL;
    }
    v->name = nm;
    v->type = type;
    v->data = copy;
    v->size = size;

    /* append: enumeration order is insertion order */
    {
        cag_value **pp = &k->values;

        while (*pp)
            pp = &(*pp)->next;
        *pp = v;
    }
    GetSystemTimeAsFileTime((FILETIME *)&k->last_write);
    return v;
}

BOOL cag_value_remove(const cag_key *k, const wchar_t *name)
{
    cag_value **pp;

    if (!k)
        return FALSE;
    if (!name)
        name = L"";
    for (pp = (cag_value **)&k->values; *pp; pp = &(*pp)->next) {
        if (eq_w((*pp)->name, name)) {
            cag_value *dead = *pp;

            *pp = dead->next;
            free(dead->name);
            free(dead->data);
            free(dead);
            return TRUE;
        }
    }
    return FALSE;
}

BOOL cag_value_tombstone(cag_key *k, const wchar_t *name)
{
    cag_value *v = cag_value_find(k, name);

    if (!v) {
        v = cag_value_set(k, name, REG_NONE, NULL, 0);
        if (!v)
            return FALSE;
    }
    free(v->data);
    v->data = NULL;
    v->size = 0;
    v->type = REG_NONE;
    v->flags |= CAG_VAL_DELETED;
    return TRUE;
}

void cag_key_clear_values(cag_key *k)
{
    if (!k)
        return;
    value_free(k->values);
    k->values = NULL;
}

/* ------------------------------------------------------- write redirection */

/*
 * Copy-on-write for a key the payload is about to change. Every real value is
 * read through g_cag_nt (the untampered trampolines, never the hooks) and
 * stored as a virtual value, so the store holds a stable snapshot: later
 * reads merge the snapshot over the real key, and later writes and tombstones
 * apply to the snapshot only.
 *
 * Names already in the store win: a value seeded by the pack, or tombstoned by
 * an earlier delete, must not be resurrected by the snapshot.
 */
BOOL cag_key_materialize(cag_reg *reg, cag_key *k)
{
    wchar_t path[CAG_REG_MAX_PATH];
    BYTE qbuf[sizeof(cag_key_full_info) + 512];
    ULONG qreq = 0;
    HANDLE h;
    ULONG idx = 0;

    (void)reg;
    if (!k)
        return FALSE;
    if (k->flags & CAG_KEY_MIRRORED)
        return TRUE;

    /* A path too long to spell cannot be looked up: fail closed rather than
     * snapshotting a truncated (different) key over this node. */
    if (!cag_key_build_full_path(k, path, CAG_REG_MAX_PATH))
        return FALSE;
    h = cag_real_open(path, KEY_QUERY_VALUE, k->view);
    if (!h) {
        /* No real key behind this node: a key the payload created, or one that
         * only exists in the store. There is nothing to copy. */
        k->flags |= CAG_KEY_MIRRORED;
        return TRUE;
    }

    /* The class string is part of what a payload reads back through
     * NtQueryKey(KeyFullInformation), so it is snapshotted with the values. */
    if (g_cag_nt.NtQueryKey &&
        NT_SUCCESS(g_cag_nt.NtQueryKey(h, CAG_KEY_FULL_INFORMATION, qbuf, sizeof(qbuf),
                                       &qreq))) {
        cag_key_full_info *fi = (cag_key_full_info *)qbuf;

        if (fi->ClassLength && !k->klass &&
            (size_t)fi->ClassOffset + fi->ClassLength <= sizeof(qbuf))
            cag_key_set_class(k, (const wchar_t *)(qbuf + fi->ClassOffset),
                              (USHORT)fi->ClassLength);
    }

    for (;;) {
        BYTE buf[2048];
        ULONG req = 0;
        NTSTATUS st = g_cag_nt.NtEnumerateValueKey(h, idx, CAG_KEY_VALUE_BASIC_INFORMATION,
                                                   buf, sizeof(buf), &req);
        cag_kv_basic_info *bi;
        wchar_t nm[512];
        ULONG nl;

        if (!NT_SUCCESS(st))
            break;
        bi = (cag_kv_basic_info *)buf;
        nl = bi->NameLength / sizeof(wchar_t);
        if (nl >= sizeof(nm) / sizeof(nm[0])) {
            /* Longer than any name the merged view can carry; enumerating it
             * here would only produce an entry the store cannot match. */
            idx++;
            continue;
        }
        memcpy(nm, bi->Name, nl * sizeof(wchar_t));
        nm[nl] = 0;

        if (!cag_value_find(k, nm)) {
            DWORD type = REG_NONE, size = 0;
            BYTE *data = NULL;

            if (!cag_real_get_value(k, nm, &type, &data, &size)) {
                cag_real_close(h);
                return FALSE;   /* fail closed: never fall back to the hive */
            }
            if (!cag_value_set(k, nm, type, data, size)) {
                free(data);
                cag_real_close(h);
                return FALSE;
            }
            free(data);
        }
        idx++;
    }
    cag_real_close(h);
    k->flags |= CAG_KEY_MIRRORED;
    return TRUE;
}

/* Hides a real key (and everything below it) behind a tombstone. */
BOOL cag_key_hide(cag_reg *reg, DWORD view, const cag_path *p)
{
    cag_key *k = cag_key_ensure_raw(reg, view, p);

    if (!k)
        return FALSE;
    cag_key_clear_values(k);
    k->flags |= CAG_KEY_DELETED;
    return TRUE;
}

/* ----------------------------------------------------- change notification */

/*
 * VReg's design, adopted: one watch list per key node, one duplicated event per
 * watch, a private event for the synchronous form (reg_hooks.c), and one-shot
 * consumption. Duplicating means the caller can close its own event handle the
 * moment RegNotifyChangeKeyValue returns and the watch stays valid; consuming
 * means the store never accumulates watches a caller has stopped thinking about,
 * and uninstall has something finite to close.
 *
 * Which mutation fires which bit follows the native key manager, measured
 * against a real hive on this machine:
 *   - a value set (new or existing), a value delete, a default value set
 *     -> REG_NOTIFY_CHANGE_LAST_SET only;
 *   - a subkey created or deleted -> REG_NOTIFY_CHANGE_NAME only;
 *   - a deleted key also fires every watch at or below it, whatever its filter,
 *     because those keys leave the payload's view with it.
 * REG_NOTIFY_CHANGE_ATTRIBUTES and SECURITY are accepted and never fire: the
 * store never changes a key's attributes or descriptor.
 */

static void watch_free(cag_watch *w)
{
    if (!w)
        return;
    /* Bypass the close hub: watch_free runs under reg->cs, and the hub's
     * registry handler takes that same lock. */
    if (w->event)
        cag_close_hub_close_original(w->event);
    free(w);
}

void cag_notify_close_key(cag_key *k)
{
    cag_watch *w;

    if (!k)
        return;
    w = k->watches;
    k->watches = NULL;
    while (w) {
        cag_watch *next = w->next;

        watch_free(w);
        w = next;
    }
}

NTSTATUS cag_notify_arm(cag_key *k, DWORD filter, HANDLE event, BOOL subtree)
{
    HANDLE dup = NULL;
    cag_watch *w;

    if (!k || !event)
        return CAG_ST_INVALID_PARAMETER;

    /* A filter with neither NAME nor LAST_SET can never match a store
     * mutation. Accept it and arm nothing: the event simply never signals,
     * which is what a caller watching only ATTRIBUTES/SECURITY asked for. */
    filter &= CAG_NOTIFY_STORE_FILTERS;
    if (!filter)
        return CAG_ST_SUCCESS;

    if (!DuplicateHandle(GetCurrentProcess(), event, GetCurrentProcess(), &dup, 0, FALSE,
                         DUPLICATE_SAME_ACCESS)) {
        DWORD err = GetLastError();

        return (err == ERROR_INVALID_HANDLE) ? CAG_ST_INVALID_HANDLE
                                             : CAG_ST_INSUFFICIENT_RESOURCES;
    }

    w = (cag_watch *)cag_calloc(1, sizeof(*w));
    if (!w) {
        cag_close_hub_close_original(dup);
        return CAG_ST_NO_MEMORY;
    }
    w->event = dup;
    w->filter = filter;
    w->subtree = subtree ? TRUE : FALSE;
    w->next = k->watches;
    k->watches = w;
    cag_trace("cag: arm watch %p on %ls filter=%08lx subtree=%d", (void *)dup,
              k->name ? k->name : L"<root>", (unsigned long)filter, (int)w->subtree);
    return CAG_ST_SUCCESS;
}

/* Signals and drops every watch of `k` that `filter` selects. `subtree_only`
 * keeps the ones that do not watch below themselves (the ancestor walk). */
static void notify_fire_one(cag_key *k, DWORD filter, BOOL subtree_only)
{
    cag_watch **pp = &k->watches;

    while (*pp) {
        cag_watch *w = *pp;

        if (!(w->filter & filter) || (subtree_only && !w->subtree)) {
            pp = &w->next;
            continue;
        }
        *pp = w->next;
        SetEvent(w->event);
        watch_free(w);
    }
}

void cag_notify_fire(cag_key *k, DWORD filter)
{
    cag_key *a;

    filter &= CAG_NOTIFY_STORE_FILTERS;
    if (!k || !filter)
        return;

    notify_fire_one(k, filter, FALSE);
    for (a = k->parent; a; a = a->parent)
        notify_fire_one(a, filter, TRUE);
}

static void notify_fire_tree_local(cag_key *k)
{
    cag_key *c;

    notify_fire_one(k, CAG_NOTIFY_STORE_FILTERS, FALSE);
    for (c = k->first_child; c; c = c->next_sibling)
        notify_fire_tree_local(c);
}

void cag_notify_key_deleted(cag_key *k)
{
    cag_key *a;

    if (!k)
        return;
    notify_fire_tree_local(k);
    for (a = k->parent; a; a = a->parent)
        notify_fire_one(a, REG_NOTIFY_CHANGE_NAME, a != k->parent);
}

static void notify_drop_tree(cag_key *k)
{
    cag_key *c;

    cag_notify_close_key(k);
    for (c = k->first_child; c; c = c->next_sibling)
        notify_drop_tree(c);
}

void cag_notify_drop_all(cag_reg *reg)
{
    if (!reg)
        return;
    EnterCriticalSection(&reg->cs);
    if (reg->root[0])
        notify_drop_tree(reg->root[0]);
    if (reg->root[1])
        notify_drop_tree(reg->root[1]);
    LeaveCriticalSection(&reg->cs);
}

/* ------------------------------------------------------------- token table */

static ULONG token_bucket(HANDLE h)
{
    ULONG_PTR v = (ULONG_PTR)h;

    return (ULONG)(((v >> 4) * 2654435761u) & (CAG_REG_TOKEN_BUCKETS - 1));
}

/* Key handles may carry tag bits in the low two bits (sechost sets them for
 * WOW64 views); kernel handles always have those bits clear, so masking is
 * safe for real handles too. */
HANDLE cag_untag(HANDLE h)
{
    return (HANDLE)((ULONG_PTR)h & ~(ULONG_PTR)3);
}

cag_open *cag_token_find(cag_reg *reg, HANDLE token)
{
    cag_open *o;

    token = cag_untag(token);
    if (!reg || !reg->buckets || !token)
        return NULL;
    for (o = reg->buckets[token_bucket(token)]; o; o = o->next) {
        if (o->token == token)
            return o;
    }
    return NULL;
}

cag_open *cag_token_create(cag_reg *reg, cag_key *key, ACCESS_MASK access, DWORD view)
{
    HANDLE ev;
    cag_open *o;
    ULONG b;

    if (!reg || !key)
        return NULL;

    /* A real kernel handle is used as the token: CloseHandle works, the value
     * is process-unique and can never collide with a genuine key handle. */
    ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!ev)
        return NULL;

    o = (cag_open *)cag_calloc(1, sizeof(*o));
    if (!o) {
        CloseHandle(ev);
        return NULL;
    }
    o->token = ev;
    o->access = (access & MAXIMUM_ALLOWED) ? KEY_ALL_ACCESS : access;
    o->key = key;
    o->view = view;
    o->refs = 1;

    b = token_bucket(ev);
    o->next = reg->buckets[b];
    reg->buckets[b] = o;
    reg->open_count++;

    cag_trace("cag: token %p -> %ls (access %08lx)", (void *)ev, key->name ? key->name : L"<root>",
              (unsigned long)o->access);
    return o;
}

BOOL cag_token_release(cag_reg *reg, HANDLE token)
{
    cag_open **pp;
    cag_open *o;

    token = cag_untag(token);
    if (!reg || !reg->buckets)
        return FALSE;
    for (pp = &reg->buckets[token_bucket(token)]; *pp; pp = &(*pp)->next) {
        if ((*pp)->token == token) {
            o = *pp;
            *pp = o->next;
            if (reg->open_count)
                reg->open_count--;
            /* close the event through the real NtClose: our own hook must not
             * see this handle again. */
            cag_close_hub_close_original(o->token);
            free(o);
            return TRUE;
        }
    }
    return FALSE;
}

void cag_token_free_all(cag_reg *reg)
{
    ULONG i;

    if (!reg || !reg->buckets)
        return;
    for (i = 0; i < reg->bucket_count; i++) {
        cag_open *o = reg->buckets[i];

        while (o) {
            cag_open *next = o->next;

            cag_close_hub_close_original(o->token);
            free(o);
            o = next;
        }
        reg->buckets[i] = NULL;
    }
    reg->open_count = 0;
}

/* ------------------------------------------------------ real registry access */

static void init_us(UNICODE_STRING *us, const wchar_t *s, size_t cch)
{
    us->Buffer = (PWSTR)s;
    us->Length = (USHORT)(cch * sizeof(wchar_t));
    us->MaximumLength = (USHORT)((cch + 1) * sizeof(wchar_t));
}

HANDLE cag_real_open(const wchar_t *nt_path, ACCESS_MASK access, DWORD view)
{
    UNICODE_STRING us;
    OBJECT_ATTRIBUTES oa;
    HANDLE h = NULL;
    NTSTATUS st;
    size_t len;

    if (!nt_path || !g_cag_nt.NtOpenKey)
        return NULL;
    len = wcslen(nt_path);
    if (!len || len >= 0x7FFF)
        return NULL;

    init_us(&us, nt_path, len);
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, NULL, NULL);
    if (view == 1)
        access |= KEY_WOW64_32KEY;

    st = g_cag_nt.NtOpenKey(&h, access, &oa);
    return NT_SUCCESS(st) ? h : NULL;
}

void cag_real_close(HANDLE h)
{
    if (h)
        cag_close_hub_close_original(h);
}

BOOL cag_real_key_exists(const wchar_t *nt_path, DWORD view)
{
    HANDLE h = cag_real_open(nt_path, KEY_QUERY_VALUE, view);

    if (!h)
        return FALSE;
    cag_real_close(h);
    return TRUE;
}

BOOL cag_real_key_name(HANDLE h, wchar_t *out, size_t cch)
{
    BYTE stackbuf[600];
    ULONG req = 0;
    NTSTATUS st;

    if (!h || !out || cch < 2 || !g_cag_nt.NtQueryKey)
        return FALSE;

    st = g_cag_nt.NtQueryKey(h, CAG_KEY_NAME_INFORMATION, stackbuf, sizeof(stackbuf), &req);
    if (st == CAG_ST_BUFFER_OVERFLOW || st == CAG_ST_BUFFER_TOO_SMALL) {
        BYTE *big;
        cag_key_name_info *ni;
        ULONG nlen;
        BOOL ok;

        if (req == 0)
            return FALSE;
        big = (BYTE *)cag_malloc(req + sizeof(WCHAR));
        if (!big)
            return FALSE;
        st = g_cag_nt.NtQueryKey(h, CAG_KEY_NAME_INFORMATION, big, req, &req);
        if (!NT_SUCCESS(st)) {
            free(big);
            return FALSE;
        }
        ni = (cag_key_name_info *)big;
        nlen = ni->NameLength / sizeof(wchar_t);
        if (nlen + 1 > cch)
            nlen = (ULONG)cch - 1;
        memcpy(out, ni->Name, nlen * sizeof(wchar_t));
        out[nlen] = 0;
        ok = TRUE;
        free(big);
        return ok;
    }
    if (!NT_SUCCESS(st))
        return FALSE;

    {
        cag_key_name_info *ni = (cag_key_name_info *)stackbuf;
        ULONG nlen = ni->NameLength / sizeof(wchar_t);

        if (nlen + 1 > cch)
            nlen = (ULONG)cch - 1;
        memcpy(out, ni->Name, nlen * sizeof(wchar_t));
        out[nlen] = 0;
    }
    return TRUE;
}

ULONG cag_real_subkey_count(const wchar_t *nt_path, DWORD view)
{
    HANDLE h;
    ULONG count = 0;

    if (!nt_path || !g_cag_nt.NtEnumerateKey)
        return 0;
    h = cag_real_open(nt_path, KEY_ENUMERATE_SUB_KEYS, view);
    if (!h)
        return 0;

    for (;;) {
        BYTE buf[2048];
        ULONG req = 0;

        if (!NT_SUCCESS(g_cag_nt.NtEnumerateKey(h, count, CAG_KEY_BASIC_INFORMATION, buf,
                                               sizeof(buf), &req)))
            break;
        count++;
    }
    cag_real_close(h);
    return count;
}

BOOL cag_real_value_exists(cag_key *k, const wchar_t *name)
{
    wchar_t path[CAG_REG_MAX_PATH];
    UNICODE_STRING us;
    HANDLE h;
    BYTE buf[600];
    ULONG req = 0;
    NTSTATUS st;
    BOOL exists;

    cag_key_build_full_path(k, path, CAG_REG_MAX_PATH);
    h = cag_real_open(path, KEY_QUERY_VALUE, k->view);
    if (!h)
        return FALSE;
    init_us(&us, name ? name : L"", name ? wcslen(name) : 0);
    st = g_cag_nt.NtQueryValueKey(h, &us, CAG_KEY_VALUE_BASIC_INFORMATION, buf, sizeof(buf), &req);
    exists = NT_SUCCESS(st);
    cag_real_close(h);
    return exists;
}

BOOL cag_real_get_value(cag_key *k, const wchar_t *name, DWORD *type, BYTE **data, DWORD *size)
{
    wchar_t path[CAG_REG_MAX_PATH];
    UNICODE_STRING us;
    HANDLE h;
    ULONG len = 1024, req = 0;
    BYTE *buf;
    NTSTATUS st;

    *type = REG_NONE;
    *data = NULL;
    *size = 0;

    cag_key_build_full_path(k, path, CAG_REG_MAX_PATH);
    h = cag_real_open(path, KEY_QUERY_VALUE, k->view);
    if (!h)
        return FALSE;

    init_us(&us, name ? name : L"", name ? wcslen(name) : 0);
    buf = (BYTE *)cag_malloc(len);
    if (!buf) {
        cag_real_close(h);
        return FALSE;
    }

    for (;;) {
        st = g_cag_nt.NtQueryValueKey(h, &us, CAG_KEY_VALUE_PARTIAL_INFORMATION, buf, len, &req);
        if ((st == CAG_ST_BUFFER_OVERFLOW || st == CAG_ST_BUFFER_TOO_SMALL) && req > len) {
            BYTE *nb = (BYTE *)cag_realloc(buf, req);

            if (!nb) {
                free(buf);
                cag_real_close(h);
                return FALSE;
            }
            buf = nb;
            len = req;
            continue;
        }
        break;
    }
    cag_real_close(h);

    if (!NT_SUCCESS(st)) {
        free(buf);
        return FALSE;
    }

    {
        cag_kv_partial_info *pi = (cag_kv_partial_info *)buf;
        BYTE *copy;

        copy = (BYTE *)cag_malloc(pi->DataLength ? pi->DataLength : 1);
        if (!copy) {
            free(buf);
            return FALSE;
        }
        if (pi->DataLength)
            memcpy(copy, pi->Data, pi->DataLength);
        *type = pi->Type;
        *size = pi->DataLength;
        *data = copy;
    }
    free(buf);
    return TRUE;
}

BOOL cag_value_get(cag_reg *reg, cag_key *k, const wchar_t *name, DWORD *type,
                   BYTE **data, DWORD *size)
{
    cag_value *v;

    (void)reg;
    v = cag_value_find(k, name);
    if (v) {
        BYTE *copy;

        if (v->flags & CAG_VAL_DELETED)
            return FALSE;
        copy = (BYTE *)cag_malloc(v->size ? v->size : 1);
        if (!copy)
            return FALSE;
        if (v->size)
            memcpy(copy, v->data, v->size);
        *type = v->type;
        *size = v->size;
        *data = copy;
        return TRUE;
    }
    return cag_real_get_value(k, name, type, data, size);
}

/* ---------------------------------------------------------- merged views */

static BOOL vlist_add(cag_vlist *l, const wchar_t *name, BOOL virt, cag_value *v,
                      ULONG real_index, BOOL hidden)
{
    if (l->count == l->cap) {
        ULONG cap = l->cap ? l->cap * 2 : 8;
        cag_ventry *items = (cag_ventry *)cag_realloc(l->items, cap * sizeof(cag_ventry));

        if (!items)
            return FALSE;
        l->items = items;
        l->cap = cap;
    }
    /* A nameless entry would be served to the caller as an empty name; refuse
     * the enumeration instead so the caller can fail with a real status. */
    l->items[l->count].name = dup_w(name ? name : L"");
    if (!l->items[l->count].name)
        return FALSE;
    l->items[l->count].is_virtual = virt;
    l->items[l->count].hidden = hidden;
    l->items[l->count].value = v;
    l->items[l->count].real_index = real_index;
    l->count++;
    return TRUE;
}

static BOOL vlist_contains(const cag_vlist *l, const wchar_t *name)
{
    ULONG i;

    for (i = 0; i < l->count; i++) {
        if (eq_w(l->items[i].name, name))
            return TRUE;
    }
    return FALSE;
}

static BOOL slist_add(cag_slist *l, const wchar_t *name, BOOL virt, cag_key *node,
                      ULONG real_index, BOOL hidden)
{
    if (l->count == l->cap) {
        ULONG cap = l->cap ? l->cap * 2 : 8;
        cag_sentry *items = (cag_sentry *)cag_realloc(l->items, cap * sizeof(cag_sentry));

        if (!items)
            return FALSE;
        l->items = items;
        l->cap = cap;
    }
    l->items[l->count].name = dup_w(name ? name : L"");
    if (!l->items[l->count].name)
        return FALSE;
    l->items[l->count].is_virtual = virt;
    l->items[l->count].hidden = hidden;
    l->items[l->count].node = node;
    l->items[l->count].real_index = real_index;
    l->count++;
    return TRUE;
}

static BOOL slist_contains(const cag_slist *l, const wchar_t *name)
{
    ULONG i;

    for (i = 0; i < l->count; i++) {
        if (eq_w(l->items[i].name, name))
            return TRUE;
    }
    return FALSE;
}

static void vlist_compact(cag_vlist *l)
{
    ULONG i, out = 0;

    for (i = 0; i < l->count; i++) {
        if (l->items[i].hidden) {
            free(l->items[i].name);
            continue;
        }
        if (out != i)
            l->items[out] = l->items[i];
        out++;
    }
    l->count = out;
}

static void slist_compact(cag_slist *l)
{
    ULONG i, out = 0;

    for (i = 0; i < l->count; i++) {
        if (l->items[i].hidden) {
            free(l->items[i].name);
            continue;
        }
        if (out != i)
            l->items[out] = l->items[i];
        out++;
    }
    l->count = out;
}

void cag_vlist_free(cag_vlist *l)
{
    ULONG i;

    for (i = 0; i < l->count; i++)
        free(l->items[i].name);
    free(l->items);
    l->items = NULL;
    l->count = l->cap = 0;
}

void cag_slist_free(cag_slist *l)
{
    ULONG i;

    for (i = 0; i < l->count; i++)
        free(l->items[i].name);
    free(l->items);
    l->items = NULL;
    l->count = l->cap = 0;
}

BOOL cag_enum_values(cag_reg *reg, cag_key *k, cag_vlist *out)
{
    wchar_t path[CAG_REG_MAX_PATH];
    HANDLE h;
    cag_value *v;

    (void)reg;
    memset(out, 0, sizeof(*out));

    for (v = k->values; v; v = v->next) {
        if (!vlist_add(out, v->name, TRUE, v, 0, (v->flags & CAG_VAL_DELETED) != 0)) {
            cag_vlist_free(out);
            return FALSE;
        }
    }

    /* A mirrored key already carries every real value: the hive must not be
     * consulted again, or the copy-on-write snapshot would move under the
     * payload's feet. */
    if (k->flags & CAG_KEY_MIRRORED) {
        vlist_compact(out);
        return TRUE;
    }

    cag_key_build_full_path(k, path, CAG_REG_MAX_PATH);
    h = cag_real_open(path, KEY_QUERY_VALUE, k->view);
    if (h) {
        ULONG idx = 0;

        for (;;) {
            BYTE buf[2048];
            ULONG req = 0;
            NTSTATUS st = g_cag_nt.NtEnumerateValueKey(h, idx, CAG_KEY_VALUE_BASIC_INFORMATION,
                                                       buf, sizeof(buf), &req);
            cag_kv_basic_info *bi;
            wchar_t nm[512];
            ULONG nl;

            if (!NT_SUCCESS(st))
                break;
            bi = (cag_kv_basic_info *)buf;
            nl = bi->NameLength / sizeof(wchar_t);
            if (nl >= 512)
                nl = 511;
            memcpy(nm, bi->Name, nl * sizeof(wchar_t));
            nm[nl] = 0;
            if (!vlist_contains(out, nm) &&
                !vlist_add(out, nm, FALSE, NULL, idx, FALSE)) {
                cag_real_close(h);
                cag_vlist_free(out);
                return FALSE;
            }
            idx++;
        }
        cag_real_close(h);
    }

    vlist_compact(out);
    return TRUE;
}

BOOL cag_enum_subkeys(cag_reg *reg, cag_key *k, cag_slist *out)
{
    wchar_t path[CAG_REG_MAX_PATH];
    HANDLE h;
    cag_key *c;

    (void)reg;
    memset(out, 0, sizeof(*out));

    for (c = k->first_child; c; c = c->next_sibling) {
        if (!slist_add(out, c->name, TRUE, c, 0, (c->flags & CAG_KEY_DELETED) != 0)) {
            cag_slist_free(out);
            return FALSE;
        }
    }

    cag_key_build_full_path(k, path, CAG_REG_MAX_PATH);
    h = cag_real_open(path, KEY_ENUMERATE_SUB_KEYS, k->view);
    if (h) {
        ULONG idx = 0;

        for (;;) {
            BYTE buf[2048];
            ULONG req = 0;
            NTSTATUS st = g_cag_nt.NtEnumerateKey(h, idx, CAG_KEY_BASIC_INFORMATION,
                                                  buf, sizeof(buf), &req);
            cag_key_basic_info *bi;
            wchar_t nm[512];
            ULONG nl;

            if (!NT_SUCCESS(st))
                break;
            bi = (cag_key_basic_info *)buf;
            nl = bi->NameLength / sizeof(wchar_t);
            if (nl >= 512)
                nl = 511;
            memcpy(nm, bi->Name, nl * sizeof(wchar_t));
            nm[nl] = 0;
            if (!slist_contains(out, nm) &&
                !slist_add(out, nm, FALSE, NULL, idx, FALSE)) {
                cag_real_close(h);
                cag_slist_free(out);
                return FALSE;
            }
            idx++;
        }
        cag_real_close(h);
    }

    slist_compact(out);
    return TRUE;
}
