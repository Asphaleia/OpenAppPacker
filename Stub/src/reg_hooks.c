/* CAgent virtual registry - MinHook detours for the Nt key API.
 *
 * Every detour follows the same pattern:
 *   1. ask the token table whether the handle is one of ours;
 *   2. if not, forward to the original with the arguments untouched;
 *   3. if it is, serve from the in-memory tree, merging real registry data
 *      read through the *original* routines (never through the hooks).
 *
 * No detour calls a hooked API: real-registry work always goes through
 * g_cag_nt, which holds the MinHook trampolines once installed.
 */
#include "reg_internal.h"

#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "cagent/close_hub.h"
#include "cagent/debuglog.h"
#include "cagent/cag_alloc.h"
#include "cag_internal.h"
#include "MinHook.h"

#define CAG_ALIGN8(v) (((v) + 7u) & ~7u)

static BOOL   g_hooks_created;

/* --------------------------------------------------------------- utilities */

static BOOL us_to_buf(PUNICODE_STRING us, wchar_t *out, size_t cch)
{
    ULONG n;

    if (!out || cch == 0)
        return FALSE;
    n = (us && us->Buffer) ? us->Length / sizeof(wchar_t) : 0;
    if (n >= cch)
        n = (ULONG)cch - 1;
    if (n)
        memcpy(out, us->Buffer, n * sizeof(wchar_t));
    out[n] = 0;
    return TRUE;
}

static BOOL has_access(const cag_open *op, ACCESS_MASK need)
{
    return (op->access & need) == need;
}

/* Access bits that can change a key or one of its values. A key opened with
 * any of them must be served by a token, or the write would reach the hive. */
static BOOL access_wants_write(ACCESS_MASK access)
{
    return (access & (KEY_SET_VALUE | KEY_CREATE_SUB_KEY | KEY_CREATE_LINK | DELETE |
                      WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL |
                      MAXIMUM_ALLOWED)) != 0;
}

/* The predefined HKEY values advapi32 hands to ntdll as RootDirectory. */
static const wchar_t *predefined_root(cag_reg *reg, HANDLE h)
{
    switch ((ULONG_PTR)h) {
    case 0x80000000u:
        return L"\\Registry\\Machine\\Software\\Classes";          /* HKCR */
    case 0x80000001u:
        return reg->user_root;                                     /* HKCU */
    case 0x80000002u:
        return L"\\Registry\\Machine";                             /* HKLM */
    case 0x80000003u:
        return L"\\Registry\\User";                                /* HKU  */
    case 0x80000005u:
        return L"\\Registry\\Machine\\System\\CurrentControlSet\\Hardware Profiles\\Current";
    default:
        return NULL;                                               /* HKPD etc. */
    }
}

/* Canonical NT path for an OBJECT_ATTRIBUTES. Lock must be held. */
static BOOL resolve_oa(cag_reg *reg, ACCESS_MASK access, POBJECT_ATTRIBUTES oa,
                       wchar_t *out, size_t cch, DWORD *view)
{
    wchar_t namebuf[CAG_REG_MAX_PATH];
    wchar_t rootbuf[CAG_REG_MAX_PATH];
    const wchar_t *name = NULL;
    const wchar_t *root = NULL;
    HANDLE rd;

    if (!oa || !out || cch < 4)
        return FALSE;

    *view = cag_view_from_access(access);

    if (oa->ObjectName && oa->ObjectName->Buffer && oa->ObjectName->Length) {
        ULONG n = oa->ObjectName->Length / sizeof(wchar_t);

        if (n >= CAG_REG_MAX_PATH)
            return FALSE;
        memcpy(namebuf, oa->ObjectName->Buffer, n * sizeof(wchar_t));
        namebuf[n] = 0;
        name = namebuf;
    }

    rd = (HANDLE)oa->RootDirectory;
    if (rd) {
        const wchar_t *pre = predefined_root(reg, rd);

        if (pre) {
            if (!pre[0] || wcslen(pre) >= CAG_REG_MAX_PATH)
                return FALSE;
            wcscpy(rootbuf, pre);
            root = rootbuf;
        } else {
            cag_open *op = cag_token_find(reg, rd);

            if (op && op->key) {
                cag_key_build_full_path(op->key, rootbuf, CAG_REG_MAX_PATH);
                root = rootbuf;
            } else if (cag_real_key_name(rd, rootbuf, CAG_REG_MAX_PATH)) {
                root = rootbuf;
            } else {
                return FALSE;
            }
        }
    }

    if (name && name[0] == L'\\') {
        if (_wcsnicmp(name, L"\\Registry", 9) != 0)
            return FALSE;
        if (wcslen(name) >= cch)
            return FALSE;
        wcscpy(out, name);
        return TRUE;
    }

    if (name && root)
        return cag_combine_paths(root, name, out, cch);
    if (root) {
        if (wcslen(root) >= cch)
            return FALSE;
        wcscpy(out, root);
        return TRUE;
    }
    return FALSE;
}

/* Canonical NT path for a key handle: one of our tokens, a predefined HKEY, or
 * a real key. A predefined root matters because advapi32 hands the bare HKEY to
 * the Nt call for a value written straight on it (RegSetValueExW(HKEY_LOCAL_
 * MACHINE, ...)), and no open ever named it. Lock must be held. */
static BOOL handle_path(cag_reg *reg, HANDLE h, wchar_t *out, size_t cch)
{
    const wchar_t *pre = predefined_root(reg, h);
    cag_open *op;

    if (!out || cch < 4 || !h)
        return FALSE;
    if (pre) {
        if (!pre[0] || wcslen(pre) >= cch)
            return FALSE;
        wcscpy(out, pre);
        return TRUE;
    }
    op = cag_token_find(reg, h);
    if (op && op->key)
        return cag_key_build_full_path(op->key, out, cch);
    return cag_real_key_name(h, out, cch);
}

/* ------------------------------------------------------------ virtual open */

typedef enum {
    CAG_OPEN_MISS = 0,
    CAG_OPEN_HIT,
    CAG_OPEN_DELETED,
    CAG_OPEN_NOMEM
} cag_open_result;

static cag_open_result try_open_virtual(cag_reg *reg, const wchar_t *path, DWORD view,
                                        ACCESS_MASK access, PHANDLE out)
{
    cag_path p;
    cag_key *k;
    BOOL tomb = FALSE;
    cag_open *op;

    if (!cag_path_parse(path, &p) || !p.is_registry || p.count < 2)
        return CAG_OPEN_MISS;

    /* A hive root's own open stays real. advapi32/ntdll keep the real handle
     * they translated HKEY_LOCAL_MACHINE into, and hand it back as the parent
     * of every relative open; serving them a token (an event handle) instead
     * makes each later HKLM-relative call fail with ERROR_INVALID_HANDLE.
     * Measured, not assumed: see tests/test_reg_notify.c. Writes *on* the root
     * are still virtualised, in reg_hooks.c, where no handle changes hands. */

    k = cag_key_find_checked(reg, view, &p, &tomb);
    if (tomb) {
        cag_dbglog_write(L"registry: open %ls -> hidden (tombstone)", path);
        return CAG_OPEN_DELETED;
    }
    if (!k) {
        /* Registry write redirection: an open that may write must not hand the
         * payload a real key handle, because the write would then reach the
         * hive. Anchor the key in the store and serve the open from a token;
         * reads of it still merge the real values underneath. A key that does
         * not exist is left to the kernel, which reports the right status. */
        if (!reg->write_virtual || !access_wants_write(access)) {
            cag_dbglog_write(L"registry: open %ls (access 0x%lx) -> pass (real key)", path,
                             (unsigned long)access);
            return CAG_OPEN_MISS;
        }
        if (!cag_real_key_exists(path, view))
            return CAG_OPEN_MISS;
        k = cag_key_ensure(reg, view, &p);
        if (!k)
            return CAG_OPEN_NOMEM;
        cag_trace("cag: write-intent open anchored %ls", path);
        cag_dbglog_write(L"registry: open %ls (access 0x%lx) -> virtual (write-intent key "
                         L"anchored in the store)", path, (unsigned long)access);
    } else {
        cag_dbglog_write(L"registry: open %ls (access 0x%lx) -> virtual (store key)", path,
                         (unsigned long)access);
    }

    op = cag_token_create(reg, k, access, view);
    if (!op)
        return CAG_OPEN_NOMEM;
    *out = op->token;
    return CAG_OPEN_HIT;
}

/* Re-issue a passthrough open against the resolved full path. Tokens cannot be
 * handed to the kernel as RootDirectory, so a relative open whose parent is one
 * of our handles must be replayed as an absolute NT open. */
static NTSTATUS forward_open_path(const wchar_t *path, ACCESS_MASK access, PHANDLE out,
                                  BOOL extended, ULONG options)
{
    UNICODE_STRING us;
    OBJECT_ATTRIBUTES oa;
    size_t len = wcslen(path);

    if (len >= 0x7FFF)
        return CAG_ST_OBJECT_PATH_NOT_FOUND;
    us.Buffer = (PWSTR)path;
    us.Length = (USHORT)(len * sizeof(wchar_t));
    us.MaximumLength = (USHORT)((len + 1) * sizeof(wchar_t));
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, NULL, NULL);
    if (extended && g_cag_nt.NtOpenKeyEx)
        return g_cag_nt.NtOpenKeyEx(out, access, &oa, options);
    return g_cag_nt.NtOpenKey(out, access, &oa);
}

static NTSTATUS forward_create_path(const wchar_t *path, ACCESS_MASK access, PHANDLE out,
                                    ULONG title, PUNICODE_STRING cls, ULONG options, PULONG disp)
{
    UNICODE_STRING us;
    OBJECT_ATTRIBUTES oa;
    size_t len = wcslen(path);

    if (len >= 0x7FFF)
        return CAG_ST_OBJECT_PATH_NOT_FOUND;
    us.Buffer = (PWSTR)path;
    us.Length = (USHORT)(len * sizeof(wchar_t));
    us.MaximumLength = (USHORT)((len + 1) * sizeof(wchar_t));
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, NULL, NULL);
    return g_cag_nt.NtCreateKey(out, access, &oa, title, cls, options, disp);
}

/* --------------------------------------------------- key information classes */

typedef struct cag_key_stats {
    ULONG subkeys;
    ULONG values;
    ULONG max_name;
    ULONG max_class;
    ULONG max_vname;
    ULONG max_vdata;
} cag_key_stats;

static void key_stats(cag_reg *reg, cag_key *k, cag_key_stats *s)
{
    cag_slist sl;
    cag_vlist vl;
    ULONG i;

    memset(s, 0, sizeof(*s));
    s->max_class = k->klass ? k->klass_len : 0;

    cag_enum_subkeys(reg, k, &sl);
    cag_enum_values(reg, k, &vl);
    s->subkeys = sl.count;
    s->values = vl.count;

    for (i = 0; i < sl.count; i++) {
        ULONG n = (ULONG)(wcslen(sl.items[i].name) * sizeof(wchar_t));

        if (n > s->max_name)
            s->max_name = n;
        if (sl.items[i].is_virtual && sl.items[i].node && sl.items[i].node->klass &&
            sl.items[i].node->klass_len > s->max_class)
            s->max_class = sl.items[i].node->klass_len;
    }

    for (i = 0; i < vl.count; i++) {
        ULONG n = (ULONG)(wcslen(vl.items[i].name) * sizeof(wchar_t));

        if (n > s->max_vname)
            s->max_vname = n;
        if (vl.items[i].is_virtual && vl.items[i].value) {
            if (vl.items[i].value->size > s->max_vdata)
                s->max_vdata = vl.items[i].value->size;
        } else {
            DWORD t, sz;
            BYTE *d;

            if (cag_real_get_value(k, vl.items[i].name, &t, &d, &sz)) {
                if (sz > s->max_vdata)
                    s->max_vdata = sz;
                free(d);
            }
        }
    }

    cag_slist_free(&sl);
    cag_vlist_free(&vl);
}

static NTSTATUS query_key_virtual(cag_reg *reg, cag_key *k, ULONG cls, PVOID buf,
                                  ULONG len, PULONG req)
{
    wchar_t full[CAG_REG_MAX_PATH];
    const wchar_t *name = k->name ? k->name : L"";
    ULONG name_bytes = (ULONG)(wcslen(name) * sizeof(wchar_t));
    ULONG class_bytes = k->klass ? (ULONG)k->klass_len : 0;
    ULONG hdr = 0, need = 0;
    ULONG full_bytes;
    BOOL want_stats = FALSE;
    cag_key_stats stats;

    cag_key_build_full_path(k, full, CAG_REG_MAX_PATH);
    full_bytes = (ULONG)(wcslen(full) * sizeof(wchar_t));

    switch (cls) {
    case CAG_KEY_BASIC_INFORMATION:
        hdr = FIELD_OFFSET(cag_key_basic_info, Name);
        need = hdr + name_bytes;
        break;
    case CAG_KEY_NODE_INFORMATION:
        hdr = FIELD_OFFSET(cag_key_node_info, Name);
        need = hdr + name_bytes + class_bytes;
        break;
    case CAG_KEY_NAME_INFORMATION:
        hdr = FIELD_OFFSET(cag_key_name_info, Name);
        need = hdr + full_bytes;
        break;
    case CAG_KEY_FULL_INFORMATION:
        hdr = FIELD_OFFSET(cag_key_full_info, Class);
        need = hdr + class_bytes;
        want_stats = TRUE;
        break;
    case CAG_KEY_CACHED_INFORMATION:
        need = sizeof(cag_key_cached_info);
        want_stats = TRUE;
        break;
    case CAG_KEY_FLAGS_INFORMATION:
        need = sizeof(cag_key_flags_info);
        break;
    case CAG_KEY_VIRTUALIZATION_INFORMATION:
        need = 2 * sizeof(ULONG);
        break;
    case CAG_KEY_HANDLE_TAGS_INFORMATION:
        need = sizeof(ULONG);
        break;
    default:
        return CAG_ST_INVALID_INFO_CLASS;
    }

    if (req)
        *req = need;
    if (!buf || len < need)
        return CAG_ST_BUFFER_OVERFLOW;

    memset(&stats, 0, sizeof(stats));
    if (want_stats)
        key_stats(reg, k, &stats);

    switch (cls) {
    case CAG_KEY_BASIC_INFORMATION: {
        cag_key_basic_info *bi = (cag_key_basic_info *)buf;

        memset(bi, 0, hdr);
        bi->LastWriteTime = k->last_write;
        bi->TitleIndex = 0;
        bi->NameLength = name_bytes;
        if (name_bytes)
            memcpy(bi->Name, name, name_bytes);
        break;
    }
    case CAG_KEY_NODE_INFORMATION: {
        cag_key_node_info *ni = (cag_key_node_info *)buf;

        memset(ni, 0, hdr);
        ni->LastWriteTime = k->last_write;
        ni->TitleIndex = 0;
        ni->NameLength = name_bytes;
        ni->ClassOffset = class_bytes ? hdr + name_bytes : 0;
        ni->ClassLength = class_bytes;
        if (name_bytes)
            memcpy(ni->Name, name, name_bytes);
        if (class_bytes)
            memcpy((BYTE *)buf + hdr + name_bytes, k->klass, class_bytes);
        break;
    }
    case CAG_KEY_NAME_INFORMATION: {
        cag_key_name_info *ni = (cag_key_name_info *)buf;

        ni->NameLength = full_bytes;
        memcpy(ni->Name, full, full_bytes);
        break;
    }
    case CAG_KEY_FULL_INFORMATION: {
        cag_key_full_info *fi = (cag_key_full_info *)buf;

        memset(fi, 0, hdr);
        fi->LastWriteTime = k->last_write;
        fi->TitleIndex = 0;
        fi->ClassOffset = class_bytes ? hdr : 0;
        fi->ClassLength = class_bytes;
        fi->SubKeys = stats.subkeys;
        fi->MaxNameLen = stats.max_name;
        fi->MaxClassLen = stats.max_class;
        fi->Values = stats.values;
        fi->MaxValueNameLen = stats.max_vname;
        fi->MaxValueDataLen = stats.max_vdata;
        if (class_bytes)
            memcpy((BYTE *)buf + hdr, k->klass, class_bytes);
        break;
    }
    case CAG_KEY_CACHED_INFORMATION: {
        cag_key_cached_info *ci = (cag_key_cached_info *)buf;

        ci->LastWriteTime = k->last_write;
        ci->TitleIndex = 0;
        ci->SubKeys = stats.subkeys;
        ci->MaxNameLen = stats.max_name;
        ci->Values = stats.values;
        ci->MaxValueNameLen = stats.max_vname;
        ci->MaxValueDataLen = stats.max_vdata;
        ci->NameLength = name_bytes;
        break;
    }
    case CAG_KEY_FLAGS_INFORMATION: {
        cag_key_flags_info *fi = (cag_key_flags_info *)buf;

        memset(fi, 0, sizeof(*fi));
        fi->Wow64Flags = (k->view == 1) ? KEY_WOW64_32KEY : KEY_WOW64_64KEY;
        break;
    }
    case CAG_KEY_VIRTUALIZATION_INFORMATION: {
        ULONG *flags = (ULONG *)buf;

        flags[0] = 0;   /* no AppCompat virtualization state */
        flags[1] = 0;
        break;
    }
    case CAG_KEY_HANDLE_TAGS_INFORMATION: {
        cag_key_handle_tags_info *ti = (cag_key_handle_tags_info *)buf;

        ti->HandleTags = 0;
        break;
    }
    }

    return CAG_ST_SUCCESS;
}

/* ------------------------------------------------- value information classes */

static NTSTATUS query_value_virtual(cag_value *v, ULONG cls, PVOID buf, ULONG len, PULONG req)
{
    const wchar_t *name = v->name ? v->name : L"";
    ULONG name_bytes = (ULONG)(wcslen(name) * sizeof(wchar_t));
    ULONG data_bytes = v->size;
    ULONG hdr, need, data_off = 0;

    switch (cls) {
    case CAG_KEY_VALUE_BASIC_INFORMATION:
        hdr = FIELD_OFFSET(cag_kv_basic_info, Name);
        need = hdr + name_bytes;
        break;
    case CAG_KEY_VALUE_FULL_INFORMATION:
        hdr = FIELD_OFFSET(cag_kv_full_info, Name);
        data_off = CAG_ALIGN8(hdr + name_bytes);
        need = data_off + data_bytes;
        break;
    case CAG_KEY_VALUE_FULL_INFORMATION_ALIGN64:
        hdr = FIELD_OFFSET(cag_kv_full_align64_info, Name);
        data_off = CAG_ALIGN8(hdr + name_bytes);
        need = data_off + data_bytes;
        break;
    case CAG_KEY_VALUE_PARTIAL_INFORMATION:
        hdr = FIELD_OFFSET(cag_kv_partial_info, Data);
        need = hdr + data_bytes;
        break;
    case CAG_KEY_VALUE_PARTIAL_INFORMATION_ALIGN64:
        hdr = FIELD_OFFSET(cag_kv_partial_align64_info, Data);
        need = hdr + data_bytes;
        break;
    default:
        return CAG_ST_INVALID_INFO_CLASS;
    }

    if (req)
        *req = need;

    /* A NULL buffer is the size probe: report SUCCESS and the required size,
     * exactly like the real key manager (RegQueryValueEx relies on it). */
    if (!buf)
        return CAG_ST_SUCCESS;

    if (len < need) {
        /* Short buffer: the key manager still fills the information header and
         * as much of the payload as fits before returning BUFFER_OVERFLOW.
         * advapi32 (and therefore .NET's RegistryKey) reads Type/DataLength out
         * of that partial header to decide how to retry. */
        ULONG avail = len > hdr ? len - hdr : 0;

        if (len >= hdr) {
            switch (cls) {
            case CAG_KEY_VALUE_PARTIAL_INFORMATION: {
                cag_kv_partial_info *pi = (cag_kv_partial_info *)buf;

                pi->TitleIndex = 0;
                pi->Type = v->type;
                pi->DataLength = data_bytes;
                if (avail && v->data)
                    memcpy(pi->Data, v->data, avail < data_bytes ? avail : data_bytes);
                break;
            }
            case CAG_KEY_VALUE_PARTIAL_INFORMATION_ALIGN64: {
                cag_kv_partial_align64_info *pi = (cag_kv_partial_align64_info *)buf;

                pi->Type = v->type;
                pi->DataLength = data_bytes;
                if (avail && v->data)
                    memcpy(pi->Data, v->data, avail < data_bytes ? avail : data_bytes);
                break;
            }
            case CAG_KEY_VALUE_BASIC_INFORMATION: {
                cag_kv_basic_info *bi = (cag_kv_basic_info *)buf;
                ULONG room = len - hdr;
                ULONG copy = name_bytes < room ? name_bytes : room;

                bi->TitleIndex = 0;
                bi->Type = v->type;
                bi->NameLength = name_bytes;
                if (copy)
                    memcpy(bi->Name, name, copy);
                break;
            }
            case CAG_KEY_VALUE_FULL_INFORMATION: {
                cag_kv_full_info *fi = (cag_kv_full_info *)buf;
                ULONG room = len - hdr;
                ULONG copy = name_bytes < room ? name_bytes : room;

                fi->TitleIndex = 0;
                fi->Type = v->type;
                fi->DataOffset = 0;
                fi->DataLength = data_bytes;
                fi->NameLength = name_bytes;
                if (copy)
                    memcpy(fi->Name, name, copy);
                break;
            }
            case CAG_KEY_VALUE_FULL_INFORMATION_ALIGN64: {
                cag_kv_full_align64_info *fi = (cag_kv_full_align64_info *)buf;
                ULONG room = len - hdr;
                ULONG copy = name_bytes < room ? name_bytes : room;

                fi->Type = v->type;
                fi->DataOffset = 0;
                fi->DataLength = data_bytes;
                fi->NameLength = name_bytes;
                if (copy)
                    memcpy(fi->Name, name, copy);
                break;
            }
            default:
                break;
            }
        }
        return CAG_ST_BUFFER_OVERFLOW;
    }

    switch (cls) {
    case CAG_KEY_VALUE_BASIC_INFORMATION: {
        cag_kv_basic_info *bi = (cag_kv_basic_info *)buf;

        bi->TitleIndex = 0;
        bi->Type = v->type;
        bi->NameLength = name_bytes;
        if (name_bytes)
            memcpy(bi->Name, name, name_bytes);
        break;
    }
    case CAG_KEY_VALUE_FULL_INFORMATION: {
        cag_kv_full_info *fi = (cag_kv_full_info *)buf;

        fi->TitleIndex = 0;
        fi->Type = v->type;
        fi->DataOffset = data_off;
        fi->DataLength = data_bytes;
        fi->NameLength = name_bytes;
        if (name_bytes)
            memcpy(fi->Name, name, name_bytes);
        if (data_bytes)
            memcpy((BYTE *)buf + data_off, v->data, data_bytes);
        break;
    }
    case CAG_KEY_VALUE_FULL_INFORMATION_ALIGN64: {
        cag_kv_full_align64_info *fi = (cag_kv_full_align64_info *)buf;

        fi->Type = v->type;
        fi->DataOffset = data_off;
        fi->DataLength = data_bytes;
        fi->NameLength = name_bytes;
        if (name_bytes)
            memcpy(fi->Name, name, name_bytes);
        if (data_bytes)
            memcpy((BYTE *)buf + data_off, v->data, data_bytes);
        break;
    }
    case CAG_KEY_VALUE_PARTIAL_INFORMATION: {
        cag_kv_partial_info *pi = (cag_kv_partial_info *)buf;

        pi->TitleIndex = 0;
        pi->Type = v->type;
        pi->DataLength = data_bytes;
        if (data_bytes)
            memcpy(pi->Data, v->data, data_bytes);
        break;
    }
    case CAG_KEY_VALUE_PARTIAL_INFORMATION_ALIGN64: {
        cag_kv_partial_align64_info *pi = (cag_kv_partial_align64_info *)buf;

        pi->Type = v->type;
        pi->DataLength = data_bytes;
        if (data_bytes)
            memcpy(pi->Data, v->data, data_bytes);
        break;
    }
    }

    return CAG_ST_SUCCESS;
}

/* --------------------------------------------------------------- real side */

static HANDLE real_key_handle(cag_key *k, ACCESS_MASK access)
{
    wchar_t path[CAG_REG_MAX_PATH];

    cag_key_build_full_path(k, path, CAG_REG_MAX_PATH);
    return cag_real_open(path, access, k->view);
}

/* ------------------------------------------------------------- NtOpenKey(Ex) */

static NTSTATUS NTAPI det_NtOpenKey(PHANDLE KeyHandle, ACCESS_MASK DesiredAccess,
                                    POBJECT_ATTRIBUTES ObjectAttributes)
{
    cag_reg *reg = cag_reg_current();

    if (reg && KeyHandle && ObjectAttributes) {
        wchar_t path[CAG_REG_MAX_PATH];
        DWORD view = 0;
        cag_open_result r;

        EnterCriticalSection(&reg->cs);
        if (resolve_oa(reg, DesiredAccess, ObjectAttributes, path, CAG_REG_MAX_PATH, &view)) {
            r = try_open_virtual(reg, path, view, DesiredAccess, KeyHandle);
            cag_trace("cag: open %ls access=%08lx view=%lu -> %d", path,
                      (unsigned long)DesiredAccess, (unsigned long)view, (int)r);
            if (r == CAG_OPEN_HIT) {
                LeaveCriticalSection(&reg->cs);
                return CAG_ST_SUCCESS;
            }
            if (r == CAG_OPEN_DELETED) {
                LeaveCriticalSection(&reg->cs);
                return CAG_ST_OBJECT_NAME_NOT_FOUND;
            }
            if (r == CAG_OPEN_NOMEM) {
                LeaveCriticalSection(&reg->cs);
                return CAG_ST_NO_MEMORY;
            }
            cag_trace("cag: open passthrough %ls", path);
            LeaveCriticalSection(&reg->cs);
            return forward_open_path(path, DesiredAccess, KeyHandle, FALSE, 0);
        }
        LeaveCriticalSection(&reg->cs);
    }

    return g_cag_nt.NtOpenKey(KeyHandle, DesiredAccess, ObjectAttributes);
}

static NTSTATUS NTAPI det_NtOpenKeyEx(PHANDLE KeyHandle, ACCESS_MASK DesiredAccess,
                                      POBJECT_ATTRIBUTES ObjectAttributes, ULONG OpenOptions)
{
    cag_reg *reg = cag_reg_current();

    if (reg && KeyHandle && ObjectAttributes) {
        wchar_t path[CAG_REG_MAX_PATH];
        DWORD view = 0;
        cag_open_result r;

        EnterCriticalSection(&reg->cs);
        if (resolve_oa(reg, DesiredAccess, ObjectAttributes, path, CAG_REG_MAX_PATH, &view)) {
            r = try_open_virtual(reg, path, view, DesiredAccess, KeyHandle);
            cag_trace("cag: openex %ls access=%08lx view=%lu -> %d", path,
                      (unsigned long)DesiredAccess, (unsigned long)view, (int)r);
            if (r == CAG_OPEN_HIT) {
                LeaveCriticalSection(&reg->cs);
                return CAG_ST_SUCCESS;
            }
            if (r == CAG_OPEN_DELETED) {
                LeaveCriticalSection(&reg->cs);
                return CAG_ST_OBJECT_NAME_NOT_FOUND;
            }
            if (r == CAG_OPEN_NOMEM) {
                LeaveCriticalSection(&reg->cs);
                return CAG_ST_NO_MEMORY;
            }
            LeaveCriticalSection(&reg->cs);
            return forward_open_path(path, DesiredAccess, KeyHandle, TRUE, OpenOptions);
        }
        LeaveCriticalSection(&reg->cs);
    }

    if (g_cag_nt.NtOpenKeyEx)
        return g_cag_nt.NtOpenKeyEx(KeyHandle, DesiredAccess, ObjectAttributes, OpenOptions);
    return g_cag_nt.NtOpenKey(KeyHandle, DesiredAccess, ObjectAttributes);
}

/* ------------------------------------------------------------- NtCreateKey */

static NTSTATUS NTAPI det_NtCreateKey(PHANDLE KeyHandle, ACCESS_MASK DesiredAccess,
                                      POBJECT_ATTRIBUTES ObjectAttributes, ULONG TitleIndex,
                                      PUNICODE_STRING Class, ULONG CreateOptions,
                                      PULONG Disposition)
{
    cag_reg *reg = cag_reg_current();

    if (reg && KeyHandle && ObjectAttributes) {
        wchar_t path[CAG_REG_MAX_PATH];
        DWORD view = 0;

        EnterCriticalSection(&reg->cs);
        if (resolve_oa(reg, DesiredAccess, ObjectAttributes, path, CAG_REG_MAX_PATH, &view)) {
            cag_path p;

            if (cag_path_parse(path, &p) && p.is_registry && p.count >= 2) {
                BOOL existed = FALSE;
                BOOL tombstoned = FALSE;
                cag_key *k;
                cag_open *op;

                if (ObjectAttributes->RootDirectory) {
                    cag_open *pop = cag_token_find(reg, (HANDLE)ObjectAttributes->RootDirectory);

                    if (pop && !has_access(pop, KEY_CREATE_SUB_KEY) &&
                        !has_access(pop, KEY_ALL_ACCESS)) {
                        LeaveCriticalSection(&reg->cs);
                        return CAG_ST_ACCESS_DENIED;
                    }
                }

                k = cag_key_find_checked(reg, view, &p, &tombstoned);
                if (k && !tombstoned)
                    existed = TRUE;         /* found, not a tombstone */
                if (!tombstoned && cag_real_key_exists(path, view))
                    existed = TRUE;         /* deleting it is virtual, so it still exists */

                k = cag_key_ensure(reg, view, &p);
                if (!k) {
                    LeaveCriticalSection(&reg->cs);
                    return CAG_ST_NO_MEMORY;
                }
                if (Class && Class->Length && !k->klass)
                    cag_key_set_class(k, Class->Buffer, (USHORT)Class->Length);
                /* A key the payload could not see before appeared: that is a
                 * name change on the parent, and the same bit natively. */
                if (!existed)
                    cag_notify_fire(k->parent, REG_NOTIFY_CHANGE_NAME);

                op = cag_token_create(reg, k, DesiredAccess, view);
                if (!op) {
                    LeaveCriticalSection(&reg->cs);
                    return CAG_ST_NO_MEMORY;
                }
                *KeyHandle = op->token;
                if (Disposition)
                    *Disposition = existed ? REG_OPENED_EXISTING_KEY : REG_CREATED_NEW_KEY;
                cag_trace("cag: create %ls -> token %p (%s)", path, (void *)op->token,
                          existed ? "existing" : "new");
                LeaveCriticalSection(&reg->cs);
                return CAG_ST_SUCCESS;
            }
            cag_trace("cag: create passthrough %ls", path);
            LeaveCriticalSection(&reg->cs);
            return forward_create_path(path, DesiredAccess, KeyHandle, TitleIndex, Class,
                                       CreateOptions, Disposition);
        }
        LeaveCriticalSection(&reg->cs);
    }

    cag_trace("cag: NtCreateKey forward (unresolved)");
    return g_cag_nt.NtCreateKey(KeyHandle, DesiredAccess, ObjectAttributes, TitleIndex,
                                Class, CreateOptions, Disposition);
}

/* --------------------------------------------------------------- NtQueryKey */

static NTSTATUS NTAPI det_NtQueryKey(HANDLE KeyHandle, ULONG KeyInformationClass,
                                     PVOID KeyInformation, ULONG Length, PULONG ResultLength)
{
    cag_reg *reg = cag_reg_current();

    if (reg && KeyHandle) {
        cag_open *op;
        NTSTATUS st;

        EnterCriticalSection(&reg->cs);
        op = cag_token_find(reg, KeyHandle);
        if (op && op->key) {
            if (KeyInformationClass == CAG_KEY_HANDLE_TAGS_INFORMATION) {
                /* sechost uses this to read back the WOW64 tag it set with
                 * NtSetInformationKey(KeySetHandleTagsInformation). */
                if (ResultLength)
                    *ResultLength = sizeof(ULONG);
                if (!KeyInformation || Length < sizeof(ULONG)) {
                    LeaveCriticalSection(&reg->cs);
                    return CAG_ST_BUFFER_OVERFLOW;
                }
                *(ULONG *)KeyInformation = op->tags;
                LeaveCriticalSection(&reg->cs);
                return CAG_ST_SUCCESS;
            }
            st = query_key_virtual(reg, op->key, KeyInformationClass, KeyInformation,
                                   Length, ResultLength);
            if (!NT_SUCCESS(st) && st != CAG_ST_BUFFER_OVERFLOW)
                cag_trace("cag: NtQueryKey class %lu -> %08lx", (unsigned long)KeyInformationClass,
                          (unsigned long)st);
            LeaveCriticalSection(&reg->cs);
            return st;
        }
        LeaveCriticalSection(&reg->cs);
    }

    return g_cag_nt.NtQueryKey(KeyHandle, KeyInformationClass, KeyInformation, Length, ResultLength);
}

/* ----------------------------------------------------------- NtEnumerateKey */

static NTSTATUS NTAPI det_NtEnumerateKey(HANDLE KeyHandle, ULONG Index, ULONG KeyInformationClass,
                                         PVOID KeyInformation, ULONG Length, PULONG ResultLength)
{
    cag_reg *reg = cag_reg_current();

    if (reg && KeyHandle) {
        cag_open *op;
        NTSTATUS st = CAG_ST_NO_MORE_ENTRIES;
        BOOL handled = FALSE;

        EnterCriticalSection(&reg->cs);
        op = cag_token_find(reg, KeyHandle);
        if (op && op->key) {
            cag_slist sl;

            handled = TRUE;
            if (!has_access(op, KEY_ENUMERATE_SUB_KEYS) && !has_access(op, KEY_ALL_ACCESS)) {
                LeaveCriticalSection(&reg->cs);
                return CAG_ST_ACCESS_DENIED;
            }
            op->enum_index = Index;
            cag_enum_subkeys(reg, op->key, &sl);
            if (Index >= sl.count) {
                st = CAG_ST_NO_MORE_ENTRIES;
            } else if (sl.items[Index].is_virtual) {
                st = query_key_virtual(reg, sl.items[Index].node, KeyInformationClass,
                                       KeyInformation, Length, ResultLength);
            } else {
                HANDLE rh = real_key_handle(op->key, KEY_ENUMERATE_SUB_KEYS);

                if (!rh) {
                    st = CAG_ST_OBJECT_NAME_NOT_FOUND;
                } else {
                    st = g_cag_nt.NtEnumerateKey(rh, sl.items[Index].real_index,
                                                 KeyInformationClass, KeyInformation,
                                                 Length, ResultLength);
                    cag_real_close(rh);
                }
            }
            cag_slist_free(&sl);
        }
        LeaveCriticalSection(&reg->cs);
        if (handled)
            return st;
    }

    return g_cag_nt.NtEnumerateKey(KeyHandle, Index, KeyInformationClass, KeyInformation,
                                   Length, ResultLength);
}

/* ------------------------------------------------------ NtEnumerateValueKey */

static NTSTATUS NTAPI det_NtEnumerateValueKey(HANDLE KeyHandle, ULONG Index,
                                              ULONG KeyValueInformationClass,
                                              PVOID KeyValueInformation, ULONG Length,
                                              PULONG ResultLength)
{
    cag_reg *reg = cag_reg_current();

    if (reg && KeyHandle) {
        cag_open *op;
        NTSTATUS st = CAG_ST_NO_MORE_ENTRIES;
        BOOL handled = FALSE;

        EnterCriticalSection(&reg->cs);
        op = cag_token_find(reg, KeyHandle);
        if (op && op->key) {
            cag_vlist vl;

            handled = TRUE;
            if (!has_access(op, KEY_QUERY_VALUE) && !has_access(op, KEY_ALL_ACCESS)) {
                LeaveCriticalSection(&reg->cs);
                return CAG_ST_ACCESS_DENIED;
            }
            cag_enum_values(reg, op->key, &vl);
            if (Index >= vl.count) {
                st = CAG_ST_NO_MORE_ENTRIES;
            } else if (vl.items[Index].is_virtual) {
                st = query_value_virtual(vl.items[Index].value, KeyValueInformationClass,
                                         KeyValueInformation, Length, ResultLength);
            } else {
                HANDLE rh = real_key_handle(op->key, KEY_QUERY_VALUE);

                if (!rh) {
                    st = CAG_ST_OBJECT_NAME_NOT_FOUND;
                } else {
                    st = g_cag_nt.NtEnumerateValueKey(rh, vl.items[Index].real_index,
                                                      KeyValueInformationClass, KeyValueInformation,
                                                      Length, ResultLength);
                    cag_real_close(rh);
                }
            }
            cag_vlist_free(&vl);
        }
        LeaveCriticalSection(&reg->cs);
        if (handled)
            return st;
    }

    return g_cag_nt.NtEnumerateValueKey(KeyHandle, Index, KeyValueInformationClass,
                                        KeyValueInformation, Length, ResultLength);
}

/* ---------------------------------------------------------- NtQueryValueKey */

static NTSTATUS NTAPI det_NtQueryValueKey(HANDLE KeyHandle, PUNICODE_STRING ValueName,
                                          ULONG KeyValueInformationClass, PVOID KeyValueInformation,
                                          ULONG Length, PULONG ResultLength)
{
    cag_reg *reg = cag_reg_current();

    if (reg && KeyHandle && ValueName) {
        cag_open *op;
        NTSTATUS st = CAG_ST_SUCCESS;
        BOOL handled = FALSE;

        EnterCriticalSection(&reg->cs);
        op = cag_token_find(reg, KeyHandle);
        {
            wchar_t dbg[256];

            us_to_buf(ValueName, dbg, 256);
            cag_trace("cag: NtQueryValueKey('%ls' h=%p token=%d cls=%lu len=%lu)", dbg,
                      (void *)KeyHandle, op != NULL, (unsigned long)KeyValueInformationClass,
                      (unsigned long)Length);
        }
        if (op && op->key) {
            wchar_t name[512];
            cag_value *v;

            handled = TRUE;
            if (!has_access(op, KEY_QUERY_VALUE) && !has_access(op, KEY_ALL_ACCESS)) {
                LeaveCriticalSection(&reg->cs);
                return CAG_ST_ACCESS_DENIED;
            }
            us_to_buf(ValueName, name, 512);
            v = cag_value_find(op->key, name);
            cag_trace("cag: query value '%ls' class=%lu len=%lu -> %s", name,
                      (unsigned long)KeyValueInformationClass, (unsigned long)Length,
                      v ? "virtual" : "real");
            if (v) {
                if (v->flags & CAG_VAL_DELETED) {
                    st = CAG_ST_OBJECT_NAME_NOT_FOUND;
                } else {
                    st = query_value_virtual(v, KeyValueInformationClass, KeyValueInformation,
                                             Length, ResultLength);
                }
            } else {
                HANDLE rh = real_key_handle(op->key, KEY_QUERY_VALUE);

                if (!rh) {
                    st = CAG_ST_OBJECT_NAME_NOT_FOUND;
                } else {
                    st = g_cag_nt.NtQueryValueKey(rh, ValueName, KeyValueInformationClass,
                                                  KeyValueInformation, Length, ResultLength);
                    cag_real_close(rh);
                }
            }
        } else if (!op && reg->write_virtual) {
            /* A real handle to a key that has since been mirrored (or has a
             * virtual value): answer from the store, so a handle opened before
             * the write does not read the hive and miss the payload's own
             * change. A value the store does not know falls through to the
             * kernel below. A bare predefined root works here too: that is how
             * a value written straight on HKLM is read back. */
            wchar_t rpath[CAG_REG_MAX_PATH];

            if (handle_path(reg, KeyHandle, rpath, CAG_REG_MAX_PATH)) {
                cag_path p;

                if (cag_path_parse(rpath, &p) && p.is_registry && p.count >= 1) {
                    cag_key *vk = cag_key_find(reg, 0, &p);

                    if (vk) {
                        wchar_t name[512];
                        cag_value *v;

                        us_to_buf(ValueName, name, 512);
                        v = cag_value_find(vk, name);
                        if (v) {
                            handled = TRUE;
                            if (v->flags & CAG_VAL_DELETED)
                                st = CAG_ST_OBJECT_NAME_NOT_FOUND;
                            else
                                st = query_value_virtual(v, KeyValueInformationClass,
                                                         KeyValueInformation, Length,
                                                         ResultLength);
                        }
                    }
                }
            }
        }
        LeaveCriticalSection(&reg->cs);
        if (handled) {
            cag_trace("cag: query value class=%lu len=%lu -> 0x%08lx req=%lu",
                      (unsigned long)KeyValueInformationClass, (unsigned long)Length,
                      (unsigned long)st,
                      (unsigned long)(ResultLength ? *ResultLength : 0));
            return st;
        }
    }

    return g_cag_nt.NtQueryValueKey(KeyHandle, ValueName, KeyValueInformationClass,
                                    KeyValueInformation, Length, ResultLength);
}

/* ------------------------------------------------------------ NtSetValueKey */

static NTSTATUS NTAPI det_NtSetValueKey(HANDLE KeyHandle, PUNICODE_STRING ValueName,
                                        ULONG TitleIndex, ULONG Type, PVOID Data, ULONG DataSize)
{
    cag_reg *reg = cag_reg_current();

    if (reg && KeyHandle) {
        cag_open *op;
        NTSTATUS st = CAG_ST_SUCCESS;
        BOOL handled = FALSE;

        EnterCriticalSection(&reg->cs);
        op = cag_token_find(reg, KeyHandle);
        if (op && op->key) {
            wchar_t name[512];

            handled = TRUE;
            if (!has_access(op, KEY_SET_VALUE) && !has_access(op, KEY_ALL_ACCESS)) {
                LeaveCriticalSection(&reg->cs);
                return CAG_ST_ACCESS_DENIED;
            }
            us_to_buf(ValueName, name, 512);
            /* Copy on write: the first write to a real key snapshots its
             * values into the store, so this write, every later read and every
             * later delete work on the copy and never on the hive. */
            if (reg->write_virtual && !cag_key_materialize(reg, op->key))
                st = CAG_ST_ACCESS_DENIED;
            else if (!cag_value_set(op->key, name, Type, Data, DataSize))
                st = CAG_ST_NO_MEMORY;
            else
                cag_notify_fire(op->key, REG_NOTIFY_CHANGE_LAST_SET);
            {
                wchar_t full[CAG_REG_MAX_PATH];

                cag_key_build_full_path(op->key, full, CAG_REG_MAX_PATH);
                cag_dbglog_write(L"registry: set value %ls [%ls] -> %ls", full, name,
                                 st == CAG_ST_SUCCESS ? L"virtual (written to the store)"
                                                      : L"failed");
            }
        } else if (!op && reg->write_virtual) {
            /* A real handle: the key was opened before it had any store
             * presence, or before the flag went on. Record the write in the
             * store rather than forwarding it to the hive. */
            wchar_t rpath[CAG_REG_MAX_PATH];

            if (handle_path(reg, KeyHandle, rpath, CAG_REG_MAX_PATH)) {
                cag_path p;

                if (cag_path_parse(rpath, &p) && p.is_registry && p.count >= 1) {
                    cag_key *k = cag_key_ensure(reg, 0, &p);
                    wchar_t name[512];

                    handled = TRUE;
                    if (!k) {
                        st = CAG_ST_NO_MEMORY;
                    } else if (!cag_key_materialize(reg, k)) {
                        st = CAG_ST_ACCESS_DENIED;
                    } else {
                        us_to_buf(ValueName, name, 512);
                        if (!cag_value_set(k, name, Type, Data, DataSize))
                            st = CAG_ST_NO_MEMORY;
                        else {
                            cag_notify_fire(k, REG_NOTIFY_CHANGE_LAST_SET);
                            cag_trace("cag: set value on real handle %ls -> store", rpath);
                        }
                    }
                }
            }
        }
        LeaveCriticalSection(&reg->cs);
        if (handled)
            return st;
    }

    return g_cag_nt.NtSetValueKey(KeyHandle, ValueName, TitleIndex, Type, Data, DataSize);
}

/* ------------------------------------------------------------- NtDeleteKey */

/* Real subkeys of `path` that no tombstone on the node hides. A payload that
 * deletes a real subtree bottom-up has already tombstoned the children by the
 * time it reaches the parent, and Windows lets that delete through: counting
 * the raw real subkeys would refuse it. Lock held. */
static ULONG real_visible_subkeys(cag_key *k, const wchar_t *path)
{
    HANDLE h;
    ULONG idx = 0, visible = 0;

    if (!k || !g_cag_nt.NtEnumerateKey)
        return 0;
    h = cag_real_open(path, KEY_ENUMERATE_SUB_KEYS, k->view);
    if (!h)
        return 0;

    for (;;) {
        BYTE buf[2048];
        ULONG req = 0;
        cag_key_basic_info *bi;
        cag_key *child = NULL;
        wchar_t nm[512];
        ULONG nl;

        if (!NT_SUCCESS(g_cag_nt.NtEnumerateKey(h, idx, CAG_KEY_BASIC_INFORMATION, buf,
                                               sizeof(buf), &req)))
            break;
        bi = (cag_key_basic_info *)buf;
        nl = bi->NameLength / sizeof(wchar_t);
        if (nl >= sizeof(nm) / sizeof(nm[0])) {
            visible++;      /* a name the store cannot shadow stays visible */
            idx++;
            continue;
        }
        memcpy(nm, bi->Name, nl * sizeof(wchar_t));
        nm[nl] = 0;
        for (child = k->first_child; child; child = child->next_sibling) {
            if (_wcsicmp(child->name, nm) == 0)
                break;
        }
        if (!child || !(child->flags & CAG_KEY_DELETED))
            visible++;
        idx++;
    }
    cag_real_close(h);
    return visible;
}

static NTSTATUS NTAPI det_NtDeleteKey(HANDLE KeyHandle)
{
    cag_reg *reg = cag_reg_current();

    if (reg && KeyHandle) {
        cag_open *op;
        NTSTATUS st = CAG_ST_SUCCESS;
        BOOL handled = FALSE;

        EnterCriticalSection(&reg->cs);
        op = cag_token_find(reg, KeyHandle);
        if (op && op->key) {
            cag_key *k = op->key;
            cag_key *c;

            handled = TRUE;
            if (!has_access(op, DELETE) && !has_access(op, KEY_ALL_ACCESS)) {
                LeaveCriticalSection(&reg->cs);
                return CAG_ST_ACCESS_DENIED;
            }
            /* Windows refuses to delete a key that still has subkeys. Under
             * write redirection the delete is virtual, but it must not pretend
             * a non-empty real key is deletable: the payload would lose the
             * real subtree from view for good. */
            if (reg->write_virtual) {
                wchar_t full[CAG_REG_MAX_PATH];

                cag_key_build_full_path(k, full, CAG_REG_MAX_PATH);
                if (real_visible_subkeys(k, full) > 0) {
                    LeaveCriticalSection(&reg->cs);
                    return CAG_ST_CANNOT_DELETE;
                }
            }
            for (c = k->first_child; c; c = c->next_sibling) {
                if (!(c->flags & CAG_KEY_DELETED)) {
                    LeaveCriticalSection(&reg->cs);
                    return CAG_ST_CANNOT_DELETE;
                }
            }
            /* Tombstone: the key and everything under it disappear from the
             * virtual view; the real hive is untouched. Nodes are only freed
             * with the store so that open handles stay valid. */
            cag_key_clear_values(k);
            k->flags |= CAG_KEY_DELETED;
            cag_notify_key_deleted(k);
            cag_trace("cag: delete key -> tombstone");
        } else if (!op) {
            /* Real handle (a path with no virtual presence): record a
             * tombstone instead of deleting the real hive. The path comes
             * from the handle itself; such deletes are recorded in the
             * default view. */
            wchar_t rpath[CAG_REG_MAX_PATH];

            if (handle_path(reg, KeyHandle, rpath, CAG_REG_MAX_PATH)) {
                cag_path p;

                if (cag_path_parse(rpath, &p) && p.is_registry && p.count >= 2) {
                    cag_key *k = cag_key_find_checked(reg, 0, &p, NULL);
                    BOOL has_children = FALSE;

                    if (reg->write_virtual &&
                        (k ? real_visible_subkeys(k, rpath) : cag_real_subkey_count(rpath, 0)) >
                            0) {
                        LeaveCriticalSection(&reg->cs);
                        return CAG_ST_CANNOT_DELETE;
                    }
                    if (k) {
                        cag_key *c;

                        for (c = k->first_child; c; c = c->next_sibling) {
                            if (!(c->flags & CAG_KEY_DELETED))
                                has_children = TRUE;
                        }
                    }
                    if (has_children) {
                        LeaveCriticalSection(&reg->cs);
                        return CAG_ST_CANNOT_DELETE;
                    }
                    if (!k)
                        k = cag_key_ensure(reg, 0, &p);
                    if (k) {
                        cag_key_clear_values(k);
                        k->flags |= CAG_KEY_DELETED;
                        cag_notify_key_deleted(k);
                        handled = TRUE;
                        cag_trace("cag: delete real key %ls -> tombstone", rpath);
                    }
                }
            }
        }
        LeaveCriticalSection(&reg->cs);
        if (handled)
            return st;
    }

    return g_cag_nt.NtDeleteKey(KeyHandle);
}

/* -------------------------------------------------------- NtDeleteValueKey */

static NTSTATUS NTAPI det_NtDeleteValueKey(HANDLE KeyHandle, PUNICODE_STRING ValueName)
{
    cag_reg *reg = cag_reg_current();

    if (reg && KeyHandle && ValueName) {
        cag_open *op;
        NTSTATUS st = CAG_ST_SUCCESS;
        BOOL handled = FALSE;
        wchar_t name[512];

        us_to_buf(ValueName, name, 512);

        EnterCriticalSection(&reg->cs);
        op = cag_token_find(reg, KeyHandle);
        if (op && op->key) {
            cag_value *v;

            handled = TRUE;
            if (!has_access(op, KEY_SET_VALUE) && !has_access(op, KEY_ALL_ACCESS)) {
                LeaveCriticalSection(&reg->cs);
                return CAG_ST_ACCESS_DENIED;
            }
            v = cag_value_find(op->key, name);
            if (v && !(v->flags & CAG_VAL_DELETED)) {
                if (cag_real_value_exists(op->key, name)) {
                    if (cag_value_tombstone(op->key, name))
                        cag_notify_fire(op->key, REG_NOTIFY_CHANGE_LAST_SET);
                } else {
                    cag_value_remove(op->key, name);
                    cag_notify_fire(op->key, REG_NOTIFY_CHANGE_LAST_SET);
                }
            } else if (v) {
                st = CAG_ST_OBJECT_NAME_NOT_FOUND;
            } else if (cag_real_value_exists(op->key, name)) {
                if (!cag_value_tombstone(op->key, name))
                    st = CAG_ST_NO_MEMORY;
                else
                    cag_notify_fire(op->key, REG_NOTIFY_CHANGE_LAST_SET);
            } else {
                st = CAG_ST_OBJECT_NAME_NOT_FOUND;
            }
        } else if (!op) {
            /* Real handle: tombstone the value instead of touching the real
             * hive (recorded in the default view). */
            wchar_t rpath[CAG_REG_MAX_PATH];

            if (handle_path(reg, KeyHandle, rpath, CAG_REG_MAX_PATH)) {
                cag_path p;

                if (cag_path_parse(rpath, &p) && p.is_registry && p.count >= 1) {
                    BYTE probe[600];
                    ULONG req = 0;

                    if (NT_SUCCESS(g_cag_nt.NtQueryValueKey(KeyHandle, ValueName,
                                                            CAG_KEY_VALUE_BASIC_INFORMATION,
                                                            probe, sizeof(probe), &req))) {
                        cag_key *k = cag_key_ensure(reg, 0, &p);

                        if (k && cag_value_tombstone(k, name)) {
                            cag_notify_fire(k, REG_NOTIFY_CHANGE_LAST_SET);
                            handled = TRUE;
                            cag_trace("cag: delete real value %ls -> tombstone", rpath);
                        }
                    }
                }
            }
        }
        LeaveCriticalSection(&reg->cs);
        if (handled)
            return st;
    }

    return g_cag_nt.NtDeleteValueKey(KeyHandle, ValueName);
}

/* ------------------------------------------------------------ NtRenameKey */

/* Moves every live value of one store key to another and empties the source.
 * Used when a real key is renamed virtually: the store must carry the values
 * under the new name while the old name is hidden. Lock held. */
static BOOL key_move_values(cag_key *from, cag_key *to)
{
    cag_value *v;

    for (v = from->values; v; v = v->next) {
        if (v->flags & CAG_VAL_DELETED)
            continue;
        if (!cag_value_set(to, v->name, v->type, v->data, v->size))
            return FALSE;
    }
    if (from->klass && !to->klass)
        cag_key_set_class(to, from->klass, from->klass_len);
    cag_key_clear_values(from);
    return TRUE;
}

static NTSTATUS NTAPI det_NtRenameKey(HANDLE KeyHandle, PUNICODE_STRING NewName)
{
    cag_reg *reg = cag_reg_current();

    if (reg && KeyHandle && NewName) {
        cag_open *op;
        NTSTATUS st = CAG_ST_SUCCESS;
        BOOL handled = FALSE;

        EnterCriticalSection(&reg->cs);
        op = cag_token_find(reg, KeyHandle);
        if (op && op->key) {
            wchar_t full[512];
            wchar_t oldfull[CAG_REG_MAX_PATH];
            const wchar_t *leaf;
            cag_key *k = op->key;
            cag_key *sib;
            BOOL real_old = FALSE;

            handled = TRUE;
            if (!has_access(op, DELETE) && !has_access(op, KEY_ALL_ACCESS)) {
                LeaveCriticalSection(&reg->cs);
                return CAG_ST_ACCESS_DENIED;
            }
            us_to_buf(NewName, full, 512);
            leaf = wcsrchr(full, L'\\');
            leaf = leaf ? leaf + 1 : full;
            if (!leaf[0] || wcschr(leaf, L'\\')) {
                LeaveCriticalSection(&reg->cs);
                return CAG_ST_INVALID_PARAMETER;
            }
            if (!k->parent) {
                LeaveCriticalSection(&reg->cs);
                return CAG_ST_ACCESS_DENIED;
            }
            if (_wcsicmp(leaf, k->name) == 0) {
                /* Renaming a key to the name it already has changes nothing.
                 * Handling it as a real rename would tombstone the key it just
                 * renamed. */
                LeaveCriticalSection(&reg->cs);
                return CAG_ST_SUCCESS;
            }
            cag_key_build_full_path(k, oldfull, CAG_REG_MAX_PATH);
            if (reg->write_virtual) {
                wchar_t parent[CAG_REG_MAX_PATH];
                wchar_t target[CAG_REG_MAX_PATH];

                real_old = cag_real_key_exists(oldfull, k->view);
                cag_key_build_full_path(k->parent, parent, CAG_REG_MAX_PATH);
                if (cag_combine_paths(parent, leaf, target, CAG_REG_MAX_PATH) &&
                    _wcsicmp(target, oldfull) != 0 && cag_real_key_exists(target, k->view)) {
                    LeaveCriticalSection(&reg->cs);
                    return CAG_ST_OBJECT_NAME_COLLISION;
                }
                /* A real key's values travel with the name: snapshot them
                 * before the node is renamed, or the new name would read an
                 * empty key while the old hive name is hidden. */
                if (real_old && !cag_key_materialize(reg, k)) {
                    LeaveCriticalSection(&reg->cs);
                    return CAG_ST_ACCESS_DENIED;
                }
            }
            for (sib = k->parent->first_child; sib; sib = sib->next_sibling) {
                if (sib != k && _wcsicmp(sib->name, leaf) == 0) {
                    LeaveCriticalSection(&reg->cs);
                    return CAG_ST_OBJECT_NAME_COLLISION;
                }
            }
            {
                wchar_t *nn = _wcsdup(leaf);

                if (!nn) {
                    LeaveCriticalSection(&reg->cs);
                    return CAG_ST_NO_MEMORY;
                }
                free(k->name);
                k->name = nn;
            }
            /* The node used to shadow a real key: the old name must not fall
             * back to the hive, so it gets a tombstone of its own. */
            if (real_old) {
                cag_path oldp;

                if (cag_path_parse(oldfull, &oldp) && oldp.is_registry &&
                    !cag_key_hide(reg, k->view, &oldp))
                    st = CAG_ST_NO_MEMORY;
                cag_trace("cag: rename %ls -> %ls (real old name hidden)", oldfull, leaf);
            }
            /* One name went away and another appeared under the same parent:
             * native reports a rename as REG_NOTIFY_CHANGE_NAME. */
            if (st == CAG_ST_SUCCESS)
                cag_notify_fire(k->parent, REG_NOTIFY_CHANGE_NAME);
        } else if (!op && reg->write_virtual) {
            /* A real handle: move the key into the store under the new name and
             * hide the old real name. */
            wchar_t rpath[CAG_REG_MAX_PATH];

            if (handle_path(reg, KeyHandle, rpath, CAG_REG_MAX_PATH)) {
                wchar_t full[512];
                const wchar_t *leaf;
                cag_path oldp;

                us_to_buf(NewName, full, 512);
                leaf = wcsrchr(full, L'\\');
                leaf = leaf ? leaf + 1 : full;
                if (leaf[0] && !wcschr(leaf, L'\\') && cag_path_parse(rpath, &oldp) &&
                    oldp.is_registry && oldp.count >= 2) {
                    wchar_t parent[CAG_REG_MAX_PATH];
                    wchar_t target[CAG_REG_MAX_PATH];
                    cag_path np;

                    cag_path_join(&oldp, oldp.count - 1, parent, CAG_REG_MAX_PATH);
                    handled = TRUE;
                    if (!cag_combine_paths(parent, leaf, target, CAG_REG_MAX_PATH) ||
                        !cag_path_parse(target, &np) || !np.is_registry || np.count < 2) {
                        st = CAG_ST_INVALID_PARAMETER;
                    } else if (_wcsicmp(target, rpath) == 0) {
                        st = CAG_ST_SUCCESS;    /* renaming to the same name */
                    } else if (cag_real_key_exists(target, 0)) {
                        st = CAG_ST_OBJECT_NAME_COLLISION;
                    } else {
                        cag_key *src = cag_key_ensure(reg, 0, &oldp);
                        cag_key *dst = cag_key_ensure(reg, 0, &np);

                        if (!src || !dst)
                            st = CAG_ST_NO_MEMORY;
                        else if (!cag_key_materialize(reg, src) || !key_move_values(src, dst))
                            st = CAG_ST_NO_MEMORY;
                        else {
                            src->flags |= CAG_KEY_DELETED;
                            cag_notify_fire(src->parent, REG_NOTIFY_CHANGE_NAME);
                        }
                    }
                    cag_trace("cag: rename real key %ls -> %ls -> store (status %08lx)", rpath,
                              target, (unsigned long)st);
                }
            }
        }
        LeaveCriticalSection(&reg->cs);
        if (handled)
            return st;
    }

    return g_cag_nt.NtRenameKey(KeyHandle, NewName);
}

/* ------------------------------------------------- NtQueryMultipleValueKey */

static NTSTATUS NTAPI det_NtQueryMultipleValueKey(HANDLE KeyHandle, cag_key_value_entry *Entries,
                                                  ULONG EntryCount, PVOID ValueBuffer,
                                                  PULONG BufferLength, PULONG RequiredBufferLength)
{
    cag_reg *reg = cag_reg_current();

    if (reg && KeyHandle && Entries) {
        cag_open *op;
        NTSTATUS st = CAG_ST_SUCCESS;
        BOOL handled = FALSE;

        EnterCriticalSection(&reg->cs);
        op = cag_token_find(reg, KeyHandle);
        if (op && op->key) {
            DWORD *types = NULL;
            BYTE **datas = NULL;
            DWORD *sizes = NULL;
            ULONG i, total = 0;
            BOOL ok = TRUE;

            handled = TRUE;
            if (!has_access(op, KEY_QUERY_VALUE) && !has_access(op, KEY_ALL_ACCESS)) {
                LeaveCriticalSection(&reg->cs);
                return CAG_ST_ACCESS_DENIED;
            }

            types = (DWORD *)cag_calloc(EntryCount, sizeof(DWORD));
            datas = (BYTE **)cag_calloc(EntryCount, sizeof(BYTE *));
            sizes = (DWORD *)cag_calloc(EntryCount, sizeof(DWORD));
            if (!types || !datas || !sizes) {
                ok = FALSE;
                st = CAG_ST_NO_MEMORY;
            } else {
                for (i = 0; i < EntryCount; i++) {
                    wchar_t name[512];

                    us_to_buf(&Entries[i].ValueName, name, 512);
                    if (!cag_value_get(reg, op->key, name, &types[i], &datas[i], &sizes[i])) {
                        ok = FALSE;
                        st = CAG_ST_OBJECT_NAME_NOT_FOUND;
                        break;
                    }
                    total += sizes[i];
                }
            }

            if (ok) {
                if (!ValueBuffer || (BufferLength && *BufferLength < total)) {
                    if (RequiredBufferLength)
                        *RequiredBufferLength = total;
                    st = CAG_ST_BUFFER_OVERFLOW;
                } else {
                    ULONG off = 0;

                    for (i = 0; i < EntryCount; i++) {
                        Entries[i].DataOffset = off;
                        Entries[i].DataLength = sizes[i];
                        Entries[i].Type = types[i];
                        if (sizes[i])
                            memcpy((BYTE *)ValueBuffer + off, datas[i], sizes[i]);
                        off += sizes[i];
                    }
                    if (BufferLength)
                        *BufferLength = off;
                }
            }

            if (datas) {
                for (i = 0; i < EntryCount; i++)
                    free(datas[i]);
            }
            free(types);
            free(datas);
            free(sizes);
        }
        LeaveCriticalSection(&reg->cs);
        if (handled)
            return st;
    }

    return g_cag_nt.NtQueryMultipleValueKey(KeyHandle, Entries, EntryCount, ValueBuffer,
                                            BufferLength, RequiredBufferLength);
}

/* -------------------------------------------------------------- NtFlushKey */

static NTSTATUS NTAPI det_NtFlushKey(HANDLE KeyHandle)
{
    cag_reg *reg = cag_reg_current();

    if (reg && KeyHandle) {
        BOOL mine;

        EnterCriticalSection(&reg->cs);
        mine = cag_token_find(reg, KeyHandle) != NULL;
        LeaveCriticalSection(&reg->cs);
        if (mine)
            return CAG_ST_SUCCESS;
    }
    return g_cag_nt.NtFlushKey(KeyHandle);
}

/* -------------------------------------------------------- NtNotifyChangeKey */

/*
 * RegNotifyChangeKeyValue's contract, served over the store.
 *
 * VReg's shape is kept (watch list, duplicated event, private event for the
 * synchronous form, one-shot consumption, ERROR_INVALID_PARAMETER for
 * async-without-event) and the three things it gets wrong are not:
 *   - the private event for the synchronous form is created and closed here,
 *     so the caller's event is never used as the blocking handle;
 *   - a filter that can never fire does not hang the synchronous form: it
 *     returns at once instead of waiting INFINITE on an event nothing signals;
 *   - the wait runs with reg->cs dropped, so the thread that fires the watch
 *     can take the lock (VReg's hive lock is per-hive and only taken for the
 *     duration of the arm, so it never had this constraint).
 */
static NTSTATUS NTAPI det_NtNotifyChangeKey(HANDLE KeyHandle, HANDLE Event, PVOID ApcRoutine,
                                            PVOID ApcContext, PVOID IoStatusBlock,
                                            ULONG CompletionFilter, BOOLEAN WatchTree,
                                            PVOID Buffer, ULONG BufferSize, BOOLEAN Asynchronous)
{
    cag_reg *reg = cag_reg_current();

    if (reg && KeyHandle) {
        cag_open *op;
        NTSTATUS st = CAG_ST_SUCCESS;
        BOOL handled = FALSE;

        EnterCriticalSection(&reg->cs);
        op = cag_token_find(reg, KeyHandle);
        if (op && op->key) {
            handled = TRUE;
            if (CompletionFilter & ~(ULONG)CAG_NOTIFY_KNOWN_FILTERS) {
                st = CAG_ST_INVALID_PARAMETER;
            } else if (Asynchronous && !Event) {
                /* Nothing can be signalled: the native call refuses this rather
                 * than arming a notification no one can see. */
                st = CAG_ST_INVALID_PARAMETER;
            } else if (ApcRoutine) {
                /* User APCs cannot be queued from the thread that makes the
                 * change; no advapi32 path asks for one. */
                st = CAG_ST_NOT_IMPLEMENTED;
            } else if (Asynchronous) {
                st = cag_notify_arm(op->key, CompletionFilter, Event, WatchTree != FALSE);
            } else if (!(CompletionFilter & CAG_NOTIFY_STORE_FILTERS)) {
                /* Nothing in this filter can ever be reported, so the wait would
                 * never end. VReg arms nothing and then waits INFINITE here; we
                 * return success instead of hanging the caller. */
                st = CAG_ST_SUCCESS;
            } else {
                /* Synchronous: block on a private event, never on the caller's
                 * (which the native call only signals on completion, if given
                 * at all). The store lock is dropped across the wait. */
                HANDLE own = CreateEventW(NULL, TRUE, FALSE, NULL);

                if (!own) {
                    st = CAG_ST_NO_MEMORY;
                } else {
                    st = cag_notify_arm(op->key, CompletionFilter, own, WatchTree != FALSE);
                    LeaveCriticalSection(&reg->cs);
                    if (NT_SUCCESS(st)) {
                        WaitForSingleObject(own, INFINITE);
                        if (Event)
                            SetEvent(Event);
                    }
                    cag_close_hub_close_original(own);
                    EnterCriticalSection(&reg->cs);
                }
            }
        }
        LeaveCriticalSection(&reg->cs);
        if (handled) {
            cag_trace("cag: notify filter=%08lx subtree=%d async=%d -> %08lx",
                      (unsigned long)CompletionFilter, (int)(WatchTree != FALSE),
                      (int)(Asynchronous != FALSE), (unsigned long)st);
            return st;
        }
    }

    return g_cag_nt.NtNotifyChangeKey(KeyHandle, Event, ApcRoutine, ApcContext, IoStatusBlock,
                                      CompletionFilter, WatchTree, Buffer, BufferSize,
                                      Asynchronous);
}

/* ------------------------------------------------------ NtSetInformationKey */

/* sechost tags WOW64 key handles through KeySetHandleTagsInformation; a real
 * key object accepts it, a bare event handle does not. Accept and remember the
 * tag so RegOpenKeyExW(KEY_WOW64_*KEY) works on virtual keys. The remaining
 * set-info classes are accepted and ignored (documented). */
static NTSTATUS NTAPI det_NtSetInformationKey(HANDLE KeyHandle, ULONG KeySetInformationClass,
                                              PVOID KeyInformation, ULONG KeyInformationLength)
{
    cag_reg *reg = cag_reg_current();

    if (reg && KeyHandle) {
        cag_open *op;
        BOOL handled = FALSE;
        NTSTATUS st = CAG_ST_SUCCESS;

        EnterCriticalSection(&reg->cs);
        op = cag_token_find(reg, KeyHandle);
        if (op && op->key) {
            handled = TRUE;
            if (KeySetInformationClass == 5 /* KeySetHandleTagsInformation */ && KeyInformation) {
                op->tags = *(ULONG *)KeyInformation & 0xf01u;
            } else if (KeySetInformationClass == 0 /* KeyWriteTimeInformation */ && KeyInformation) {
                op->key->last_write = *(LARGE_INTEGER *)KeyInformation;
            }
        }
        LeaveCriticalSection(&reg->cs);
        if (handled)
            return st;
    }

    return g_cag_nt.NtSetInformationKey(KeyHandle, KeySetInformationClass, KeyInformation,
                                        KeyInformationLength);
}

/* ------------------------------------------------------------------ NtClose */

/*
 * Registered with the shared close hub: close_hub.c owns the single NtClose
 * detour and fans it out, so the registry and the VFS can both see closes.
 */
static BOOL reg_close_handler(void *user, HANDLE Handle)
{
    cag_reg *reg = (cag_reg *)user;
    BOOL released = FALSE;

    if (!reg || !Handle || cag_reg_current() != reg)
        return FALSE;

    EnterCriticalSection(&reg->cs);
    released = cag_token_release(reg, Handle);
    LeaveCriticalSection(&reg->cs);
    return released;
}


/* ------------------------------------------------------- install / uninstall */

typedef struct cag_hook_spec {
    const char *name;
    LPVOID detour;
    LPVOID *original;
} cag_hook_spec;

#define CAG_MAX_REG_HOOKS 32

static LPVOID  g_targets[CAG_MAX_REG_HOOKS];
static size_t  g_target_count;
static cag_reg *g_close_user;

static BOOL hook_one(const cag_hook_spec *spec, LPVOID *target_out)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    LPVOID target;

    *target_out = NULL;
    if (!ntdll)
        return FALSE;
    target = (LPVOID)GetProcAddress(ntdll, spec->name);
    if (!target)
        return TRUE;    /* absent on this build: skip */

    if (MH_CreateHook(target, spec->detour, spec->original) != MH_OK) {
        cag_trace("cag: MH_CreateHook(%s) failed", spec->name);
        return FALSE;
    }
    *target_out = target;
    return TRUE;
}

static void remove_targets(void)
{
    size_t i;

    for (i = 0; i < g_target_count; i++) {
        if (g_targets[i]) {
            MH_DisableHook(g_targets[i]);
            MH_RemoveHook(g_targets[i]);
        }
    }
    g_target_count = 0;
}

cag_result cag_hooks_install(void)
{
    static const cag_hook_spec specs[] = {
        { "NtOpenKey", (LPVOID)det_NtOpenKey, (LPVOID *)&g_cag_nt.NtOpenKey },
        { "NtOpenKeyEx", (LPVOID)det_NtOpenKeyEx, (LPVOID *)&g_cag_nt.NtOpenKeyEx },
        { "NtCreateKey", (LPVOID)det_NtCreateKey, (LPVOID *)&g_cag_nt.NtCreateKey },
        { "NtQueryKey", (LPVOID)det_NtQueryKey, (LPVOID *)&g_cag_nt.NtQueryKey },
        { "NtEnumerateKey", (LPVOID)det_NtEnumerateKey, (LPVOID *)&g_cag_nt.NtEnumerateKey },
        { "NtEnumerateValueKey", (LPVOID)det_NtEnumerateValueKey,
          (LPVOID *)&g_cag_nt.NtEnumerateValueKey },
        { "NtQueryValueKey", (LPVOID)det_NtQueryValueKey, (LPVOID *)&g_cag_nt.NtQueryValueKey },
        { "NtSetValueKey", (LPVOID)det_NtSetValueKey, (LPVOID *)&g_cag_nt.NtSetValueKey },
        { "NtDeleteKey", (LPVOID)det_NtDeleteKey, (LPVOID *)&g_cag_nt.NtDeleteKey },
        { "NtDeleteValueKey", (LPVOID)det_NtDeleteValueKey, (LPVOID *)&g_cag_nt.NtDeleteValueKey },
        { "NtRenameKey", (LPVOID)det_NtRenameKey, (LPVOID *)&g_cag_nt.NtRenameKey },
        { "NtQueryMultipleValueKey", (LPVOID)det_NtQueryMultipleValueKey,
          (LPVOID *)&g_cag_nt.NtQueryMultipleValueKey },
        { "NtFlushKey", (LPVOID)det_NtFlushKey, (LPVOID *)&g_cag_nt.NtFlushKey },
        { "NtNotifyChangeKey", (LPVOID)det_NtNotifyChangeKey,
          (LPVOID *)&g_cag_nt.NtNotifyChangeKey },
        { "NtSetInformationKey", (LPVOID)det_NtSetInformationKey,
          (LPVOID *)&g_cag_nt.NtSetInformationKey },
    };
    size_t i;
    cag_reg *reg;

    if (g_hooks_created) {
        for (i = 0; i < g_target_count; i++) {
            if (g_targets[i] && MH_EnableHook(g_targets[i]) != MH_OK)
                return CAG_ERR_HOOK;
        }
        return CAG_OK;
    }

    if (cag_mh_acquire() != CAG_OK)
        return CAG_ERR_HOOK;

    g_target_count = 0;
    for (i = 0; i < sizeof(specs) / sizeof(specs[0]); i++) {
        LPVOID target = NULL;

        if (!hook_one(&specs[i], &target))
            goto fail;
        if (target)
            g_targets[g_target_count++] = target;
    }

    for (i = 0; i < g_target_count; i++) {
        if (MH_EnableHook(g_targets[i]) != MH_OK)
            goto fail;
    }

    /* NtClose is not hooked here: the shared close hub owns the one detour. */
    reg = cag_reg_current();
    if (!reg || cag_close_hub_register(reg_close_handler, reg) != CAG_OK)
        goto fail;
    g_close_user = reg;

    g_hooks_created = TRUE;
    return CAG_OK;

fail:
    remove_targets();
    cag_mh_release();
    return CAG_ERR_HOOK;
}

void cag_hooks_uninstall(void)
{
    if (!g_hooks_created)
        return;

    /* Fully remove the detours (not just disable them) so a later install in
     * the same process starts from a clean MinHook table. */
    if (g_close_user) {
        cag_close_hub_unregister(reg_close_handler, g_close_user);
        g_close_user = NULL;
    }
    remove_targets();
    g_hooks_created = FALSE;
    cag_mh_release();
}

BOOL cag_hooks_installed(void)
{
    return g_hooks_created;
}
