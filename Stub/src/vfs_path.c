/*
 * Path canonicalization and virtual-root detection.
 *
 * Accepted spellings, all of which reduce to the same canonical key:
 *   Z:\dir\file            (Win32 DOS form)
 *   \??\Z:\dir\file        (NT object-manager form)
 *   \\?\Z:\dir\file        (Win32 extended-length form)
 *   \\??\Z:\dir\file       (rare double-prefixed form)
 *   Z:/dir/file            (forward slashes are accepted)
 *
 * Canonical form: "<DRIVE>:\<component>\<component>" with an upper-case drive
 * letter, single backslash separators, no "." / ".." components and no
 * trailing dots or spaces in a component. The volume root canonicalizes to
 * "Z:\". Anything that cannot be expressed that way is either "not virtual"
 * (foreign namespace, relative path) or "invalid" (under a registered drive
 * but malformed).
 */

#include <stdlib.h>
#include "cagent/cag_alloc.h"
#include <string.h>
#include <wchar.h>
#include <wctype.h>

#include "vfs_internal.h"

static BOOL is_sep(wchar_t c)
{
    return c == L'\\' || c == L'/';
}

wchar_t cag_wcs_upper(wchar_t c)
{
    if (c >= L'a' && c <= L'z')
        return (wchar_t)(c - L'a' + L'A');
    return (wchar_t)towupper(c);
}

BOOL cag_wcs_ieq(const wchar_t *a, const wchar_t *b)
{
    if (!a || !b)
        return a == b;
    while (*a && *b) {
        if (cag_wcs_upper(*a) != cag_wcs_upper(*b))
            return FALSE;
        a++;
        b++;
    }
    return *a == L'\0' && *b == L'\0';
}

BOOL cag_wcs_ieq_n(const wchar_t *a, const wchar_t *b, size_t blen)
{
    size_t i;

    if (!a || !b)
        return FALSE;
    for (i = 0; i < blen; i++) {
        if (a[i] == L'\0')
            return FALSE;
        if (cag_wcs_upper(a[i]) != cag_wcs_upper(b[i]))
            return FALSE;
    }
    return a[blen] == L'\0';
}

BOOL cag_path_is_root(const wchar_t *canonical)
{
    return canonical && canonical[0] && canonical[1] == L':' &&
           (canonical[2] == L'\0' || (canonical[2] == L'\\' && canonical[3] == L'\0'));
}

BOOL cag_path_is_overlay(cag_vfs *vfs, const wchar_t *canonical)
{
    wchar_t drive;

    if (!vfs || !canonical || canonical[0] == L'\0' || canonical[1] != L':')
        return FALSE;
    drive = cag_wcs_upper(canonical[0]);
    if (drive < L'A' || drive > L'Z')
        return FALSE;
    return (vfs->root_flags[drive - L'A'] & CAG_VFS_ROOT_OVERLAY) != 0;
}

const wchar_t *cag_path_leaf(const wchar_t *canonical)
{
    const wchar_t *p;
    const wchar_t *leaf;

    if (!canonical)
        return NULL;

    leaf = canonical;
    for (p = canonical; *p; p++) {
        if (*p == L'\\' && p[1] != L'\0')
            leaf = p + 1;
    }
    return leaf;
}

wchar_t *cag_path_parent(const wchar_t *canonical)
{
    const wchar_t *slash;
    size_t len;
    wchar_t *parent;

    if (!canonical || !canonical[0] || cag_path_is_root(canonical))
        return NULL;
    slash = wcsrchr(canonical, L'\\');
    if (!slash)
        return NULL;

    len = (slash == canonical + 2) ? 3 : (size_t)(slash - canonical);
    parent = (wchar_t *)cag_malloc((len + 1) * sizeof(wchar_t));
    if (!parent)
        return NULL;
    memcpy(parent, canonical, len * sizeof(wchar_t));
    parent[len] = L'\0';
    return parent;
}

/*
 * DOS wildcard match used by NtQueryDirectoryFile. "*" matches any run of
 * characters, "?" matches exactly one. Matching is case-insensitive.
 * DOS quirks that matter in practice:
 *   *.*      matches every name, including names without a dot
 *   name.*   also matches "name" (no extension)
 */
static BOOL wild_match(const wchar_t *pat, const wchar_t *str)
{
    const wchar_t *star_pat = NULL;
    const wchar_t *star_str = NULL;

    while (*str) {
        if (*pat == L'*') {
            star_pat = ++pat;
            star_str = str;
        } else if (*pat == L'?' || cag_wcs_upper(*pat) == cag_wcs_upper(*str)) {
            pat++;
            str++;
        } else if (star_pat) {
            pat = star_pat;
            str = ++star_str;
        } else {
            return FALSE;
        }
    }
    while (*pat == L'*')
        pat++;
    return *pat == L'\0';
}

BOOL cag_wildcard_match(const wchar_t *pattern, const wchar_t *name)
{
    size_t plen;

    if (!pattern || !name)
        return FALSE;

    /*
     * kernel32 rewrites DOS wildcards into the NT wildcard grammar before
     * calling NtQueryDirectoryFile: '*' becomes '<' (DOS_STAR), '?' becomes
     * '>' (DOS_QM) and '.' can become '"' (DOS_DOT). Normalize those back.
     */
    if (wcschr(pattern, L'<') || wcschr(pattern, L'>') || wcschr(pattern, L'"')) {
        wchar_t *normalized = (wchar_t *)cag_malloc((wcslen(pattern) + 1) * sizeof(wchar_t));
        size_t i;
        BOOL match;

        if (!normalized)
            return FALSE;
        for (i = 0; pattern[i]; i++) {
            wchar_t c = pattern[i];

            if (c == L'<')
                c = L'*';
            else if (c == L'>')
                c = L'?';
            else if (c == L'"')
                c = L'.';
            normalized[i] = c;
        }
        normalized[i] = L'\0';
        match = cag_wildcard_match(normalized, name);
        free(normalized);
        return match;
    }

    if (wcscmp(pattern, L"*.*") == 0 || wcscmp(pattern, L"*") == 0)
        return TRUE;

    if (wild_match(pattern, name))
        return TRUE;

    plen = wcslen(pattern);
    if (plen > 2 && pattern[plen - 1] == L'*' && pattern[plen - 2] == L'.') {
        wchar_t *shortened = (wchar_t *)cag_malloc(plen * sizeof(wchar_t));
        BOOL match;

        if (!shortened)
            return FALSE;
        memcpy(shortened, pattern, (plen - 2) * sizeof(wchar_t));
        shortened[plen - 2] = L'\0';
        match = wild_match(shortened, name);
        free(shortened);
        if (match)
            return TRUE;
    }

    /* "name." / "*." style patterns match names with no extension. */
    if (plen >= 1 && pattern[plen - 1] == L'.') {
        wchar_t *stripped = (wchar_t *)cag_malloc((plen + 1) * sizeof(wchar_t));
        BOOL match;

        if (!stripped)
            return FALSE;
        memcpy(stripped, pattern, (plen - 1) * sizeof(wchar_t));
        stripped[plen - 1] = L'\0';
        match = wcschr(name, L'.') == NULL && wild_match(stripped, name);
        free(stripped);
        return match;
    }

    return FALSE;
}

static BOOL is_letter(wchar_t c)
{
    return (c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z');
}

/*
 * Skip a Win32/NT namespace prefix if present. Returns the advanced pointer
 * and adjusts *len. A "\\?\" or "\??\" prefix is a pure namespace marker.
 */
static const wchar_t *skip_prefix(const wchar_t *p, size_t *len)
{
    size_t n = *len;

    /* "\\??\" (rare, 5 chars) before "\\?\" (4 chars). */
    if (n >= 5 && p[0] == L'\\' && p[1] == L'\\' && p[2] == L'?' && p[3] == L'?' &&
        p[4] == L'\\') {
        p += 5;
        n -= 5;
    } else if (n >= 4 && p[0] == L'\\' && p[1] == L'\\' && p[2] == L'?' && p[3] == L'\\') {
        p += 4;
        n -= 4;
    } else if (n >= 4 && p[0] == L'\\' && p[1] == L'?' && p[2] == L'?' && p[3] == L'\\') {
        p += 4;
        n -= 4;
    }

    *len = n;
    return p;
}

cag_path_kind cag_path_canonicalize_len(cag_vfs *vfs, const wchar_t *path, size_t len,
                                        wchar_t **out)
{
    const wchar_t *p;
    wchar_t drive;
    wchar_t *buf;
    size_t olen;
    size_t i;
    size_t cap;
    size_t k;

    if (out)
        *out = NULL;
    if (!vfs || !path || len == 0)
        return CAG_PATH_NOT_VIRTUAL;
    if (len > 0xFFFE)
        return CAG_PATH_INVALID;

    p = skip_prefix(path, &len);
    if (len < 2 || !is_letter(p[0]) || p[1] != L':')
        return CAG_PATH_NOT_VIRTUAL;

    drive = cag_wcs_upper(p[0]);
    if (drive < L'A' || drive > L'Z')
        return CAG_PATH_NOT_VIRTUAL;
    if (!vfs->roots[drive - L'A'])
        return CAG_PATH_NOT_VIRTUAL;

    /* "Z:" means the volume root; "Z:relative" is drive-relative and we
     * refuse to invent a per-drive working directory. */
    if (len == 2) {
        wchar_t *root = (wchar_t *)cag_malloc(4 * sizeof(wchar_t));
        if (!root)
            return CAG_PATH_INVALID;
        root[0] = drive;
        root[1] = L':';
        root[2] = L'\\';
        root[3] = L'\0';
        if (out)
            *out = root;
        else
            free(root);
        return CAG_PATH_VIRTUAL;
    }
    if (!is_sep(p[2]))
        return CAG_PATH_INVALID;

    cap = len + 4;
    buf = (wchar_t *)cag_malloc(cap * sizeof(wchar_t));
    if (!buf)
        return CAG_PATH_INVALID;

    buf[0] = drive;
    buf[1] = L':';
    buf[2] = L'\\';
    olen = 3;

    i = 2;
    while (i < len) {
        size_t start;
        size_t clen;

        while (i < len && is_sep(p[i]))
            i++;
        if (i >= len)
            break;

        start = i;
        while (i < len && !is_sep(p[i]))
            i++;
        clen = i - start;

        /* "." and ".." are handled before the trailing-dot rule. */
        if (clen == 1 && p[start] == L'.')
            continue;
        if (clen == 2 && p[start] == L'.' && p[start + 1] == L'.') {
            if (olen > 3) {
                if (buf[olen - 1] == L'\\')
                    olen--;
                while (olen > 3 && buf[olen - 1] != L'\\')
                    olen--;
                if (olen > 3 && buf[olen - 1] == L'\\')
                    olen--;
            }
            continue;
        }

        /* Win32 strips trailing dots and spaces from every component. */
        while (clen > 0 && (p[start + clen - 1] == L'.' || p[start + clen - 1] == L' '))
            clen--;
        if (clen == 0)
            continue;

        for (k = 0; k < clen; k++) {
            wchar_t c = p[start + k];

            if (c < 0x20 || c == L'<' || c == L'>' || c == L':' || c == L'"' ||
                c == L'|' || c == L'?' || c == L'*') {
                free(buf);
                return CAG_PATH_INVALID;
            }
        }

        if (olen > 3)
            buf[olen++] = L'\\';
        memcpy(buf + olen, p + start, clen * sizeof(wchar_t));
        olen += clen;
    }

    buf[olen] = L'\0';
    if (out)
        *out = buf;
    else
        free(buf);
    return CAG_PATH_VIRTUAL;
}

cag_path_kind cag_path_canonicalize(cag_vfs *vfs, const wchar_t *path, wchar_t **out)
{
    if (!path)
        return CAG_PATH_NOT_VIRTUAL;
    return cag_path_canonicalize_len(vfs, path, wcslen(path), out);
}
