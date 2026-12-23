/*
 * cmdline.c -- capture of the packed executable's identity, and token
 * expansion for an overridden command line.
 *
 * See include/cagent/cmdline.h for the token list and the rules. The capture
 * half is deliberately tiny and allocation-tolerant: a failed capture leaves
 * the tokens expanding to L"" rather than crashing a packed app.
 */

#include <windows.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "cagent/cmdline.h"
#include "cagent/cag_alloc.h"

static wchar_t *g_original;
static wchar_t *g_exe_path;

static wchar_t *dup_wide(const wchar_t *text)
{
    size_t chars;
    wchar_t *copy;

    if (!text)
        return NULL;
    chars = wcslen(text) + 1;
    copy = (wchar_t *)cag_malloc(chars * sizeof(wchar_t));
    if (!copy)
        return NULL;
    memcpy(copy, text, chars * sizeof(wchar_t));
    return copy;
}

void cag_cmdline_capture(void)
{
    wchar_t path[32768];

    if (g_exe_path)
        return;

    path[0] = L'\0';
    if (GetModuleFileNameW(NULL, path, (DWORD)(sizeof(path) / sizeof(path[0]))) > 0)
        g_exe_path = dup_wide(path);
    if (!g_exe_path)
        g_exe_path = dup_wide(L"");
    g_original = dup_wide(GetCommandLineW());
    if (!g_original)
        g_original = dup_wide(L"");
}

const wchar_t *cag_cmdline_original(void)
{
    return g_original ? g_original : L"";
}

const wchar_t *cag_cmdline_exe_path(void)
{
    return g_exe_path ? g_exe_path : L"";
}

/* Length of `path` without a trailing separator, except for a bare "C:\". */
static size_t trim_root_length(const wchar_t *path)
{
    size_t len = wcslen(path);

    while (len > 3 && (path[len - 1] == L'\\' || path[len - 1] == L'/'))
        len--;
    return len;
}

/*
 * The value a token expands to. `scratch` receives dynamically built values
 * (the exe directory) and must be at least 32768 characters.
 */
static const wchar_t *token_value(const wchar_t *token, size_t token_chars,
                                  wchar_t *scratch)
{
    /* `chars` is derived from the literal, never written by hand: a token whose
     * length drifts from its name is a silent "unknown token". */
#define CAG_TOKEN(s) { s, (sizeof(s) / sizeof(wchar_t)) - 1u }

    static const struct {
        const wchar_t *name;
        size_t chars;
    } names[] = {
        CAG_TOKEN(L"OriginalCmdLine"),
        CAG_TOKEN(L"ExeDir"),
        CAG_TOKEN(L"ExePath"),
        CAG_TOKEN(L"ExeName"),
        CAG_TOKEN(L"TempDir"),
        CAG_TOKEN(L"SystemDir")
    };

#undef CAG_TOKEN
    size_t i;

    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        if (token_chars != names[i].chars)
            continue;
        if (_wcsnicmp(token, names[i].name, token_chars) != 0)
            continue;

        switch (i) {
        case 0:
            return cag_cmdline_original();
        case 1: {
            const wchar_t *path = cag_cmdline_exe_path();
            const wchar_t *slash = wcsrchr(path, L'\\');
            size_t len;

            if (!slash)
                return L".";
            len = (size_t)(slash - path);
            if (len == 0)
                len = 1; /* "\name" -> "\" */
            if (len >= 32768)
                len = 32767;
            memcpy(scratch, path, len * sizeof(wchar_t));
            scratch[len] = L'\0';
            return scratch;
        }
        case 2:
            return cag_cmdline_exe_path();
        case 3: {
            const wchar_t *path = cag_cmdline_exe_path();
            const wchar_t *slash = wcsrchr(path, L'\\');

            return slash ? slash + 1 : path;
        }
        case 4: {
            DWORD len = GetTempPathW(32768, scratch);

            if (len == 0 || len >= 32768)
                return L"";
            scratch[trim_root_length(scratch)] = L'\0';
            return scratch;
        }
        default: {
            UINT len = GetSystemDirectoryW(scratch, 32768);

            if (len == 0 || len >= 32768)
                return L"";
            scratch[trim_root_length(scratch)] = L'\0';
            return scratch;
        }
        }
    }
    return NULL;
}

const wchar_t *cag_cmdline_args_tail(void)
{
    const wchar_t *p = g_original;

    if (!p)
        return L"";
    if (*p == L'"') {
        p++;
        while (*p && *p != L'"')
            p++;
        if (*p == L'"')
            p++;
    } else {
        while (*p && *p != L' ' && *p != L'\t')
            p++;
    }
    while (*p == L' ' || *p == L'\t')
        p++;
    return p;
}

/* Appends one character to the argument being built. */
static BOOL arg_put(wchar_t **buf, size_t *len, size_t *cap, wchar_t ch)
{
    if (*len + 1 >= *cap) {
        size_t want = *cap ? *cap * 2 : 64;
        wchar_t *grown = (wchar_t *)cag_realloc(*buf, want * sizeof(wchar_t));

        if (!grown)
            return FALSE;
        *buf = grown;
        *cap = want;
    }
    (*buf)[(*len)++] = ch;
    return TRUE;
}

BOOL cag_cmdline_split(const wchar_t *text, int *argc_out, wchar_t ***argv_out)
{
    wchar_t **list = NULL;
    size_t count = 0;
    size_t capacity = 0;
    const wchar_t *p;
    wchar_t *arg = NULL; /* the argument being built, freed on every failure */

    if (argc_out)
        *argc_out = 0;
    if (argv_out)
        *argv_out = NULL;
    if (!text || !argc_out || !argv_out)
        return FALSE;

    p = text;
    for (;;) {
        size_t len = 0;
        size_t cap = 0;
        BOOL in_quotes = FALSE;
        BOOL any = FALSE;

        while (*p == L' ' || *p == L'\t')
            p++;
        if (!*p)
            break;
        arg = NULL;

        while (*p) {
            size_t backslashes = 0;

            if (*p == L'\\') {
                while (*p == L'\\') {
                    backslashes++;
                    p++;
                }
                if (*p == L'"') {
                    /* 2n backslashes + quote -> n backslashes and the quote is
                     * a delimiter; 2n+1 -> n backslashes and a literal quote. */
                    size_t i;

                    for (i = 0; i < backslashes / 2; i++) {
                        if (!arg_put(&arg, &len, &cap, L'\\'))
                            goto fail;
                    }
                    if (backslashes % 2) {
                        if (!arg_put(&arg, &len, &cap, L'"'))
                            goto fail;
                        p++;
                    }
                    any = TRUE;
                    continue;
                }
                {
                    size_t i;

                    for (i = 0; i < backslashes; i++) {
                        if (!arg_put(&arg, &len, &cap, L'\\'))
                            goto fail;
                    }
                }
                any = TRUE;
                continue;
            }
            if (*p == L'"') {
                in_quotes = !in_quotes;
                any = TRUE;
                p++;
                continue;
            }
            if (!in_quotes && (*p == L' ' || *p == L'\t'))
                break;
            if (!arg_put(&arg, &len, &cap, *p))
                goto fail;
            any = TRUE;
            p++;
        }

        if (!any && !arg) {
            /* An empty quoted argument (""). */
            arg = (wchar_t *)cag_malloc(sizeof(wchar_t));
            if (!arg)
                goto fail;
            arg[0] = L'\0';
        } else {
            if (!arg_put(&arg, &len, &cap, L'\0'))
                goto fail;
        }

        if (count == capacity) {
            size_t want = capacity ? capacity * 2 : 8;
            wchar_t **grown = (wchar_t **)cag_realloc(list, want * sizeof(wchar_t *));

            if (!grown)
                goto fail;
            list = grown;
            capacity = want;
        }
        list[count++] = arg;
        arg = NULL;
    }

    *argc_out = (int)count;
    *argv_out = list;
    return TRUE;

fail:
    /* The argument under construction is not in the list yet: without this it
     * leaks whenever an allocation fails mid-argument. */
    free(arg);
    if (list) {
        size_t i;

        for (i = 0; i < count; i++)
            free(list[i]);
        free(list);
    }
    return FALSE;
}

void cag_cmdline_free_split(int argc, wchar_t **argv)
{
    int i;

    if (!argv)
        return;
    for (i = 0; i < argc; i++)
        free(argv[i]);
    free(argv);
}

BOOL cag_cmdline_expand(const wchar_t *text, wchar_t **out)
{
    wchar_t scratch[32768];
    wchar_t *result;
    size_t capacity;
    size_t used = 0;
    size_t i = 0;

    if (out)
        *out = NULL;
    if (!text || !out)
        return FALSE;

    capacity = wcslen(text) + 512;
    if (capacity > CAG_CMDLINE_MAX_CHARS)
        capacity = CAG_CMDLINE_MAX_CHARS;
    result = (wchar_t *)cag_malloc(capacity * sizeof(wchar_t));
    if (!result)
        return FALSE;

    while (text[i]) {
        const wchar_t *value = NULL;
        size_t consumed = 1;
        size_t need;

        if (text[i] == L'<') {
            /* A token is short; never scan a whole document for a '>'. */
            size_t close = i + 1;

            while (text[close] && text[close] != L'>' && close - i <= 32)
                close++;
            if (text[close] == L'>') {
                value = token_value(text + i + 1, close - i - 1, scratch);
                if (value)
                    consumed = close - i + 1;
            }
        }

        if (!value) {
            /* Unknown token, or an ordinary character: copy it literally. */
            value = text + i;
            consumed = 1;
            need = 1;
        } else {
            need = wcslen(value);
        }

        if (used + need + 1 > capacity) {
            wchar_t *grown;
            size_t want = capacity;

            while (want < used + need + 1) {
                want *= 2;
                if (want > CAG_CMDLINE_MAX_CHARS)
                    return (free(result), FALSE);
            }
            grown = (wchar_t *)cag_realloc(result, want * sizeof(wchar_t));
            if (!grown)
                return (free(result), FALSE);
            result = grown;
            capacity = want;
        }

        memcpy(result + used, value, need * sizeof(wchar_t));
        used += need;
        i += consumed;
    }

    result[used] = L'\0';
    *out = result;
    return TRUE;
}
