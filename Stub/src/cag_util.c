#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>

#include "cagent/cag.h"
#include "cagent/cag_alloc.h"

void cag_log(const char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    fflush(stderr);
}

/* ------------------------------------------------------------ allocation */
/*
 * One counter, one injection point. `g_alloc_attempts` counts every attempt so
 * a test can sweep the whole list of allocation sites by arming 1, 2, 3, ...
 * until the operation stops reaching a new site. The counter is process-wide
 * and lock-free (Interlocked) so a multi-threaded test can arm it without
 * changing the locking story of the code under test.
 */
static volatile LONG g_alloc_attempts;
static volatile LONG g_alloc_fail_at; /* 0 = disarmed */

static BOOL alloc_should_fail(void)
{
    LONG attempt = InterlockedIncrement(&g_alloc_attempts);
    LONG fail_at = InterlockedCompareExchange(&g_alloc_fail_at, 0, 0);

    return fail_at == attempt;
}

void *cag_malloc(size_t bytes)
{
    if (alloc_should_fail())
        return NULL;
    return malloc(bytes);
}

void *cag_calloc(size_t count, size_t bytes)
{
    if (alloc_should_fail())
        return NULL;
    return calloc(count, bytes);
}

void *cag_realloc(void *block, size_t bytes)
{
    if (alloc_should_fail())
        return NULL;
    return realloc(block, bytes);
}

void cag_alloc_fail_at(long ordinal)
{
    InterlockedExchange(&g_alloc_fail_at, (LONG)ordinal);
}

long cag_alloc_attempts(void)
{
    return (long)InterlockedCompareExchange(&g_alloc_attempts, 0, 0);
}

void cag_alloc_reset(void)
{
    InterlockedExchange(&g_alloc_attempts, 0);
    InterlockedExchange(&g_alloc_fail_at, 0);
}

wchar_t *cag_utf8_to_wide_dup(const char *utf8)
{
    int len;
    wchar_t *out;

    if (!utf8)
        return NULL;

    len = MultiByteToWideChar(CP_UTF8, 0, utf8, -1, NULL, 0);
    if (len <= 0)
        return NULL;

    out = (wchar_t *)malloc((size_t)len * sizeof(wchar_t));
    if (!out)
        return NULL;

    MultiByteToWideChar(CP_UTF8, 0, utf8, -1, out, len);
    return out;
}

char *cag_wide_to_utf8_dup(const wchar_t *wide)
{
    int len;
    char *out;

    if (!wide)
        return NULL;

    len = WideCharToMultiByte(CP_UTF8, 0, wide, -1, NULL, 0, NULL, NULL);
    if (len <= 0)
        return NULL;

    out = (char *)malloc((size_t)len);
    if (!out)
        return NULL;

    WideCharToMultiByte(CP_UTF8, 0, wide, -1, out, len, NULL, NULL);
    return out;
}
