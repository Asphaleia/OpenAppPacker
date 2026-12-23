/*
 * debuglog.c -- the bounded, timestamped log behind CAG_CONTAINER_FLAG_DEBUG_LOG.
 *
 * See include/cagent/debuglog.h for the contract. Two properties matter and
 * are enforced here rather than at the call sites:
 *
 *   1. The cap is a hard stop. A line that does not fit inside CAG_DBGLOG_CAP
 *      is replaced by one "cap reached" line, and every later line is dropped.
 *      No call path can grow the file past the cap.
 *   2. Logging a decision must never change the decision. Every failure here
 *      (no temp dir, no disk space, a bad format string) is swallowed: the
 *      detours keep running exactly as they would with the flag clear.
 */

#include <windows.h>
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <wchar.h>

#include "cagent/debuglog.h"

#define CAG_DBGLOG_LINE_CHARS 2048

static INIT_ONCE g_once = INIT_ONCE_STATIC_INIT;
static CRITICAL_SECTION g_cs;

static HANDLE g_file = INVALID_HANDLE_VALUE;
static unsigned __int64 g_written;
static int g_capped;
static wchar_t g_path[MAX_PATH];

static BOOL CALLBACK debuglog_init_once(PINIT_ONCE once, PVOID param, PVOID *context)
{
    (void)once;
    (void)param;
    (void)context;
    InitializeCriticalSection(&g_cs);
    return TRUE;
}

static void debuglog_lock(void)
{
    InitOnceExecuteOnce(&g_once, debuglog_init_once, NULL, NULL);
    EnterCriticalSection(&g_cs);
}

static void debuglog_unlock(void)
{
    LeaveCriticalSection(&g_cs);
}

/* Appends one already-formatted narrow line. Lock held. */
static void write_locked(const char *bytes, size_t length)
{
    DWORD wrote = 0;

    if (g_file == INVALID_HANDLE_VALUE || g_capped || length == 0)
        return;

    if (g_written + (unsigned __int64)length > (unsigned __int64)CAG_DBGLOG_CAP) {
        static const char notice[] =
            "log      : cap reached (4194304 bytes); no further lines are written\r\n";

        g_capped = 1;
        if (g_written + sizeof(notice) - 1 <= (unsigned __int64)CAG_DBGLOG_CAP)
            WriteFile(g_file, notice, (DWORD)(sizeof(notice) - 1), &wrote, NULL);
        FlushFileBuffers(g_file);
        return;
    }

    if (!WriteFile(g_file, bytes, (DWORD)length, &wrote, NULL) || wrote != length)
        return;
    g_written += wrote;
}

BOOL cag_dbglog_open(void)
{
    wchar_t temp[MAX_PATH];
    DWORD pid = GetCurrentProcessId();
    DWORD temp_len;

    debuglog_lock();

    if (g_file != INVALID_HANDLE_VALUE) {
        debuglog_unlock();
        return TRUE;
    }

    g_written = 0;
    g_capped = 0;
    g_path[0] = L'\0';

    temp_len = GetTempPathW(MAX_PATH, temp);
    if (temp_len == 0 || temp_len >= MAX_PATH) {
        debuglog_unlock();
        return FALSE;
    }
    /* GetTempPathW ends with a separator; the format below adds its own. */
    while (temp_len > 0 && (temp[temp_len - 1] == L'\\' || temp[temp_len - 1] == L'/'))
        temp[--temp_len] = L'\0';

    if (swprintf_s(g_path, MAX_PATH, L"%s\\openapppacker-%lu.log", temp,
                   (unsigned long)pid) <= 0) {
        g_path[0] = L'\0';
        debuglog_unlock();
        return FALSE;
    }

    g_file = CreateFileW(g_path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                         CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (g_file == INVALID_HANDLE_VALUE) {
        g_path[0] = L'\0';
        debuglog_unlock();
        return FALSE;
    }

    debuglog_unlock();
    return TRUE;
}

void cag_dbglog_close(void)
{
    debuglog_lock();
    if (g_file != INVALID_HANDLE_VALUE) {
        FlushFileBuffers(g_file);
        CloseHandle(g_file);
        g_file = INVALID_HANDLE_VALUE;
    }
    g_capped = 0;
    debuglog_unlock();
}

BOOL cag_dbglog_enabled(void)
{
    BOOL enabled;

    debuglog_lock();
    enabled = g_file != INVALID_HANDLE_VALUE && !g_capped;
    debuglog_unlock();
    return enabled;
}

const wchar_t *cag_dbglog_path(void)
{
    return g_path;
}

unsigned __int64 cag_dbglog_written(void)
{
    unsigned __int64 written;

    debuglog_lock();
    written = g_written;
    debuglog_unlock();
    return written;
}

BOOL cag_dbglog_capped(void)
{
    BOOL capped;

    debuglog_lock();
    capped = g_capped != 0;
    debuglog_unlock();
    return capped;
}

void cag_dbglog_write(const wchar_t *fmt, ...)
{
    wchar_t message[CAG_DBGLOG_LINE_CHARS];
    wchar_t line[CAG_DBGLOG_LINE_CHARS + 64];
    char utf8[(CAG_DBGLOG_LINE_CHARS + 64) * 3];
    SYSTEMTIME now;
    va_list ap;
    int bytes;
    size_t offset;

    if (!fmt)
        return;

    debuglog_lock();
    if (g_file == INVALID_HANDLE_VALUE || g_capped) {
        debuglog_unlock();
        return;
    }
    debuglog_unlock();

    va_start(ap, fmt);
    if (_vsnwprintf_s(message, CAG_DBGLOG_LINE_CHARS, _TRUNCATE, fmt, ap) < 0)
        message[0] = L'\0';
    va_end(ap);

    /* One line per call, always stamped: a log a reader can order without
     * trusting the payload to have logged anything. */
    GetLocalTime(&now);
    if (swprintf_s(line, CAG_DBGLOG_LINE_CHARS + 64,
                   L"%04u-%02u-%02u %02u:%02u:%02u.%03u %ls\r\n",
                   (unsigned)now.wYear, (unsigned)now.wMonth, (unsigned)now.wDay,
                   (unsigned)now.wHour, (unsigned)now.wMinute, (unsigned)now.wSecond,
                   (unsigned)now.wMilliseconds, message) <= 0)
        return;

    bytes = WideCharToMultiByte(CP_UTF8, 0, line, -1, utf8, (int)sizeof(utf8) - 1, NULL, NULL);
    if (bytes <= 0)
        return;
    offset = (size_t)(bytes - 1); /* drop the terminating NUL */

    debuglog_lock();
    write_locked(utf8, offset);
    debuglog_unlock();
}
