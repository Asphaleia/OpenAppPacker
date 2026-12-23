#ifndef CAG_DEBUGLOG_H
#define CAG_DEBUGLOG_H

/*
 * Bounded debug log for a packed run.
 *
 * A container may carry CAG_CONTAINER_FLAG_DEBUG_LOG (header flag bit 1).
 * When it does, the stub opens %TEMP%\openapppacker-<pid>.log before it
 * installs a single hook and records what it decided:
 *
 *   - startup: pid, the packed exe's real path and the command line it was
 *     started with (both captured before any hook exists),
 *   - the resolved container: version, flags, every entry the store gets,
 *     every hidden file/key/value,
 *   - the result of each hook installation,
 *   - every redirected / virtualised / hidden decision the detours take, with
 *     the path, the operation and the result,
 *   - the payload it ran and the exit code it returned.
 *
 * The log is capped at CAG_DBGLOG_CAP bytes (4 MiB). Once a line would cross
 * the cap the log writes one final "... cap reached" line and then stops
 * appending, so a runaway payload can never fill a disk. The file is opened
 * with CREATE_ALWAYS: one run, one log.
 *
 * Everything here is a no-op until cag_dbglog_open() succeeds, so the normal
 * (flag clear) path pays one pointer test per call site.
 */

#include "cag.h"

#ifdef __cplusplus
extern "C" {
#endif

/* 4 MiB, then stop appending. */
#define CAG_DBGLOG_CAP (4u * 1024u * 1024u)

/*
 * Creates the log file for this process. Returns TRUE when it is writable.
 * Safe to call twice: the second call returns the first result.
 */
BOOL cag_dbglog_open(void);

/* Flushes and closes the file. A later open() starts a new one. */
void cag_dbglog_close(void);

/* TRUE while lines are being written. */
BOOL cag_dbglog_enabled(void);

/* The full path of the log file, L"" before the first open(). */
const wchar_t *cag_dbglog_path(void);

/*
 * Appends one timestamped line. The format is a WIDE format string, so a path
 * goes in with %ls and never has to be narrowed by the caller.
 * Does nothing when the log is not open, and nothing after the cap is hit.
 */
void cag_dbglog_write(const wchar_t *fmt, ...);

/* Bytes written so far, and whether the cap stopped the log. */
unsigned __int64 cag_dbglog_written(void);
BOOL cag_dbglog_capped(void);

#ifdef __cplusplus
}
#endif

#endif /* CAG_DEBUGLOG_H */
