/*
 * child_bounded.h -- bound a child process and its descendants without
 * abandoning the child's output.
 *
 * A test that reads a child's stdout with a blocking ReadFile cannot also put
 * a timeout on that ReadFile: anonymous pipes have no read timeout. Instead the
 * child (and everything it spawns) is placed in a job object, and a watchdog
 * thread kills the job when the deadline expires. The kill closes every write
 * end, so the blocking read returns at EOF and the suite fails instead of
 * hanging. JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE also reaps a grandchild that
 * outlives the direct child, which is what keeps a stalled child from pinning
 * the pipe forever.
 *
 * The header is test-only and header-static so each suite keeps its own copy
 * with no new translation unit or link dependency.
 */
#ifndef CAG_TEST_CHILD_BOUNDED_H
#define CAG_TEST_CHILD_BOUNDED_H

#include <windows.h>
#include <string.h>

typedef struct cag_child_bounds {
    HANDLE process;
    HANDLE job;
    HANDLE done;
    HANDLE thread;
    DWORD timeout_ms;
    volatile LONG fired;
} cag_child_bounds;

static DWORD WINAPI cag_child_bounds_watchdog(void *opaque)
{
    cag_child_bounds *b = (cag_child_bounds *)opaque;

    if (WaitForSingleObject(b->done, b->timeout_ms) == WAIT_TIMEOUT) {
        InterlockedExchange(&b->fired, 1);
        if (b->job)
            TerminateJobObject(b->job, (UINT_PTR)-1);
        else
            TerminateProcess(b->process, (DWORD)-1);
    }
    return 0;
}

/* Call immediately after CreateProcess. Never fails the caller: when the job
 * cannot be created the watchdog falls back to terminating the direct child. */
static void cag_child_bounds_begin(cag_child_bounds *b, HANDLE process, DWORD timeout_ms)
{
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limit;

    memset(b, 0, sizeof(*b));
    b->process = process;
    b->timeout_ms = timeout_ms;
    b->job = CreateJobObjectW(NULL, NULL);
    if (b->job) {
        memset(&limit, 0, sizeof(limit));
        limit.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        SetInformationJobObject(b->job, JobObjectExtendedLimitInformation, &limit,
                                sizeof(limit));
        AssignProcessToJobObject(b->job, process);
    }
    b->done = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (b->done)
        b->thread = CreateThread(NULL, 0, cag_child_bounds_watchdog, b, 0, NULL);
}

/* Stop the watchdog and reap the job. TRUE means the child finished on its own
 * inside the bound; FALSE means the watchdog had to kill it. */
static BOOL cag_child_bounds_end(cag_child_bounds *b, DWORD wait_ms)
{
    DWORD waited;

    if (b->done)
        SetEvent(b->done);
    waited = WaitForSingleObject(b->process, wait_ms);
    if (waited != WAIT_OBJECT_0) {
        if (b->job)
            TerminateJobObject(b->job, (UINT_PTR)-1);
        else
            TerminateProcess(b->process, (DWORD)-1);
        WaitForSingleObject(b->process, 5000);
    }
    if (b->thread) {
        WaitForSingleObject(b->thread, 10000);
        CloseHandle(b->thread);
        b->thread = NULL;
    }
    if (b->done) {
        CloseHandle(b->done);
        b->done = NULL;
    }
    if (b->job) {
        CloseHandle(b->job); /* KILL_ON_JOB_CLOSE reaps any surviving grandchild */
        b->job = NULL;
    }
    return b->fired == 0 && waited == WAIT_OBJECT_0;
}

#endif /* CAG_TEST_CHILD_BOUNDED_H */
