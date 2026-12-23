/*
 * payload_bigfile.c -- the payload test_bigimage packs into an image larger
 * than 256 MiB.
 *
 * It proves the two things the stub has to get right after the packed image is
 * mapped instead of read:
 *
 *   1. A small embedded file (C:\early.txt) is readable immediately.
 *   2. A 300 MiB embedded entry (C:\big.bin) can be opened, sized and read at
 *      deep offsets, late in the process's life, without the stub having
 *      committed 300 MiB of heap for it.
 *
 * The big entry's bytes are a hole in the fixture (sparse), so every byte must
 * read back as zero. It reports its own commit charge: a stub that had read
 * the image into memory would sit at 300 MiB+ of PagefileUsage; a stub that
 * mapped it stays far below that. test_bigimage asserts the number.
 */

#include <windows.h>
#include <psapi.h>
#include <stdio.h>

#define BIG_WINDOW (64u * 1024u)

static int check_window(HANDLE file, LONGLONG at, unsigned long long *nonzero)
{
    BYTE buffer[BIG_WINDOW];
    DWORD got = 0;
    LARGE_INTEGER offset;
    size_t i;

    offset.QuadPart = at;
    if (!SetFilePointerEx(file, offset, NULL, FILE_BEGIN))
        return 0;
    if (!ReadFile(file, buffer, BIG_WINDOW, &got, NULL) || got != BIG_WINDOW)
        return 0;
    for (i = 0; i < got; i++) {
        if (buffer[i])
            (*nonzero)++;
    }
    return 1;
}

int main(void)
{
    HANDLE early;
    HANDLE big;
    LARGE_INTEGER size;
    PROCESS_MEMORY_COUNTERS_EX counters;
    unsigned long long nonzero = 0;
    DWORD got = 0;
    char early_text[32];

    /* Something before the big read: the file is touched late in the run. */
    Sleep(50);

    early = CreateFileW(L"C:\\early.txt", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                        0, NULL);
    if (early == INVALID_HANDLE_VALUE ||
        !ReadFile(early, early_text, sizeof(early_text) - 1, &got, NULL)) {
        printf("BIGFILE_EARLY_FAIL err=%lu\n", (unsigned long)GetLastError());
        if (early != INVALID_HANDLE_VALUE)
            CloseHandle(early);
        return 2;
    }
    CloseHandle(early);
    early_text[got] = '\0';
    printf("BIGFILE early=ok text=%s\n", early_text);

    big = CreateFileW(L"C:\\big.bin", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (big == INVALID_HANDLE_VALUE) {
        printf("BIGFILE_OPEN_FAIL err=%lu\n", (unsigned long)GetLastError());
        return 3;
    }
    if (!GetFileSizeEx(big, &size)) {
        printf("BIGFILE_SIZE_FAIL err=%lu\n", (unsigned long)GetLastError());
        CloseHandle(big);
        return 4;
    }
    if (size.QuadPart <= (LONGLONG)(256u * 1024u * 1024u)) {
        printf("BIGFILE_TOO_SMALL size=%lld\n", (long long)size.QuadPart);
        CloseHandle(big);
        return 5;
    }

    if (!check_window(big, 0, &nonzero) ||
        !check_window(big, 64ll * 1024 * 1024, &nonzero) ||
        !check_window(big, 256ll * 1024 * 1024, &nonzero) ||
        !check_window(big, size.QuadPart - (LONGLONG)BIG_WINDOW, &nonzero)) {
        printf("BIGFILE_READ_FAIL err=%lu\n", (unsigned long)GetLastError());
        CloseHandle(big);
        return 6;
    }
    CloseHandle(big);

    memset(&counters, 0, sizeof(counters));
    if (!GetProcessMemoryInfo(GetCurrentProcess(), (PROCESS_MEMORY_COUNTERS *)&counters,
                              sizeof(counters))) {
        counters.PagefileUsage = 0;
    }

    printf("BIGFILE size=%lld nonzero=%llu commit_kb=%llu\n", (long long)size.QuadPart, nonzero,
           (unsigned long long)(counters.PagefileUsage / 1024u));
    printf("BIGFILE_OK\n");
    fflush(stdout);
    return nonzero == 0 ? 0 : 7;
}
