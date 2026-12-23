/*
 * payload_share_child.c -- acceptance payload for container header flag bit 5
 * (CAG_CONTAINER_FLAG_SHARE_ENVIRONMENT).
 *
 * The CLI acceptance harness packs this file as the payload at its own real
 * path (--input "<work>\share_on.exe=<this payload>"), with
 * --virtualize-writes, a data entry at <work>\probe.txt whose bytes differ from
 * the disk copy, and, in the share-on case, --share-virtual-environment.
 *
 *   <packed> <probe>            parent mode:
 *       prints PARENT_MODULE and PARENT_FILE (the container-carried file),
 *       checks that <probe>.parent does not exist yet, creates it at run time
 *       (only the store receives it), starts itself as `--child <probe>` with
 *       the caller's stdio, waits, and prints the child's exit code.
 *
 *   <packed> --child <probe>    child mode:
 *       prints CHILD_MODULE, CHILD_FILE and CHILD_PARENT -- the file the parent
 *       created after the container was loaded. With bit 5 the child is another
 *       copy of the stub and reads that file; with the bit clear it is the real
 *       packed image with a fresh, empty store and the file is missing.
 *
 * The paths are the same in both modes: the payload's virtual path is also its
 * real path, so the flag-off child can start from the disk image and the
 * flag-on child can match a container EXE entry (the payload itself) and attach.
 */

#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void to_wide(const char *text, wchar_t *out, size_t cch)
{
    out[0] = L'\0';
    if (!text || !text[0])
        return;
    MultiByteToWideChar(CP_ACP, 0, text, -1, out, (int)cch);
}

/* Reads a whole file and prints its bytes, trimmed of trailing CR/LF. */
static void print_file(const wchar_t *path, const char *label)
{
    HANDLE file;
    char text[512];
    DWORD got = 0;

    memset(text, 0, sizeof(text));
    file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                       OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        printf("%s=(missing:%lu)\n", label, (unsigned long)GetLastError());
        return;
    }
    if (!ReadFile(file, text, sizeof(text) - 1, &got, NULL))
        got = 0;
    CloseHandle(file);
    while (got > 0 && (text[got - 1] == '\n' || text[got - 1] == '\r'))
        text[--got] = '\0';
    printf("%s=%s\n", label, text);
}

static BOOL write_file(const wchar_t *path, const char *text)
{
    HANDLE file;
    DWORD written = 0;
    BOOL ok;

    file = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL,
                       NULL);
    if (file == INVALID_HANDLE_VALUE)
        return FALSE;
    ok = WriteFile(file, text, (DWORD)strlen(text), &written, NULL) &&
         written == strlen(text);
    CloseHandle(file);
    return ok;
}

/* Appends `text` to `cmd` with CommandLineToArgvW's quoting rules. */
static void append_quoted(wchar_t *cmd, size_t cch, const wchar_t *text)
{
    size_t used = wcslen(cmd);

#define PUT(ch)                          \
    do {                                 \
        if (used + 1 < cch)              \
            cmd[used++] = (ch);          \
        cmd[used] = L'\0';               \
    } while (0)

    PUT(L'"');
    while (*text) {
        size_t backslashes = 0;
        size_t i;

        while (*text == L'\\') {
            backslashes++;
            text++;
        }
        if (*text == L'"') {
            for (i = 0; i < backslashes * 2 + 1; i++)
                PUT(L'\\');
            PUT(L'"');
            text++;
        } else if (*text == L'\0') {
            for (i = 0; i < backslashes * 2; i++)
                PUT(L'\\');
        } else {
            for (i = 0; i < backslashes; i++)
                PUT(L'\\');
            PUT(*text);
            text++;
        }
    }
    PUT(L'"');
#undef PUT
}

int main(int argc, char **argv)
{
    wchar_t self[32768];
    wchar_t probe[MAX_PATH * 2];
    wchar_t parent_file[MAX_PATH * 2];

    setvbuf(stdout, NULL, _IONBF, 0);

    self[0] = L'\0';
    if (!GetModuleFileNameW(NULL, self, (DWORD)(sizeof(self) / sizeof(self[0]))))
        wcscpy_s(self, 32768, L"<error>");

    if (argc >= 3 && strcmp(argv[1], "--child") == 0) {
        to_wide(argv[2], probe, MAX_PATH * 2);
        swprintf_s(parent_file, MAX_PATH * 2, L"%ls.parent", probe);

        printf("CHILD_MODULE=%ls\n", self);
        print_file(probe, "CHILD_FILE");
        print_file(parent_file, "CHILD_PARENT");
        printf("CHILD_DONE\n");
        return 0;
    }

    if (argc < 2) {
        printf("usage: payload_share_child <probe-file> | --child <probe-file>\n");
        return 2;
    }

    to_wide(argv[1], probe, MAX_PATH * 2);
    swprintf_s(parent_file, MAX_PATH * 2, L"%ls.parent", probe);

    printf("PARENT_MODULE=%ls\n", self);
    print_file(probe, "PARENT_FILE");
    print_file(parent_file, "PARENT_PARENT_BEFORE");
    printf("PARENT_WROTE=%s\n", write_file(parent_file, "parent-write-ok") ? "ok" : "failed");

    {
        wchar_t cmd[8192];
        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
        DWORD exit_code = (DWORD)-1;
        wchar_t *mutable_cmd;

        memset(&si, 0, sizeof(si));
        si.cb = sizeof(si);
        if (out && out != INVALID_HANDLE_VALUE) {
            si.dwFlags = STARTF_USESTDHANDLES;
            si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
            si.hStdOutput = out;
            si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
        }

        cmd[0] = L'\0';
        append_quoted(cmd, 8192, self);
        wcscat_s(cmd, 8192, L" --child ");
        append_quoted(cmd, 8192, probe);

        mutable_cmd = _wcsdup(cmd);
        if (!mutable_cmd) {
            printf("PARENT_SPAWN_FAILED=0\n");
            return 1;
        }
        memset(&pi, 0, sizeof(pi));
        if (!CreateProcessW(self, mutable_cmd, NULL, NULL,
                            si.dwFlags == STARTF_USESTDHANDLES, 0, NULL, NULL, &si, &pi)) {
            printf("PARENT_SPAWN_FAILED=%lu\n", (unsigned long)GetLastError());
            free(mutable_cmd);
            return 1;
        }
        free(mutable_cmd);
        CloseHandle(pi.hThread);

        if (WaitForSingleObject(pi.hProcess, 60000) != WAIT_OBJECT_0) {
            TerminateProcess(pi.hProcess, (DWORD)-1);
            WaitForSingleObject(pi.hProcess, 5000);
        }
        GetExitCodeProcess(pi.hProcess, &exit_code);
        CloseHandle(pi.hProcess);
        printf("PARENT_SPAWN_EXIT=%ld\n", (long)exit_code);
    }

    printf("PARENT_DONE\n");
    return 0;
}
