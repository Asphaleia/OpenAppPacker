/*
 * payload_cmdline.c -- prints the command line it was actually given.
 *
 * The overridden-command-line acceptance run packs this fixture with
 * --cmdline and runs the result twice with different outer arguments. Two
 * things are asserted from its output:
 *
 *   ARGV[i]  = <element>   every argv element, from CommandLineToArgvW
 *   CMDLINE  = <text>      GetCommandLineW() verbatim
 *
 * and, so the run also proves the virtual environment survived the override,
 * it reads an embedded file and prints what it got:
 *
 *   VFILE    = <contents>  the virtual file C:\cmdline-probe.txt
 *
 * Exits 0 when the virtual file was readable, 3 otherwise, so "the hooks were
 * still installed" is an exit code, not just a printed line.
 */

#include <windows.h>
#include <stdio.h>
#include <shellapi.h>

int main(int argc, char **argv)
{
    LPWSTR *wide_argv = NULL;
    int wide_count = 0;
    int i;

    printf("CMDLINE  = %ls\n", GetCommandLineW());

    wide_argv = CommandLineToArgvW(GetCommandLineW(), &wide_count);
    if (wide_argv) {
        for (i = 0; i < wide_count; i++)
            printf("ARGV[%d]  = %ls\n", i, wide_argv[i]);
        LocalFree(wide_argv);
    } else {
        printf("ARGV     = (CommandLineToArgvW failed)\n");
    }

    /* The CRT's own argv, for the record: argc/argv and the wide view above
     * must agree on the elements the payload actually received. */
    for (i = 0; i < argc; i++)
        printf("CRTARGV[%d] = %s\n", i, argv[i]);

    {
        HANDLE file = CreateFileW(L"C:\\cmdline-probe.txt", GENERIC_READ, FILE_SHARE_READ, NULL,
                                  OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        char text[256];
        DWORD got = 0;

        if (file == INVALID_HANDLE_VALUE) {
            printf("VFILE    = (missing, error %lu)\n", (unsigned long)GetLastError());
            printf("CMDLINE_PAYLOAD_FAIL\n");
            return 3;
        }
        memset(text, 0, sizeof(text));
        if (!ReadFile(file, text, sizeof(text) - 1, &got, NULL))
            got = 0;
        CloseHandle(file);
        while (got > 0 && (text[got - 1] == '\n' || text[got - 1] == '\r'))
            text[--got] = '\0';
        printf("VFILE    = %s\n", text);
    }

    printf("CMDLINE_PAYLOAD_OK\n");
    return 0;
}
