#include <stdio.h>
#include <windows.h>

int main(int argc, char **argv)
{
    wchar_t wpath[MAX_PATH] = {0};
    char path[MAX_PATH] = {0};
    DWORD n;

    (void)argc;
    (void)argv;

    n = GetModuleFileNameW(NULL, wpath, MAX_PATH);
    if (n > 0) {
        WideCharToMultiByte(CP_ACP, 0, wpath, -1, path, MAX_PATH, NULL, NULL);
    }

    printf("PAYLOAD_EXE_RUNNING\n");
    printf("PAYLOAD_IMAGE_PATH=%s\n", path[0] ? path : "<none>");
    printf("PAYLOAD_OK\n");
    return 0;
}
