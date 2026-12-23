#include <windows.h>

__declspec(dllexport)
int cag_payload_add(int a, int b)
{
    return a + b;
}

__declspec(dllexport)
int cag_payload_mul(int a, int b)
{
    return a * b;
}

__declspec(dllexport)
const char *cag_payload_tag(void)
{
    return "payload-dll";
}

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)instance;
    (void)reason;
    (void)reserved;
    return TRUE;
}
