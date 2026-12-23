/*
 * payload_dll_native.c -- native x64 DLL fixture for test_section.
 *
 * The point of the fixture is that the *real* Windows loader has to do the
 * work: a TLS callback (proving the TLS directory was processed), a TLS
 * variable (proving a TLS slot was allocated), DllMain (the real entry point
 * ran) and three exports.  Nothing here knows about CAgent.
 *
 * The TLS callback lives in .CRT$XLB, which is the documented place for
 * IMAGE_TLS_CALLBACK pointers.  /INCLUDE:_tls_used forces the linker to emit
 * the TLS directory even though this DLL only has one variable.
 */

#include <windows.h>

#ifdef _M_X64
#pragma comment(linker, "/INCLUDE:_tls_used")
#else
#pragma comment(linker, "/INCLUDE:__tls_used")
#endif

static volatile LONG g_tls_ran;
static volatile LONG g_dllmain_ran;
static volatile LONG g_tls_before_dllmain;

__declspec(thread) static int g_tls_value = 0x5A5A;

static VOID NTAPI cag_native_tls_callback(PVOID module, DWORD reason, PVOID reserved)
{
    (void)module;
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH)
        InterlockedExchange(&g_tls_ran, 1);
}

#pragma section(".CRT$XLB", read)
__declspec(allocate(".CRT$XLB"))
static PIMAGE_TLS_CALLBACK cag_native_tls_callback_ptr = cag_native_tls_callback;

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)instance;
    (void)reserved;

    if (reason == DLL_PROCESS_ATTACH) {
        InterlockedExchange(&g_tls_before_dllmain,
                            InterlockedCompareExchange(&g_tls_ran, 0, 0) ? 1 : 0);
        InterlockedExchange(&g_dllmain_ran, 1);
    }
    return TRUE;
}

__declspec(dllexport) int cag_native_add(int a, int b)
{
    return a + b;
}

__declspec(dllexport) int cag_native_tls_ran(void)
{
    return (int)InterlockedCompareExchange(&g_tls_ran, 0, 0);
}

__declspec(dllexport) int cag_native_dllmain_ran(void)
{
    return (int)InterlockedCompareExchange(&g_dllmain_ran, 0, 0);
}

/* 1 when the TLS callback ran before DllMain (the loader's order). */
__declspec(dllexport) int cag_native_tls_before_dllmain(void)
{
    return (int)InterlockedCompareExchange(&g_tls_before_dllmain, 0, 0);
}

/* Proves the loader allocated and initialised the TLS block. */
__declspec(dllexport) int cag_native_tls_value(void)
{
    return g_tls_value;
}
