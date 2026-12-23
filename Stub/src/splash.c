/*
 * splash.c -- the image a packed executable shows while its payload starts.
 *
 * Everything runs on a thread of its own: the loader hands over the encoded
 * image and gets control back immediately, so a slow decode or a stuck window
 * can never delay the payload. The thread decodes the PNG, builds a 32-bit
 * premultiplied DIB section and paints it with UpdateLayeredWindow(), which
 * needs no WM_PAINT handler, honours the image's alpha and -- with
 * WS_EX_NOACTIVATE plus SWP_NOACTIVATE -- never activates the window.
 *
 * Hiding is driven from the same thread's message queue: one timer for the
 * timeout and, when asked for, a second timer that polls the process's own
 * top-level windows every 100 ms. A poll rather than a WinEvent hook because
 * the payload may pump messages on any thread (or none at all), and a hook
 * would then need the splash thread to own a message loop to receive it; the
 * poll works no matter what the payload does. Tool windows are ignored: they
 * are helper UI, not the window the payload is showing the user.
 */

#include <windows.h>
#include <stdlib.h>
#include <string.h>

#include "cagent/splash.h"
#include "cagent/png.h"
#include "cagent/cag_alloc.h"

#define CAG_SPLASH_CLASS      L"CAgentSplashWindow"
#define CAG_SPLASH_TIMER_HIDE 1
#define CAG_SPLASH_TIMER_WATCH 2
#define CAG_SPLASH_WATCH_MS   100u

struct cag_splash {
    void *image;
    size_t image_size;
    uint32_t timeout_ms;
    BOOL hide_on_window;
    HANDLE thread;
    PVOID volatile window; /* HWND once it exists */
    volatile LONG stop;    /* set by cag_splash_close() */
};

/*
 * Physical pixels for the splash thread only. A packed executable keeps
 * whatever DPI awareness its payload expects, but the splash is an image
 * shown at its native size, so the thread asks for per-monitor awareness
 * (thread-scoped, Windows 10 1607+; older systems simply stay virtualized).
 */
static void splash_use_physical_pixels(void)
{
    typedef BOOL(WINAPI * set_thread_context)(HANDLE);
    HMODULE user32 = GetModuleHandleW(L"user32.dll");
    set_thread_context set_context;

    if (!user32)
        return;
    set_context = (set_thread_context)(void *)GetProcAddress(user32, "SetThreadDpiAwarenessContext");
    if (set_context) {
        /* DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 is the pseudo-handle -4. */
        set_context((HANDLE)(LONG_PTR)-4);
    }
}

/* ------------------------------------------------------------------ window */

typedef struct splash_scan {
    DWORD pid;
    HWND splash;
    BOOL found;
} splash_scan;

static BOOL CALLBACK splash_scan_window(HWND hwnd, LPARAM param)
{
    splash_scan *scan = (splash_scan *)param;
    DWORD pid = 0;
    RECT rect;

    if (hwnd == scan->splash || !IsWindowVisible(hwnd))
        return TRUE;
    GetWindowThreadProcessId(hwnd, &pid);
    if (pid != scan->pid)
        return TRUE;
    if (GetWindowLongW(hwnd, GWL_EXSTYLE) & WS_EX_TOOLWINDOW)
        return TRUE;
    if (!GetWindowRect(hwnd, &rect) || rect.right <= rect.left || rect.bottom <= rect.top)
        return TRUE;
    scan->found = TRUE;
    return FALSE;
}

/* TRUE when this process has put a window of its own on screen. */
static BOOL splash_payload_window(HWND splash)
{
    splash_scan scan;

    scan.pid = GetCurrentProcessId();
    scan.splash = splash;
    scan.found = FALSE;
    EnumWindows(splash_scan_window, (LPARAM)&scan);
    return scan.found;
}

static LRESULT CALLBACK splash_proc(HWND hwnd, UINT message, WPARAM wparam, LPARAM lparam)
{
    switch (message) {
    case WM_TIMER:
        if (wparam == CAG_SPLASH_TIMER_HIDE) {
            cag_log("splash: hidden after its timeout");
            DestroyWindow(hwnd);
        } else if (wparam == CAG_SPLASH_TIMER_WATCH && splash_payload_window(hwnd)) {
            cag_log("splash: hidden, the payload shows a window");
            DestroyWindow(hwnd);
        }
        return 0;
    case WM_CLOSE:
        DestroyWindow(hwnd);
        return 0;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    default:
        return DefWindowProcW(hwnd, message, wparam, lparam);
    }
}

/*
 * Moves the decoded RGBA into a top-down 32-bit DIB section. A layered window
 * with ULW_ALPHA wants premultiplied BGRA, so every colour is scaled by its
 * alpha and the channels are swapped.
 */
static void splash_fill_bitmap(unsigned char *dst, const unsigned char *src, size_t pixels)
{
    size_t i;

    for (i = 0; i < pixels; i++) {
        unsigned alpha = src[i * 4 + 3];

        dst[i * 4 + 0] = (unsigned char)(src[i * 4 + 2] * alpha / 255u);
        dst[i * 4 + 1] = (unsigned char)(src[i * 4 + 1] * alpha / 255u);
        dst[i * 4 + 2] = (unsigned char)(src[i * 4 + 0] * alpha / 255u);
        dst[i * 4 + 3] = (unsigned char)alpha;
    }
}

static DWORD WINAPI splash_thread(void *param)
{
    cag_splash *splash = (cag_splash *)param;
    cag_png *png = NULL;
    BITMAPINFO info;
    WNDCLASSEXW wc;
    HWND hwnd;
    HDC screen = NULL;
    HDC memory = NULL;
    HBITMAP bitmap = NULL;
    HBITMAP previous = NULL;
    void *bits = NULL;
    RECT work;
    POINT target;
    SIZE size;
    POINT source;
    BLENDFUNCTION blend;
    unsigned width;
    unsigned height;
    int x;
    int y;

    splash_use_physical_pixels();

    if (cag_png_decode(splash->image, splash->image_size, &png) != CAG_OK) {
        cag_log("splash: the embedded image could not be decoded");
        return 0;
    }
    width = cag_png_width(png);
    height = cag_png_height(png);

    memset(&info, 0, sizeof(info));
    info.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    info.bmiHeader.biWidth = (LONG)width;
    info.bmiHeader.biHeight = -(LONG)height; /* top-down */
    info.bmiHeader.biPlanes = 1;
    info.bmiHeader.biBitCount = 32;
    info.bmiHeader.biCompression = BI_RGB;
    info.bmiHeader.biSizeImage = 0;
    info.bmiHeader.biXPelsPerMeter = 0;
    info.bmiHeader.biYPelsPerMeter = 0;
    info.bmiHeader.biClrUsed = 0;
    info.bmiHeader.biClrImportant = 0;

    screen = GetDC(NULL);
    if (!screen)
        goto done;
    memory = CreateCompatibleDC(screen);
    if (!memory)
        goto done;
    bitmap = CreateDIBSection(screen, &info, DIB_RGB_COLORS, &bits, NULL, 0);
    if (!bitmap || !bits)
        goto done;
    previous = (HBITMAP)SelectObject(memory, bitmap);
    splash_fill_bitmap((unsigned char *)bits, cag_png_pixels(png), (size_t)width * height);

    if (!SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0))
        SetRect(&work, 0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN));
    x = work.left + ((work.right - work.left) - (int)width) / 2;
    y = work.top + ((work.bottom - work.top) - (int)height) / 2;
    if (x < work.left)
        x = work.left;
    if (y < work.top)
        y = work.top;

    memset(&wc, 0, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = splash_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = CAG_SPLASH_CLASS;
    RegisterClassExW(&wc); /* an existing class from an earlier splash is fine */

    hwnd = CreateWindowExW(WS_EX_LAYERED | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_TOPMOST,
                           CAG_SPLASH_CLASS, L"", WS_POPUP, x, y, (int)width, (int)height, NULL,
                           NULL, wc.hInstance, NULL);
    if (!hwnd) {
        cag_log("splash: CreateWindowExW failed (%lu)", (unsigned long)GetLastError());
        goto done;
    }

    target.x = x;
    target.y = y;
    size.cx = (LONG)width;
    size.cy = (LONG)height;
    source.x = 0;
    source.y = 0;
    blend.BlendOp = AC_SRC_OVER;
    blend.BlendFlags = 0;
    blend.SourceConstantAlpha = 255;
    blend.AlphaFormat = AC_SRC_ALPHA;
    if (!UpdateLayeredWindow(hwnd, screen, &target, &size, memory, &source, 0, &blend, ULW_ALPHA)) {
        cag_log("splash: UpdateLayeredWindow failed (%lu)", (unsigned long)GetLastError());
        DestroyWindow(hwnd);
        goto done;
    }

    /* SWP_NOACTIVATE, not ShowWindow: the first ShowWindow of a process is
     * overridden by STARTUPINFO's wShowWindow (a launcher may start the packed
     * exe hidden), while a positioned show always shows. */
    SetWindowPos(hwnd, HWND_TOPMOST, x, y, (int)width, (int)height,
                 SWP_NOACTIVATE | SWP_SHOWWINDOW);
    InterlockedExchangePointer(&splash->window, hwnd);

    if (InterlockedCompareExchange(&splash->stop, 0, 0)) {
        DestroyWindow(hwnd);
        goto done;
    }

    cag_log("splash: %ux%u at (%d,%d), %lu ms%s", width, height, x, y,
            (unsigned long)splash->timeout_ms, splash->hide_on_window ? ", hide-on-window" : "");
    if (splash->timeout_ms)
        SetTimer(hwnd, CAG_SPLASH_TIMER_HIDE, splash->timeout_ms, NULL);
    if (splash->hide_on_window)
        SetTimer(hwnd, CAG_SPLASH_TIMER_WATCH, CAG_SPLASH_WATCH_MS, NULL);

    for (;;) {
        MSG message;
        BOOL got = GetMessageW(&message, NULL, 0, 0);

        if (got <= 0)
            break;
        TranslateMessage(&message);
        DispatchMessageW(&message);
    }

done:
    InterlockedExchangePointer(&splash->window, NULL); /* no stale handle for close */
    if (bitmap) {
        if (memory && previous)
            SelectObject(memory, previous);
        DeleteObject(bitmap);
    }
    if (memory)
        DeleteDC(memory);
    if (screen)
        ReleaseDC(NULL, screen);
    cag_png_free(png);
    return 0;
}

/* -------------------------------------------------------------------- api */

cag_result cag_splash_show(const cag_splash_opts *opts, cag_splash **out)
{
    static const unsigned char signature[8] = { 0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n' };
    cag_splash *splash;
    int i;

    if (out)
        *out = NULL;
    if (!out || !opts || !opts->image || opts->image_size < sizeof(signature))
        return CAG_ERR_INVALID_ARG;
    for (i = 0; i < (int)sizeof(signature); i++) {
        if (((const unsigned char *)opts->image)[i] != signature[i])
            return CAG_ERR_INVALID_ARG;
    }

    splash = (cag_splash *)cag_calloc(1, sizeof(*splash));
    if (!splash)
        return CAG_ERR_OUT_OF_MEMORY;
    splash->image = cag_malloc(opts->image_size);
    if (!splash->image) {
        free(splash);
        return CAG_ERR_OUT_OF_MEMORY;
    }
    memcpy(splash->image, opts->image, opts->image_size);
    splash->image_size = opts->image_size;
    splash->timeout_ms = opts->timeout_ms;
    splash->hide_on_window = opts->hide_on_window;

    splash->thread = CreateThread(NULL, 0, splash_thread, splash, 0, NULL);
    if (!splash->thread) {
        cag_log("splash: CreateThread failed (%lu)", (unsigned long)GetLastError());
        free(splash->image);
        free(splash);
        return CAG_ERR_IO;
    }
    *out = splash;
    return CAG_OK;
}

void cag_splash_close(cag_splash *splash)
{
    HWND hwnd;

    if (!splash)
        return;
    InterlockedExchange(&splash->stop, 1);
    hwnd = (HWND)InterlockedCompareExchangePointer(&splash->window, NULL, NULL);
    if (hwnd)
        PostMessageW(hwnd, WM_CLOSE, 0, 0);
    if (WaitForSingleObject(splash->thread, 5000) != WAIT_OBJECT_0) {
        /* The thread may still read the splash: leaking it is the only safe
         * move left, and process exit follows shortly anyway. */
        cag_log("splash: the window thread did not stop");
        return;
    }
    CloseHandle(splash->thread);
    free(splash->image);
    free(splash);
}
