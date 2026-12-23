/*
 * test_splash.c -- the splash window itself: geometry, extended styles,
 * focus neutrality and lifetime.
 *
 * test_png.c proves the decoder; this suite drives the window module directly
 * so a packed executable's splash is covered without a packer. It builds a
 * 64x48 RGBA PNG in memory (stored DEFLATE blocks, no compressor), starts the
 * splash with a short timeout, finds the window by its registered class and
 * checks:
 *
 *   - GetWindowRect is exactly the image size, centred in the work area;
 *   - the extended styles carry WS_EX_LAYERED | WS_EX_TOOLWINDOW |
 *     WS_EX_NOACTIVATE | WS_EX_TOPMOST and never WS_EX_APPWINDOW;
 *   - GetForegroundWindow() is unchanged after the window becomes visible;
 *   - the window is gone once its timeout elapses, and cag_splash_close()
 *     afterwards is a no-op rather than a hang;
 *   - a second splash started with timeout 0 stays up until close;
 *   - hide_on_window drops the splash as soon as this process shows an
 *     ordinary top-level window.
 *
 * Every wait polls with a deadline, so a failure is reported as a failed
 * check instead of a hang. Runs in about two seconds on a normal desktop.
 */

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <stdint.h>

#include "cagent/cag.h"
#include "cagent/png.h"
#include "cagent/splash.h"

#define SPLASH_CLASS L"CAgentSplashWindow"
#define SPLASH_W 64u
#define SPLASH_H 48u
#define SPLASH_TIMEOUT_MS 800u

static int g_checks;
static int g_fail;

static void ok(const char *name)
{
    g_checks++;
    printf("PASS %s\n", name);
    fflush(stdout);
}

static void failf(const char *name, const char *fmt, ...)
{
    va_list ap;

    g_checks++;
    g_fail++;
    printf("FAIL %s: ", name);
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    printf("\n");
    fflush(stdout);
}

static void chk_true(const char *name, BOOL cond, const char *detail)
{
    if (cond)
        ok(name);
    else
        failf(name, "%s", detail ? detail : "condition is false");
}

static void chk_result(const char *name, cag_result got, cag_result want)
{
    if (got == want)
        ok(name);
    else
        failf(name, "cag_result %d, expected %d", (int)got, (int)want);
}

static void chk_long(const char *name, long got, long want)
{
    if (got == want)
        ok(name);
    else
        failf(name, "got %ld, expected %ld", got, want);
}

/* --------------------------------------------------------------- PNG bytes */

typedef struct blob {
    unsigned char *data;
    size_t size;
    size_t cap;
} blob;

static BOOL blob_put(blob *b, const void *data, size_t size)
{
    if (b->size + size > b->cap) {
        size_t cap = b->cap ? b->cap : 1024;
        unsigned char *grown;

        while (cap < b->size + size)
            cap *= 2;
        grown = (unsigned char *)realloc(b->data, cap);
        if (!grown)
            return FALSE;
        b->data = grown;
        b->cap = cap;
    }
    if (size)
        memcpy(b->data + b->size, data, size);
    b->size += size;
    return TRUE;
}

static void blob_free(blob *b)
{
    free(b->data);
    b->data = NULL;
    b->size = 0;
    b->cap = 0;
}

static uint32_t crc32_update(uint32_t crc, const unsigned char *data, size_t size)
{
    size_t i;
    unsigned bit;

    crc = ~crc;
    for (i = 0; i < size; i++) {
        crc ^= data[i];
        for (bit = 0; bit < 8; bit++)
            crc = (crc & 1u) ? 0xedb88320u ^ (crc >> 1) : crc >> 1;
    }
    return ~crc;
}

static uint32_t adler32_of(const unsigned char *data, size_t size)
{
    uint32_t a = 1;
    uint32_t b = 0;
    size_t i;

    for (i = 0; i < size; i++) {
        a = (a + data[i]) % 65521u;
        b = (b + a) % 65521u;
    }
    return (b << 16) | a;
}

static BOOL png_chunk(blob *out, const char *type, const void *data, size_t size)
{
    unsigned char head[8];
    unsigned char crc_bytes[4];
    uint32_t crc;

    head[0] = (unsigned char)(size >> 24);
    head[1] = (unsigned char)(size >> 16);
    head[2] = (unsigned char)(size >> 8);
    head[3] = (unsigned char)size;
    memcpy(head + 4, type, 4);
    if (!blob_put(out, head, sizeof(head)) || !blob_put(out, data, size))
        return FALSE;

    crc = crc32_update(0, (const unsigned char *)type, 4);
    if (size)
        crc = crc32_update(crc, (const unsigned char *)data, size);
    crc_bytes[0] = (unsigned char)(crc >> 24);
    crc_bytes[1] = (unsigned char)(crc >> 16);
    crc_bytes[2] = (unsigned char)(crc >> 8);
    crc_bytes[3] = (unsigned char)crc;
    return blob_put(out, crc_bytes, sizeof(crc_bytes));
}

/* A zlib stream of one stored DEFLATE block (input < 64 KiB). */
static BOOL zlib_stored(blob *out, const unsigned char *raw, size_t size)
{
    unsigned char header[2] = { 0x78, 0x01 };
    unsigned char block[5];
    unsigned char trailer[4];
    uint32_t adler = adler32_of(raw, size);

    if (size > 65535u)
        return FALSE;
    block[0] = 1; /* BFINAL, stored */
    block[1] = (unsigned char)(size & 0xffu);
    block[2] = (unsigned char)(size >> 8);
    block[3] = (unsigned char)(~size & 0xffu);
    block[4] = (unsigned char)((~size >> 8) & 0xffu);
    trailer[0] = (unsigned char)(adler >> 24);
    trailer[1] = (unsigned char)(adler >> 16);
    trailer[2] = (unsigned char)(adler >> 8);
    trailer[3] = (unsigned char)adler;

    return blob_put(out, header, sizeof(header)) && blob_put(out, block, sizeof(block)) &&
           blob_put(out, raw, size) && blob_put(out, trailer, sizeof(trailer));
}

/* RGBA image whose pixels encode their own coordinates. */
static BOOL png_build(blob *out, unsigned width, unsigned height)
{
    static const unsigned char signature[8] = { 0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n' };
    unsigned char ihdr[13];
    unsigned char *raw;
    size_t stride = (size_t)width * 4u + 1u;
    unsigned char *pixel;
    blob stream = { 0, 0, 0 };
    unsigned x;
    unsigned y;
    BOOL built;

    raw = (unsigned char *)malloc(stride * height);
    if (!raw)
        return FALSE;
    for (y = 0; y < height; y++) {
        pixel = raw + (size_t)y * stride;
        *pixel++ = 0; /* filter: None */
        for (x = 0; x < width; x++) {
            *pixel++ = (unsigned char)(x * 4u);
            *pixel++ = (unsigned char)(y * 5u);
            *pixel++ = 128;
            *pixel++ = 255;
        }
    }

    ihdr[0] = (unsigned char)(width >> 24);
    ihdr[1] = (unsigned char)(width >> 16);
    ihdr[2] = (unsigned char)(width >> 8);
    ihdr[3] = (unsigned char)width;
    ihdr[4] = (unsigned char)(height >> 24);
    ihdr[5] = (unsigned char)(height >> 16);
    ihdr[6] = (unsigned char)(height >> 8);
    ihdr[7] = (unsigned char)height;
    ihdr[8] = 8;  /* bit depth */
    ihdr[9] = 6;  /* colour type: RGBA */
    ihdr[10] = 0; /* compression */
    ihdr[11] = 0; /* filter */
    ihdr[12] = 0; /* interlace */

    built = blob_put(out, signature, sizeof(signature)) &&
            png_chunk(out, "IHDR", ihdr, sizeof(ihdr)) &&
            zlib_stored(&stream, raw, stride * height) &&
            png_chunk(out, "IDAT", stream.data, stream.size) &&
            png_chunk(out, "IEND", NULL, 0);
    blob_free(&stream);
    free(raw);
    return built;
}

/* ------------------------------------------------------------- window glue */

typedef BOOL(WINAPI *PFN_SetThreadDpiAwarenessContext)(HANDLE);

/*
 * The splash thread asks for per-monitor awareness so the image appears at its
 * native pixel size. The test thread asks for the same context, otherwise
 * GetWindowRect on a scaled display would return virtualized coordinates and
 * the size assertion would compare pixels with points.
 */
static void use_physical_pixels(void)
{
    HMODULE user32 = GetModuleHandleW(L"user32.dll");
    PFN_SetThreadDpiAwarenessContext set_context;

    if (!user32)
        return;
    set_context = (PFN_SetThreadDpiAwarenessContext)(void *)GetProcAddress(
        user32, "SetThreadDpiAwarenessContext");
    if (set_context)
        set_context((HANDLE)(LONG_PTR)-4); /* DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 */
}

/* Pumps this thread's queue until the deadline; other threads do the work. */
static void pump_until(ULONGLONG deadline)
{
    MSG message;

    for (;;) {
        while (PeekMessageW(&message, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
        if (GetTickCount64() >= deadline)
            return;
        Sleep(10);
    }
}

static HWND find_splash_window(void)
{
    HWND hwnd = NULL;
    DWORD pid = 0;

    for (;;) {
        hwnd = FindWindowExW(NULL, hwnd, SPLASH_CLASS, NULL);
        if (!hwnd)
            return NULL;
        GetWindowThreadProcessId(hwnd, &pid);
        if (pid == GetCurrentProcessId())
            return hwnd;
    }
}

static HWND wait_splash_window(DWORD timeout_ms)
{
    ULONGLONG deadline = GetTickCount64() + timeout_ms;

    for (;;) {
        HWND hwnd = find_splash_window();

        if (hwnd && IsWindowVisible(hwnd))
            return hwnd;
        if (GetTickCount64() >= deadline)
            return hwnd;
        pump_until(GetTickCount64() + 10);
    }
}

static BOOL wait_window_gone(HWND hwnd, DWORD timeout_ms)
{
    ULONGLONG deadline = GetTickCount64() + timeout_ms;

    while (IsWindow(hwnd)) {
        if (GetTickCount64() >= deadline)
            return FALSE;
        pump_until(GetTickCount64() + 10);
    }
    return TRUE;
}

/* ------------------------------------------------ payload-window fixture */

static LRESULT CALLBACK payload_proc(HWND hwnd, UINT message, WPARAM wparam, LPARAM lparam)
{
    return DefWindowProcW(hwnd, message, wparam, lparam);
}

static HWND create_payload_window(void)
{
    WNDCLASSEXW wc;
    HWND hwnd;
    HINSTANCE instance = GetModuleHandleW(NULL);

    memset(&wc, 0, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = payload_proc;
    wc.hInstance = instance;
    wc.lpszClassName = L"CagSplashTestPayload";
    RegisterClassExW(&wc); /* an existing class from an earlier test is fine */

    hwnd = CreateWindowExW(0, wc.lpszClassName, L"", WS_POPUP, 20, 20, 120, 80,
                           NULL, NULL, instance, NULL);
    if (hwnd)
        ShowWindow(hwnd, SW_SHOWNOACTIVATE);
    return hwnd;
}

/* ------------------------------------------------------------------- main */

int main(void)
{
    blob png = { 0, 0, 0 };
    cag_png *decoded = NULL;
    cag_splash_opts opts;
    cag_splash *splash = NULL;
    cag_result rc;
    RECT work;
    int expect_x;
    int expect_y;
    HWND foreground;
    HWND hwnd;
    RECT rect;
    LONG_PTR style;
    LONG_PTR exstyle;

    printf("CAgent splash window test\n");
    fflush(stdout);

    use_physical_pixels();

    /* 1. API guards: nothing is created without a real PNG. */
    rc = cag_splash_show(NULL, &splash);
    chk_result("reject-null-opts", rc, CAG_ERR_INVALID_ARG);
    chk_true("reject-null-opts-no-handle", splash == NULL, "splash handle was set");

    memset(&opts, 0, sizeof(opts));
    opts.image = "not a png";
    opts.image_size = 9;
    rc = cag_splash_show(&opts, &splash);
    chk_result("reject-foreign-image", rc, CAG_ERR_INVALID_ARG);

    /* 2. A known 64x48 image. */
    chk_true("png-built", png_build(&png, SPLASH_W, SPLASH_H), "could not build the PNG");
    rc = cag_png_decode(png.data, png.size, &decoded);
    chk_result("png-decodes", rc, CAG_OK);
    chk_true("png-dimensions",
             decoded && cag_png_width(decoded) == SPLASH_W && cag_png_height(decoded) == SPLASH_H,
             "decoded image is not 64x48");

    /* 3. Show it with a timeout and inspect the live window. */
    memset(&opts, 0, sizeof(opts));
    opts.image = png.data;
    opts.image_size = png.size;
    opts.timeout_ms = SPLASH_TIMEOUT_MS;

    foreground = GetForegroundWindow();
    rc = cag_splash_show(&opts, &splash);
    chk_result("show-timeout-splash", rc, CAG_OK);
    chk_true("show-returns-handle", splash != NULL, "cag_splash_show returned no handle");

    hwnd = wait_splash_window(4000);
    chk_true("timeout-window-visible", hwnd != NULL && IsWindowVisible(hwnd),
             "the splash window did not become visible");
    /* Let a delayed activation, if there were one, happen before the check. */
    pump_until(GetTickCount64() + 150);
    chk_true("foreground-unchanged", GetForegroundWindow() == foreground,
             "showing the splash changed the foreground window");

    if (hwnd) {
        GetWindowRect(hwnd, &rect);
        chk_long("window-width", rect.right - rect.left, (long)SPLASH_W);
        chk_long("window-height", rect.bottom - rect.top, (long)SPLASH_H);

        if (SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0)) {
            expect_x = work.left + ((work.right - work.left) - (int)SPLASH_W) / 2;
            expect_y = work.top + ((work.bottom - work.top) - (int)SPLASH_H) / 2;
            if (expect_x < work.left)
                expect_x = work.left;
            if (expect_y < work.top)
                expect_y = work.top;
            chk_long("window-x", rect.left, (long)expect_x);
            chk_long("window-y", rect.top, (long)expect_y);
        } else {
            failf("window-x", "SPI_GETWORKAREA failed (%lu)", (unsigned long)GetLastError());
        }

        style = GetWindowLongPtrW(hwnd, GWL_STYLE);
        chk_true("style-popup", (style & WS_POPUP) != 0, "WS_POPUP is not set");

        exstyle = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
        chk_true("exstyle-layered", (exstyle & WS_EX_LAYERED) != 0, "WS_EX_LAYERED is not set");
        chk_true("exstyle-toolwindow", (exstyle & WS_EX_TOOLWINDOW) != 0,
                 "WS_EX_TOOLWINDOW is not set");
        chk_true("exstyle-noactivate", (exstyle & WS_EX_NOACTIVATE) != 0,
                 "WS_EX_NOACTIVATE is not set");
        chk_true("exstyle-topmost", (exstyle & WS_EX_TOPMOST) != 0, "WS_EX_TOPMOST is not set");
        chk_true("exstyle-not-appwindow", (exstyle & WS_EX_APPWINDOW) == 0,
                 "WS_EX_APPWINDOW is set");
    } else {
        failf("window-geometry", "no window to measure");
    }

    chk_true("timeout-hides-window", hwnd != NULL && wait_window_gone(hwnd, 4000),
             "the splash window outlived its timeout");
    cag_splash_close(splash); /* already hidden: must not block or crash */
    splash = NULL;
    ok("close-after-timeout");

    /* 4. timeout 0 keeps the splash up; close tears it down. */
    memset(&opts, 0, sizeof(opts));
    opts.image = png.data;
    opts.image_size = png.size;
    opts.timeout_ms = 0;
    rc = cag_splash_show(&opts, &splash);
    chk_result("show-persistent-splash", rc, CAG_OK);
    hwnd = wait_splash_window(4000);
    chk_true("persistent-window-visible", hwnd != NULL && IsWindowVisible(hwnd),
             "a timeout-0 splash did not appear");
    if (hwnd)
        chk_true("persistent-window-not-hidden", !wait_window_gone(hwnd, 400),
                 "a timeout-0 splash hid by itself");
    cag_splash_close(splash);
    splash = NULL;
    chk_true("close-hides-window", hwnd != NULL && wait_window_gone(hwnd, 3000),
             "cag_splash_close left the window behind");

    /* 5. hide_on_window: an ordinary top-level window of this process ends it. */
    memset(&opts, 0, sizeof(opts));
    opts.image = png.data;
    opts.image_size = png.size;
    opts.timeout_ms = 0;
    opts.hide_on_window = TRUE;
    rc = cag_splash_show(&opts, &splash);
    chk_result("show-hide-on-window-splash", rc, CAG_OK);
    hwnd = wait_splash_window(4000);
    chk_true("hide-on-window-visible-first", hwnd != NULL && IsWindowVisible(hwnd),
             "the hide-on-window splash did not appear");
    {
        HWND payload = create_payload_window();

        chk_true("payload-window-created", payload != NULL && IsWindowVisible(payload),
                 "could not create the payload window");
        chk_true("hide-on-window-hides", hwnd != NULL && wait_window_gone(hwnd, 3000),
                 "the splash ignored the payload's window");
        if (payload)
            DestroyWindow(payload);
    }
    cag_splash_close(splash);
    splash = NULL;
    ok("close-after-hide-on-window");

    cag_png_free(decoded);
    blob_free(&png);

    if (g_fail == 0) {
        printf("\nALL PASS (%d checks)\n", g_checks);
        return 0;
    }
    printf("\nFAILURES: %d of %d checks\n", g_fail, g_checks);
    return 1;
}
