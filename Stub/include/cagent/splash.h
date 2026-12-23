#ifndef CAG_SPLASH_H
#define CAG_SPLASH_H

/*
 * The splash screen a packed executable shows while its payload starts.
 *
 * cag_splash_show() returns as soon as its window thread is running: decoding
 * the image, creating the window and pumping its messages all happen off the
 * loader's thread, so a splash can never delay or block the payload. The
 * window is a layered popup with WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE, painted
 * with UpdateLayeredWindow() and shown with SWP_NOACTIVATE, so it takes no
 * focus, never appears in the taskbar and never counts as the payload's own
 * window.
 *
 * It hides itself when the timeout elapses, or -- when hide_on_window is set
 * -- when the first visible top-level window of this process appears. Closing
 * the handle (cag_splash_close) tears the window down from any thread and
 * waits for the window thread to exit; call it when the payload returns, so a
 * packed executable that exits early never leaves a splash behind.
 */

#include "cag.h"

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct cag_splash_opts {
    const void *image;   /* encoded PNG, owned by the caller until show returns */
    size_t image_size;
    uint32_t timeout_ms; /* auto-hide delay; 0 keeps it until the payload exits */
    BOOL hide_on_window; /* hide as soon as the payload shows its first window */
} cag_splash_opts;

typedef struct cag_splash cag_splash;

/*
 * Starts the splash window. The image must be a PNG (its signature is checked
 * here; the full decode runs on the window thread, and a corrupt image is
 * logged and leaves the payload running without a splash).
 *
 *   CAG_OK                *out owns the splash
 *   CAG_ERR_INVALID_ARG   no image / not a PNG
 *   CAG_ERR_OUT_OF_MEMORY allocation failed
 *   CAG_ERR_IO            the window thread could not be created
 */
cag_result cag_splash_show(const cag_splash_opts *opts, cag_splash **out);

/* Hides the splash (if it is still up) and releases it. NULL is a no-op. */
void cag_splash_close(cag_splash *splash);

#ifdef __cplusplus
}
#endif

#endif /* CAG_SPLASH_H */
