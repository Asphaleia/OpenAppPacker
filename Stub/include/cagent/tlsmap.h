#ifndef CAG_TLSMAP_H
#define CAG_TLSMAP_H

/*
 * Buffer-based manual PE mapper (adaptation of Loademall/TLSHookMapper.c).
 *
 * Maps a PE image that already lives in memory into freshly allocated pages of
 * the current process, applies base relocations, resolves the import table
 * against the host process, fixes section permissions, and runs the image's
 * TLS callbacks once (DLL_PROCESS_ATTACH) at load time and once
 * (DLL_PROCESS_DETACH) at free time.
 *
 * No process is created, no other process is touched and nothing is written to
 * disk: the mapped image keeps whatever virtual_path the caller reports.
 */

#include "cag.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct cag_tlsmap cag_tlsmap;

/*
 * Map an image from a caller-owned buffer. The buffer is copied, it may be
 * freed as soon as the call returns. virtual_path is only used for logging and
 * as argv[0] when the entry point is invoked.
 */
cag_result cag_tlsmap_load(const void *image, size_t size,
                           const wchar_t *virtual_path, cag_tlsmap **out);

void  *cag_tlsmap_base(const cag_tlsmap *map);   /* mapped image base      */
size_t cag_tlsmap_size(const cag_tlsmap *map);   /* SizeOfImage            */
int    cag_tlsmap_is_dll(const cag_tlsmap *map);

/* Raw AddressOfEntryPoint (NULL when the image has none). */
void  *cag_tlsmap_entry(const cag_tlsmap *map);

/*
 * Invoke the image entry point with the entry signature implied by the PE
 * (DllMain for DLLs, WinMainCRTStartup-style for GUI subsystem, main-style for
 * console subsystem). Returns the value produced by the image.
 */
int cag_tlsmap_call_entry(cag_tlsmap *map, int argc, char **argv);

/* Run TLS callbacks with DLL_PROCESS_DETACH, then release the image pages. */
void cag_tlsmap_free(cag_tlsmap *map);

#ifdef __cplusplus
}
#endif

#endif /* CAG_TLSMAP_H */
