#ifndef CAG_ALLOC_H
#define CAG_ALLOC_H

/*
 * Allocation entry points used by the stub runtime.
 *
 * Every allocation the runtime performs on behalf of a payload goes through
 * cag_malloc/cag_calloc/cag_realloc so that one deterministic failure can be
 * injected at a known point: cag_alloc_fail_at(n) makes the n-th allocation
 * attempt (1-based) return NULL. The counters exist for the edge-case suite;
 * a shipped pack never touches them.
 *
 * The returned pointers are ordinary heap blocks: release them with free()
 * exactly like malloc's. No metadata is stored in front of the block, so a
 * pointer allocated here may be handed to any code that frees with free().
 */

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

void *cag_malloc(size_t bytes);
void *cag_calloc(size_t count, size_t bytes);
void *cag_realloc(void *block, size_t bytes);

/* Fail the `ordinal`-th allocation from now (1-based); 0 disarms. */
void cag_alloc_fail_at(long ordinal);
/* Allocation attempts observed since the last reset (armed or not). */
long cag_alloc_attempts(void);
/* Zero the attempt counter and disarm injection. */
void cag_alloc_reset(void);

#ifdef __cplusplus
}
#endif

#endif /* CAG_ALLOC_H */
