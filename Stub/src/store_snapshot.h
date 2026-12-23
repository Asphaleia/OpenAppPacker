#ifndef CAG_STORE_SNAPSHOT_H
#define CAG_STORE_SNAPSHOT_H

/*
 * Store snapshot (container bit 5, stage 1b).
 *
 * cag_vfs / cag_reg are pointer graphs in this process's heap (cag_node holds
 * parent / first_child / next_sibling pointers and a data buffer; cag_key holds
 * its own pointer graph and values). Two processes at different load addresses
 * cannot read the same tree, so a child gets a *copy*: a versioned byte stream
 * the child replays into its own freshly built store. That is what "stage 1:
 * the environment as of spawn time" means, and it is why a write the parent
 * makes after the spawn is invisible to the child.
 *
 * Files are the exception once the live layer is attached (container bits 5 + 4
 * together): the child joins the same named shared-memory
 * arena instead of receiving a copy, so no file record is emitted and a parent's
 * later writes stay visible. With no live layer the file records are emitted
 * exactly as before -- that is the stage-1 behaviour and the fallback when the
 * arena cannot be created.
 *
 * Both functions are best effort by contract: a capture that fails or does not
 * fit returns an error and the caller spawns the child with the container-only
 * view; a restore that fails leaves the container view in place and logs. No
 * snapshot problem may ever fail a spawn or a launch.
 */

#include <windows.h>

#include "cagent/cag.h"
#include "cagent/reg.h"
#include "cagent/vfs.h"

/* A snapshot larger than this is not taken: a package that writes hundreds of
 * megabytes under write redirection must not pay for a copy of it on every
 * spawn. The spawn then hands the child the container-only view. */
#define CAG_SNAPSHOT_MAX_BYTES (16u * 1024u * 1024u)

/*
 * Serialises the visible store: every reachable file and directory (skipping
 * nodes that were unlinked), every registry key and value in both WOW64 views,
 * and the virtual-delete tombstones. *blob is a heap buffer the caller frees;
 * *size its byte count (0 when there is nothing to copy).
 *
 *   CAG_OK               *blob/*size are valid (possibly 0/NULL)
 *   CAG_ERR_NOT_SUPPORTED the stream would exceed CAG_SNAPSHOT_MAX_BYTES
 *   CAG_ERR_OUT_OF_MEMORY the buffer could not be allocated
 */
cag_result cag_store_snapshot_capture(cag_vfs *vfs, cag_reg *reg, void **blob,
                                      size_t *size);

/*
 * Replays a snapshot into a store that has already been populated from the
 * container, so the snapshot's entries win over the container's (it contains
 * everything the container had). Preserves file ids and timestamps, key and
 * value flags, and tombstones.
 *
 *   CAG_OK           everything replayed
 *   CAG_ERR_IO       the stream is not one of ours, or is truncated: the store
 *                    is left as the container built it
 */
cag_result cag_store_snapshot_restore(cag_vfs *vfs, cag_reg *reg, const void *blob,
                                      size_t size);

/* TRUE when the snapshot carries registry keys or values, so a child knows it
 * must build a registry store even when the container seeds none of its own. */
BOOL cag_store_snapshot_has_registry(const void *blob, size_t size);

#endif /* CAG_STORE_SNAPSHOT_H */
