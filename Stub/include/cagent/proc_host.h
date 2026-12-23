#ifndef CAG_PROC_HOST_H
#define CAG_PROC_HOST_H

/*
 * Child processes: the launcher and child halves of the self re-exec.
 *
 * Two container flags share this one hand-off, because they are the same
 * mechanism seen from two ends:
 *
 *   bit 4 (RUN_AS_VIRTUAL_EXE) -- "run packed exe in virtual environment".
 *     The packed exe the OS started is not the process that runs the payload.
 *     It becomes a launcher: it builds one pagefile-backed section holding the
 *     packed image (the whole file, container included), its already-expanded
 *     command line and the header flags, creates a suspended copy of itself
 *     with the section name in the child's environment, and waits for it. The
 *     child re-enters main(), finds the marker, copies the image out of the
 *     section, runs the same fail-closed container scan and then the same
 *     run_packed() the default path uses -- so it builds its own store,
 *     installs the same hooks and maps the payload with tlsmap in its own
 *     address space.
 *
 *   bit 5 (SHARE_ENVIRONMENT) -- "share the virtual environment with child
 *     processes". A payload that spawns an image the container itself carries
 *     gets another copy of this stub through the same section, with mode =
 *     SPAWN, the path to run, a snapshot of the registry and the tombstones, and
 *     the id of the live writable layer. With write
 *     redirection on, that layer is one named shared-memory section every
 *     participant maps, so the files the parent writes -- before or after the
 *     child started -- are the files the child reads, and the child's writes are
 *     the parent's. Without it (or with CAG_SHARE_LIVE=0) the child gets a copy
 *     of the store at spawn and its writes stay its own. Every child that cannot
 *     be attached -- an image the container does not carry, a name on the deny
 *     list, a hand-off that cannot be built or verified -- is created by the
 *     original CreateProcess with the caller's arguments untouched.
 *
 * Nothing is injected into another process and no remote thread is used: the
 * child is our own stub, already running our code. No payload byte ever
 * reaches the disk; the section is pagefile-backed, one-shot, and removed from
 * the child's environment as soon as it has been read.
 *
 * The appended fields keep the launcher blob append-only: a version 1 blob (bit
 * 4 alone) still decodes, and its missing tail means mode = ROOT, no snapshot,
 * no image path -- exactly the behaviour it was written for.
 */

#include "cag.h"
#include "container_read.h"
#include "reg.h"
#include "vfs.h"

#ifdef __cplusplus
extern "C" {
#endif

/* The environment variable that carries the section name to the child. */
#define CAG_VPROC_ENV L"CAG_CHILD_CONFIG"

/* How a child came to exist. */
#define CAG_CHILD_MODE_ROOT  1u /* bit 4: the launcher re-exec'd the packed exe */
#define CAG_CHILD_MODE_SPAWN 2u /* bit 5: a payload spawned an embedded image */

/* What image a SPAWN child must run. */
#define CAG_CHILD_IMAGE_PAYLOAD 0u /* the container's payload entry (mode ROOT) */
#define CAG_CHILD_IMAGE_STORE   1u /* a container EXE entry, by virtual path */

/* A child this many generations deep does not attach its own children: the
 * snapshot chain is bounded here rather than by the payload's patience.
 * Generation 0 is the payload the OS started; a spawn child of it is 1. */
#define CAG_SPAWN_MAX_DEPTH 8u

/* Canonical-path buffer size the spawn path uses. */
#define CAG_SPAWN_PATH_CHARS 1024

/* Characters in a launch-object section name (Local\cagent-vproc-<pid>-...). */
#define CAG_VPROC_NAME_CHARS 512

/*
 * Launches the virtual process for a packed image that asked for it.
 *
 *   image, image_size   the whole packed file (PE prefix + container)
 *   container           the scanned container of that image
 *   command_line        the payload command line, already token-expanded by the
 *                       launcher, or NULL when the pack carries no kind 8 entry
 *   child_code          the child's exit code (the payload's own)
 *
 * The launcher never builds a VFS or a registry store: the child does that for
 * itself, exactly once. Returns CAG_OK when the child ran to completion.
 */
cag_result cag_proc_launch(const void *image, size_t image_size,
                           const cag_container *container,
                           const wchar_t *command_line,
                           int *child_code);

/* Everything a booted child was handed. Owned buffers, released by
 * cag_proc_child_boot_free(). */
typedef struct cag_child_boot {
    unsigned char *image;     /* the packed image: PE prefix + container */
    size_t image_size;
    cag_container *container; /* scanned from image */
    wchar_t *command;         /* the command line this child must run with, or
                               * NULL when the pack carries none */
    wchar_t *path;            /* CAG_CHILD_MODE_SPAWN: the image to run */
    unsigned char *snapshot;  /* store snapshot appended by a bit 5 parent, or
                               * NULL (stage 1a: container view only) */
    size_t snapshot_size;
    uint32_t mode;            /* CAG_CHILD_MODE_* */
    uint32_t image_kind;      /* CAG_CHILD_IMAGE_* */
    uint32_t depth;           /* generations from the process the OS started */
    uint32_t flags;           /* the container header flags */
    uint32_t launcher_pid;
    uint64_t env_id;          /* the live layer the spawner belongs to, or 0 */
} cag_child_boot;

/*
 * Called from main() before the process reads its own file.
 *
 *   CAG_OK            this process is a child: *boot is filled in
 *   CAG_ERR_NOT_FOUND not a child (or the marker is not one of ours): run the
 *                     ordinary path
 *   CAG_ERR_IO        the marker names a section that is one of ours but whose
 *                     payload cannot be adopted
 *
 * A marker whose section cannot be opened at all (a stale variable in an
 * inherited environment), and a blob whose header is not ours, both report
 * CAG_ERR_NOT_FOUND so a packed exe is never made unlaunchable by an
 * environment leftover or a damaged launch object: the child is a copy of the
 * packed exe, so its own container is the right fallback.
 */
cag_result cag_proc_child_boot(cag_child_boot *boot);
void cag_proc_child_boot_free(cag_child_boot *boot);

/*
 * Hands a spawned image to a new child (bit 5).
 *
 *   params->image_path      a container EXE entry's canonical path; the child
 *                           finds it in the container it rebuilds
 *   params->command_line    the caller's command line, verbatim: it becomes the
 *                           child payload's GetCommandLineW
 *   params->cwd, si         the caller's, so a redirected stdio keeps working
 *   params->inherit_handles the caller's bInheritHandles, verbatim
 *   params->attribute_list  the caller's PROC_THREAD_ATTRIBUTE list, forwarded
 *                           verbatim (or NULL). See below.
 *   params->depth           this child's generation (CAG_SPAWN_MAX_DEPTH bounds it)
 *
 * CREATE_SUSPENDED is honoured: when the caller asked for it, the child is
 * returned still suspended, with a live primary-thread handle whose suspend
 * count is 1, and the caller's own ResumeThread starts it. The hand-off
 * cannot be acknowledged before that point -- a suspended process runs no
 * code -- so the acknowledgement is watched by a thread of this process and a
 * failure is reported after the fact rather than before the call returns.
 *
 * An attribute list is never rebuilt or filtered: Windows offers no way to
 * enumerate one, so the caller's buffer is passed through unchanged and every
 * attribute keeps exactly the meaning it had for the caller. A child that
 * cannot run under those attributes never acknowledges, and the spawn then
 * falls back to the original CreateProcess with a diagnostic naming the child
 * and the reason (see CAG_CHILD_STATUS_*); nothing is launched with weakened
 * properties.
 *
 * Returns CAG_OK with *pi_out filled in (hProcess and hThread both live; close
 * them), or an error with nothing created. Every failure is the caller's cue
 * to fall back to the original CreateProcess.
 */
typedef struct cag_spawn_params {
    const wchar_t *image_path;
    const wchar_t *command_line;
    const wchar_t *cwd;
    const STARTUPINFOW *si;
    DWORD create_flags;
    BOOL inherit_handles;
    LPPROC_THREAD_ATTRIBUTE_LIST attribute_list;
    uint32_t depth;
} cag_spawn_params;

cag_result cag_proc_spawn_attached(const cag_spawn_params *params,
                                   PROCESS_INFORMATION *pi_out);

/*
 * The child's status word, written into the launch object before it signals
 * the acknowledgement. A parent whose acknowledgement does not arrive reads it
 * to name the reason instead of guessing, and the value decides what happens
 * to the child:
 *
 *   ADOPTED   the child copied the object out and is running the requested
 *             image. A missing acknowledgement is a channel failure only; the
 *             child is kept.
 *   everything else (including NONE, "it never mapped the object") means the
 *   child is not running the requested image. It is terminated and the spawn
 *   falls back to the original CreateProcess, with a diagnostic.
 */
#define CAG_CHILD_STATUS_NONE     0u /* it never mapped the launch object */
#define CAG_CHILD_STATUS_MAPPING  1u /* mapped, validating */
#define CAG_CHILD_STATUS_ADOPTED  2u /* copied out: the image is this child's */
#define CAG_CHILD_STATUS_OBJECT   3u /* the object is not one this stub reads */
#define CAG_CHILD_STATUS_NO_MEMORY 4u
#define CAG_CHILD_STATUS_CONTAINER 5u /* cag_container_scan failed */
#define CAG_CHILD_STATUS_BITNESS   6u /* the image's machine is not this stub's */

/* How long a spawn waits for the acknowledgement before it decides the child
 * is not going to run the requested image. */
#define CAG_SPAWN_ACK_TIMEOUT_MS 5000u

/* Internal wiring: the spawn path reads the packed image, the container flags
 * and the stores from here. cag_prochooks_install() sets it. */
void cag_proc_spawn_set_host(const void *image, size_t image_size, uint32_t flags,
                             cag_vfs *vfs, cag_reg *reg);

/*
 * The spawn detour (bit 5). Installed only when the container carries the bit:
 * with it clear, no CreateProcess entry point is touched at all.
 *
 *   vfs, reg        the stores a snapshot is taken from (both must outlive the
 *                   run; reg may be NULL)
 *   host_image      the whole packed file, so a child can rebuild the
 *                   container (must outlive the run)
 *   container       the scanned container, for the EXE entries that may attach
 *   depth           this process's generation
 */
cag_result cag_prochooks_install(cag_vfs *vfs, cag_reg *reg,
                                 const void *host_image, size_t host_image_size,
                                 const cag_container *container, uint32_t depth);
void       cag_prochooks_uninstall(void);
BOOL       cag_prochooks_installed(void);

/* The CreateProcess entry-point table: how many entries it has, the literal
 * export name of each, whether that entry actually took a hook on this run, and
 * a one-line note for the entries this build deliberately leaves alone. */
int         cag_prochooks_target_count(void);
const char *cag_prochooks_target_name(int index);
BOOL        cag_prochooks_target_hooked(int index);
const char *cag_prochooks_target_note(int index);

/*
 * The decision a spawn gets, without spawning anything.
 *
 *   app, cmd     the CreateProcess arguments (app may be NULL)
 *   canon        receives the canonical path of an attachable image
 *
 * CAG_SPAWN_ATTACH only when `app` (or cmd's first token) names an image the
 * container itself carries as an EXE entry, the name is not on the deny list,
 * this thread is not already inside a spawn, and the generation is under
 * CAG_SPAWN_MAX_DEPTH. Everything else -- including every error -- is
 * CAG_SPAWN_PASS, which means "call the original CreateProcess".
 */
typedef enum cag_spawn_decision {
    CAG_SPAWN_PASS   = 0,
    CAG_SPAWN_ATTACH = 1
} cag_spawn_decision;

cag_spawn_decision cag_proc_spawn_plan(const wchar_t *app, const wchar_t *cmd,
                                       wchar_t *canon, size_t canon_cch);

/* Exe names never attached, matched case-insensitively on the file name only.
 * The built-in list (conhost, dllhost, rundll32, WerFault, csrss, smss) is
 * consulted before the user list. There is no allow list in stage 1: an image
 * the container does not carry cannot be re-hosted, so an allow entry could
 * not widen anything. */
cag_result cag_proc_attach_deny_add(const wchar_t *exe_name);
cag_result cag_proc_attach_deny_remove(const wchar_t *exe_name);
BOOL       cag_proc_attach_is_denied(const wchar_t *exe_name);

/*
 * Test seam: damages the hand-off blob between writing it and verifying it, so
 * the fail-open path (verification fails -> original CreateProcess) can be
 * exercised end to end. Nothing in the product sets this; it defaults to 0.
 *
 * A packed app reads CAG_SPAWN_FAULT=header|version|noack|kill from its
 * environment once, at install time, for the same reason: the process that
 * builds the blob is the packed app, not the harness. Every value only ever
 * degrades a spawn:
 *
 *   header   clobber header_size (the producer's own verification refuses it)
 *   version  write a version this build rejects (same)
 *   noack    name the ack event something the child will not derive, so the
 *            child adopts the object and runs, but no acknowledgement arrives
 *   kill     terminate the child before it can map the object, so the parent
 *            has to decide what an unacknowledged, dead child means
 */
#define CAG_SPAWN_FAULT_NONE        0u
#define CAG_SPAWN_FAULT_HEADER_SIZE 1u /* clobber header_size */
#define CAG_SPAWN_FAULT_VERSION     2u /* write a version this build rejects */
#define CAG_SPAWN_FAULT_NOACK       3u /* the acknowledgement never arrives */
#define CAG_SPAWN_FAULT_KILL_CHILD  4u /* the child dies before it maps */
void cag_proc_spawn_fault_for_test(uint32_t what);

/* Test seam: bounds the acknowledgement wait, so a suite that faults the
 * channel does not pay the production 5 s. 0 restores the default. A packed
 * app reads CAG_SPAWN_ACK_MS from its environment at install time. */
void cag_proc_spawn_ack_timeout_for_test(uint32_t ms);

/* Reads the PE subsystem of the container's payload (IMAGE_SUBSYSTEM_*), or 0
 * when it cannot be read. */
WORD cag_proc_payload_subsystem(const cag_container *container);

#ifdef __cplusplus
}
#endif

#endif /* CAG_PROC_HOST_H */
