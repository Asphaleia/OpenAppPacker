#ifndef CAG_STUB_H
#define CAG_STUB_H

/*
 * The stub entry point: one call that wires the four CAgent subsystems together
 * and runs a payload that exists only in memory.
 *
 * What cag_stub_run() does, in order:
 *   1. cag_splash_show(opts->splash) - optional; its own thread paints the
 *                                    window, so the payload never waits for it
 *   2. cag_loader_install_hooks()  - module identity, GetCommandLine, PEB fixups
 *   3. cag_engine_install(vfs, ..) - ntdll file detours; LoadLibraryW of a
 *                                    virtual path maps the DLL from the store
 *   4. cag_reg_install(reg)        - ntdll key detours (when a store is given)
 *   5. run the payload:
 *        native  -> cag_exe_load() + cag_exe_run() + cag_exe_free()
 *        managed -> cag_clr_execute(bootstrap, "CagClr.Bootstrap", "Run",
 *                                   exe_virtual_path, &exit_code)
 *   6. close the splash, uninstall everything in reverse order
 *
 * The payload gets its virtual environment either way: every hook above is in
 * place before the entry point runs. opts->command_line, when set, replaces the
 * command line the payload sees (GetCommandLineA/W, the PEB and therefore the
 * CRT's argv); it is applied after the hooks go in and cleared before they are
 * removed, so the two features never depend on each other.
 *
 * Managed detection is a plain PE parse: a non-empty
 * IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR means the image is a managed assembly.
 *
 * The caller owns the VFS and the registry store and has already put the
 * payload EXE, every DLL it loads, every data file it reads and (for managed
 * payloads) clr_bootstrap.dll into them. cag_stub_run() never reads a file
 * from disk: everything the payload sees comes out of the store.
 */

#include "cag.h"
#include "container_read.h"
#include "vfs.h"
#include "reg.h"
#include "splash.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct cag_stub_opts {
    cag_vfs *vfs;                             /* required: populated by caller */
    const void *exe_image;                    /* required: payload bytes */
    size_t exe_size;
    const wchar_t *exe_virtual_path;          /* e.g. L"Z:\\app.exe" */
    const wchar_t *bootstrap_virtual_path;    /* managed only; default L"Z:\\clr_bootstrap.dll" */
    cag_reg *reg;                             /* optional, already populated by caller */
    const cag_splash_opts *splash;            /* optional: shown before the payload runs */
    /*
     * Optional: the command line the payload must see instead of its own.
     * Already expanded (cag_cmdline_expand): the stub library knows nothing
     * about <Token> forms, it just makes the process report this text. NULL or
     * L"" leaves the payload's own command line alone.
     */
    const wchar_t *command_line;
    /*
     * Optional: make the mapped payload the process's main module. The stub
     * rewrites the existing Ldr entry (DllBase, SizeOfImage, EntryPoint and
     * both names) and installs the two identity filters, so a module-list walk
     * inside this process sees the payload where it would see the host. Set by
     * the virtual-process child; zero in every other caller, which leaves the
     * default path byte-for-byte as it was.
     */
    BOOL adopt_main_module;
    /*
     * Container flag bit 5 (share the virtual environment with child
     * processes). When set, cag_stub_run() installs the CreateProcess detour
     * before the payload runs and removes it afterwards; a child the payload
     * spawns from one of the container's own EXE entries is created as another
     * copy of this stub. With write redirection on as well, the child joins the
     * same named shared-memory arena, so files written by either side are
     * visible to both; the registry and the tombstones
     * still travel as a snapshot in the hand-off. With the bit clear no spawn
     * detour is installed at all.
     */
    BOOL share_env;
    /*
     * The whole packed file this stub runs from, and its scanned container.
     * Only read when share_env is set: a child rebuilds the container from
     * these bytes, so the parent must keep both alive for the whole run.
     */
    const void *host_image;
    size_t host_image_size;
    const cag_container *host_container;
    /* This process's generation in a share chain; 0 is the process the OS
     * started. A child booted from a hand-off carries its parent's depth + 1. */
    uint32_t spawn_depth;
    int *exit_code;                           /* optional: payload exit code */
} cag_stub_opts;

/*
 * Runs the payload. Returns CAG_OK when the stub itself ran to completion
 * (the payload's own exit code, which may be nonzero, lands in *exit_code);
 * CAG_ERR_* describes a wiring/load failure. Hooks are always uninstalled
 * before returning.
 */
cag_result cag_stub_run(const cag_stub_opts *opts);

/* TRUE when the PE image carries a COM descriptor (a .NET assembly). */
BOOL cag_stub_image_is_managed(const void *image, size_t size);

/* The default bootstrap path used when cag_stub_opts::bootstrap_virtual_path
 * is NULL. */
#define CAG_STUB_DEFAULT_BOOTSTRAP L"Z:\\clr_bootstrap.dll"

#ifdef __cplusplus
}
#endif

#endif /* CAG_STUB_H */
