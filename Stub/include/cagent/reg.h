/* CAgent virtual registry - public API.
 *
 * Registry virtualization: the HKEY values handed back to the
 * application are fabricated tokens (real kernel event handles created with
 * CreateEventW), unique per open, mapped through a private table to an open
 * key object. Virtual keys and values live in an in-memory tree that is
 * overlaid on the real registry with passthrough + merge semantics; nothing
 * virtual is ever written to the real hive.
 *
 * Typical use:
 *     cag_reg *reg = cag_reg_create();
 *     cag_reg_add_value(reg, L"HKLM\\Software\\Acme\\App", L"InstallDir",
 *                       REG_SZ, L"C:\\Acme", 12 * sizeof(wchar_t), 0);
 *     cag_reg_install(reg);
 *     ... run application ...
 *     cag_reg_uninstall();
 *     cag_reg_destroy(reg);
 *
 * Paths accept DOS forms (HKLM / HKCU / HKCR / HKU / HKCC and the long
 * HKEY_* spellings) and native NT forms (\\Registry\\Machine\\...,
 * \\Registry\\User\\<SID>\\...). HKCU always resolves to
 * \\Registry\\User\\<current user SID>.
 */
#ifndef CAGENT_REG_H
#define CAGENT_REG_H

#include <windows.h>

#include "cagent/cag.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct cag_reg cag_reg;

/* Create an empty virtual registry (no hooks are installed yet). */
cag_reg *cag_reg_create(void);

/* Destroy a registry. Uninstall the hooks first (cag_reg_uninstall) if they
 * are still active; outstanding tokens are closed here. */
void cag_reg_destroy(cag_reg *reg);

/* Declare a virtual key. Intermediate components are created as well. The
 * key is added to the tree selected by wow64_view. */
cag_result cag_reg_add_key(cag_reg *reg, const wchar_t *key_path, DWORD wow64_view);

/* Declare a virtual value on key_path (created if needed).
 * value_name may be NULL or L"" for the default value. data/size describe the
 * raw bytes exactly as RegSetValueExW would take them (REG_SZ includes the
 * terminating NUL). */
cag_result cag_reg_add_value(cag_reg *reg, const wchar_t *key_path,
                             const wchar_t *value_name, DWORD type,
                             const void *data, DWORD size, DWORD wow64_view);

/*
 * Virtually delete a key: it and its whole subtree stop existing for the
 * sandbox, without touching the real hive. `key_path` takes the same DOS/NT
 * spellings as cag_reg_add_value.
 *
 *   - opening the key (any access) fails with STATUS_OBJECT_NAME_NOT_FOUND,
 *     which RegOpenKeyEx reports as ERROR_FILE_NOT_FOUND,
 *   - a query for a key below it fails the same way,
 *   - NtEnumerateKey / RegEnumKeyEx of its parent no longer lists it.
 *
 * The tombstone is recorded in both WOW64 views, so a 32-bit reader is as
 * blind to the key as a 64-bit one. Re-creating the key (RegCreateKeyEx) or
 * writing a value below it clears the tombstone, exactly like deleting then
 * re-creating a real key. Vdeleting a hive root (HKLM, HKCU, ...) is refused.
 */
cag_result cag_reg_add_deleted_key(cag_reg *reg, const wchar_t *key_path);

/*
 * Virtually delete one value of key_path. value_name may be NULL or L"" for
 * the key's default value. Querying it fails with STATUS_OBJECT_NAME_NOT_FOUND
 * (RegQueryValueEx: ERROR_FILE_NOT_FOUND) and NtEnumerateValueKey /
 * RegEnumValue no longer lists it; the key itself and its other values stay
 * readable, including the real ones. Recorded in both WOW64 views.
 */
cag_result cag_reg_add_deleted_value(cag_reg *reg, const wchar_t *key_path,
                                     const wchar_t *value_name);

/* MinHook-install the Nt key detours (ntdll). Returns CAG_ERR_HOOK if any
 * detour cannot be placed; on failure nothing is left installed. */
cag_result cag_reg_install(cag_reg *reg);

/* Remove every detour installed by cag_reg_install(). Safe to call when not
 * installed. The store itself stays alive until cag_reg_destroy(). */
void cag_reg_uninstall(void);

/* The registry currently driving the hooks, or NULL. */
cag_reg *cag_reg_current(void);

/* TRUE when h is one of our fabricated tokens (diagnostics helper). */
BOOL cag_reg_is_virtual_key(HKEY h);

/*
 * Turn registry write redirection on (or off). Mirrors
 * cag_vfs_enable_write_virtualization(): with it on, every write-class
 * operation a payload issues -- RegSetValueEx / NtSetValueKey,
 * RegCreateKeyEx / NtCreateKey, RegDeleteKey / NtDeleteKey,
 * RegDeleteValue / NtDeleteValueKey, RegRenameKey / NtRenameKey -- is answered
 * from the in-process store:
 *
 *   - a value set on a real key first snapshots the key's existing values into
 *     the store (copy on write, read through the untampered ntdll routines),
 *     then applies the write to the snapshot;
 *   - a key or value the payload creates is a store node, visible to its own
 *     enumeration and reads for the rest of the process;
 *   - a key or value it deletes gets the existing tombstone
 *     (CAG_KEY_DELETED / CAG_VAL_DELETED), so it disappears from opens and
 *     enumeration while the real hive keeps it.
 *
 * The real hive is never written. Reads of untouched keys still pass through
 * to the real registry and return genuine key handles. Off by default: the
 * packer flag CAG_CONTAINER_FLAG_VIRTUALIZE_WRITES enables it in a packed
 * stub. Call it before
 * cag_reg_install().
 */
cag_result cag_reg_enable_write_virtualization(cag_reg *reg, BOOL enable);

/* TRUE when write redirection is on for reg. */
BOOL cag_reg_write_virtualization_enabled(cag_reg *reg);

/* --- WOW64 view selectors (mirrors the KEY_WOW64_* flags) ------------------
 * 0                    -> default view; on this x64 host that is the 64-bit
 *                         view and is the same tree as KEY_WOW64_64KEY
 * KEY_WOW64_64KEY      -> 64-bit view tree
 * KEY_WOW64_32KEY      -> 32-bit view tree (independent)
 * Keys/values added to one view are invisible in the other. Passthrough
 * reads carry the caller's KEY_WOW64_* flag to the kernel, which performs the
 * usual Wow6432Node redirection on real keys.
 */

/* --- semantics summary ----------------------------------------------------
 *
 * Tokens.  Every successful open/create of a virtual key returns a fresh
 * CreateEventW handle (manual-reset, non-signaled) as the HKEY. It is unique
 * per open, real (so CloseHandle/RegCloseKey work and no other handle in the
 * process can collide with it) and carries the granted access mask. sechost
 * tag bits (WOW64 views) are preserved: handles may arrive with the low two
 * bits set, and NtQueryKey/KeyHandleTagsInformation reports the stored tag.
 *
 * Overlay.  A virtual node wins over a real key of the same name. Enumeration
 * merges virtual children/values with the real ones, de-duplicated
 * case-insensitively; real values of a real key stay visible when virtual
 * values are added to it. cag_reg_add_value creates the whole ancestor chain,
 * so every ancestor of a virtual entry is an overlay anchor and opens of it
 * return tokens (reads still merge the real registry underneath).
 *
 * Passthrough.  A path with no virtual presence is not intercepted at all:
 * the call reaches the original Nt routine with equivalent arguments, so the
 * returned handle is a genuine key handle and the real ACLs apply.
 *
 * Deletes.  Deleting a virtual entry removes it. Deleting a real key/value
 * through the hooks (either through a token or through a passthrough handle)
 * records a tombstone in the tree: the entry disappears from enumeration and
 * opening it fails with STATUS_OBJECT_NAME_NOT_FOUND, while the real hive is
 * never touched. Deletes issued through a real handle are recorded in the
 * default view, because a real handle does not reveal which view it was
 * opened from. Re-creating a tombstoned path clears the tombstone.
 *
 * Writes through a passthrough handle are forwarded to the real registry
 * (that is what "passthrough" means); only virtualized keys are written
 * virtually. With write redirection on (cag_reg_enable_write_virtualization)
 * that changes: an open with write intent is anchored in the store and served
 * by a token, a real key is snapshotted on its first write, and a write that
 * still arrives through an older real handle is recorded in the store instead
 * of being forwarded.
 *
 * Known limitations (deliberate, see the report):
 *   - NtNotifyChangeKey on a virtual key returns STATUS_NOT_IMPLEMENTED
 *     (RegNotifyChangeKeyValue fails); real keys notify normally.
 *   - Security descriptors of virtual keys are not emulated: NtQuerySecurity
 *     Object/NtSetSecurityObject are not hooked, so RegGetKeySecurity on a
 *     token fails. Real keys behave normally.
 *   - NtRenameKey is implemented for virtual (token) handles; on a real handle
 *     it passes through to the real registry like any other passthrough call.
 *   - ACLs of real keys are not re-checked for virtualized opens: an open that
 *     resolves to a virtual node is granted the access it asked for, and later
 *     operations are checked against that granted mask.
 *   - A single registry store drives the hooks process-wide (cag_reg_current).
 */

#ifdef __cplusplus
}
#endif

#endif /* CAGENT_REG_H */
