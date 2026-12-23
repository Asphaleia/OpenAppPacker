#ifndef CAG_CMDLINE_H
#define CAG_CMDLINE_H

/*
 * The packed executable's own command line, and the override a container may
 * carry (CAG_CONTAINER_KIND_COMMAND_LINE).
 *
 * cag_cmdline_capture() must run before any hook is installed: it records
 * GetModuleFileNameW(NULL) and GetCommandLineW() while they still describe the
 * real process. Once the loader has installed its detours those calls answer
 * with the payload's virtual identity, which is exactly the wrong answer here.
 *
 * cag_cmdline_expand() substitutes these tokens, case-insensitively:
 *
 *   <OriginalCmdLine>  the command line the packed exe itself was started with
 *   <ExeDir>           directory the packed exe runs from (no trailing '\')
 *   <ExePath>          full path of the packed exe
 *   <ExeName>          file name of the packed exe
 *   <TempDir>          the process temp directory (no trailing '\')
 *   <SystemDir>        the virtual System32 directory (no trailing '\')
 *
 * Anything else between '<' and '>' -- including a lone '<' with no closing
 * '>' -- is copied through untouched. An unknown token never expands to the
 * empty string: a command line the packer wrote survives a stub that is older
 * than the token, which is what lets the two ship independently.
 *
 * The result is a fresh buffer the caller frees. Expansion fails (FALSE) only
 * when the result would exceed a command line's 32767-character limit or the
 * allocation fails; the stub then drops the override rather than running the
 * payload with a truncated one.
 */

#include "cag.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Widest a command line may be, including its terminating NUL. */
#define CAG_CMDLINE_MAX_CHARS 32768

void cag_cmdline_capture(void);

/* The command line this process was started with, L"" before capture(). */
const wchar_t *cag_cmdline_original(void);

/* Full path of the packed executable, L"" before capture(). */
const wchar_t *cag_cmdline_exe_path(void);

/*
 * Expands the tokens in `text` (NUL-terminated) into a new buffer. Returns
 * TRUE and stores the allocation in *out on success.
 */
BOOL cag_cmdline_expand(const wchar_t *text, wchar_t **out);

/*
 * The argument part of the command line this process was started with: the
 * text after argv[0], with no leading whitespace (L"" when there is none).
 *
 * A packed exe's own arguments belong to the payload. Before this the payload
 * only ever saw a kind 8 override or nothing at all, so `packed.exe a b`
 * reached the payload as `argv == { virtual_path }`. The tail is what
 * cag_peb_set_identity() appends to the virtual path to build the command line
 * the payload reports.
 *
 * Parsing follows CommandLineToArgvW for argv[0] only: a leading quote runs to
 * the next quote (a path cannot contain one), otherwise the token ends at the
 * first space or tab.
 */
const wchar_t *cag_cmdline_args_tail(void);

/*
 * Splits a command line into argv with CommandLineToArgvW's rules (quotes,
 * backslash runs before a quote), so a payload entry that consumes argc/argv
 * directly sees the same elements its CRT would.
 * The caller releases the result with cag_cmdline_free_split().
 */
BOOL cag_cmdline_split(const wchar_t *text, int *argc_out, wchar_t ***argv_out);
void cag_cmdline_free_split(int argc, wchar_t **argv);

#ifdef __cplusplus
}
#endif

#endif /* CAG_CMDLINE_H */
