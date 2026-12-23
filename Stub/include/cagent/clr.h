#ifndef CAG_CLR_H
#define CAG_CLR_H

#include "cag.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * .NET Framework hosting.
 *
 * The CLR hosting API can only invoke a static method with the exact shape
 * `public static int Method(string)` on the default AppDomain, so callers
 * normally point cag_clr_execute() at the managed bootstrap
 * (tests/fixtures/clr_bootstrap.cs) and pass the real target assembly path as
 * the argument.  The bootstrap does Assembly.LoadFrom() + EntryPoint.Invoke()
 * and hands the managed exit code back to the native side.
 *
 * Runtime selection: CLRCreateInstance()/ICLRMetaHost (metahost v4) is tried
 * first, asking for v4.0.30319 and then v2.0.50727; if metahost is unavailable
 * or no runtime can be started through it, the legacy CorBindToRuntimeEx()
 * path is used (CLSID_CLRRuntimeHost directly, then CLSID_CorRuntimeHost +
 * QI).  The legacy shim is also asked for v4.0.30319 before older versions,
 * because a NULL version there selects the v2 activation policy even when v4
 * is installed.  That makes 2.0-4.8.1 runtimes usable.  The runtime version
 * that actually got loaded is reported by cag_clr_version().
 *
 * The CLR is loaded once per process and cannot be unloaded (a documented
 * property of the runtime, not of this module).  cag_clr_shutdown() performs
 * the clean shutdown that is possible: ICLRRuntimeHost::Stop() plus release of
 * every host interface.
 */

/*
 * Set CAG_CLR_FORCE_LEGACY=1 in the environment before the first call to skip
 * the metahost path and exercise the CorBindToRuntimeEx fallback (used by
 * test_clr --legacy).
 */

typedef enum cag_clr_backend {
    CAG_CLR_BACKEND_NONE    = 0,
    CAG_CLR_BACKEND_METAHOST = 1,  /* CLRCreateInstance / ICLRMetaHost */
    CAG_CLR_BACKEND_LEGACY  = 2    /* CorBindToRuntimeEx / ICorRuntimeHost */
} cag_clr_backend;

/*
 * Starts the CLR if needed and invokes
 *   <type_name>.<method_name>(string argument)
 * in the given assembly on the default AppDomain.
 *
 * assembly_path must be an absolute path to a managed assembly reachable by
 * the CLR loader.  argument may be NULL.  exit_code receives the managed int
 * return value (0 when the method returns void).
 *
 * All strings are UTF-16 (L"...").
 */
cag_result cag_clr_execute(const wchar_t *assembly_path,
                           const wchar_t *type_name,
                           const wchar_t *method_name,
                           const wchar_t *argument,
                           DWORD *exit_code);

/*
 * Copies the loaded runtime version (e.g. L"v4.0.30319") into buf.
 * Returns CAG_ERR_NOT_IMPLEMENTED when no runtime is currently running (before
 * the first cag_clr_execute() and after cag_clr_shutdown()) and
 * CAG_ERR_TOO_SMALL when buf cannot hold the string.
 */
cag_result cag_clr_version(wchar_t *buf, size_t cch);

/* Which startup path was taken.  CAG_CLR_BACKEND_NONE before the first call. */
cag_clr_backend cag_clr_backend_used(void);

/*
 * ICLRRuntimeHost::Stop() + release of all host interfaces.  Safe to call when
 * no runtime was started.  Stop() tears down the AppDomains; the CLR's own
 * DLLs and the shim stay mapped because a CLR cannot be unloaded from a
 * process.  Do not call this while managed code is still running.
 */
void cag_clr_shutdown(void);

#ifdef __cplusplus
}
#endif

#endif /* CAG_CLR_H */
