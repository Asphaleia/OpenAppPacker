/*
 * CAgent - .NET Framework hosting.
 *
 * Implements cag_clr_execute()/cag_clr_version() on top of the CLR hosting
 * API.  Two startup paths are supported:
 *
 *   1. CLRCreateInstance() -> ICLRMetaHost -> ICLRRuntimeInfo
 *      -> ICLRRuntimeHost            (preferred; .NET 4.x shim, in-box since
 *                                     Windows 7 / .NET 4.0)
 *   2. CorBindToRuntimeEx() -> CLSID_CLRRuntimeHost, or CLSID_CorRuntimeHost
 *      + QI ICLRRuntimeHost          (legacy shim entry point, required when
 *                                     metahost is absent, e.g. a machine with
 *                                     only the .NET 2.0 CLR)
 *
 * The interfaces are declared here as explicit C vtables instead of pulling in
 * the .NET Framework SDK headers (metahost.h / mscoree.h live under
 * "Windows Kits\NETFXSDK\<ver>\Include\um", which is not part of every SDK
 * install, and mscoree.lib would be an extra link dependency).  mscoree.dll is
 * loaded with LoadLibraryW() and the two exports are resolved with
 * GetProcAddress(), so the static library keeps linking against kernel32 only.
 *
 * Vtable layouts mirror mscoree.h exactly; only the slots this module calls are
 * given real signatures, the rest are kept as correctly-sized opaque slots that
 * preserve the offsets (ICorRuntimeHost in particular has seven methods before
 * Start()).
 *
 * Threading: the hosting state is process-global and not synchronized.  Call
 * cag_clr_execute() from one thread (or serialize externally).
 */

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "cagent/clr.h"

#define CAG_CLR_CALL __stdcall

/* ------------------------------------------------------------------ */
/* GUIDs (values from mscoree.h / metahost.h; stable since .NET 2.0)  */
/* ------------------------------------------------------------------ */

static const GUID CAG_CLSID_CLRMetaHost =
    { 0x9280188d, 0x0e8e, 0x4867, { 0xb3, 0x0c, 0x7f, 0xa8, 0x38, 0x84, 0xe8, 0xde } };
static const GUID CAG_IID_ICLRMetaHost =
    { 0xd332db9e, 0xb9b3, 0x4125, { 0x82, 0x07, 0xa1, 0x48, 0x84, 0xf5, 0x32, 0x16 } };
static const GUID CAG_IID_ICLRRuntimeInfo =
    { 0xbd39d1d2, 0xba2f, 0x486a, { 0x89, 0xb0, 0xb4, 0xb0, 0xcb, 0x46, 0x68, 0x91 } };
static const GUID CAG_CLSID_CLRRuntimeHost =
    { 0x90f1a06e, 0x7712, 0x4762, { 0x86, 0xb5, 0x7a, 0x5e, 0xba, 0x6b, 0xdb, 0x02 } };
static const GUID CAG_IID_ICLRRuntimeHost =
    { 0x90f1a06c, 0x7712, 0x4762, { 0x86, 0xb5, 0x7a, 0x5e, 0xba, 0x6b, 0xdb, 0x02 } };
static const GUID CAG_CLSID_CorRuntimeHost =
    { 0xcb2f6723, 0xab3a, 0x11d2, { 0x9c, 0x40, 0x00, 0xc0, 0x4f, 0xa3, 0x0a, 0x3e } };
static const GUID CAG_IID_ICorRuntimeHost =
    { 0xcb2f6722, 0xab3a, 0x11d2, { 0x9c, 0x40, 0x00, 0xc0, 0x4f, 0xa3, 0x0a, 0x3e } };

/* ------------------------------------------------------------------ */
/* ICLRMetaHost                                                        */
/* ------------------------------------------------------------------ */

typedef struct cag_clr_meta_host cag_clr_meta_host;
typedef struct cag_clr_runtime_info cag_clr_runtime_info;
typedef struct cag_clr_runtime_host cag_clr_runtime_host;
typedef struct cag_clr_cor_host cag_clr_cor_host;

typedef struct cag_clr_meta_host_vtbl {
    HRESULT (CAG_CLR_CALL *QueryInterface)(cag_clr_meta_host *self, const GUID *riid, void **ppv);
    ULONG   (CAG_CLR_CALL *AddRef)(cag_clr_meta_host *self);
    ULONG   (CAG_CLR_CALL *Release)(cag_clr_meta_host *self);
    HRESULT (CAG_CLR_CALL *GetRuntime)(cag_clr_meta_host *self, LPCWSTR version,
                                       const GUID *riid, void **out);
    HRESULT (CAG_CLR_CALL *GetVersionFromFile)(cag_clr_meta_host *self, LPCWSTR path,
                                               LPWSTR buf, DWORD *cch);
    HRESULT (CAG_CLR_CALL *EnumerateInstalledRuntimes)(cag_clr_meta_host *self, void **enum_unk);
    HRESULT (CAG_CLR_CALL *EnumerateLoadedRuntimes)(cag_clr_meta_host *self, HANDLE process,
                                                    void **enum_unk);
    HRESULT (CAG_CLR_CALL *RequestRuntimeLoadedNotification)(cag_clr_meta_host *self, void *cb);
    HRESULT (CAG_CLR_CALL *QueryLegacyV2RuntimeBinding)(cag_clr_meta_host *self, const GUID *riid,
                                                        void **out);
    HRESULT (CAG_CLR_CALL *ExitProcessFn)(cag_clr_meta_host *self, INT32 exit_code);
} cag_clr_meta_host_vtbl;

struct cag_clr_meta_host {
    const cag_clr_meta_host_vtbl *lpVtbl;
};

/* ------------------------------------------------------------------ */
/* ICLRRuntimeInfo                                                     */
/* ------------------------------------------------------------------ */

typedef struct cag_clr_runtime_info_vtbl {
    HRESULT (CAG_CLR_CALL *QueryInterface)(cag_clr_runtime_info *self, const GUID *riid, void **ppv);
    ULONG   (CAG_CLR_CALL *AddRef)(cag_clr_runtime_info *self);
    ULONG   (CAG_CLR_CALL *Release)(cag_clr_runtime_info *self);
    HRESULT (CAG_CLR_CALL *GetVersionString)(cag_clr_runtime_info *self, LPWSTR buf, DWORD *cch);
    HRESULT (CAG_CLR_CALL *GetRuntimeDirectory)(cag_clr_runtime_info *self, LPWSTR buf, DWORD *cch);
    HRESULT (CAG_CLR_CALL *IsLoaded)(cag_clr_runtime_info *self, HANDLE process, BOOL *loaded);
    HRESULT (CAG_CLR_CALL *LoadErrorString)(cag_clr_runtime_info *self, UINT id, LPWSTR buf,
                                            DWORD *cch, LONG locale);
    HRESULT (CAG_CLR_CALL *LoadLibraryFn)(cag_clr_runtime_info *self, LPCWSTR dll, HMODULE *mod);
    HRESULT (CAG_CLR_CALL *GetProcAddressFn)(cag_clr_runtime_info *self, LPCSTR name, void **proc);
    HRESULT (CAG_CLR_CALL *GetInterface)(cag_clr_runtime_info *self, const GUID *clsid,
                                         const GUID *riid, void **out);
    HRESULT (CAG_CLR_CALL *IsLoadable)(cag_clr_runtime_info *self, BOOL *loadable);
    HRESULT (CAG_CLR_CALL *SetDefaultStartupFlags)(cag_clr_runtime_info *self, DWORD flags,
                                                   LPCWSTR host_config);
    HRESULT (CAG_CLR_CALL *GetDefaultStartupFlags)(cag_clr_runtime_info *self, DWORD *flags,
                                                   LPWSTR host_config, DWORD *cch);
    HRESULT (CAG_CLR_CALL *BindAsLegacyV2Runtime)(cag_clr_runtime_info *self);
    HRESULT (CAG_CLR_CALL *IsStarted)(cag_clr_runtime_info *self, BOOL *started, DWORD *flags);
} cag_clr_runtime_info_vtbl;

struct cag_clr_runtime_info {
    const cag_clr_runtime_info_vtbl *lpVtbl;
};

/* ------------------------------------------------------------------ */
/* ICLRRuntimeHost                                                     */
/* ------------------------------------------------------------------ */

typedef struct cag_clr_runtime_host_vtbl {
    HRESULT (CAG_CLR_CALL *QueryInterface)(cag_clr_runtime_host *self, const GUID *riid, void **ppv);
    ULONG   (CAG_CLR_CALL *AddRef)(cag_clr_runtime_host *self);
    ULONG   (CAG_CLR_CALL *Release)(cag_clr_runtime_host *self);
    HRESULT (CAG_CLR_CALL *Start)(cag_clr_runtime_host *self);
    HRESULT (CAG_CLR_CALL *Stop)(cag_clr_runtime_host *self);
    HRESULT (CAG_CLR_CALL *SetHostControl)(cag_clr_runtime_host *self, void *host_control);
    HRESULT (CAG_CLR_CALL *GetCLRControl)(cag_clr_runtime_host *self, void **clr_control);
    HRESULT (CAG_CLR_CALL *UnloadAppDomain)(cag_clr_runtime_host *self, DWORD id, BOOL wait);
    HRESULT (CAG_CLR_CALL *ExecuteInAppDomain)(cag_clr_runtime_host *self, DWORD id,
                                               void *callback, void *cookie);
    HRESULT (CAG_CLR_CALL *GetCurrentAppDomainId)(cag_clr_runtime_host *self, DWORD *id);
    HRESULT (CAG_CLR_CALL *ExecuteApplication)(cag_clr_runtime_host *self, LPCWSTR app_full_name,
                                               DWORD manifest_count, LPCWSTR *manifests,
                                               DWORD activation_count, LPCWSTR *activation,
                                               int *return_value);
    HRESULT (CAG_CLR_CALL *ExecuteInDefaultAppDomain)(cag_clr_runtime_host *self,
                                                      LPCWSTR assembly_path, LPCWSTR type_name,
                                                      LPCWSTR method_name, LPCWSTR argument,
                                                      DWORD *return_value);
} cag_clr_runtime_host_vtbl;

struct cag_clr_runtime_host {
    const cag_clr_runtime_host_vtbl *lpVtbl;
};

/* ------------------------------------------------------------------ */
/* ICorRuntimeHost (legacy; seven methods precede Start)               */
/* ------------------------------------------------------------------ */

typedef struct cag_clr_cor_host_vtbl {
    HRESULT (CAG_CLR_CALL *QueryInterface)(cag_clr_cor_host *self, const GUID *riid, void **ppv);
    ULONG   (CAG_CLR_CALL *AddRef)(cag_clr_cor_host *self);
    ULONG   (CAG_CLR_CALL *Release)(cag_clr_cor_host *self);
    HRESULT (CAG_CLR_CALL *CreateLogicalThreadState)(cag_clr_cor_host *self);
    HRESULT (CAG_CLR_CALL *DeleteLogicalThreadState)(cag_clr_cor_host *self);
    HRESULT (CAG_CLR_CALL *SwitchInLogicalThreadState)(cag_clr_cor_host *self, DWORD *cookie);
    HRESULT (CAG_CLR_CALL *SwitchOutLogicalThreadState)(cag_clr_cor_host *self, DWORD **cookie);
    HRESULT (CAG_CLR_CALL *LocksHeldByLogicalThread)(cag_clr_cor_host *self, DWORD *count);
    HRESULT (CAG_CLR_CALL *MapFile)(cag_clr_cor_host *self, HANDLE file, HMODULE *address);
    HRESULT (CAG_CLR_CALL *GetConfiguration)(cag_clr_cor_host *self, void **config);
    HRESULT (CAG_CLR_CALL *Start)(cag_clr_cor_host *self);
    HRESULT (CAG_CLR_CALL *Stop)(cag_clr_cor_host *self);
    HRESULT (CAG_CLR_CALL *CreateDomain)(cag_clr_cor_host *self, LPCWSTR friendly_name,
                                         void *identity, void **app_domain);
    HRESULT (CAG_CLR_CALL *GetDefaultDomain)(cag_clr_cor_host *self, void **app_domain);
    HRESULT (CAG_CLR_CALL *EnumDomains)(cag_clr_cor_host *self, void **enum_handle);
    HRESULT (CAG_CLR_CALL *NextDomain)(cag_clr_cor_host *self, void *enum_handle, void **domain);
    HRESULT (CAG_CLR_CALL *CloseEnum)(cag_clr_cor_host *self, void *enum_handle);
    HRESULT (CAG_CLR_CALL *CreateDomainEx)(cag_clr_cor_host *self, LPCWSTR friendly_name,
                                           void *setup, void *evidence, void **app_domain);
    HRESULT (CAG_CLR_CALL *CreateDomainSetup)(cag_clr_cor_host *self, void **setup);
    HRESULT (CAG_CLR_CALL *CreateEvidence)(cag_clr_cor_host *self, void **evidence);
    HRESULT (CAG_CLR_CALL *UnloadDomain)(cag_clr_cor_host *self, void *app_domain);
    HRESULT (CAG_CLR_CALL *CurrentDomain)(cag_clr_cor_host *self, void **app_domain);
} cag_clr_cor_host_vtbl;

struct cag_clr_cor_host {
    const cag_clr_cor_host_vtbl *lpVtbl;
};

/* ------------------------------------------------------------------ */
/* mscoree.dll exports                                                 */
/* ------------------------------------------------------------------ */

typedef HRESULT (CAG_CLR_CALL *cag_clrcreateinstance_fn)(const GUID *clsid, const GUID *riid,
                                                        void **out);
typedef HRESULT (CAG_CLR_CALL *cag_corbindtoruntimeex_fn)(LPCWSTR version, LPCWSTR build_flavor,
                                                          DWORD startup_flags, const GUID *clsid,
                                                          const GUID *riid, void **out);
typedef HRESULT (CAG_CLR_CALL *cag_getcorversion_fn)(LPWSTR buf, DWORD cch, DWORD *len);

/* ------------------------------------------------------------------ */
/* state                                                               */
/* ------------------------------------------------------------------ */

static HMODULE                  g_mscoree;
static cag_clr_meta_host       *g_meta;
static cag_clr_runtime_info    *g_info;
static cag_clr_runtime_host    *g_host;
static cag_clr_backend          g_backend;
static BOOL                     g_started;
static wchar_t                  g_version[64];

static void clr_log_hr(const char *what, HRESULT hr)
{
    cag_log("clr: %s failed (hr=0x%08lX)", what, (unsigned long)hr);
}

static void clr_set_version(const wchar_t *version)
{
    if (!version || !version[0]) {
        wcscpy_s(g_version, sizeof(g_version) / sizeof(g_version[0]), L"unknown");
        return;
    }
    wcsncpy_s(g_version, sizeof(g_version) / sizeof(g_version[0]), version, _TRUNCATE);
}

/* Test/ops hook: CAG_CLR_FORCE_LEGACY=1 skips metahost so the CorBindToRuntimeEx
 * fallback can be exercised on a machine where CLRCreateInstance works. */
static BOOL clr_force_legacy(void)
{
    wchar_t buf[8];
    DWORD n = GetEnvironmentVariableW(L"CAG_CLR_FORCE_LEGACY", buf, 8);

    if (n == 0 || n >= 8)
        return FALSE;
    return buf[0] != L'0';
}

/* ------------------------------------------------------------------ */
/* runtime startup                                                     */
/* ------------------------------------------------------------------ */

static cag_result clr_start_metahost(cag_clrcreateinstance_fn create_instance)
{
    static const wchar_t *const candidates[] = { L"v4.0.30319", L"v2.0.50727" };
    HRESULT hr;
    size_t i;

    hr = create_instance(&CAG_CLSID_CLRMetaHost, &CAG_IID_ICLRMetaHost, (void **)&g_meta);
    if (FAILED(hr)) {
        clr_log_hr("CLRCreateInstance(CLSID_CLRMetaHost)", hr);
        g_meta = NULL;
        return CAG_ERR_NOT_IMPLEMENTED;
    }

    for (i = 0; i < sizeof(candidates) / sizeof(candidates[0]); ++i) {
        hr = g_meta->lpVtbl->GetRuntime(g_meta, candidates[i], &CAG_IID_ICLRRuntimeInfo,
                                        (void **)&g_info);
        if (SUCCEEDED(hr) && g_info)
            break;
        clr_log_hr("ICLRMetaHost::GetRuntime", hr);
        if (g_info) {
            g_info->lpVtbl->Release(g_info);
            g_info = NULL;
        }
    }
    if (!g_info) {
        /* No known runtime version; let the legacy shim pick the default. */
        return CAG_ERR_NOT_IMPLEMENTED;
    }

    hr = g_info->lpVtbl->GetInterface(g_info, &CAG_CLSID_CLRRuntimeHost, &CAG_IID_ICLRRuntimeHost,
                                      (void **)&g_host);
    if (FAILED(hr) || !g_host) {
        clr_log_hr("ICLRRuntimeInfo::GetInterface(CLRRuntimeHost)", hr);
        if (g_host) {
            g_host->lpVtbl->Release(g_host);
            g_host = NULL;
        }
        return CAG_ERR_NOT_IMPLEMENTED;
    }

    hr = g_host->lpVtbl->Start(g_host);
    if (FAILED(hr)) {
        clr_log_hr("ICLRRuntimeHost::Start", hr);
        return CAG_ERR_LOAD;
    }

    {
        wchar_t buf[sizeof(g_version) / sizeof(g_version[0])];
        DWORD cch = (DWORD)(sizeof(buf) / sizeof(buf[0]));
        buf[0] = 0;
        if (SUCCEEDED(g_info->lpVtbl->GetVersionString(g_info, buf, &cch)) && buf[0])
            clr_set_version(buf);
    }

    g_backend = CAG_CLR_BACKEND_METAHOST;
    g_started = TRUE;
    return CAG_OK;
}

/*
 * One attempt at a specific runtime version.  Returns CAG_OK when a started
 * ICLRRuntimeHost is in g_host, CAG_ERR_NOT_IMPLEMENTED when that version is
 * simply not installed (try the next one) and CAG_ERR_LOAD when a runtime was
 * found but refused to start.
 */
static cag_result legacy_try_version(cag_corbindtoruntimeex_fn bind_ex, const wchar_t *version)
{
    cag_clr_cor_host *cor = NULL;
    HRESULT hr;

    /* Route A: the shim can create the hosting class directly. */
    hr = bind_ex((LPWSTR)version, NULL, 0, &CAG_CLSID_CLRRuntimeHost, &CAG_IID_ICLRRuntimeHost,
                 (void **)&g_host);
    if (SUCCEEDED(hr) && g_host) {
        hr = g_host->lpVtbl->Start(g_host);
        if (SUCCEEDED(hr))
            return CAG_OK;
        clr_log_hr("ICLRRuntimeHost::Start (legacy, CLSID_CLRRuntimeHost)", hr);
        g_host->lpVtbl->Release(g_host);
        g_host = NULL;
        return CAG_ERR_LOAD;
    }
    clr_log_hr("CorBindToRuntimeEx(CLSID_CLRRuntimeHost)", hr);
    if (g_host) {
        g_host->lpVtbl->Release(g_host);
        g_host = NULL;
    }

    /* Route B: ICorRuntimeHost, then QI for the hosting interface. */
    hr = bind_ex((LPWSTR)version, NULL, 0, &CAG_CLSID_CorRuntimeHost, &CAG_IID_ICorRuntimeHost,
                 (void **)&cor);
    if (FAILED(hr) || !cor) {
        clr_log_hr("CorBindToRuntimeEx(CLSID_CorRuntimeHost)", hr);
        return CAG_ERR_NOT_IMPLEMENTED;
    }

    /* Force the runtime up so the hosting interface exists. */
    hr = cor->lpVtbl->Start(cor);
    if (FAILED(hr)) {
        clr_log_hr("ICorRuntimeHost::Start", hr);
        cor->lpVtbl->Release(cor);
        return CAG_ERR_LOAD;
    }

    hr = cor->lpVtbl->QueryInterface(cor, &CAG_IID_ICLRRuntimeHost, (void **)&g_host);
    cor->lpVtbl->Release(cor);
    if (FAILED(hr) || !g_host) {
        clr_log_hr("ICorRuntimeHost::QueryInterface(ICLRRuntimeHost)", hr);
        if (g_host) {
            g_host->lpVtbl->Release(g_host);
            g_host = NULL;
        }
        return CAG_ERR_NOT_IMPLEMENTED;
    }

    /* Idempotent; the runtime is already started through ICorRuntimeHost. */
    hr = g_host->lpVtbl->Start(g_host);
    if (FAILED(hr)) {
        clr_log_hr("ICLRRuntimeHost::Start (legacy, ICorRuntimeHost)", hr);
        g_host->lpVtbl->Release(g_host);
        g_host = NULL;
        return CAG_ERR_LOAD;
    }
    return CAG_OK;
}

static cag_result clr_start_legacy(cag_corbindtoruntimeex_fn bind_ex,
                                   cag_getcorversion_fn get_version)
{
    /*
     * The legacy shim defaults to the v2 activation policy, i.e. a NULL version
     * loads v2.0.50727 even when v4 is installed (v4 images then fail to load).
     * Ask for v4 explicitly first, then fall back through the older runtimes,
     * and finally let the shim pick its default.
     */
    static const wchar_t *const versions[] = { L"v4.0.30319", L"v2.0.50727", NULL };
    cag_result rc = CAG_ERR_NOT_IMPLEMENTED;
    size_t i;

    for (i = 0; i < sizeof(versions) / sizeof(versions[0]); ++i) {
        rc = legacy_try_version(bind_ex, versions[i]);
        if (rc == CAG_OK)
            break;
        if (rc == CAG_ERR_LOAD)
            return rc;
    }
    if (rc != CAG_OK)
        return rc;

    if (get_version) {
        wchar_t buf[sizeof(g_version) / sizeof(g_version[0])];
        DWORD len = 0;
        buf[0] = 0;
        if (SUCCEEDED(get_version(buf, (DWORD)(sizeof(buf) / sizeof(buf[0])), &len)) && buf[0])
            clr_set_version(buf);
    }
    if (!g_version[0])
        clr_set_version(L"legacy (version unavailable)");

    g_backend = CAG_CLR_BACKEND_LEGACY;
    g_started = TRUE;
    return CAG_OK;
}

static cag_result clr_start(void)
{
    HMODULE mscoree;
    cag_clrcreateinstance_fn create_instance;
    cag_corbindtoruntimeex_fn bind_ex;
    cag_getcorversion_fn get_version;
    cag_result rc;

    if (g_started)
        return CAG_OK;

    mscoree = LoadLibraryW(L"mscoree.dll");
    if (!mscoree) {
        cag_log("clr: LoadLibrary(mscoree.dll) failed (error %lu)", (unsigned long)GetLastError());
        return CAG_ERR_LOAD;
    }
    g_mscoree = mscoree;

    get_version = (cag_getcorversion_fn)(void *)GetProcAddress(mscoree, "GetCORVersion");
    bind_ex = (cag_corbindtoruntimeex_fn)(void *)GetProcAddress(mscoree, "CorBindToRuntimeEx");
    create_instance = (cag_clrcreateinstance_fn)(void *)GetProcAddress(mscoree, "CLRCreateInstance");

    if (create_instance && !clr_force_legacy()) {
        rc = clr_start_metahost(create_instance);
        if (rc == CAG_OK)
            return rc;
        if (rc != CAG_ERR_NOT_IMPLEMENTED) {
            /* The runtime was found but would not start; a second attempt
             * through the legacy shim would only collide with it. */
            return rc;
        }
        cag_log("clr: metahost startup unavailable, falling back to CorBindToRuntimeEx");
    } else if (create_instance) {
        cag_log("clr: CAG_CLR_FORCE_LEGACY set, skipping metahost");
    } else {
        cag_log("clr: CLRCreateInstance not exported, using CorBindToRuntimeEx");
    }

    /* Metahost objects are useless on the legacy path; drop them. */
    if (g_host) {
        g_host->lpVtbl->Release(g_host);
        g_host = NULL;
    }
    if (g_info) {
        g_info->lpVtbl->Release(g_info);
        g_info = NULL;
    }
    if (g_meta) {
        g_meta->lpVtbl->Release(g_meta);
        g_meta = NULL;
    }

    if (!bind_ex) {
        cag_log("clr: mscoree.dll has no CorBindToRuntimeEx export");
        return CAG_ERR_NOT_IMPLEMENTED;
    }

    rc = clr_start_legacy(bind_ex, get_version);
    if (rc != CAG_OK) {
        cag_log("clr: no CLR runtime could be started");
        return rc;
    }
    return CAG_OK;
}

/* ------------------------------------------------------------------ */
/* public API                                                          */
/* ------------------------------------------------------------------ */

cag_result cag_clr_execute(const wchar_t *assembly_path, const wchar_t *type_name,
                           const wchar_t *method_name, const wchar_t *argument,
                           DWORD *exit_code)
{
    cag_result rc;
    HRESULT hr;
    DWORD value = 0;

    if (!assembly_path || !assembly_path[0] || !type_name || !type_name[0] ||
        !method_name || !method_name[0]) {
        return CAG_ERR_INVALID_ARG;
    }

    rc = clr_start();
    if (rc != CAG_OK)
        return rc;
    if (!g_host)
        return CAG_ERR_NOT_IMPLEMENTED;

    hr = g_host->lpVtbl->ExecuteInDefaultAppDomain(g_host, assembly_path, type_name, method_name,
                                                   argument, &value);
    if (FAILED(hr)) {
        clr_log_hr("ICLRRuntimeHost::ExecuteInDefaultAppDomain", hr);
        return CAG_ERR_LOAD;
    }

    if (exit_code)
        *exit_code = value;
    return CAG_OK;
}

cag_result cag_clr_version(wchar_t *buf, size_t cch)
{
    size_t len;

    if (!buf || cch == 0)
        return CAG_ERR_INVALID_ARG;
    buf[0] = 0;

    if (!g_started)
        return CAG_ERR_NOT_IMPLEMENTED;

    len = wcslen(g_version);
    if (len + 1 > cch)
        return CAG_ERR_TOO_SMALL;

    wmemcpy(buf, g_version, len + 1);
    return CAG_OK;
}

cag_clr_backend cag_clr_backend_used(void)
{
    return g_backend;
}

void cag_clr_shutdown(void)
{
    if (g_host) {
        g_host->lpVtbl->Stop(g_host);
        g_host->lpVtbl->Release(g_host);
        g_host = NULL;
    }
    if (g_info) {
        g_info->lpVtbl->Release(g_info);
        g_info = NULL;
    }
    if (g_meta) {
        g_meta->lpVtbl->Release(g_meta);
        g_meta = NULL;
    }

    /*
     * mscoree.dll / clr.dll deliberately stay loaded: the CLR cannot be
     * unloaded from a process once started, and freeing the shim underneath
     * clr.dll is not safe.  Stop() is the documented shutdown.
     */
    g_started = FALSE;
}
