/*
 * helmetmod (release) - Lone Echo 2: hides the helmet/visor frame overlay.
 *
 * A dinput8.dll proxy placed next to loneecho2.exe.  It forwards DirectInput to the real system DLL and,
 * on the first DirectInput8Create call, hooks a few Direct3D 12 methods (vtable patching, nothing is
 * written to game data).  Every draw call is identified by a fingerprint:
 *
 *     hash( pixel-shader digest, vertex-shader digest, draw size )
 *
 * Draws whose fingerprint is listed as skip_fp= in helmetmod.ini are dropped.  Ctrl+Alt+F9 toggles
 * the filter on/off while playing.
 *
 * Files next to the DLL:  helmetmod.ini (settings)   helmetmod.log (short diagnostics)
 * Uninstall: delete dinput8.dll, helmetmod.ini and helmetmod.log.
 *
 * NOTE: the fingerprint maths (fpmix and the "args" values in the draw hooks) must stay unchanged,
 * otherwise fingerprints saved by earlier builds stop matching.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdarg.h>

#define PSO_SLOTS  (1u << 17)
#define LIST_SLOTS (1u << 14)
#define MAX_FP     64

/* ------------------------------------------------------------------ state */
static volatile LONG g_enabled = 1;
static uint64_t g_skip_fp[MAX_FP];
static int g_nskip = 0;
static volatile LONG g_skipped = 0;
static char g_dir[MAX_PATH];
static CRITICAL_SECTION g_log_cs;
static FILE* g_log = NULL;

static void logf_(const char* fmt, ...)
{
    if (!g_log) return;
    EnterCriticalSection(&g_log_cs);
    SYSTEMTIME t; GetLocalTime(&t);
    fprintf(g_log, "[%02d:%02d:%02d] ", t.wHour, t.wMinute, t.wSecond);
    va_list ap; va_start(ap, fmt); vfprintf(g_log, fmt, ap); va_end(ap);
    fputc('\n', g_log); fflush(g_log);
    LeaveCriticalSection(&g_log_cs);
}

/* ---------------------------------------------- pipeline state / list tracking */
typedef struct { void* volatile key; uint64_t psKey, vsKey; } PsoEntry;   /* key = ID3D12PipelineState* */
typedef struct { void* volatile key; void* volatile pso; } ListEntry;     /* key = ID3D12GraphicsCommandList* */

static PsoEntry* g_pso;
static ListEntry* g_list;
static volatile LONG g_pso_lock = 0;

static inline uint32_t hptr(void* p)
{
    uint64_t x = (uint64_t)(uintptr_t)p; x ^= x >> 17; x *= 0x9E3779B97F4A7C15ull; return (uint32_t)(x >> 40);
}

static PsoEntry* pso_find(void* p)
{
    uint32_t i = hptr(p) & (PSO_SLOTS - 1);
    for (uint32_t n = 0; n < 64; n++, i = (i + 1) & (PSO_SLOTS - 1)) {
        void* k = g_pso[i].key;
        if (k == p) return &g_pso[i];
        if (!k) return NULL;
    }
    return NULL;
}

static PsoEntry* pso_insert(void* p)
{
    while (InterlockedCompareExchange(&g_pso_lock, 1, 0) != 0) YieldProcessor();
    uint32_t i = hptr(p) & (PSO_SLOTS - 1);
    PsoEntry* e = NULL;
    for (uint32_t n = 0; n < PSO_SLOTS; n++, i = (i + 1) & (PSO_SLOTS - 1)) {
        void* k = g_pso[i].key;
        if (k == p || !k) { e = &g_pso[i]; break; }
    }
    if (e && e->key != p) memset(e, 0, sizeof *e);
    InterlockedExchange(&g_pso_lock, 0);
    return e;
}

static void list_set(void* l, void* pso)
{
    uint32_t i = hptr(l) & (LIST_SLOTS - 1);
    for (uint32_t n = 0; n < LIST_SLOTS; n++, i = (i + 1) & (LIST_SLOTS - 1)) {
        void* k = g_list[i].key;
        if (k == l) { g_list[i].pso = pso; return; }
        if (!k) {
            if (InterlockedCompareExchangePointer((void* volatile*)&g_list[i].key, l, NULL) == NULL || g_list[i].key == l) {
                g_list[i].pso = pso; return;
            }
        }
    }
}

static void* list_get(void* l)
{
    uint32_t i = hptr(l) & (LIST_SLOTS - 1);
    for (uint32_t n = 0; n < 64; n++, i = (i + 1) & (LIST_SLOTS - 1)) {
        void* k = g_list[i].key;
        if (k == l) return g_list[i].pso;
        if (!k) return NULL;
    }
    return NULL;
}

static int readable(const void* p, size_t n)
{
    MEMORY_BASIC_INFORMATION mbi;
    if (!p || !VirtualQuery(p, &mbi, sizeof mbi)) return 0;
    if (mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD))) return 0;
    return (const char*)p + n <= (const char*)mbi.BaseAddress + mbi.RegionSize;
}

/* ------------------------------------------------------------ shader digests */
/* first 8 bytes of the DXBC container digest identify a shader */
static int blob_digest(const void* ptr, size_t size, uint64_t* key)
{
    if (size < 32 || size > (64u << 20) || !readable(ptr, 20)) return 0;
    if (memcmp(ptr, "DXBC", 4) != 0) return 0;
    memcpy(key, (const unsigned char*)ptr + 4, 8);
    return 1;
}

/* blobs[0] = VS, blobs[1] = PS (others ignored for naming) */
static void register_pso(void* pso, const void* const* blobs, const size_t* sizes, int n)
{
    PsoEntry* e = pso_insert(pso);
    if (!e) return;
    uint64_t psKey = 0, vsKey = 0;
    for (int i = 0; i < n; i++) {
        uint64_t k = 0;
        if (blob_digest(blobs[i], sizes[i], &k)) {
            if (i == 1) psKey = k; else if (i == 0) vsKey = k; else if (!psKey) psKey = k;
        }
    }
    e->psKey = psKey; e->vsKey = vsKey;
    InterlockedExchangePointer((void* volatile*)&e->key, pso);   /* publish last */
}

/* ------------------------------------------------------------- fingerprints */
static inline uint64_t fpmix(uint64_t ps, uint64_t vs, uint64_t args)
{
    uint64_t h = ps * 0x9E3779B97F4A7C15ull;
    h ^= (vs + 0x7F4A7C15ull) * 0xC2B2AE3D27D4EB4Full; h ^= h >> 29;
    h ^= (args + 0x165667B1ull) * 0x9E3779B97F4A7C15ull; h ^= h >> 32;
    return h ? h : 1;
}

static inline int should_skip(void* list, uint64_t args)
{
    if (!g_enabled || !g_nskip) return 0;
    void* pso = list_get(list);
    if (!pso) return 0;
    PsoEntry* e = pso_find(pso);
    if (!e) return 0;
    uint64_t fp = fpmix(e->psKey, e->vsKey, args);
    for (int i = 0; i < g_nskip; i++) {
        if (g_skip_fp[i] == fp) { InterlockedIncrement(&g_skipped); return 1; }
    }
    return 0;
}

/* ------------------------------------------------------------------- hooks */
typedef HRESULT (STDMETHODCALLTYPE* PFN_CreateGfxPSO)(void*, const void*, REFIID, void**);
typedef HRESULT (STDMETHODCALLTYPE* PFN_CreatePSO)(void*, const void*, REFIID, void**);
typedef HRESULT (STDMETHODCALLTYPE* PFN_Reset)(void*, void*, void*);
typedef void (STDMETHODCALLTYPE* PFN_ClearState)(void*, void*);
typedef void (STDMETHODCALLTYPE* PFN_DrawInstanced)(void*, UINT, UINT, UINT, UINT);
typedef void (STDMETHODCALLTYPE* PFN_DrawIndexedInstanced)(void*, UINT, UINT, UINT, INT, UINT);
typedef void (STDMETHODCALLTYPE* PFN_SetPSO)(void*, void*);

static PFN_CreateGfxPSO o_CreateGfxPSO;
static PFN_CreatePSO o_CreatePSO;
static PFN_Reset o_Reset;
static PFN_ClearState o_ClearState;
static PFN_DrawInstanced o_DrawInstanced;
static PFN_DrawIndexedInstanced o_DrawIndexedInstanced;
static PFN_SetPSO o_SetPSO;

static HRESULT STDMETHODCALLTYPE hk_CreateGfxPSO(void* self, const void* desc, REFIID riid, void** out)
{
    HRESULT hr = o_CreateGfxPSO(self, desc, riid, out);
    if (SUCCEEDED(hr) && out && *out && readable(desc, 88)) {
        /* D3D12_GRAPHICS_PIPELINE_STATE_DESC: pRootSig(8), then VS PS DS HS GS as (ptr,size) pairs */
        const unsigned char* d = desc;
        const void* blobs[5]; size_t sizes[5];
        for (int i = 0; i < 5; i++) {
            blobs[i] = *(const void* const*)(d + 8 + 16 * i);
            sizes[i] = *(const size_t*)(d + 16 + 16 * i);
        }
        register_pso(*out, blobs, sizes, 5);
    }
    return hr;
}

static HRESULT STDMETHODCALLTYPE hk_CreatePSO(void* self, const void* streamDesc, REFIID riid, void** out)
{
    HRESULT hr = o_CreatePSO(self, streamDesc, riid, out);
    if (SUCCEEDED(hr) && out && *out && readable(streamDesc, 16)) {
        size_t sz = *(const size_t*)streamDesc;
        const unsigned char* s = *(const unsigned char* const*)((const unsigned char*)streamDesc + 8);
        if (sz >= 16 && sz < 4096 && readable(s, sz)) {
            /* pipeline-state stream: find (ptr,size) pairs that look like DXBC blobs, in stream order VS, PS */
            const void* blobs[8]; size_t sizes[8]; int n = 0;
            for (size_t o = 0; o + 16 <= sz && n < 8; o += 8) {
                const void* p = *(const void* const*)(s + o);
                size_t l = *(const size_t*)(s + o + 8);
                if (p && l >= 32 && l < (64u << 20) && readable(p, 4) && memcmp(p, "DXBC", 4) == 0) {
                    blobs[n] = p; sizes[n] = l; n++; o += 8;
                }
            }
            if (n) {
                if (n == 1) { const void* b = blobs[0]; size_t l = sizes[0]; blobs[0] = NULL; sizes[0] = 0; blobs[1] = b; sizes[1] = l; n = 2; }
                register_pso(*out, blobs, sizes, n);
            }
        }
    }
    return hr;
}

static HRESULT STDMETHODCALLTYPE hk_Reset(void* list, void* alloc, void* initialPso)
{
    HRESULT hr = o_Reset(list, alloc, initialPso);
    list_set(list, initialPso);
    return hr;
}
static void STDMETHODCALLTYPE hk_ClearState(void* list, void* pso) { o_ClearState(list, pso); list_set(list, pso); }
static void STDMETHODCALLTYPE hk_SetPSO(void* list, void* pso) { list_set(list, pso); o_SetPSO(list, pso); }

static void STDMETHODCALLTYPE hk_DrawInstanced(void* l, UINT a, UINT b, UINT c, UINT d)
{
    if (should_skip(l, 0x1000000000000000ull ^ ((uint64_t)a << 20) ^ ((uint64_t)b << 1))) return;
    o_DrawInstanced(l, a, b, c, d);
}
static void STDMETHODCALLTYPE hk_DrawIndexedInstanced(void* l, UINT a, UINT b, UINT c, INT d, UINT e)
{
    if (should_skip(l, 0x2000000000000000ull ^ ((uint64_t)a << 20) ^ ((uint64_t)b << 1))) return;
    o_DrawIndexedInstanced(l, a, b, c, d, e);
}

/* ------------------------------------------------------------ installing */
static const GUID IID_Device  = { 0x189819f1, 0x1db6, 0x4b57, { 0xbe, 0x54, 0x18, 0x21, 0x33, 0x9b, 0x85, 0xf7 } };
static const GUID IID_Device2 = { 0x30baa41e, 0xb15b, 0x475c, { 0xa0, 0xbb, 0x1a, 0xf5, 0xc5, 0xb6, 0x43, 0x28 } };
static const GUID IID_Alloc   = { 0x6102dee4, 0xaf59, 0x4b09, { 0xb9, 0x99, 0xb4, 0x4d, 0x73, 0xf0, 0x9b, 0x24 } };
static const GUID IID_GfxList = { 0x5b160d0f, 0xac1b, 0x4185, { 0x8b, 0xa8, 0xb3, 0xae, 0x42, 0xa5, 0xa4, 0x55 } };

typedef HRESULT (WINAPI* PFN_D3D12CreateDevice)(void*, int, REFIID, void**);
typedef HRESULT (STDMETHODCALLTYPE* PFN_QI)(void*, REFIID, void**);
typedef ULONG (STDMETHODCALLTYPE* PFN_Release)(void*);
typedef HRESULT (STDMETHODCALLTYPE* PFN_CreateAlloc)(void*, int, REFIID, void**);
typedef HRESULT (STDMETHODCALLTYPE* PFN_CreateList)(void*, UINT, int, void*, void*, REFIID, void**);

/* returns 1 = patched/already ours, 0 = failed, -1 = slot holds a different implementation (left alone) */
static int patch_slot(void** vtbl, int idx, void* hook, void** orig)
{
    DWORD old;
    void** slot = &vtbl[idx];
    if (*slot == hook) return 1;
    if (*orig && *slot != *orig) return -1;
    if (!VirtualProtect(slot, sizeof(void*), PAGE_EXECUTE_READWRITE, &old)) return 0;
    if (!*orig) *orig = *slot;
    *slot = hook;
    VirtualProtect(slot, sizeof(void*), old, &old);
    return 1;
}

static void patch_list_vtable(void** lvt, const char* what)
{
    int r = 1;
    r &= patch_slot(lvt, 10, (void*)hk_Reset, (void**)&o_Reset) == 1;
    r &= patch_slot(lvt, 11, (void*)hk_ClearState, (void**)&o_ClearState) == 1;
    r &= patch_slot(lvt, 12, (void*)hk_DrawInstanced, (void**)&o_DrawInstanced) == 1;
    r &= patch_slot(lvt, 13, (void*)hk_DrawIndexedInstanced, (void**)&o_DrawIndexedInstanced) == 1;
    r &= patch_slot(lvt, 25, (void*)hk_SetPSO, (void**)&o_SetPSO) == 1;
    logf_("hooks: %s command lists %s", what, r ? "OK" : "PARTIAL");
}

static volatile LONG g_hooked = 0;

static void install_hooks(void)
{
    if (InterlockedCompareExchange(&g_hooked, 1, 0) != 0) return;
    HMODULE d3d = LoadLibraryA("d3d12.dll");
    PFN_D3D12CreateDevice create = d3d ? (PFN_D3D12CreateDevice)GetProcAddress(d3d, "D3D12CreateDevice") : NULL;
    if (!create) { logf_("hooks: d3d12 not available - filter inactive"); return; }
    void* dev = NULL;
    HRESULT hr = create(NULL, 0xb000 /* FL 11_0 */, &IID_Device, &dev);
    if (FAILED(hr) || !dev) { logf_("hooks: probe device failed (0x%08lx) - filter inactive", (unsigned long)hr); return; }
    void** dvt = *(void***)dev;

    int r1 = patch_slot(dvt, 10, (void*)hk_CreateGfxPSO, (void**)&o_CreateGfxPSO);
    int r2 = -2;
    void* dev2 = NULL;
    if (SUCCEEDED(((PFN_QI)dvt[0])(dev, &IID_Device2, &dev2)) && dev2) {
        void** d2vt = *(void***)dev2;
        r2 = patch_slot(d2vt, 47, (void*)hk_CreatePSO, (void**)&o_CreatePSO);
        ((PFN_Release)d2vt[2])(dev2);
    }
    logf_("hooks: pipeline creation graphics=%d stream=%d", r1, r2);

    /* direct and bundle command lists have separate vtables */
    static const struct { int type; const char* name; } lt[] = { { 0, "direct" }, { 1, "bundle" } };
    for (int i = 0; i < 2; i++) {
        void *alloc = NULL, *list = NULL;
        hr = ((PFN_CreateAlloc)dvt[9])(dev, lt[i].type, &IID_Alloc, &alloc);
        if (SUCCEEDED(hr)) hr = ((PFN_CreateList)dvt[12])(dev, 0, lt[i].type, alloc, NULL, &IID_GfxList, &list);
        if (FAILED(hr) || !list) { logf_("hooks: %s command list probe failed", lt[i].name); continue; }
        patch_list_vtable(*(void***)list, lt[i].name);
        ((PFN_Release)(*(void***)list)[2])(list);
        ((PFN_Release)(*(void***)alloc)[2])(alloc);
    }
    ((PFN_Release)dvt[2])(dev);
}

/* --------------------------------------------------------------- settings */
static void load_ini(void)
{
    char p[MAX_PATH]; snprintf(p, sizeof p, "%shelmetmod.ini", g_dir);
    FILE* f = fopen(p, "r");
    if (!f) { logf_("settings: helmetmod.ini not found - nothing to filter"); return; }
    char line[256];
    while (fgets(line, sizeof line, f)) {
        char* s = line; while (*s == ' ' || *s == '\t') s++;
        size_t l = strlen(s); while (l && (s[l - 1] == '\n' || s[l - 1] == '\r' || s[l - 1] == ' ')) s[--l] = 0;
        if (*s == '#' || *s == ';' || !*s) continue;
        if (!_strnicmp(s, "enabled=", 8)) g_enabled = atoi(s + 8) != 0;
        else if (!_strnicmp(s, "skip_fp=", 8) && g_nskip < MAX_FP) g_skip_fp[g_nskip++] = strtoull(s + 8, NULL, 16);
    }
    fclose(f);
    logf_("settings: enabled=%d, %d fingerprint(s) to hide", (int)g_enabled, g_nskip);
}

/* ------------------------------------------------------------ F9 toggle */
static DWORD WINAPI hotkey_thread(LPVOID unused)
{
    (void)unused;
    int prev = 0;
    for (;;) {
        Sleep(40);
        int down = (GetAsyncKeyState(VK_CONTROL) & 0x8000) && (GetAsyncKeyState(VK_MENU) & 0x8000) && (GetAsyncKeyState(VK_F9) & 0x8000);
        if (down && !prev) {
            g_enabled = !g_enabled;
            logf_("toggle: filter %s (hid %ld draws so far)", g_enabled ? "ON" : "OFF", g_skipped);
            Beep(g_enabled ? 1200 : 500, 150);
        }
        prev = down;
    }
    return 0;
}

/* ------------------------------------------------------ dinput8 forwarding */
static HMODULE g_real = NULL;
static volatile LONG g_init = 0;

static void ensure_real(void)
{
    if (g_real) return;
    char p[MAX_PATH]; GetSystemDirectoryA(p, MAX_PATH);
    strcat(p, "\\dinput8.dll");
    g_real = LoadLibraryA(p);
}

HRESULT WINAPI DirectInput8Create(HINSTANCE h, DWORD ver, REFIID riid, LPVOID* out, void* outer)
{
    ensure_real();
    if (InterlockedCompareExchange(&g_init, 1, 0) == 0) {
        install_hooks();
        CreateThread(NULL, 0, hotkey_thread, NULL, 0, NULL);
    }
    typedef HRESULT (WINAPI* F)(HINSTANCE, DWORD, REFIID, LPVOID*, void*);
    F f = g_real ? (F)GetProcAddress(g_real, "DirectInput8Create") : NULL;
    return f ? f(h, ver, riid, out, outer) : E_FAIL;
}

HRESULT WINAPI DllCanUnloadNow(void)
{
    ensure_real();
    typedef HRESULT (WINAPI* F)(void);
    F f = g_real ? (F)GetProcAddress(g_real, "DllCanUnloadNow") : NULL;
    return f ? f() : S_FALSE;
}

HRESULT WINAPI DllGetClassObject(REFCLSID c, REFIID i, LPVOID* o)
{
    ensure_real();
    typedef HRESULT (WINAPI* F)(REFCLSID, REFIID, LPVOID*);
    F f = g_real ? (F)GetProcAddress(g_real, "DllGetClassObject") : NULL;
    return f ? f(c, i, o) : E_FAIL;
}

HRESULT WINAPI DllRegisterServer(void) { return E_FAIL; }
HRESULT WINAPI DllUnregisterServer(void) { return E_FAIL; }

BOOL WINAPI DllMain(HINSTANCE inst, DWORD reason, LPVOID reserved)
{
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(inst);
        GetModuleFileNameA(inst, g_dir, MAX_PATH);
        char* s = strrchr(g_dir, '\\'); if (s) s[1] = 0;
        InitializeCriticalSection(&g_log_cs);
        char lp[MAX_PATH]; snprintf(lp, sizeof lp, "%shelmetmod.log", g_dir);
        g_log = fopen(lp, "w");
        g_pso  = (PsoEntry*)VirtualAlloc(NULL, sizeof(PsoEntry) * PSO_SLOTS, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        g_list = (ListEntry*)VirtualAlloc(NULL, sizeof(ListEntry) * LIST_SLOTS, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        logf_("helmetmod release loaded");
        load_ini();
    }
    return TRUE;
}

/* number of draws hidden so far (used by the test harness) */
__declspec(dllexport) long helmetmod_skipped(void) { return g_skipped; }
/* flips the toggle exactly like the hotkey (used by the test harness) */
__declspec(dllexport) void helmetmod_toggle(void) { g_enabled = !g_enabled; }
