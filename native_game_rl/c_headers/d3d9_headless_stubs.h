/* Reusable, game-agnostic x86 Direct3D 9 headless COM vtable stubs.
 *
 * Complements gl_al_headless_stubs.h so native-game-rl handles both OpenGL
 * and Direct3D 9 32-bit Windows games without engine rewrites.
 *
 * Strategy:
 *   - Hooks d3d9.dll!Direct3DCreate9 via na_patch_iat_entry.
 *   - Hooks IDirect3D9::CreateDevice (vtable[16]) on the returned COM object.
 *   - On device creation, captures IDirect3DDevice9* and patches hot GPU draw /
 *     present vtable methods with exact x86 __stdcall COM stubs returning S_OK (0):
 *       [17] Present(this, pSrc, pDst, hWnd, pDirty)             -> 5 DWORDs
 *       [41] BeginScene(this)                                     -> 1 DWORD
 *       [42] EndScene(this)                                       -> 1 DWORD
 *       [43] Clear(this, Count, pRects, Flags, Color, Z, Stencil) -> 7 DWORDs
 *       [81] DrawPrimitive(this, Type, Start, Count)              -> 4 DWORDs
 *       [82] DrawIndexedPrimitive(this, Type, Base, Min, Num, St, Prim) -> 7 DWORDs
 *       [83] DrawPrimitiveUP(this, Type, Count, pData, Stride)    -> 5 DWORDs
 *       [84] DrawIndexedPrimitiveUP(this, Type, Min, Num, Prim, pIdx, Fmt, pVtx, Stride) -> 9 DWORDs
 *   - Preserves resource-creation methods (CreateVertexBuffer, CreateTexture,
 *     CreateShader, Reset, TestCooperativeLevel) so game asset loaders stay intact.
 *   - Exposes a frame-boundary callback `on_present` for SHM worker synchronization
 *     and Native Parity toggle (`stub_draw_calls = 0` keeps live GPU rendering!).
 */
#ifndef NGRL_D3D9_HEADLESS_STUBS_H
#define NGRL_D3D9_HEADLESS_STUBS_H

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <stdint.h>
#include "gl_al_headless_stubs.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef void (__cdecl *NaD3d9PresentHookFn)(void *device, void *user_data);

typedef struct NaD3d9CreateRec {
    void *device;
    void **vtable;
    UINT width;
    UINT height;
    BOOL windowed;
    UINT orig_interval;
    UINT applied_interval;
    HRESULT hr;
} NaD3d9CreateRec;

typedef struct NaD3d9StubStats {
    unsigned create9_patched;
    unsigned d3d9_vtable_patched;
    unsigned device_vtable_patched;
    unsigned swapchain_vtable_patched;
    unsigned create_device_calls;
    unsigned reset_calls;
    volatile unsigned present_calls;
    volatile unsigned sc_present_calls;
    volatile unsigned get_swapchain_calls;
    volatile unsigned end_scene_calls;
    volatile unsigned draw_calls_seen;
    volatile unsigned draw_calls_stubbed;
    volatile unsigned clear_calls_seen;
    volatile unsigned clear_calls_stubbed;
    NaD3d9CreateRec creates[8];
} NaD3d9StubStats;

static NaD3d9StubStats g_na_d3d9_stats = {0};
static volatile int g_na_d3d9_stub_draws = 1;
static int g_na_d3d9_force_immediate = 1;
static NaD3d9PresentHookFn g_na_d3d9_present_cb = NULL;
static void *g_na_d3d9_present_ud = NULL;
static void *g_na_d3d9_device = NULL;
static void **g_na_d3d9_vtable = NULL;

typedef void *(WINAPI *NaDirect3DCreate9_t)(UINT sdk_version);
typedef HRESULT (WINAPI *NaCreateDevice_t)(void *self, UINT adapter, UINT dev_type, HWND hwnd, DWORD flags, void *pp, void **out_dev);
typedef HRESULT (WINAPI *NaCreateAddSwapChain_t)(void *self, void *pp, void **out_sc);
typedef HRESULT (WINAPI *NaGetSwapChain_t)(void *self, UINT index, void **out_sc);
typedef HRESULT (WINAPI *NaReset_t)(void *self, void *pp);
typedef HRESULT (WINAPI *NaPresent_t)(void *self, const RECT *src, const RECT *dst, HWND hwnd, const RGNDATA *dirty);
typedef HRESULT (WINAPI *NaScPresent_t)(void *self, const RECT *src, const RECT *dst, HWND hwnd, const RGNDATA *dirty, DWORD flags);
typedef HRESULT (WINAPI *NaBeginScene_t)(void *self);
typedef HRESULT (WINAPI *NaEndScene_t)(void *self);
typedef HRESULT (WINAPI *NaClear_t)(void *self, DWORD count, const void *rects, DWORD flags, DWORD color, float z, DWORD stencil);
typedef HRESULT (WINAPI *NaDrawPrim_t)(void *self, UINT type, UINT start, UINT count);
typedef HRESULT (WINAPI *NaDrawIdxPrim_t)(void *self, UINT type, INT base_vtx, UINT min_vtx, UINT num_vtx, UINT start_idx, UINT prim_cnt);
typedef HRESULT (WINAPI *NaDrawPrimUp_t)(void *self, UINT type, UINT count, const void *data, UINT stride);
typedef HRESULT (WINAPI *NaDrawIdxPrimUp_t)(void *self, UINT type, UINT min_vtx, UINT num_vtx, UINT prim_cnt, const void *idx, UINT idx_fmt, const void *vtx, UINT stride);

static NaDirect3DCreate9_t g_na_real_d3dcreate9 = NULL;
static NaCreateDevice_t g_na_real_create_device = NULL;
static NaCreateAddSwapChain_t g_na_real_create_add_sc = NULL;
static NaGetSwapChain_t g_na_real_get_swapchain = NULL;
static NaReset_t g_na_real_reset = NULL;
static NaPresent_t g_na_real_present = NULL;
static NaScPresent_t g_na_real_sc_present = NULL;
static NaBeginScene_t g_na_real_begin_scene = NULL;
static NaEndScene_t g_na_real_end_scene = NULL;
static NaClear_t g_na_real_clear = NULL;
static NaDrawPrim_t g_na_real_draw_prim = NULL;
static NaDrawIdxPrim_t g_na_real_draw_idx_prim = NULL;
static NaDrawPrimUp_t g_na_real_draw_prim_up = NULL;
static NaDrawIdxPrimUp_t g_na_real_draw_idx_prim_up = NULL;

static int na_patch_vtable_slot(void *com_obj, unsigned slot_index, void *replacement, void **out_orig) {
    void ***vptr_ptr = (void ***)com_obj;
    void **vtable;
    DWORD oldp;
    if (!com_obj || !*vptr_ptr) return 0;
    vtable = *vptr_ptr;
    if (vtable[slot_index] == replacement) return 1;
    if (out_orig) *out_orig = vtable[slot_index];
    if (VirtualProtect(&vtable[slot_index], sizeof(void *), PAGE_READWRITE, &oldp)) {
        InterlockedExchangePointer((PVOID volatile *)&vtable[slot_index], replacement);
        VirtualProtect(&vtable[slot_index], sizeof(void *), oldp, &oldp);
        return 1;
    }
    return 0;
}

/* Exact x86 __stdcall COM hooks with atomic stub toggle (zero runtime re-patching!) */
static HRESULT WINAPI na_d3d9_begin_scene(void *self) {
    if (g_na_d3d9_stub_draws) return 0; /* S_OK */
    return g_na_real_begin_scene ? g_na_real_begin_scene(self) : 0;
}
static HRESULT WINAPI na_d3d9_hook_end_scene(void *self) {
    ++g_na_d3d9_stats.end_scene_calls;
    if (g_na_d3d9_stub_draws) return 0;
    return g_na_real_end_scene ? g_na_real_end_scene(self) : 0;
}
static HRESULT WINAPI na_d3d9_clear(void *self, DWORD count, const void *rects, DWORD flags, DWORD color, float z, DWORD stencil) {
    ++g_na_d3d9_stats.clear_calls_seen;
    if (g_na_d3d9_stub_draws) {
        ++g_na_d3d9_stats.clear_calls_stubbed;
        return 0;
    }
    return g_na_real_clear ? g_na_real_clear(self, count, rects, flags, color, z, stencil) : 0;
}
static HRESULT WINAPI na_d3d9_draw_prim(void *self, UINT type, UINT start, UINT count) {
    ++g_na_d3d9_stats.draw_calls_seen;
    if (g_na_d3d9_stub_draws) {
        ++g_na_d3d9_stats.draw_calls_stubbed;
        return 0;
    }
    return g_na_real_draw_prim ? g_na_real_draw_prim(self, type, start, count) : 0;
}
static HRESULT WINAPI na_d3d9_draw_idx_prim(void *self, UINT type, INT base_vtx, UINT min_vtx, UINT num_vtx, UINT start_idx, UINT prim_cnt) {
    ++g_na_d3d9_stats.draw_calls_seen;
    if (g_na_d3d9_stub_draws) {
        ++g_na_d3d9_stats.draw_calls_stubbed;
        return 0;
    }
    return g_na_real_draw_idx_prim ? g_na_real_draw_idx_prim(self, type, base_vtx, min_vtx, num_vtx, start_idx, prim_cnt) : 0;
}
static HRESULT WINAPI na_d3d9_draw_prim_up(void *self, UINT type, UINT count, const void *data, UINT stride) {
    ++g_na_d3d9_stats.draw_calls_seen;
    if (g_na_d3d9_stub_draws) {
        ++g_na_d3d9_stats.draw_calls_stubbed;
        return 0;
    }
    return g_na_real_draw_prim_up ? g_na_real_draw_prim_up(self, type, count, data, stride) : 0;
}
static HRESULT WINAPI na_d3d9_draw_idx_prim_up(void *self, UINT type, UINT min_vtx, UINT num_vtx, UINT prim_cnt, const void *idx, UINT idx_fmt, const void *vtx, UINT stride) {
    ++g_na_d3d9_stats.draw_calls_seen;
    if (g_na_d3d9_stub_draws) {
        ++g_na_d3d9_stats.draw_calls_stubbed;
        return 0;
    }
    return g_na_real_draw_idx_prim_up ? g_na_real_draw_idx_prim_up(self, type, min_vtx, num_vtx, prim_cnt, idx, idx_fmt, vtx, stride) : 0;
}

static HRESULT WINAPI na_d3d9_hook_present(void *self, const RECT *src, const RECT *dst, HWND hwnd, const RGNDATA *dirty) {
    g_na_d3d9_device = self;
    ++g_na_d3d9_stats.present_calls;
    if (g_na_d3d9_present_cb) {
        g_na_d3d9_present_cb(self, g_na_d3d9_present_ud);
    }
    if (g_na_d3d9_stub_draws) {
        return 0; /* S_OK — zero vsync / GPU present stall */
    }
    return g_na_real_present ? g_na_real_present(self, src, dst, hwnd, dirty) : 0;
}

static HRESULT WINAPI na_d3d9_hook_sc_present(void *self, const RECT *src, const RECT *dst, HWND hwnd, const RGNDATA *dirty, DWORD flags) {
    ++g_na_d3d9_stats.sc_present_calls;
    ++g_na_d3d9_stats.present_calls;
    if (g_na_d3d9_present_cb) {
        g_na_d3d9_present_cb(g_na_d3d9_device ? g_na_d3d9_device : self, g_na_d3d9_present_ud);
    }
    if (g_na_d3d9_stub_draws) {
        return 0; /* S_OK */
    }
    return g_na_real_sc_present ? g_na_real_sc_present(self, src, dst, hwnd, dirty, flags) : 0;
}

/* Minimal D3DPRESENT_PARAMETERS layout (exact x86 ABI from d3d9types.h) */
typedef struct NaD3d9PresentParams {
    UINT BackBufferWidth;
    UINT BackBufferHeight;
    UINT BackBufferFormat;
    UINT BackBufferCount;
    UINT MultiSampleType;
    DWORD MultiSampleQuality;
    UINT SwapEffect;
    HWND hDeviceWindow;
    BOOL Windowed;
    BOOL EnableAutoDepthStencil;
    UINT AutoDepthStencilFormat;
    DWORD Flags;
    UINT FullScreen_RefreshRateInHz;
    UINT PresentationInterval;
} NaD3d9PresentParams;

static void na_d3d9_hook_swapchain(void *sc) {
    if (!sc) return;
    if (na_patch_vtable_slot(sc, 3u, (void *)na_d3d9_hook_sc_present, (void **)&g_na_real_sc_present)) {
        ++g_na_d3d9_stats.swapchain_vtable_patched;
    }
}

static HRESULT WINAPI na_d3d9_hook_get_swapchain(void *self, UINT index, void **out_sc) {
    HRESULT hr = g_na_real_get_swapchain ? g_na_real_get_swapchain(self, index, out_sc) : (HRESULT)0x80004005u;
    ++g_na_d3d9_stats.get_swapchain_calls;
    if (hr == 0 && out_sc && *out_sc) {
        na_d3d9_hook_swapchain(*out_sc);
    }
    return hr;
}

static HRESULT WINAPI na_d3d9_hook_create_add_sc(void *self, void *pp_raw, void **out_sc) {
    NaD3d9PresentParams *pp = (NaD3d9PresentParams *)pp_raw;
    HRESULT hr;
    if (pp && g_na_d3d9_force_immediate) {
        pp->PresentationInterval = 0x80000000u;
    }
    hr = g_na_real_create_add_sc ? g_na_real_create_add_sc(self, pp_raw, out_sc) : (HRESULT)0x80004005u;
    if (hr == 0 && out_sc && *out_sc) {
        na_d3d9_hook_swapchain(*out_sc);
    }
    return hr;
}

static void na_d3d9_hook_device(void *device);

static HRESULT WINAPI na_d3d9_hook_reset(void *self, void *pp_raw) {
    NaD3d9PresentParams *pp = (NaD3d9PresentParams *)pp_raw;
    HRESULT hr;
    ++g_na_d3d9_stats.reset_calls;
    if (pp && g_na_d3d9_force_immediate) {
        pp->PresentationInterval = 0x80000000u; /* D3DPRESENT_INTERVAL_IMMEDIATE */
    }
    hr = g_na_real_reset ? g_na_real_reset(self, pp_raw) : 0;
    if (hr == 0 && self) {
        /* CRITICAL: d3d9.dll rebuilds the per-device heap vtable inside Reset()!
         * Re-apply our vtable hooks immediately after Reset() succeeds! */
        na_d3d9_hook_device(self);
    }
    return hr;
}

static void na_d3d9_hook_device(void *device) {
    void **vt;
    if (!device) return;
    vt = *(void ***)device;
    if (!vt) return;
    g_na_d3d9_device = device;
    g_na_d3d9_vtable = vt;
    if (na_patch_vtable_slot(device, 16u, (void *)na_d3d9_hook_reset, (void **)&g_na_real_reset)) ++g_na_d3d9_stats.device_vtable_patched;
    if (na_patch_vtable_slot(device, 17u, (void *)na_d3d9_hook_present, (void **)&g_na_real_present)) ++g_na_d3d9_stats.device_vtable_patched;
    if (na_patch_vtable_slot(device, 41u, (void *)na_d3d9_begin_scene, (void **)&g_na_real_begin_scene)) ++g_na_d3d9_stats.device_vtable_patched;
    if (na_patch_vtable_slot(device, 42u, (void *)na_d3d9_hook_end_scene, (void **)&g_na_real_end_scene)) ++g_na_d3d9_stats.device_vtable_patched;
    if (na_patch_vtable_slot(device, 43u, (void *)na_d3d9_clear, (void **)&g_na_real_clear)) ++g_na_d3d9_stats.device_vtable_patched;
    if (na_patch_vtable_slot(device, 81u, (void *)na_d3d9_draw_prim, (void **)&g_na_real_draw_prim)) ++g_na_d3d9_stats.device_vtable_patched;
    if (na_patch_vtable_slot(device, 82u, (void *)na_d3d9_draw_idx_prim, (void **)&g_na_real_draw_idx_prim)) ++g_na_d3d9_stats.device_vtable_patched;
    if (na_patch_vtable_slot(device, 83u, (void *)na_d3d9_draw_prim_up, (void **)&g_na_real_draw_prim_up)) ++g_na_d3d9_stats.device_vtable_patched;
    if (na_patch_vtable_slot(device, 84u, (void *)na_d3d9_draw_idx_prim_up, (void **)&g_na_real_draw_idx_prim_up)) ++g_na_d3d9_stats.device_vtable_patched;
}

/* Re-apply vtable hooks directly onto the saved primary-device vtable after overlays finish init */
static int na_d3d9_rehook_saved_vtable(void) {
    void **vt = g_na_d3d9_vtable;
    int patched = 0;
    DWORD oldp;
    if (!vt) return 0;
    /* Verify vtable[17] is readable & non-null before patching */
    if (!vt[17] || !vt[42]) return 0;
    if (vt[16] && vt[16] != (void *)na_d3d9_hook_reset && VirtualProtect(&vt[16], sizeof(void *), PAGE_READWRITE, &oldp)) {
        g_na_real_reset = (NaReset_t)vt[16];
        InterlockedExchangePointer((PVOID volatile *)&vt[16], (void *)na_d3d9_hook_reset);
        VirtualProtect(&vt[16], sizeof(void *), oldp, &oldp);
        ++patched;
    }
    if (vt[17] != (void *)na_d3d9_hook_present) {
        if (VirtualProtect(&vt[17], sizeof(void *), PAGE_READWRITE, &oldp)) {
            g_na_real_present = (NaPresent_t)vt[17];
            InterlockedExchangePointer((PVOID volatile *)&vt[17], (void *)na_d3d9_hook_present);
            VirtualProtect(&vt[17], sizeof(void *), oldp, &oldp);
            ++patched;
        }
    }
    if (vt[41] != (void *)na_d3d9_begin_scene && VirtualProtect(&vt[41], sizeof(void *), PAGE_READWRITE, &oldp)) {
        g_na_real_begin_scene = (NaBeginScene_t)vt[41];
        InterlockedExchangePointer((PVOID volatile *)&vt[41], (void *)na_d3d9_begin_scene);
        VirtualProtect(&vt[41], sizeof(void *), oldp, &oldp);
        ++patched;
    }
    if (vt[42] != (void *)na_d3d9_hook_end_scene && VirtualProtect(&vt[42], sizeof(void *), PAGE_READWRITE, &oldp)) {
        g_na_real_end_scene = (NaEndScene_t)vt[42];
        InterlockedExchangePointer((PVOID volatile *)&vt[42], (void *)na_d3d9_hook_end_scene);
        VirtualProtect(&vt[42], sizeof(void *), oldp, &oldp);
        ++patched;
    }
    if (vt[43] != (void *)na_d3d9_clear && VirtualProtect(&vt[43], sizeof(void *), PAGE_READWRITE, &oldp)) {
        g_na_real_clear = (NaClear_t)vt[43];
        InterlockedExchangePointer((PVOID volatile *)&vt[43], (void *)na_d3d9_clear);
        VirtualProtect(&vt[43], sizeof(void *), oldp, &oldp);
        ++patched;
    }
    if (vt[81] != (void *)na_d3d9_draw_prim && VirtualProtect(&vt[81], sizeof(void *), PAGE_READWRITE, &oldp)) {
        g_na_real_draw_prim = (NaDrawPrim_t)vt[81];
        InterlockedExchangePointer((PVOID volatile *)&vt[81], (void *)na_d3d9_draw_prim);
        VirtualProtect(&vt[81], sizeof(void *), oldp, &oldp);
        ++patched;
    }
    if (vt[82] != (void *)na_d3d9_draw_idx_prim && VirtualProtect(&vt[82], sizeof(void *), PAGE_READWRITE, &oldp)) {
        g_na_real_draw_idx_prim = (NaDrawIdxPrim_t)vt[82];
        InterlockedExchangePointer((PVOID volatile *)&vt[82], (void *)na_d3d9_draw_idx_prim);
        VirtualProtect(&vt[82], sizeof(void *), oldp, &oldp);
        ++patched;
    }
    if (vt[83] != (void *)na_d3d9_draw_prim_up && VirtualProtect(&vt[83], sizeof(void *), PAGE_READWRITE, &oldp)) {
        g_na_real_draw_prim_up = (NaDrawPrimUp_t)vt[83];
        InterlockedExchangePointer((PVOID volatile *)&vt[83], (void *)na_d3d9_draw_prim_up);
        VirtualProtect(&vt[83], sizeof(void *), oldp, &oldp);
        ++patched;
    }
    if (vt[84] != (void *)na_d3d9_draw_idx_prim_up && VirtualProtect(&vt[84], sizeof(void *), PAGE_READWRITE, &oldp)) {
        g_na_real_draw_idx_prim_up = (NaDrawIdxPrimUp_t)vt[84];
        InterlockedExchangePointer((PVOID volatile *)&vt[84], (void *)na_d3d9_draw_idx_prim_up);
        VirtualProtect(&vt[84], sizeof(void *), oldp, &oldp);
        ++patched;
    }
    g_na_d3d9_stats.device_vtable_patched += (unsigned)patched;
    return patched;
}

static HRESULT WINAPI na_d3d9_hook_create_device(
    void *self, UINT adapter, UINT dev_type, HWND hwnd, DWORD flags, void *pp_raw, void **out_dev
) {
    NaD3d9PresentParams *pp = (NaD3d9PresentParams *)pp_raw;
    UINT orig_iv = pp ? pp->PresentationInterval : 0u;
    HRESULT hr;
    unsigned idx;
    if (pp && g_na_d3d9_force_immediate) {
        pp->PresentationInterval = 0x80000000u; /* D3DPRESENT_INTERVAL_IMMEDIATE */
    }
    hr = g_na_real_create_device
        ? g_na_real_create_device(self, adapter, dev_type, hwnd, flags, pp_raw, out_dev)
        : (HRESULT)0x80004005u;
    if (hr != 0 && pp && orig_iv != pp->PresentationInterval) {
        /* Fallback cleanly if adapter rejected IMMEDIATE for probe device */
        pp->PresentationInterval = orig_iv;
        hr = g_na_real_create_device
            ? g_na_real_create_device(self, adapter, dev_type, hwnd, flags, pp_raw, out_dev)
            : hr;
    }
    idx = g_na_d3d9_stats.create_device_calls++;
    if (idx < 8u) {
        g_na_d3d9_stats.creates[idx].device = (out_dev ? *out_dev : NULL);
        g_na_d3d9_stats.creates[idx].vtable = (out_dev && *out_dev) ? *(void ***)(*out_dev) : NULL;
        g_na_d3d9_stats.creates[idx].width = pp ? pp->BackBufferWidth : 0u;
        g_na_d3d9_stats.creates[idx].height = pp ? pp->BackBufferHeight : 0u;
        g_na_d3d9_stats.creates[idx].windowed = pp ? pp->Windowed : 0;
        g_na_d3d9_stats.creates[idx].orig_interval = orig_iv;
        g_na_d3d9_stats.creates[idx].applied_interval = pp ? pp->PresentationInterval : 0u;
        g_na_d3d9_stats.creates[idx].hr = hr;
    }
    /* Hook primary game devices (ignore tiny helper/overlay probe devices <= 200px) */
    if (hr == 0 && out_dev && *out_dev && (!pp || (pp->BackBufferWidth >= 320u && pp->BackBufferHeight >= 240u))) {
        na_d3d9_hook_device(*out_dev);
    }
    return hr;
}

static void *WINAPI na_d3d9_hook_create9(UINT sdk_version) {
    void *d3d9 = g_na_real_d3dcreate9 ? g_na_real_d3dcreate9(sdk_version) : NULL;
    if (d3d9) {
        if (na_patch_vtable_slot(d3d9, 16u, (void *)na_d3d9_hook_create_device, (void **)&g_na_real_create_device)) {
            ++g_na_d3d9_stats.d3d9_vtable_patched;
        }
    }
    return d3d9;
}

static int na_install_d3d9_stubs(int stub_draw_calls, NaD3d9PresentHookFn on_present, void *user_data) {
    HMODULE exe_mod = GetModuleHandleW(NULL);
    g_na_d3d9_stub_draws = stub_draw_calls;
    g_na_d3d9_present_cb = on_present;
    g_na_d3d9_present_ud = user_data;
    if (g_na_d3d9_stats.create9_patched > 0u) return 1;
    if (na_patch_iat_entry(exe_mod, "d3d9.dll", "Direct3DCreate9", (void *)na_d3d9_hook_create9, (void **)&g_na_real_d3dcreate9)) {
        ++g_na_d3d9_stats.create9_patched;
        return 1;
    }
    return 0;
}

#ifdef __cplusplus
}
#endif

#endif /* NGRL_D3D9_HEADLESS_STUBS_H */
