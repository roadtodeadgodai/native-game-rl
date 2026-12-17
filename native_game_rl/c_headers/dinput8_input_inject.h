/* Reusable, game-agnostic x86 DirectInput8 headless keyboard input injector.
 *
 * Generic DirectInput8 virtual input injection for headless or unfocused 32-bit Windows games.
 *
 * Strategy:
 *   - Wraps DirectInput8Create (either exported by a dinput8.dll proxy or IAT-patched).
 *   - Hooks IDirectInput8::CreateDevice (vtable[3]) to detect GUID_SysKeyboard.
 *   - Hooks IDirectInputDevice8::Acquire (vtable[7]) -> always succeeds in headless mode.
 *   - Hooks IDirectInputDevice8::GetDeviceState (vtable[9]) -> injects a 256-byte
 *     DirectInput scan-code key state buffer directly from SHM RL actions!
 *   - Zero game-specific offsets required.
 */
#ifndef NGRL_DINPUT8_INPUT_INJECT_H
#define NGRL_DINPUT8_INPUT_INJECT_H

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <stdint.h>
#include <string.h>
#include "d3d9_headless_stubs.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Standard DirectInput8 keyboard scan codes (DIK_*) */
#define NA_DIK_ESCAPE 0x01
#define NA_DIK_RETURN 0x1C
#define NA_DIK_W      0x11
#define NA_DIK_A      0x1E
#define NA_DIK_S      0x1F
#define NA_DIK_D      0x20
#define NA_DIK_F      0x21
#define NA_DIK_LSHIFT 0x2A
#define NA_DIK_SPACE  0x39
#define NA_DIK_UP     0xC8
#define NA_DIK_LEFT   0xCB
#define NA_DIK_RIGHT  0xCD
#define NA_DIK_DOWN   0xD0

/* GUID_SysKeyboard = {6F1D2B61-D5A0-11CF-BFC7-444553540000} */
static const unsigned char g_na_guid_syskeyboard[16] = {
    0x61, 0x2B, 0x1D, 0x6F, 0xA0, 0xD5, 0xCF, 0x11,
    0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00
};

typedef struct NaDInput8Stats {
    volatile unsigned create_calls;
    volatile unsigned kbd_device_hooked;
    volatile unsigned get_state_calls;
    volatile unsigned acquire_calls;
} NaDInput8Stats;

typedef void (__cdecl *NaDInputPollHookFn)(void *user_data);

static NaDInput8Stats g_na_dinput_stats = {0};
static volatile int g_na_dinput_inject_enabled = 0;
static unsigned char g_na_dinput_keys[256] = {0};
static void *g_na_kbd_device = NULL;
static NaDInputPollHookFn g_na_dinput_poll_cb = NULL;
static void *g_na_dinput_poll_ud = NULL;

static void na_dinput_set_poll_callback(NaDInputPollHookFn cb, void *user_data) {
    g_na_dinput_poll_cb = cb;
    g_na_dinput_poll_ud = user_data;
}

typedef HRESULT (WINAPI *NaDi8CreateDevice_t)(void *self, const void *rguid, void **out_dev, void *unk);
typedef HRESULT (WINAPI *NaDiDevAcquire_t)(void *self);
typedef HRESULT (WINAPI *NaDiDevGetState_t)(void *self, DWORD cb_data, void *out_data);

static NaDi8CreateDevice_t g_na_real_di8_create_dev = NULL;
static NaDiDevAcquire_t g_na_real_di_acquire = NULL;
static NaDiDevGetState_t g_na_real_di_get_state = NULL;

static void na_dinput_clear_keys(void) {
    memset(g_na_dinput_keys, 0, sizeof(g_na_dinput_keys));
}

static void na_dinput_set_key(unsigned char dik_code, int pressed) {
    g_na_dinput_keys[dik_code] = pressed ? 0x80u : 0x00u;
}

static HRESULT WINAPI na_di_hook_acquire(void *self) {
    ++g_na_dinput_stats.acquire_calls;
    if (g_na_dinput_inject_enabled) {
        return 0; /* DI_OK even when unfocused/headless across all keyboard instances */
    }
    return g_na_real_di_acquire ? g_na_real_di_acquire(self) : 0;
}

static HRESULT WINAPI na_di_hook_get_state(void *self, DWORD cb_data, void *out_data) {
    HRESULT hr;
    ++g_na_dinput_stats.get_state_calls;
    if (g_na_dinput_poll_cb && cb_data == 256u) {
        g_na_dinput_poll_cb(g_na_dinput_poll_ud);
    }
    /* cb_data == 256u uniquely identifies DirectInput8 c_dfDIKeyboard across all device instances */
    if (g_na_dinput_inject_enabled && cb_data == 256u && out_data) {
        memcpy(out_data, g_na_dinput_keys, 256u);
        return 0; /* DI_OK */
    }
    hr = g_na_real_di_get_state ? g_na_real_di_get_state(self, cb_data, out_data) : 0;
    return hr;
}

static HRESULT WINAPI na_di8_hook_create_device(void *self, const void *rguid, void **out_dev, void *unk) {
    HRESULT hr = g_na_real_di8_create_dev
        ? g_na_real_di8_create_dev(self, rguid, out_dev, unk)
        : (HRESULT)0x80004005u;
    if (hr == 0 && out_dev && *out_dev && rguid && memcmp(rguid, g_na_guid_syskeyboard, 16) == 0) {
        g_na_kbd_device = *out_dev;
        na_patch_vtable_slot(*out_dev, 7u, (void *)na_di_hook_acquire, (void **)&g_na_real_di_acquire);
        na_patch_vtable_slot(*out_dev, 9u, (void *)na_di_hook_get_state, (void **)&g_na_real_di_get_state);
        ++g_na_dinput_stats.kbd_device_hooked;
    }
    return hr;
}

static void na_dinput8_hook_interface(void *di8_obj) {
    if (!di8_obj) return;
    na_patch_vtable_slot(di8_obj, 3u, (void *)na_di8_hook_create_device, (void **)&g_na_real_di8_create_dev);
}

#ifdef __cplusplus
}
#endif

#endif /* NGRL_DINPUT8_INPUT_INJECT_H */
