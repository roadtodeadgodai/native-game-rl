/* Reusable, game-agnostic x86 headless OpenGL + OpenAL + Win32 timing stubs.
 *
 * Generic headless OpenGL / OpenAL / Win32 timing stubs for native-game-rl.
 *
 * Supports BOTH:
 *   1. Static PE IAT patching (OpenGL 1.x/2.x games importing opengl32.dll directly)
 *   2. Writable section function-pointer patching (GL 3.x/4.x games using GLEW/GLAD/wglGetProcAddress)
 *   3. OpenAL32.dll (__cdecl) + WinMM audio/timer stubs
 *   4. GDI32!SwapBuffers + KERNEL32!Sleep/SleepEx framelimiter bypass
 *   5. wglDeleteContext VRAM release -> ~0 MiB VRAM delta & 0% GPU load
 */
#ifndef NGRL_GL_AL_HEADLESS_STUBS_H
#define NGRL_GL_AL_HEADLESS_STUBS_H

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct NaHeadlessStubStats {
    unsigned gl_iat_patched;
    unsigned gl_ptr_patched;
    unsigned al_iat_patched;
    unsigned audio_winmm_patched;
    unsigned timing_patched;
    int ctx_destroyed;
} NaHeadlessStubStats;

static unsigned g_na_gl_stub_id = 1000u;
static unsigned g_na_al_stub_id = 1000u;
static unsigned char g_na_gl_map_buf[65536];
static volatile int g_na_sleep_bypass = 0;
static volatile unsigned g_na_swap_calls = 0;
static volatile unsigned g_na_sleep_calls = 0;
static volatile unsigned g_na_clock_scale = 1u;
static LARGE_INTEGER g_na_qpc_base_real = {0};
static LARGE_INTEGER g_na_qpc_base_virt = {0};
static DWORD g_na_tgt_base_real = 0u;
static DWORD g_na_tgt_base_virt = 0u;
static void (WINAPI *g_na_real_sleep)(DWORD) = NULL;
static DWORD (WINAPI *g_na_real_sleep_ex)(DWORD, BOOL) = NULL;
static BOOL (WINAPI *g_na_real_swap_buffers)(HDC) = NULL;
static BOOL (WINAPI *g_na_real_qpc)(LARGE_INTEGER *) = NULL;
static DWORD (WINAPI *g_na_real_tgt)(void) = NULL;

static void na_vclock_set_scale(unsigned new_scale) {
    LARGE_INTEGER now_qpc;
    DWORD now_tgt;
    if (new_scale == 0u) new_scale = 1u;
    if (g_na_real_qpc && g_na_real_qpc(&now_qpc)) {
        if (g_na_qpc_base_real.QuadPart == 0) {
            g_na_qpc_base_real = now_qpc;
            g_na_qpc_base_virt = now_qpc;
        } else {
            g_na_qpc_base_virt.QuadPart += (now_qpc.QuadPart - g_na_qpc_base_real.QuadPart) * (LONGLONG)g_na_clock_scale;
            g_na_qpc_base_real = now_qpc;
        }
    }
    if (g_na_real_tgt) {
        now_tgt = g_na_real_tgt();
        if (g_na_tgt_base_real == 0u) {
            g_na_tgt_base_real = now_tgt;
            g_na_tgt_base_virt = now_tgt;
        } else {
            g_na_tgt_base_virt += (now_tgt - g_na_tgt_base_real) * g_na_clock_scale;
            g_na_tgt_base_real = now_tgt;
        }
    }
    g_na_clock_scale = new_scale;
}

static BOOL WINAPI na_vclock_qpc(LARGE_INTEGER *out) {
    LARGE_INTEGER now;
    if (!g_na_real_qpc || !out) return FALSE;
    if (!g_na_real_qpc(&now)) return FALSE;
    if (g_na_clock_scale <= 1u || g_na_qpc_base_real.QuadPart == 0) {
        *out = now;
        return TRUE;
    }
    out->QuadPart = g_na_qpc_base_virt.QuadPart + (now.QuadPart - g_na_qpc_base_real.QuadPart) * (LONGLONG)g_na_clock_scale;
    return TRUE;
}

static DWORD WINAPI na_vclock_tgt(void) {
    DWORD now;
    if (!g_na_real_tgt) return 0u;
    now = g_na_real_tgt();
    if (g_na_clock_scale <= 1u || g_na_tgt_base_real == 0u) return now;
    return g_na_tgt_base_virt + (now - g_na_tgt_base_real) * g_na_clock_scale;
}

/* ============================================================================
 * 1. Exact x86 __stdcall (WINAPI) OpenGL stubs (stack cleanup matched to DWORDs)
 * ============================================================================ */
static void WINAPI na_gl_noop0(void) {}
static void WINAPI na_gl_noop1(unsigned a) { (void)a; }
static void WINAPI na_gl_noop2(unsigned a, unsigned b) { (void)a; (void)b; }
static void WINAPI na_gl_noop3(unsigned a, unsigned b, unsigned c) { (void)a; (void)b; (void)c; }
static void WINAPI na_gl_noop4(unsigned a, unsigned b, unsigned c, unsigned d) { (void)a; (void)b; (void)c; (void)d; }
static void WINAPI na_gl_noop5(unsigned a, unsigned b, unsigned c, unsigned d, unsigned e) { (void)a; (void)b; (void)c; (void)d; (void)e; }
static void WINAPI na_gl_noop6(unsigned a, unsigned b, unsigned c, unsigned d, unsigned e, unsigned f) { (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; }
static void WINAPI na_gl_noop7(unsigned a, unsigned b, unsigned c, unsigned d, unsigned e, unsigned f, unsigned g) { (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; }
static void WINAPI na_gl_noop8(unsigned a, unsigned b, unsigned c, unsigned d, unsigned e, unsigned f, unsigned g, unsigned h) { (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; (void)h; }
static void WINAPI na_gl_noop9(unsigned a, unsigned b, unsigned c, unsigned d, unsigned e, unsigned f, unsigned g, unsigned h, unsigned i) { (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; (void)h; (void)i; }
static void WINAPI na_gl_noop10(unsigned a, unsigned b, unsigned c, unsigned d, unsigned e, unsigned f, unsigned g, unsigned h, unsigned i, unsigned j) { (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; (void)h; (void)i; (void)j; }
static void WINAPI na_gl_noop12(unsigned a, unsigned b, unsigned c, unsigned d, unsigned e, unsigned f, unsigned g, unsigned h, unsigned i, unsigned j, unsigned k, unsigned l) {
    (void)a; (void)b; (void)c; (void)d; (void)e; (void)f;
    (void)g; (void)h; (void)i; (void)j; (void)k; (void)l;
}

static unsigned WINAPI na_gl_ret0_0(void) { return 0u; }
static unsigned WINAPI na_gl_ret0_1(unsigned a) { (void)a; return 0u; }
static unsigned WINAPI na_gl_ret1_0(void) { return 1u; }
static unsigned WINAPI na_gl_ret1_1(unsigned a) { (void)a; return 1u; }
static int WINAPI na_gl_ret1_2(unsigned a, unsigned b) { (void)a; (void)b; return 1; }
static int WINAPI na_gl_ret1_3(unsigned a, unsigned b, unsigned c) { (void)a; (void)b; (void)c; return 1; }
static unsigned WINAPI na_gl_gen_id0(void) { return ++g_na_gl_stub_id; }
static unsigned WINAPI na_gl_gen_id1(unsigned a) { (void)a; return ++g_na_gl_stub_id; }
static unsigned WINAPI na_gl_check_fb_status(unsigned target) { (void)target; return 0x8CD5u; } /* GL_FRAMEBUFFER_COMPLETE */
static void WINAPI na_gl_gen_objs(int n, unsigned *ids) {
    int i;
    if (!ids || n <= 0) return;
    for (i = 0; i < n; ++i) ids[i] = ++g_na_gl_stub_id;
}
static void WINAPI na_gl_get_rb_param(unsigned target, unsigned pname, int *params) {
    (void)target;
    if (!params) return;
    if (pname == 0x8D42u) *params = 1280;
    else if (pname == 0x8D43u) *params = 720;
    else if (pname == 0x8D44u) *params = 0x8058;
    else *params = 0;
}
static void WINAPI na_gl_get_intv(unsigned pname, int *params) {
    if (!params) return;
    if (pname == 0x0BA2u) { params[0] = 0; params[1] = 0; params[2] = 1280; params[3] = 720; }
    else if (pname == 0x0D33u) params[0] = 4096;
    else if (pname == 0x8CDFu || pname == 0x8824u) params[0] = 8;
    else params[0] = 0;
}
static void WINAPI na_gl_get_iv3(unsigned a, unsigned b, int *params) {
    (void)a; (void)b;
    if (params) *params = 1;
}
static void *WINAPI na_gl_map_buf2(unsigned a, unsigned b) { (void)a; (void)b; return g_na_gl_map_buf; }
static void *WINAPI na_gl_map_buf4(unsigned a, unsigned b, unsigned c, unsigned d) { (void)a; (void)b; (void)c; (void)d; return g_na_gl_map_buf; }
static const unsigned char *WINAPI na_gl_get_str1(unsigned name) { (void)name; return (const unsigned char *)"4.6 Headless Stub"; }

/* ============================================================================
 * 2. Timing / Framelimiter stubs
 * ============================================================================ */
static BOOL WINAPI na_stub_swap_buffers(HDC hdc) {
    (void)hdc;
    ++g_na_swap_calls;
    return TRUE;
}
static void WINAPI na_stub_sleep(DWORD ms) {
    ++g_na_sleep_calls;
    if (g_na_sleep_bypass) return;
    if (g_na_real_sleep) g_na_real_sleep(ms);
}
static DWORD WINAPI na_stub_sleep_ex(DWORD ms, BOOL alertable) {
    ++g_na_sleep_calls;
    if (g_na_sleep_bypass) return 0u;
    if (g_na_real_sleep_ex) return g_na_real_sleep_ex(ms, alertable);
    return 0u;
}

/* ============================================================================
 * 3. OpenAL (__cdecl) stubs
 * ============================================================================ */
static void __cdecl na_al_noop(void) {}
static int __cdecl na_al_ret0(void) { return 0; }
static const char *__cdecl na_al_ret_str(int p) { (void)p; return ""; }
static void __cdecl na_al_gen_objs(int n, unsigned *ids) {
    int i;
    if (!ids || n <= 0) return;
    for (i = 0; i < n; ++i) ids[i] = ++g_na_al_stub_id;
}
static void __cdecl na_al_get_sourcei(unsigned src, int param, int *val) {
    (void)src;
    if (!val) return;
    *val = (param == 0x1010) ? 0x1014 : 0; /* AL_SOURCE_STATE -> AL_STOPPED */
}
static void __cdecl na_al_get_sourcef(unsigned src, int param, float *val) {
    (void)src; (void)param;
    if (val) *val = 0.0f;
}

typedef struct NaSymStub {
    const char *name;
    void *stub;
} NaSymStub;

static const NaSymStub g_na_gl_stubs[] = {
    /* Framebuffers / Renderbuffers */
    {"glBindFramebuffer", (void *)na_gl_noop2},
    {"glBindFramebufferEXT", (void *)na_gl_noop2},
    {"glFramebufferTexture2D", (void *)na_gl_noop5},
    {"glFramebufferTexture2DEXT", (void *)na_gl_noop5},
    {"glFramebufferRenderbuffer", (void *)na_gl_noop4},
    {"glFramebufferRenderbufferEXT", (void *)na_gl_noop4},
    {"glCheckFramebufferStatus", (void *)na_gl_check_fb_status},
    {"glCheckFramebufferStatusEXT", (void *)na_gl_check_fb_status},
    {"glGenFramebuffers", (void *)na_gl_gen_objs},
    {"glGenFramebuffersEXT", (void *)na_gl_gen_objs},
    {"glDeleteFramebuffers", (void *)na_gl_noop2},
    {"glDeleteFramebuffersEXT", (void *)na_gl_noop2},
    {"glBindRenderbuffer", (void *)na_gl_noop2},
    {"glBindRenderbufferEXT", (void *)na_gl_noop2},
    {"glGenRenderbuffers", (void *)na_gl_gen_objs},
    {"glGenRenderbuffersEXT", (void *)na_gl_gen_objs},
    {"glDeleteRenderbuffers", (void *)na_gl_noop2},
    {"glDeleteRenderbuffersEXT", (void *)na_gl_noop2},
    {"glRenderbufferStorage", (void *)na_gl_noop4},
    {"glRenderbufferStorageEXT", (void *)na_gl_noop4},
    {"glGetRenderbufferParameteriv", (void *)na_gl_get_rb_param},
    {"glGetRenderbufferParameterivEXT", (void *)na_gl_get_rb_param},
    {"glBlitFramebuffer", (void *)na_gl_noop10},
    /* State / Viewport / Clearing */
    {"glCullFace", (void *)na_gl_noop1},
    {"glFrontFace", (void *)na_gl_noop1},
    {"glViewport", (void *)na_gl_noop4},
    {"glScissor", (void *)na_gl_noop4},
    {"glClear", (void *)na_gl_noop1},
    {"glClearColor", (void *)na_gl_noop4},
    {"glClearDepth", (void *)na_gl_noop2},    /* 1 double = 2 DWORDs */
    {"glDepthRange", (void *)na_gl_noop4},    /* 2 doubles = 4 DWORDs */
    {"glClearStencil", (void *)na_gl_noop1},
    {"glClearBufferfv", (void *)na_gl_noop3},
    {"glEnable", (void *)na_gl_noop1},
    {"glDisable", (void *)na_gl_noop1},
    {"glBlendFunc", (void *)na_gl_noop2},
    {"glBlendFuncSeparate", (void *)na_gl_noop4},
    {"glBlendEquation", (void *)na_gl_noop1},
    {"glBlendEquationSeparate", (void *)na_gl_noop2},
    {"glDepthFunc", (void *)na_gl_noop1},
    {"glDepthMask", (void *)na_gl_noop1},
    {"glColorMask", (void *)na_gl_noop4},
    {"glStencilFunc", (void *)na_gl_noop3},
    {"glStencilOp", (void *)na_gl_noop3},
    {"glStencilMask", (void *)na_gl_noop1},
    {"glAlphaFunc", (void *)na_gl_noop2},
    {"glShadeModel", (void *)na_gl_noop1},
    {"glPixelStorei", (void *)na_gl_noop2},
    {"glLineWidth", (void *)na_gl_noop1},
    {"glPointSize", (void *)na_gl_noop1},
    {"glPolygonMode", (void *)na_gl_noop2},
    {"glHint", (void *)na_gl_noop2},
    {"glFlush", (void *)na_gl_noop0},
    {"glFinish", (void *)na_gl_noop0},
    {"glGetError", (void *)na_gl_ret0_0},
    {"glGetIntegerv", (void *)na_gl_get_intv},
    {"glGetString", (void *)na_gl_get_str1},
    /* Shaders / Uniforms */
    {"glGetUniformLocation", (void *)na_gl_ret1_2},
    {"glGetAttribLocation", (void *)na_gl_ret1_2},
    {"glUseProgram", (void *)na_gl_noop1},
    {"glUniformMatrix4fv", (void *)na_gl_noop4},
    {"glUniformMatrix3fv", (void *)na_gl_noop4},
    {"glUniformMatrix2fv", (void *)na_gl_noop4},
    {"glUniform1i", (void *)na_gl_noop2},
    {"glUniform1f", (void *)na_gl_noop2},
    {"glUniform2f", (void *)na_gl_noop3},
    {"glUniform3f", (void *)na_gl_noop4},
    {"glUniform4f", (void *)na_gl_noop5},
    {"glUniform1iv", (void *)na_gl_noop3},
    {"glUniform1fv", (void *)na_gl_noop3},
    {"glUniform2fv", (void *)na_gl_noop3},
    {"glUniform3fv", (void *)na_gl_noop3},
    {"glUniform4fv", (void *)na_gl_noop3},
    {"glCreateProgram", (void *)na_gl_gen_id0},
    {"glCreateShader", (void *)na_gl_gen_id1},
    {"glShaderSource", (void *)na_gl_noop4},
    {"glCompileShader", (void *)na_gl_noop1},
    {"glAttachShader", (void *)na_gl_noop2},
    {"glDetachShader", (void *)na_gl_noop2},
    {"glLinkProgram", (void *)na_gl_noop1},
    {"glDeleteShader", (void *)na_gl_noop1},
    {"glDeleteProgram", (void *)na_gl_noop1},
    {"glGetShaderiv", (void *)na_gl_get_iv3},
    {"glGetProgramiv", (void *)na_gl_get_iv3},
    {"glGetShaderInfoLog", (void *)na_gl_noop4},
    {"glGetProgramInfoLog", (void *)na_gl_noop4},
    /* Textures / Pixel reads */
    {"glReadPixels", (void *)na_gl_noop7},
    {"glDeleteTextures", (void *)na_gl_noop2},
    {"glBindTexture", (void *)na_gl_noop2},
    {"glTexParameteri", (void *)na_gl_noop3},
    {"glTexParameterf", (void *)na_gl_noop3},
    {"glTexParameteriv", (void *)na_gl_noop3},
    {"glTexParameterfv", (void *)na_gl_noop3},
    {"glGenTextures", (void *)na_gl_gen_objs},
    {"glTexImage2D", (void *)na_gl_noop9},
    {"glTexSubImage2D", (void *)na_gl_noop9},
    {"glCopyTexSubImage2D", (void *)na_gl_noop8},
    {"glCompressedTexImage2D", (void *)na_gl_noop8},
    {"glCompressedTexSubImage2D", (void *)na_gl_noop9},
    {"glTexStorage2D", (void *)na_gl_noop5},
    {"glGenerateMipmap", (void *)na_gl_noop1},
    {"glActiveTexture", (void *)na_gl_noop1},
    /* Buffers / VAO / Draw */
    {"glDrawElements", (void *)na_gl_noop4},
    {"glDrawArrays", (void *)na_gl_noop3},
    {"glDrawElementsInstanced", (void *)na_gl_noop5},
    {"glDrawArraysInstanced", (void *)na_gl_noop4},
    {"glDrawBuffers", (void *)na_gl_noop2},
    {"glDrawBuffer", (void *)na_gl_noop1},
    {"glReadBuffer", (void *)na_gl_noop1},
    {"glBindBuffer", (void *)na_gl_noop2},
    {"glGenBuffers", (void *)na_gl_gen_objs},
    {"glDeleteBuffers", (void *)na_gl_noop2},
    {"glBufferData", (void *)na_gl_noop4},
    {"glBufferSubData", (void *)na_gl_noop4},
    {"glMapBuffer", (void *)na_gl_map_buf2},
    {"glMapBufferRange", (void *)na_gl_map_buf4},
    {"glUnmapBuffer", (void *)na_gl_ret1_1},
    {"glBindVertexArray", (void *)na_gl_noop1},
    {"glGenVertexArrays", (void *)na_gl_gen_objs},
    {"glDeleteVertexArrays", (void *)na_gl_noop2},
    {"glEnableVertexAttribArray", (void *)na_gl_noop1},
    {"glDisableVertexAttribArray", (void *)na_gl_noop1},
    {"glVertexAttribPointer", (void *)na_gl_noop6},
    {"glVertexAttribDivisor", (void *)na_gl_noop2},
    {"glBindAttribLocation", (void *)na_gl_noop3},
    {"glIsFramebuffer", (void *)na_gl_ret1_1},
    {"glIsRenderbuffer", (void *)na_gl_ret1_1},
    {"glIsProgram", (void *)na_gl_ret1_1},
    {"glIsTexture", (void *)na_gl_ret1_1},
    /* Fixed-function OpenGL 1.x / 2.x immediate mode (exact x86 stack sizes!) */
    {"glBegin", (void *)na_gl_noop1},
    {"glEnd", (void *)na_gl_noop0},
    {"glVertex2f", (void *)na_gl_noop2},
    {"glVertex2i", (void *)na_gl_noop2},
    {"glVertex2d", (void *)na_gl_noop4},      /* 2 doubles = 4 DWORDs */
    {"glVertex3f", (void *)na_gl_noop3},
    {"glVertex3d", (void *)na_gl_noop6},      /* 3 doubles = 6 DWORDs */
    {"glVertex4f", (void *)na_gl_noop4},
    {"glTexCoord2f", (void *)na_gl_noop2},
    {"glColor3f", (void *)na_gl_noop3},
    {"glColor3ub", (void *)na_gl_noop3},
    {"glColor4f", (void *)na_gl_noop4},
    {"glColor4ub", (void *)na_gl_noop4},
    {"glRectf", (void *)na_gl_noop4},
    {"glMatrixMode", (void *)na_gl_noop1},
    {"glLoadIdentity", (void *)na_gl_noop0},
    {"glPushMatrix", (void *)na_gl_noop0},
    {"glPopMatrix", (void *)na_gl_noop0},
    {"glTranslatef", (void *)na_gl_noop3},
    {"glScalef", (void *)na_gl_noop3},
    {"glRotatef", (void *)na_gl_noop4},
    {"glOrtho", (void *)na_gl_noop12},        /* 6 doubles = 12 DWORDs! */
    {"glFrustum", (void *)na_gl_noop12},      /* 6 doubles = 12 DWORDs! */
    {"glPushAttrib", (void *)na_gl_noop1},
    {"glPopAttrib", (void *)na_gl_noop0},
    {"wglSwapIntervalEXT", (void *)na_gl_ret1_1},
    {"wglMakeCurrent", (void *)na_gl_ret1_2},
};

static const NaSymStub g_na_al_stubs[] = {
    {"alBufferData", (void *)na_al_noop},
    {"alDeleteBuffers", (void *)na_al_noop},
    {"alDeleteSources", (void *)na_al_noop},
    {"alGenBuffers", (void *)na_al_gen_objs},
    {"alGenSources", (void *)na_al_gen_objs},
    {"alGetError", (void *)na_al_ret0},
    {"alGetSourcef", (void *)na_al_get_sourcef},
    {"alGetSourcei", (void *)na_al_get_sourcei},
    {"alGetString", (void *)na_al_ret_str},
    {"alListener3f", (void *)na_al_noop},
    {"alListenerfv", (void *)na_al_noop},
    {"alSource3f", (void *)na_al_noop},
    {"alSourcePause", (void *)na_al_noop},
    {"alSourcePlay", (void *)na_al_noop},
    {"alSourceQueueBuffers", (void *)na_al_noop},
    {"alSourceStop", (void *)na_al_noop},
    {"alSourceUnqueueBuffers", (void *)na_al_noop},
    {"alSourcef", (void *)na_al_noop},
    {"alSourcei", (void *)na_al_noop},
};

static int na_patch_iat_entry(HMODULE mod, const char *target_dll, const char *target_sym, void *replacement, void **out_orig) {
    unsigned char *base = (unsigned char *)mod;
    IMAGE_DOS_HEADER *dos;
    IMAGE_NT_HEADERS32 *nt;
    IMAGE_DATA_DIRECTORY dir;
    DWORD off;
    if (!mod || !target_dll || !target_sym || !replacement) return 0;
    dos = (IMAGE_DOS_HEADER *)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;
    nt = (IMAGE_NT_HEADERS32 *)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return 0;
    dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (!dir.VirtualAddress || !dir.Size) return 0;
    for (off = 0; off + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= dir.Size; off += sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
        IMAGE_IMPORT_DESCRIPTOR *desc = (IMAGE_IMPORT_DESCRIPTOR *)(base + dir.VirtualAddress + off);
        const char *dll;
        DWORD names, first, j;
        if (!desc->Name) break;
        dll = (const char *)(base + desc->Name);
        if (_stricmp(dll, target_dll) != 0) continue;
        names = desc->OriginalFirstThunk;
        first = desc->FirstThunk;
        if (!names || !first) continue;
        for (j = 0;; j += 4) {
            DWORD nrva = *(DWORD *)(base + names + j);
            const char *sym;
            void **cell;
            DWORD oldp;
            if (!nrva) break;
            if (nrva & IMAGE_ORDINAL_FLAG32) continue;
            sym = (const char *)(base + nrva + 2);
            if (strcmp(sym, target_sym) != 0) continue;
            cell = (void **)(base + first + j);
            if (out_orig) *out_orig = *cell;
            if (VirtualProtect(cell, sizeof(void *), PAGE_READWRITE, &oldp)) {
                InterlockedExchangePointer((PVOID volatile *)cell, replacement);
                VirtualProtect(cell, sizeof(void *), oldp, &oldp);
                return 1;
            }
            return 0;
        }
    }
    return 0;
}

static int na_patch_iat_ordinal(HMODULE mod, const char *target_dll, uint16_t target_ord, void *replacement, void **out_orig) {
    unsigned char *base = (unsigned char *)mod;
    IMAGE_DOS_HEADER *dos;
    IMAGE_NT_HEADERS32 *nt;
    IMAGE_DATA_DIRECTORY dir;
    DWORD off;
    if (!mod || !target_dll || !replacement) return 0;
    dos = (IMAGE_DOS_HEADER *)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;
    nt = (IMAGE_NT_HEADERS32 *)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return 0;
    dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (!dir.VirtualAddress || !dir.Size) return 0;
    for (off = 0; off + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= dir.Size; off += sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
        IMAGE_IMPORT_DESCRIPTOR *desc = (IMAGE_IMPORT_DESCRIPTOR *)(base + dir.VirtualAddress + off);
        const char *dll;
        DWORD names, first, j;
        if (!desc->Name) break;
        dll = (const char *)(base + desc->Name);
        if (_stricmp(dll, target_dll) != 0) continue;
        names = desc->OriginalFirstThunk;
        first = desc->FirstThunk;
        if (!names || !first) continue;
        for (j = 0;; j += 4) {
            DWORD nrva = *(DWORD *)(base + names + j);
            void **cell;
            DWORD oldp;
            if (!nrva) break;
            if (!(nrva & IMAGE_ORDINAL_FLAG32)) continue;
            if ((uint16_t)(nrva & 0xFFFFu) != target_ord) continue;
            cell = (void **)(base + first + j);
            if (out_orig) *out_orig = *cell;
            if (VirtualProtect(cell, sizeof(void *), PAGE_READWRITE, &oldp)) {
                InterlockedExchangePointer((PVOID volatile *)cell, replacement);
                VirtualProtect(cell, sizeof(void *), oldp, &oldp);
                return 1;
            }
            return 0;
        }
    }
    return 0;
}

static void na_install_headless_stubs(
    int patch_gl_iat,
    int patch_gl_ptrs,
    int patch_al_iat,
    int patch_timing,
    int destroy_gl_ctx,
    NaHeadlessStubStats *out_stats
) {
    NaHeadlessStubStats st;
    HMODULE exe_mod = GetModuleHandleW(NULL);
    HMODULE gl_mod = GetModuleHandleW(L"opengl32.dll");
    typedef FARPROC (WINAPI *wglGetProcAddress_t)(LPCSTR);
    typedef HGLRC (WINAPI *wglGetCurrentContext_t)(void);
    typedef BOOL (WINAPI *wglMakeCurrent_t)(HDC, HGLRC);
    typedef BOOL (WINAPI *wglDeleteContext_t)(HGLRC);
    wglGetProcAddress_t p_wglGetProc = gl_mod ? (wglGetProcAddress_t)GetProcAddress(gl_mod, "wglGetProcAddress") : NULL;
    wglGetCurrentContext_t p_wglCur = gl_mod ? (wglGetCurrentContext_t)GetProcAddress(gl_mod, "wglGetCurrentContext") : NULL;
    wglMakeCurrent_t p_wglMake = gl_mod ? (wglMakeCurrent_t)GetProcAddress(gl_mod, "wglMakeCurrent") : NULL;
    wglDeleteContext_t p_wglDel = gl_mod ? (wglDeleteContext_t)GetProcAddress(gl_mod, "wglDeleteContext") : NULL;
    size_t i, n_gl = sizeof(g_na_gl_stubs) / sizeof(g_na_gl_stubs[0]);

    memset(&st, 0, sizeof(st));

    /* 1. Static IAT patching for opengl32.dll */
    if (patch_gl_iat) {
        for (i = 0; i < n_gl; ++i) {
            if (na_patch_iat_entry(exe_mod, "opengl32.dll", g_na_gl_stubs[i].name, g_na_gl_stubs[i].stub, NULL)) {
                ++st.gl_iat_patched;
            }
        }
    }

    /* 2. Dynamic GL function-pointer table scan in writable PE sections (GLEW/GLAD/wglGetProcAddress) */
    if (patch_gl_ptrs && gl_mod && n_gl <= 256) {
        void *orig_addrs[256];
        unsigned char *base = (unsigned char *)exe_mod;
        IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)base;
        IMAGE_NT_HEADERS32 *nt = (IMAGE_NT_HEADERS32 *)(base + dos->e_lfanew);
        IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
        unsigned s_idx;

        for (i = 0; i < n_gl; ++i) {
            FARPROC p = p_wglGetProc ? p_wglGetProc(g_na_gl_stubs[i].name) : NULL;
            if (!p || (UINT_PTR)p <= 3u || (UINT_PTR)p == (UINT_PTR)-1) {
                p = GetProcAddress(gl_mod, g_na_gl_stubs[i].name);
            }
            orig_addrs[i] = (void *)p;
        }
        for (s_idx = 0; s_idx < nt->FileHeader.NumberOfSections; ++s_idx) {
            unsigned char *lo;
            unsigned sz, off;
            if (!(sec[s_idx].Characteristics & IMAGE_SCN_MEM_WRITE)) continue;
            if (memcmp(sec[s_idx].Name, ".irref", 6) == 0) continue;
            lo = base + sec[s_idx].VirtualAddress;
            sz = sec[s_idx].Misc.VirtualSize;
            for (off = 0; off + 4u <= sz; off += 4u) {
                void **slot = (void **)(lo + off);
                void *val = *slot;
                if (!val) continue;
                for (i = 0; i < n_gl; ++i) {
                    if (orig_addrs[i] && val == orig_addrs[i]) {
                        *slot = g_na_gl_stubs[i].stub;
                        ++st.gl_ptr_patched;
                        break;
                    }
                }
            }
        }
    }

    /* 3. OpenAL32.dll + WinMM audio stubs */
    if (patch_al_iat) {
        size_t n_al = sizeof(g_na_al_stubs) / sizeof(g_na_al_stubs[0]);
        for (i = 0; i < n_al; ++i) {
            if (na_patch_iat_entry(exe_mod, "OpenAL32.dll", g_na_al_stubs[i].name, g_na_al_stubs[i].stub, NULL)) {
                ++st.al_iat_patched;
            }
        }
        if (na_patch_iat_entry(exe_mod, "WINMM.dll", "PlaySoundA", (void *)na_gl_ret1_3, NULL)) ++st.audio_winmm_patched;
        if (na_patch_iat_entry(exe_mod, "WINMM.dll", "PlaySoundW", (void *)na_gl_ret1_3, NULL)) ++st.audio_winmm_patched;
    }

    /* 4. Framelimiter / Timing bypass (SwapBuffers + Sleep + SleepEx + timeBeginPeriod) */
    if (patch_timing) {
        if (na_patch_iat_entry(exe_mod, "GDI32.dll", "SwapBuffers", (void *)na_stub_swap_buffers, (void **)&g_na_real_swap_buffers)) {
            ++st.timing_patched;
        }
        if (na_patch_iat_entry(exe_mod, "KERNEL32.dll", "Sleep", (void *)na_stub_sleep, (void **)&g_na_real_sleep)) {
            ++st.timing_patched;
        }
        if (na_patch_iat_entry(exe_mod, "KERNEL32.dll", "SleepEx", (void *)na_stub_sleep_ex, (void **)&g_na_real_sleep_ex)) {
            ++st.timing_patched;
        }
        if (na_patch_iat_entry(exe_mod, "WINMM.dll", "timeBeginPeriod", (void *)na_gl_ret0_1, NULL)) {
            ++st.timing_patched;
        }
        if (na_patch_iat_entry(exe_mod, "WINMM.dll", "timeEndPeriod", (void *)na_gl_ret0_1, NULL)) {
            ++st.timing_patched;
        }
        g_na_sleep_bypass = 1;
    }

    /* 5. Destroy active GL context to release driver VRAM immediately */
    if (destroy_gl_ctx && p_wglCur && p_wglMake && p_wglDel) {
        HGLRC ctx = p_wglCur();
        if (ctx) {
            p_wglMake(NULL, NULL);
            if (p_wglDel(ctx)) st.ctx_destroyed = 1;
        }
    }

    if (out_stats) *out_stats = st;
}

/* Generic x86 E8 rel32 call-site hook: redirects a direct `call target` instruction
 * cleanly without touching the callee's prologue or allocating a trampoline. */
static int na_patch_call_site(void *call_site, void *replacement, void **out_orig_target) {
    unsigned char *p = (unsigned char *)call_site;
    DWORD oldp = 0;
    int32_t orig_rel = 0, new_rel = 0;
    uintptr_t next_ip, orig_target;
    if (!p || !replacement || p[0] != 0xE8u) return 0;
    memcpy(&orig_rel, p + 1, sizeof(orig_rel));
    next_ip = (uintptr_t)(p + 5);
    orig_target = (uintptr_t)((intptr_t)next_ip + (intptr_t)orig_rel);
    if (out_orig_target) *out_orig_target = (void *)orig_target;
    new_rel = (int32_t)((intptr_t)(uintptr_t)replacement - (intptr_t)next_ip);
    if (!VirtualProtect(p, 5u, PAGE_EXECUTE_READWRITE, &oldp)) return 0;
    memcpy(p + 1, &new_rel, sizeof(new_rel));
    FlushInstructionCache(GetCurrentProcess(), p, 5u);
    VirtualProtect(p, 5u, oldp, &oldp);
    return 1;
}

#ifdef __cplusplus
}
#endif

#endif /* NGRL_GL_AL_HEADLESS_STUBS_H */
