/* Generic Windows In-Process Dirty-Page Snapshot/Restore Engine (VEH Copy-on-Write).
 *
 * Game-agnostic copy-on-write / differential dirty-page checkpointing for
 * arbitrary 32-bit x86 Windows executables:
 *   1. Automatically discovers writable executable data sections (.data/.bss)
 *      and optionally private writable heap pages (VirtualQuery MEM_PRIVATE
 *      PAGE_READWRITE), while strictly excluding:
 *        - Current thread stack reservation
 *        - TEB & PEB pages
 *        - Worker DLL image pages
 *        - IAT pages in the executable
 *        - Snapshot engine's own VirtualAlloc backing buffers
 *        - Any caller-excluded ranges (e.g. SHM views)
 *   2. Arms PAGE_READONLY on tracked pages and installs a zero-allocation
 *      Vectored Exception Handler (AddVectoredExceptionHandler).
 *   3. On first write to a tracked page, the VEH unprotects ONLY that 4 KiB
 *      page (PAGE_READWRITE) and appends its index to dirty_list[]. Subsequent
 *      writes run at 100% native CPU speed with zero faults.
 *   4. On na_snap_restore(slot_id), restores ONLY the dirty 4 KiB pages
 *      (O(dirty_pages)) and re-arms PAGE_READONLY for ultra-fast (< 1-5 ms)
 *      bit-exact resets and multi-slot Go-Explore branching!
 */
#ifndef NGRL_DIRTY_SNAPSHOT_H
#define NGRL_DIRTY_SNAPSHOT_H

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NA_SNAP_PAGE_SIZE      4096u
#define NA_SNAP_MAX_PAGES      32768u  /* Up to 128 MiB tracked */
#define NA_SNAP_MAX_SLOTS      16u
#define NA_SNAP_MAX_EXCLUDES   128u

#define NA_SNAP_TRACK_EXE_DATA       0x1u
#define NA_SNAP_TRACK_PRIVATE_HEAPS  0x2u
#define NA_SNAP_TRACK_DEFAULT        (NA_SNAP_TRACK_EXE_DATA | NA_SNAP_TRACK_PRIVATE_HEAPS)

typedef struct NaSnapRange {
    uintptr_t lo;
    uintptr_t hi;
} NaSnapRange;

typedef struct NaSnapSlot {
    int valid;
    uint32_t page_count;
    unsigned char *data; /* VirtualAlloc'd: page_count * 4096 bytes */
} NaSnapSlot;

typedef struct NaDirtySnapshotEngine {
    int initialized;
    int armed;
    int active_slot;
    uint32_t flags;
    void *veh_handle;
    volatile LONG veh_lock;

    uint32_t exclude_count;
    NaSnapRange excludes[NA_SNAP_MAX_EXCLUDES];

    /* Sorted ascending array of tracked 4 KiB-aligned page addresses */
    uint32_t page_count;
    uintptr_t *page_addrs;    /* VirtualAlloc'd */
    uint8_t   *page_dirty;    /* VirtualAlloc'd: 0=clean, 1=main-thread dirty, 2=bg-thread dirty */
    uint32_t  *dirty_list;    /* VirtualAlloc'd: indices of dirty pages */
    volatile uint32_t dirty_count;
    DWORD owner_tid;          /* If non-zero, only restore pages dirtied by owner_tid (multi-thread safe!) */
    volatile uint32_t bg_dirty_pages;

    /* Diagnostics */
    volatile uint32_t total_write_faults;
    uint32_t exe_data_pages;
    uint32_t private_heap_pages;

    NaSnapSlot slots[NA_SNAP_MAX_SLOTS];
} NaDirtySnapshotEngine;

/* Global singleton pointer read by VEH (never heap-allocated) */
static NaDirtySnapshotEngine *g_na_snap_active_eng = NULL;

static uintptr_t na_snap_page_floor(uintptr_t addr) {
    return addr & ~(uintptr_t)(NA_SNAP_PAGE_SIZE - 1u);
}

static uintptr_t na_snap_page_ceil(uintptr_t addr) {
    return (addr + (uintptr_t)(NA_SNAP_PAGE_SIZE - 1u)) & ~(uintptr_t)(NA_SNAP_PAGE_SIZE - 1u);
}

static void na_snap_exclude_range(NaDirtySnapshotEngine *eng, const void *base, size_t size) {
    uintptr_t lo, hi;
    if (!eng || !base || size == 0u || eng->exclude_count >= NA_SNAP_MAX_EXCLUDES) return;
    lo = na_snap_page_floor((uintptr_t)base);
    hi = na_snap_page_ceil((uintptr_t)base + (uintptr_t)size);
    if (hi <= lo) return;
    eng->excludes[eng->exclude_count].lo = lo;
    eng->excludes[eng->exclude_count].hi = hi;
    ++eng->exclude_count;
}

static int na_snap_is_excluded(const NaDirtySnapshotEngine *eng, uintptr_t page) {
    uint32_t i;
    for (i = 0; i < eng->exclude_count; ++i) {
        if (page >= eng->excludes[i].lo && page < eng->excludes[i].hi) {
            return 1;
        }
    }
    return 0;
}

/* Binary search in sorted eng->page_addrs[] (zero allocations, O(log P)) */
static int na_snap_find_page(const NaDirtySnapshotEngine *eng, uintptr_t page) {
    uint32_t lo = 0u, hi = eng->page_count;
    while (lo < hi) {
        uint32_t mid = lo + ((hi - lo) >> 1);
        uintptr_t v = eng->page_addrs[mid];
        if (v == page) return (int)mid;
        if (v < page) lo = mid + 1u;
        else hi = mid;
    }
    return -1;
}

static void na_snap_insert_page(NaDirtySnapshotEngine *eng, uintptr_t page) {
    uint32_t i;
    if (eng->page_count >= NA_SNAP_MAX_PAGES) return;
    if (na_snap_is_excluded(eng, page)) return;
    /* Keep sorted & deduplicated */
    if (eng->page_count > 0u) {
        uintptr_t last = eng->page_addrs[eng->page_count - 1u];
        if (page == last) return;
        if (page > last) {
            eng->page_addrs[eng->page_count++] = page;
            return;
        }
        /* Binary search insertion point */
        {
            uint32_t lo = 0u, hi = eng->page_count;
            while (lo < hi) {
                uint32_t mid = lo + ((hi - lo) >> 1);
                if (eng->page_addrs[mid] == page) return;
                if (eng->page_addrs[mid] < page) lo = mid + 1u;
                else hi = mid;
            }
            for (i = eng->page_count; i > lo; --i) {
                eng->page_addrs[i] = eng->page_addrs[i - 1u];
            }
            eng->page_addrs[lo] = page;
            ++eng->page_count;
            return;
        }
    }
    eng->page_addrs[eng->page_count++] = page;
}

/* Zero-allocation Vectored Exception Handler for Copy-on-Write Dirty Tracking */
static LONG CALLBACK na_snap_veh_handler(PEXCEPTION_POINTERS ep) {
    NaDirtySnapshotEngine *eng = g_na_snap_active_eng;
    uintptr_t fault_addr, fault_page;
    int idx;
    DWORD oldp;

    if (!eng || !eng->armed) return EXCEPTION_CONTINUE_SEARCH;
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    /* ExceptionInformation[0] == 1 means write access violation */
    if (ep->ExceptionRecord->NumberParameters < 2 || ep->ExceptionRecord->ExceptionInformation[0] != 1) {
        return EXCEPTION_CONTINUE_SEARCH;
    }

    fault_addr = (uintptr_t)ep->ExceptionRecord->ExceptionInformation[1];
    fault_page = na_snap_page_floor(fault_addr);
    idx = na_snap_find_page(eng, fault_page);
    if (idx < 0) {
        return EXCEPTION_CONTINUE_SEARCH;
    }

    /* Simple spinlock (no OS heap/mutex calls!) */
    while (InterlockedCompareExchange(&eng->veh_lock, 1, 0) != 0) {
        /* spin */
    }
    if (!eng->page_dirty[idx]) {
        if (VirtualProtect((void *)fault_page, NA_SNAP_PAGE_SIZE, PAGE_READWRITE, &oldp)) {
            DWORD tid = GetCurrentThreadId();
            if (eng->owner_tid && tid != eng->owner_tid) {
                eng->page_dirty[idx] = 2u; /* background thread page: do not clobber active OS/engine locks */
                ++eng->bg_dirty_pages;
            } else {
                eng->page_dirty[idx] = 1u;
            }
            eng->dirty_list[eng->dirty_count++] = (uint32_t)idx;
            ++eng->total_write_faults;
        }
    } else {
        /* Another thread raced and already unprotected it; ensure RW */
        VirtualProtect((void *)fault_page, NA_SNAP_PAGE_SIZE, PAGE_READWRITE, &oldp);
        if (eng->owner_tid && GetCurrentThreadId() != eng->owner_tid) {
            eng->page_dirty[idx] = 2u;
        }
    }
    InterlockedExchange(&eng->veh_lock, 0);
    return EXCEPTION_CONTINUE_EXECUTION;
}

static void na_snap_add_default_excludes(NaDirtySnapshotEngine *eng) {
    volatile int stack_anchor = 0;
    MEMORY_BASIC_INFORMATION mbi;
    HMODULE self_mod = NULL;

    /* 1. Exclude the engine struct itself */
    na_snap_exclude_range(eng, eng, sizeof(*eng));

    /* 2. Exclude current thread's entire stack allocation */
    if (VirtualQuery((const void *)&stack_anchor, &mbi, sizeof(mbi)) == sizeof(mbi)) {
        uintptr_t stack_base = (uintptr_t)mbi.AllocationBase;
        uintptr_t cur = stack_base;
        uintptr_t stack_hi = cur;
        while (VirtualQuery((const void *)cur, &mbi, sizeof(mbi)) == sizeof(mbi) &&
               (uintptr_t)mbi.AllocationBase == stack_base) {
            stack_hi = (uintptr_t)mbi.BaseAddress + (uintptr_t)mbi.RegionSize;
            cur = stack_hi;
        }
        if (stack_hi > stack_base) {
            na_snap_exclude_range(eng, (const void *)stack_base, (size_t)(stack_hi - stack_base));
        }
    }

    /* 3. Exclude TEB and PEB pages (exact VirtualQuery regions so we never overlap adjacent VirtualAlloc heaps) */
#if defined(_M_IX86)
    {
        uintptr_t teb = (uintptr_t)__readfsdword(0x18);
        if (teb) {
            uintptr_t peb = *(uintptr_t *)(teb + 0x30u);
            if (VirtualQuery((const void *)teb, &mbi, sizeof(mbi)) == sizeof(mbi)) {
                na_snap_exclude_range(eng, mbi.AllocationBase, (size_t)((uintptr_t)mbi.BaseAddress + mbi.RegionSize - (uintptr_t)mbi.AllocationBase));
            } else {
                na_snap_exclude_range(eng, (const void *)na_snap_page_floor(teb), NA_SNAP_PAGE_SIZE * 2u);
            }
            if (peb) {
                if (VirtualQuery((const void *)peb, &mbi, sizeof(mbi)) == sizeof(mbi)) {
                    na_snap_exclude_range(eng, mbi.AllocationBase, (size_t)((uintptr_t)mbi.BaseAddress + mbi.RegionSize - (uintptr_t)mbi.AllocationBase));
                } else {
                    na_snap_exclude_range(eng, (const void *)na_snap_page_floor(peb), NA_SNAP_PAGE_SIZE * 2u);
                }
            }
        }
    }
#endif

    /* 4. Exclude our own worker DLL image (if loaded inside a DLL; skip if statically linked into EXE) */
    if (GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            (LPCWSTR)&na_snap_veh_handler,
            &self_mod) && self_mod) {
        HMODULE exe_mod = GetModuleHandleW(NULL);
        if (self_mod != exe_mod) {
            IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)self_mod;
            if (dos->e_magic == IMAGE_DOS_SIGNATURE) {
                IMAGE_NT_HEADERS32 *nt = (IMAGE_NT_HEADERS32 *)((unsigned char *)self_mod + dos->e_lfanew);
                if (nt->Signature == IMAGE_NT_SIGNATURE) {
                    na_snap_exclude_range(eng, (const void *)self_mod, (size_t)nt->OptionalHeader.SizeOfImage);
                }
            }
        }
    }
}

static void na_snap_exclude_exe_iat(NaDirtySnapshotEngine *eng, HMODULE exe_mod) {
    unsigned char *base = (unsigned char *)exe_mod;
    IMAGE_DOS_HEADER *dos;
    IMAGE_NT_HEADERS32 *nt;
    IMAGE_DATA_DIRECTORY iat_dir;
    if (!exe_mod) return;
    dos = (IMAGE_DOS_HEADER *)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return;
    nt = (IMAGE_NT_HEADERS32 *)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return;
    iat_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT];
    if (iat_dir.VirtualAddress && iat_dir.Size) {
        na_snap_exclude_range(eng, base + iat_dir.VirtualAddress, iat_dir.Size);
    }
}

/* Discover writable EXE sections (.data/.bss) + private writable heaps */
static int na_snap_init(NaDirtySnapshotEngine *eng, uint32_t flags) {
    HMODULE exe_mod = GetModuleHandleW(NULL);
    size_t addrs_sz = (size_t)NA_SNAP_MAX_PAGES * sizeof(uintptr_t);
    size_t dirty_sz = (size_t)NA_SNAP_MAX_PAGES * sizeof(uint8_t);
    size_t list_sz  = (size_t)NA_SNAP_MAX_PAGES * sizeof(uint32_t);

    if (!eng) return 0;
    if (!flags) flags = NA_SNAP_TRACK_DEFAULT;
    eng->flags = flags;
    eng->active_slot = -1;
    eng->armed = 0;
    eng->veh_lock = 0;
    eng->page_count = 0u;
    eng->dirty_count = 0u;
    eng->total_write_faults = 0u;
    eng->exe_data_pages = 0u;
    eng->private_heap_pages = 0u;
    memset(eng->slots, 0, sizeof(eng->slots));

    /* Allocate internal tracking arrays via VirtualAlloc and immediately exclude them */
    eng->page_addrs = (uintptr_t *)VirtualAlloc(NULL, addrs_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    eng->page_dirty = (uint8_t   *)VirtualAlloc(NULL, dirty_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    eng->dirty_list = (uint32_t  *)VirtualAlloc(NULL, list_sz,  MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!eng->page_addrs || !eng->page_dirty || !eng->dirty_list) return 0;

    na_snap_add_default_excludes(eng);
    na_snap_exclude_range(eng, eng->page_addrs, addrs_sz);
    na_snap_exclude_range(eng, eng->page_dirty, dirty_sz);
    na_snap_exclude_range(eng, eng->dirty_list, list_sz);
    na_snap_exclude_exe_iat(eng, exe_mod);

    /* 1. Executable writable sections (.data / .bss) */
    if ((flags & NA_SNAP_TRACK_EXE_DATA) && exe_mod) {
        unsigned char *base = (unsigned char *)exe_mod;
        IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)base;
        IMAGE_NT_HEADERS32 *nt = (IMAGE_NT_HEADERS32 *)(base + dos->e_lfanew);
        IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
        unsigned s;
        for (s = 0; s < nt->FileHeader.NumberOfSections; ++s) {
            uintptr_t lo, hi, p;
            if (!(sec[s].Characteristics & IMAGE_SCN_MEM_WRITE)) continue;
            if (memcmp(sec[s].Name, ".irref", 6) == 0 || memcmp(sec[s].Name, ".ngrl", 5) == 0) continue;
            lo = na_snap_page_floor((uintptr_t)(base + sec[s].VirtualAddress));
            hi = na_snap_page_ceil((uintptr_t)(base + sec[s].VirtualAddress + sec[s].Misc.VirtualSize));
            for (p = lo; p < hi; p += NA_SNAP_PAGE_SIZE) {
                MEMORY_BASIC_INFORMATION mbi;
                if (VirtualQuery((const void *)p, &mbi, sizeof(mbi)) == sizeof(mbi) &&
                    mbi.State == MEM_COMMIT &&
                    (mbi.Protect == PAGE_READWRITE || mbi.Protect == PAGE_WRITECOPY || mbi.Protect == PAGE_EXECUTE_READWRITE)) {
                    uint32_t before = eng->page_count;
                    na_snap_insert_page(eng, p);
                    if (eng->page_count > before) ++eng->exe_data_pages;
                }
            }
        }
    }

    /* 2. Process heap pages via GetProcessHeaps() + HeapWalk()
     *    - On non-default heaps (custom engine/CRT heaps): tracks all busy block pages.
     *    - On GetProcessHeap(): tracks ONLY large busy blocks (>= 8 KiB) whose interior
     *      4 KiB pages cannot share a page with tiny OS/VEH/CRT internal control blocks! */
    if (flags & NA_SNAP_TRACK_PRIVATE_HEAPS) {
        HANDLE default_heap = GetProcessHeap();
        HANDLE heaps[64];
        DWORD n_heaps = GetProcessHeaps(64, heaps);
        DWORD h_idx;
        if (n_heaps > 64u) n_heaps = 64u;
        for (h_idx = 0; h_idx < n_heaps; ++h_idx) {
            HANDLE h = heaps[h_idx];
            int is_default = (h == default_heap);
            PROCESS_HEAP_ENTRY entry;
            na_snap_exclude_range(eng, (const void *)h, NA_SNAP_PAGE_SIZE);
            if (!HeapLock(h)) continue;
            memset(&entry, 0, sizeof(entry));
            while (HeapWalk(h, &entry)) {
                if ((entry.wFlags & PROCESS_HEAP_ENTRY_BUSY) && entry.lpData && entry.cbData > 0u) {
                    uintptr_t start = (uintptr_t)entry.lpData;
                    uintptr_t end = start + (uintptr_t)entry.cbData;
                    uintptr_t lo, hi, p;
                    if (is_default) {
                        if (entry.cbData < 32768u) continue;
                        lo = na_snap_page_floor(start);
                        hi = na_snap_page_ceil(end);
                    } else {
                        lo = na_snap_page_floor(start);
                        hi = na_snap_page_ceil(end);
                    }
                    if (hi > lo && (hi - lo) <= (32u * 1024u * 1024u)) {
                        for (p = lo; p < hi; p += NA_SNAP_PAGE_SIZE) {
                            MEMORY_BASIC_INFORMATION mbi;
                            if (VirtualQuery((const void *)p, &mbi, sizeof(mbi)) == sizeof(mbi) &&
                                mbi.State == MEM_COMMIT &&
                                mbi.Type == MEM_PRIVATE &&
                                mbi.Protect == PAGE_READWRITE) {
                                uint32_t before = eng->page_count;
                                na_snap_insert_page(eng, p);
                                if (eng->page_count > before) ++eng->private_heap_pages;
                            }
                        }
                    }
                }
            }
            HeapUnlock(h);
        }
    }

    g_na_snap_active_eng = eng;
    eng->veh_handle = AddVectoredExceptionHandler(1, na_snap_veh_handler);
    if (!eng->veh_handle) return 0;
    eng->initialized = 1;
    return 1;
}

/* Optional explicit registration of a game heap/arena region after init */
static void na_snap_register_range(NaDirtySnapshotEngine *eng, const void *base, size_t size) {
    uintptr_t lo, hi, p;
    if (!eng || !base || !size) return;
    lo = na_snap_page_floor((uintptr_t)base);
    hi = na_snap_page_ceil((uintptr_t)base + (uintptr_t)size);
    for (p = lo; p < hi; p += NA_SNAP_PAGE_SIZE) {
        na_snap_insert_page(eng, p);
    }
}

/* Generic region discovery around a live game entity/pool pointer (covers custom VirtualAlloc arenas). */
static uint32_t na_snap_track_address_region(
    NaDirtySnapshotEngine *eng,
    const void *addr,
    size_t max_bytes,
    uintptr_t *out_region_base,
    size_t *out_region_size
) {
    MEMORY_BASIC_INFORMATION mbi;
    uintptr_t rbase, rend, lo, hi, p;
    uint32_t before;
    if (!eng || !addr || !max_bytes) return 0u;
    if (VirtualQuery(addr, &mbi, sizeof(mbi)) != sizeof(mbi)) return 0u;
    if (out_region_base) *out_region_base = (uintptr_t)mbi.BaseAddress;
    if (out_region_size) *out_region_size = (size_t)mbi.RegionSize;
    if (mbi.State != MEM_COMMIT || mbi.Type != MEM_PRIVATE) return 0u;
    if (mbi.Protect != PAGE_READWRITE && mbi.Protect != PAGE_EXECUTE_READWRITE) return 0u;
    rbase = (uintptr_t)mbi.BaseAddress;
    rend  = rbase + (uintptr_t)mbi.RegionSize;
    if ((size_t)(rend - rbase) <= max_bytes) {
        lo = rbase;
        hi = rend;
    } else {
        uintptr_t center = na_snap_page_floor((uintptr_t)addr);
        uintptr_t half = na_snap_page_floor(max_bytes / 2u);
        lo = (center > rbase + half) ? (center - half) : rbase;
        hi = lo + (uintptr_t)max_bytes;
        if (hi > rend) {
            hi = rend;
            lo = (hi > (uintptr_t)max_bytes) ? (hi - (uintptr_t)max_bytes) : rbase;
        }
    }
    before = eng->page_count;
    for (p = na_snap_page_floor(lo); p < hi; p += NA_SNAP_PAGE_SIZE) {
        na_snap_insert_page(eng, p);
    }
    return eng->page_count - before;
}

static int na_snap_save(NaDirtySnapshotEngine *eng, uint32_t slot_id, uint32_t *out_bytes, uint32_t *out_pages) {
    NaSnapSlot *slot;
    size_t total_bytes;
    uint32_t i;
    DWORD oldp;

    if (!eng || !eng->initialized || slot_id >= NA_SNAP_MAX_SLOTS || eng->page_count == 0u) return 0;
    slot = &eng->slots[slot_id];
    total_bytes = (size_t)eng->page_count * NA_SNAP_PAGE_SIZE;

    if (!slot->data || slot->page_count != eng->page_count) {
        if (slot->data) VirtualFree(slot->data, 0, MEM_RELEASE);
        slot->data = (unsigned char *)VirtualAlloc(NULL, total_bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!slot->data) return 0;
        na_snap_exclude_range(eng, slot->data, total_bytes);
        slot->page_count = eng->page_count;
    }

    /* Copy live bytes from all tracked pages (PAGE_READONLY & PAGE_READWRITE are both readable!) */
    for (i = 0; i < eng->page_count; ++i) {
        memcpy(slot->data + (size_t)i * NA_SNAP_PAGE_SIZE, (const void *)eng->page_addrs[i], NA_SNAP_PAGE_SIZE);
    }
    slot->valid = 1;

    /* Arm PAGE_READONLY on all pages (set armed=1 BEFORE protecting so VEH catches any concurrent write!) */
    if (eng->armed) {
        uint32_t dcount = eng->dirty_count;
        eng->dirty_count = 0u;
        for (i = 0; i < dcount; ++i) {
            uint32_t idx = eng->dirty_list[i];
            eng->page_dirty[idx] = 0u;
            VirtualProtect((void *)eng->page_addrs[idx], NA_SNAP_PAGE_SIZE, PAGE_READONLY, &oldp);
        }
    } else {
        eng->dirty_count = 0u;
        for (i = 0; i < eng->page_count; ++i) {
            eng->page_dirty[i] = 0u;
        }
        eng->armed = 1;
        for (i = 0; i < eng->page_count; ++i) {
            VirtualProtect((void *)eng->page_addrs[i], NA_SNAP_PAGE_SIZE, PAGE_READONLY, &oldp);
        }
    }
    eng->active_slot = (int)slot_id;

    if (out_bytes) *out_bytes = (uint32_t)total_bytes;
    if (out_pages) *out_pages = eng->page_count;
    return 1;
}

static int na_snap_restore(NaDirtySnapshotEngine *eng, uint32_t slot_id, uint32_t *out_dirty_restored) {
    NaSnapSlot *slot;
    uint32_t restored = 0u, i;
    DWORD oldp;

    if (!eng || !eng->initialized || slot_id >= NA_SNAP_MAX_SLOTS) return 0;
    slot = &eng->slots[slot_id];
    if (!slot->valid || !slot->data || slot->page_count != eng->page_count) return 0;

    if (eng->armed && eng->active_slot == (int)slot_id) {
        /* FAST PATH: O(dirty_pages) differential restore! */
        uint32_t dcount = eng->dirty_count;
        for (i = 0; i < dcount; ++i) {
            uint32_t idx = eng->dirty_list[i];
            void *dst = (void *)eng->page_addrs[idx];
            uint8_t dflag = eng->page_dirty[idx];
            eng->page_dirty[idx] = 0u;
            /* Skip clobbering background-thread sync pages when owner_tid filtering is enabled */
            if (eng->owner_tid && dflag == 2u) {
                VirtualProtect(dst, NA_SNAP_PAGE_SIZE, PAGE_READONLY, &oldp);
                continue;
            }
            memcpy(dst, slot->data + (size_t)idx * NA_SNAP_PAGE_SIZE, NA_SNAP_PAGE_SIZE);
            VirtualProtect(dst, NA_SNAP_PAGE_SIZE, PAGE_READONLY, &oldp);
            ++restored;
        }
        eng->dirty_count = 0u;
    } else {
        /* CROSS-SLOT BRANCHING PATH: restore only pages differing from target slot */
        for (i = 0; i < eng->page_count; ++i) {
            void *dst = (void *)eng->page_addrs[i];
            const unsigned char *src = slot->data + (size_t)i * NA_SNAP_PAGE_SIZE;
            int need_copy = eng->page_dirty[i] || (memcmp(dst, src, NA_SNAP_PAGE_SIZE) != 0);
            if (need_copy) {
                if (!eng->page_dirty[i] && eng->armed) {
                    VirtualProtect(dst, NA_SNAP_PAGE_SIZE, PAGE_READWRITE, &oldp);
                }
                memcpy(dst, src, NA_SNAP_PAGE_SIZE);
                eng->page_dirty[i] = 0u;
                VirtualProtect(dst, NA_SNAP_PAGE_SIZE, PAGE_READONLY, &oldp);
                ++restored;
            } else if (!eng->armed) {
                eng->page_dirty[i] = 0u;
                VirtualProtect(dst, NA_SNAP_PAGE_SIZE, PAGE_READONLY, &oldp);
            }
        }
        eng->dirty_count = 0u;
        eng->active_slot = (int)slot_id;
        eng->armed = 1;
    }

    if (out_dirty_restored) *out_dirty_restored = restored;
    return 1;
}

static void na_snap_disarm(NaDirtySnapshotEngine *eng) {
    uint32_t i;
    DWORD oldp;
    if (!eng || !eng->armed) return;
    eng->armed = 0;
    for (i = 0; i < eng->page_count; ++i) {
        if (!eng->page_dirty[i]) {
            VirtualProtect((void *)eng->page_addrs[i], NA_SNAP_PAGE_SIZE, PAGE_READWRITE, &oldp);
        }
        eng->page_dirty[i] = 0u;
    }
    eng->dirty_count = 0u;
}

static void na_snap_shutdown(NaDirtySnapshotEngine *eng) {
    uint32_t s;
    if (!eng) return;
    na_snap_disarm(eng);
    if (eng->veh_handle) {
        RemoveVectoredExceptionHandler(eng->veh_handle);
        eng->veh_handle = NULL;
    }
    if (g_na_snap_active_eng == eng) g_na_snap_active_eng = NULL;
    for (s = 0; s < NA_SNAP_MAX_SLOTS; ++s) {
        if (eng->slots[s].data) {
            VirtualFree(eng->slots[s].data, 0, MEM_RELEASE);
            eng->slots[s].data = NULL;
            eng->slots[s].valid = 0;
        }
    }
    if (eng->page_addrs) { VirtualFree(eng->page_addrs, 0, MEM_RELEASE); eng->page_addrs = NULL; }
    if (eng->page_dirty) { VirtualFree(eng->page_dirty, 0, MEM_RELEASE); eng->page_dirty = NULL; }
    if (eng->dirty_list) { VirtualFree(eng->dirty_list, 0, MEM_RELEASE); eng->dirty_list = NULL; }
    eng->initialized = 0;
}

static NaDirtySnapshotEngine *na_snap_alloc_engine(void) {
    return (NaDirtySnapshotEngine *)VirtualAlloc(
        NULL, sizeof(NaDirtySnapshotEngine), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE
    );
}

static void na_snap_free_engine(NaDirtySnapshotEngine *eng) {
    if (!eng) return;
    na_snap_shutdown(eng);
    VirtualFree(eng, 0, MEM_RELEASE);
}

#ifdef __cplusplus
}
#endif

#endif /* NGRL_DIRTY_SNAPSHOT_H */
