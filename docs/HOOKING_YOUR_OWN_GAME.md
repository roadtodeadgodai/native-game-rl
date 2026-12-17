# Hooking Your Own Game: Practical Walkthrough

This guide walks through the exact workflow for taking a compiled 32-bit x86 Windows game (offline / single-player) and turning it into a synchronous, fast Python RL environment with `native-game-rl`.

---

## Step 1: Run blind binary discovery

Start by inspecting the executable without running it:

```bash
ngrl-discover "C:\Games\MyGame\game.exe" --out manifest.json
```

Look at three fields in `manifest.json`:

1. **`draft_adapter_manifest.graphics_api`:** Tells you whether to include `gl_al_headless_stubs.h` (OpenGL) or `d3d9_headless_stubs.h` (Direct3D 9).
2. **`draft_adapter_manifest.injection_strategy`:**
   - `pe_pre_entry` -> use `patch_pe_for_worker(src, dst)` on a **separate local copy** of the `.exe`.
   - `dll_proxy_or_copy_strip` -> if the binary is Authenticode-signed or checks its own `.exe` hash, use `generate_dll_proxy_def("dinput8", "C:\\Windows\\SysWOW64\\dinput8.dll")` to side-load your DLL with zero edits to the `.exe`.
3. **`framelimiter_apis_detected` & `game_loop_candidates`:** Points straight to where the game paces its frame loop (`SwapBuffers`, `Sleep`, `QueryPerformanceCounter`, `PeekMessageA`, `Present`, etc.).

---

## Step 2: Find your first 3 targets (Cheat Engine + Ghidra)

You do **not** need to reverse-engineer the whole game. You only need three things:

### 1. Player coordinates & HP (the anchor)
Open the game in Cheat Engine, move left/right, and search for a changing `float` (or `int32`). Once you find player `X` / `Y` or `HP`, run *"Find out what accesses this address"*:
- The instruction writing `X`/`Y` every frame gives you the **player struct offset** and usually leads straight up to the **simulation tick function** (`Game::Update()`).
- Pointer-scanning player `X`/`Y` gives you a static base pointer inside the `.exe` (`image_base + static_rva -> ... -> player`). Once you have the main `Game*` or `Room*` pointer, enemy lists, projectiles, and map grids almost always sit in the same struct.

### 2. Where input is read
Check `import_categories.input` in `manifest.json`:
- **`GetAsyncKeyState` / `GetKeyboardState`:** Easiest — patch the IAT entry with `na_patch_iat_entry()` (see `examples/demo_arena/demo_worker_dll.c`).
- **`DirectInput8Create`:** Use `c_headers/dinput8_input_inject.h` to feed virtual keyboard/controller state even when the window is headless or unfocused.
- **Internal key array (SDL/GLFW/custom):** Find the `uint8_t keys[...]` buffer in memory and overwrite it right before calling the tick function.

### 3. Where to take over the frame loop
You have two options:

- **Option 1 (Easiest — IAT frame-boundary hook):** Hook `SwapBuffers`, `IDirect3DDevice9::Present`, or `Sleep` via `na_patch_iat_entry()`. On every frame boundary, count down `g_ticks_remaining`; when it hits `0`, write observations to `NaShmSlot`, signal `h_ack`, and block on `WaitForSingleObject(h_req)`. This requires **zero** inline detours and is demonstrated in `examples/demo_arena/demo_worker_dll.c`.
- **Option 2 (Fastest — Direct tick-function call):** Once you know the RVA of `Game::Update(Game *this)` in Ghidra, detour it once to capture the `Game*` pointer, enter `na_shm_run_loop()`, and call `fn_update(game_ptr)` in a tight C loop `n_ticks` times per `CMD_STEP` — skipping `Render()` and OS message pumping completely.

---

## Step 3: Build a thin worker DLL

Copy `examples/demo_arena/demo_worker_dll.c` as your starting template:

1. Export `NGRLBootstrap()` returning `0x4E47524C` (`"NGRL"`).
2. Pack your observation floats into `slot->obs[0..63]` (or expand `NA_SHM_SLOT_BYTES` if you need larger observations like entity arrays or grids).
3. Write a 128-bit FNV-1a parity hash in `CMD_PARITY_HASH` over your core gameplay fields (player pos, HP, enemy positions, RNG seed, frame counter).
4. Compile with `compile_x86_dll([Path("my_worker.c")], Path("ngrl_worker.dll"))`.

---

## Step 4: Verify bit-exact parity BEFORE speeding up

Before trusting headless training throughput, always run `NativeParityHarness`:

```python
report = NativeParityHarness(env_factory).verify(
    seed=42,
    action_sequence=deterministic_actions,
    repeat=4,
    check_interval_steps=10,
)
assert report.matched, report
```

Common reasons a stub breaks parity (and how to fix them):
- **Wall-clock timers (`QueryPerformanceCounter` / `GetTickCount`) feeding physics or RNG:** Advance a deterministic virtual clock inside your `QPC` stub (`gl_al_headless_stubs.h`) instead of returning live wall time.
- **Rendering side-effects (`glReadPixels`, occlusion queries, camera updates inside `Render()`):** Keep the minimal state-mutating call or stub the return value accurately, then re-verify with `NativeParityHarness`.
- **Background audio / telemetry threads spinning on `Sleep(0)`:** Detect with `c_headers/blocking_profiler.h` and pace or stub only the culprit thread.

---

## Step 5: Add sub-millisecond CoW snapshots (for fast resets & lookahead)

Once `CMD_STEP` works deterministically, adding Copy-on-Write snapshots takes ~10 lines of C using `c_headers/dirty_snapshot.h`:

```c
NaDirtySnapshotEngine *snap = na_snap_alloc_engine();
na_snap_exclude_range(snap, shm.base_view, SHM_BYTES);
na_snap_init(snap, NA_SNAP_TRACK_DEFAULT);
/* Optional: if your game uses a custom VirtualAlloc heap, register it: */
na_snap_track_address_region(snap, game_world_ptr, 16 * 1024 * 1024, NULL, NULL);
```

- `na_snap_save(snap, slot_id, ...)` copies tracked pages and arms `PAGE_READONLY`.
- During simulation, the first write to any 4 KiB page triggers the VEH handler once, flips that page to `PAGE_READWRITE`, and appends it to `dirty_list[]`. Subsequent writes to the same page run at 100% native CPU speed.
- `na_snap_restore(snap, slot_id, &dirty_pages)` restores **only** the dirty 4 KiB pages and re-arms `PAGE_READONLY` — typically **0.2–2.0 ms** even for multi-megabyte game states.
