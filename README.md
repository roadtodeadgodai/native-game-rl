# native-game-rl

Connect Python RL, imitation learning, and real-time lookahead search directly to unmodified 32-bit Windows games, without screen scraping, fragile `SendInput` timing, or rewriting the game engine in Python.

Built while training RL and real-time lookahead agents on *The Binding of Isaac: Repentance+* (live 24/7 showcase at [twitch.tv/roadtodeadgodai](https://www.twitch.tv/roadtodeadgodai)) and extracted here as a clean, game-agnostic toolkit.

> **Scope & safety note:** Designed strictly for **offline / single-player research and personal experimentation** on games you legally own. Never use this on online multiplayer titles or games with kernel anti-cheat. No game binaries or copyrighted assets are included in this repository.

---

## Why this exists

Most RL-on-games projects get stuck on the same wall:

- **Screen scraping + simulated keypresses** runs at 1x real time, drops frames, and forces the agent to learn pixels before basic mechanics.
- **Game mod APIs (Lua, etc.)** often disable achievements, add heavy per-frame overhead, and cannot snapshot/restore engine memory.
- **Custom Python remakes** never match the real game's physics or thousands of edge cases.

`native-game-rl` lets you attach a small C worker DLL to a **separate local copy** of a 32-bit x86 Windows executable and control it synchronously from Python:

```text
Unmodified Game .exe (original untouched)
  │
  ├─► ngrl-discover (PE32 + Capstone static analysis)
  │     Finds graphics/audio/timing/input imports & loop/tick candidates
  │
  ├─► patch_pe_for_worker() -> separate local copy (+ .ngrl pre-entry stub)
  │     or generate_dll_proxy_def() -> zero-modification dinput8/xinput proxy
  │
  ▼
Isolated Worker Process(es) (1..N parallel copies)
  ├── Your thin adapter DLL (~150-300 LOC)
  │     ├── Hook 1: Game-loop takeover (SwapBuffers / Sleep / Update detour)
  │     ├── Hook 2: Virtual input injection (GetAsyncKeyState / DirectInput8 / key array)
  │     └── Hook 3: Direct memory read -> packed float obs vector
  ├── c_headers/shm_worker_core.h       (4 KiB Win32 Shared Memory + REQ/ACK Events)
  ├── c_headers/dirty_snapshot.h        (In-process VEH Copy-on-Write snapshots, < 1-2 ms)
  ├── c_headers/gl_al_headless_stubs.h  (Headless OpenGL + OpenAL + QPC/Sleep stubs)
  ├── c_headers/d3d9_headless_stubs.h   (Headless Direct3D 9 COM vtable stubs)
  └── c_headers/dinput8_input_inject.h  (Headless DirectInput8 virtual input)
  │
  ▼  Win32 FileMapping + Auto-Reset Events (zero sockets, microsecond latency)
Python Host (GenericAsyncShmPool / NativeGymWrapper / NativeParityHarness)
  └── PPO / APPO / MCTS / Real-time Lookahead Search
```

---

## What is included

| Component | Path | What it does |
| :--- | :--- | :--- |
| **PE32 Discovery** | `native_game_rl/discovery.py` | Blind static analysis (`pefile` + `capstone`) of any 32-bit Windows `.exe`: categorizes graphics/audio/timing/input imports, recovers `.text` functions & call graph, ranks game-loop/tick candidates, detects common pitfalls (dynamic OpenGL loaders, Authenticode signatures, D3D9 COM, multi-threading), plus optional dynamic IAT frequency probe. CLI: `ngrl-discover`. |
| **PE Injector & DLL Proxy** | `native_game_rl/pe_patch.py`, `native_game_rl/injector.py` | Appends a `.ngrl` section + PIC pre-entry bootstrap to a **separate copy** of the target `.exe` (original sections & RVAs stay byte-identical), or generates forwarding `.def` files for zero-modification system DLL proxies (e.g. `dinput8.dll`). |
| **Async Win32 SHM Pool** | `native_game_rl/pool.py`, `c_headers/shm_worker_core.h` | Multi-worker non-lockstep coordinator using `CreateFileMappingW`, auto-reset `REQ`/`ACK` events, `WaitForMultipleObjects(bWaitAll=FALSE)`, `HIGH_PRIORITY_CLASS`, and Windows EcoQoS opt-out. |
| **Sub-ms CoW Snapshots** | `c_headers/dirty_snapshot.h` | In-process Windows Vectored Exception Handler (VEH) Copy-on-Write snapshot/restore engine. Tracks writable `.data`/`.bss` + heap pages, marks them `PAGE_READONLY`, records only pages actually written, and restores only dirty 4 KiB pages (`O(dirty_pages)`). Supports up to 16 branching slots for real-time lookahead or Go-Explore. |
| **Headless Stubs** | `c_headers/gl_al_headless_stubs.h`, `c_headers/d3d9_headless_stubs.h`, `c_headers/dinput8_input_inject.h` | Drop-in C headers for stubbing OpenGL, OpenAL, Direct3D 9, DirectInput8, and `Sleep`/`QPC` frame limiters when running headless training workers. |
| **Bit-Exact Parity Harness** | `native_game_rl/parity.py` | Runs identical seeds and action tapes on a headless stubbed worker vs. an unstubbed reference worker and compares 128-bit FNV-1a state hashes + observations to prove your stubs never alter gameplay physics. |
| **Gymnasium Wrapper** | `native_game_rl/gym_wrapper.py` | Thin `reset()` / `step()` / `snapshot()` / `restore()` wrapper compatible with standard Python RL loops (optional `gymnasium` spaces support). |
| **Runnable Demo** | `examples/demo_arena/` | Complete standalone 32-bit C game (`demo_game.c`, zero RL code) + thin adapter DLL (`demo_worker_dll.c`) + 1-command Python runner (`run_demo.py`). |

---

## Requirements

- **Windows 10 / 11** (64-bit host running 32-bit x86 target executables via WoW64)
- **Python 3.10+**
- **Visual Studio C++ Build Tools** (MSVC x86 `cl.exe` — auto-discovered by `native_game_rl.toolchain`)

---

## Quickstart (runs in ~5 seconds)

```bash
git clone https://github.com/roadtodeadgodai/native-game-rl.git
cd native-game-rl
pip install -e ".[dev]"

# Run the full end-to-end demo (compiles an unmodified x86 game, injects the bridge,
# benchmarks 4 parallel SHM workers, runs CoW Lookahead snapshots, and verifies parity):
python examples/demo_arena/run_demo.py

# Run the full test suite:
pytest -v
```

Example output from `examples/demo_arena/run_demo.py`:

```text
[1/5] Compiling unmodified 32-bit x86 demo_game.exe and thin ngrl_worker.dll...
[2/5] Running blind PE32 static discovery on demo_game.exe...
      machine=x86_32 funcs=42 framelimiters=['QueryPerformanceCounter', 'Sleep'] inputs=['GetAsyncKeyState']
[3/5] Patching a separate copy of demo_game.exe (original untouched)...
      oep=0x1981 -> bootstrap=0x60f8 (aslr_cleared=True)
[4/5] Benchmarking 4 parallel headless SHM workers + real-time CoW Lookahead...
      boot=90 ms | 4 workers aggregate = 200,000+ ticks/s
      CoW Lookahead (5 futures x 25 ticks): best_action=4, avg_restore=0.31 ms (dirty_pages=3, tracked=72 KiB, bit-exact)
[5/5] Verifying 100% bit-exact parity (headless stubbed vs authentic Sleep(16) ref)...
      PARITY MATCHED (40 ticks) | headless vs authentic Sleep(16) reference
```

Inspect any 32-bit Windows game binary from the command line:

```bash
ngrl-discover "C:\path\to\your_game.exe" --out manifest.json
```

---

## How to connect your own game

Read the full walkthrough in [`docs/HOOKING_YOUR_OWN_GAME.md`](docs/HOOKING_YOUR_OWN_GAME.md). At a high level, connecting a new single-player Windows game comes down to four steps:

1. **Run `ngrl-discover game.exe`** to see which graphics/audio/input/timing APIs it imports and which `.text` functions look like the main loop and simulation tick.
2. **Find 3 addresses** (Cheat Engine + Ghidra/x64dbg):
   - Where the game updates one logic tick (or calls `SwapBuffers` / `Sleep` / `Present`),
   - Where it reads player input (e.g. `GetAsyncKeyState`, DirectInput8, or an internal key state array),
   - One base pointer to the game state (start with player X/Y or HP in Cheat Engine; the rest of the world struct usually sits nearby).
3. **Write a thin adapter DLL** (use `examples/demo_arena/demo_worker_dll.c` as a template):
   - Export `NGRLBootstrap()` returning `0x4E47524C`,
   - Hook the loop + input, read your state into `slot->obs[]`, and wire up `dirty_snapshot.h` if you want fast resets or real-time lookahead search.
4. **Verify bit-exact parity** with `NativeParityHarness` before turning on headless stubs for large-scale training.

### Real-world case study: *The Binding of Isaac: Repentance+*

We used this exact architecture to connect Python PPO and real-time lookahead search directly to unmodified `isaac-ng.exe`:

- **Headless speed:** 16 isolated CPU workers running the real game logic at ~15,000–30,000 ticks/s with 100% bit-exact parity against the unstubbed OpenGL game.
- **Real-time lookahead:** A headless lockstep twin snapshots game memory via VEH Copy-on-Write (`~1–2 ms` restore over only modified 4 KiB pages), simulates 16–24 real futures through the actual game engine, scores them with a PPO prior, and rolls back bit-exact before every move.
- You can see the live system running 24/7 on [twitch.tv/roadtodeadgodai](https://www.twitch.tv/roadtodeadgodai).

---

## Limitations

- **32-bit x86 (PE32) focus:** The current PE patcher (`pe_patch.py`), discovery disassembler (`CS_MODE_32`), and snapshot headers target 32-bit x86 Windows executables. Porting the PE patcher and VEH handler to x64 (PE32+) is straightforward and contributions are welcome.
- **Game patches invalidate hardcoded RVAs:** If a commercial game updates on Steam, hardcoded struct offsets or detour RVAs must be re-verified (or replaced with byte-pattern / AOB scans).
- **Custom memory allocators & threads:** `dirty_snapshot.h` tracks `.data`/`.bss` and process heap pages automatically; games with custom `VirtualAlloc` arenas should call `na_snap_track_address_region()` on their main world pointer.

---

## License

MIT — see [`LICENSE`](LICENSE).
