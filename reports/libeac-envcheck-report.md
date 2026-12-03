# EAC client environment / anti-analysis probe inventory (stream "envcheck")

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base 0.

This is **defensive documentation**: a map of what the client inspects to characterise its runtime. It is not an evasion guide. Nothing here is Android-device evidence. Evidence labels:

- **[static]** — decoded/relocated image (capstone 5), IDA xrefs/decompile, RTTI.
- **[synthetic]** — unmodified code run in Unicorn from a real entry point with artificial JNI / syscall / property / clock responses (reusing the existing `devirt_probe.py` harness and prior stream artifacts).
- **[absent]** — searched for and not found: plaintext/decoded strings, the full readable-native SVC inventory, the libc `syscall()` wrapper, and the import table. A VM gateway *could* still carry a syscall dynamically, but it was never observed.

Most collection paths are documented in the reporter streams; this note classifies them by probe intent, adds the static syscall/intrinsic inventory, resolves the live-memory readers, and records the genuine negatives.

## 1. Probe inventory

| # | Category | Probe | Location | What it reads | How the result is used | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | Hooking | **maps scan for foreign executables** | memory reporter `0x3BDA8` → protected `0xCFFB8` | `/proc/self/maps`, `sscanf "%*s %7s %*s %*s %*s %n"`, `memchr`, `memcmp` | Any `r-xp`/`rwxp` line → memory record (type `0xA6BB9CB5`, 64·n B); length grows for non-`/system` paths and is path-char-sensitive → foreign/injected executable mappings are reported. `rw-p` excluded; empty maps → no record. | synthetic |
| 2 | Hooking | **module / link-map inventory** | integrity reporter `0x3FB00` → `dl_iterate_phdr` cb `0x40034`; linker-name filter `sub_3FC18` | `dl_phdr_info` base/name/phdr/phnum (phnum≤0x80); then `dlopen(path, RTLD_NOW\|RTLD_NOLOAD)` | Builds a module vector; XOR-decoded `linker64`/`linker` filtered out; feeds stages 3–4. No record in any synthetic case. | synthetic |
| 3 | Hooking | **smaps attribute scan** | integrity smaps opener `sub_45AD0` | `/proc/self/smaps` headers `%lx-%lx %7s %lx %x:%x %lu` + per-mapping `Anonymous: %llu` | Collected with the module inventory. Flipping a `.text` byte / `Anonymous:4kB` did not change the tested path; downstream use unresolved offline. | synthetic |
| 4 | Hooking | **on-disk-ELF vs live-memory compare (inline-patch / GOT-PLT tamper)** | `eac_compare_elf_image_to_live_memory` **`0x4313C`** (693 insns, **no xrefs → armed**); file reader `eac_read_elf_segment_bytes 0x415B8`; live reader `eac_read_self_memory 0x44AD4`; discrepancy sink `sub_44130` | on-disk file `pread64`; live memory via `eac_read_self_memory` = `pread64(67)` on a cached `/proc/self/mem` fd **or** `process_vm_readv(270)`, 4 KiB at a time | `memcmp(file, live)`; mismatches appended by `sub_44130`. This is the comparator that catches inline patches / trampolines in loaded code. **Never reached in any synthetic run** — gated behind protected-code conditions. | static |
| 5 | Hooking | **load-time self-code checksum** | JNI_OnLoad `sub_36134` loop `0x1DEA88`, `sub_36548` loop `0x295090`; native twins `0x36BD8`/`0x36C9C` | own RX bytes `[0x35550,0xB7FF0)` (`.text`,`.plt`,padding) and protected segment `[0xC8000,0x304000)`; refs `.rodata 0x12978`/`0x129D8` | Mismatch (patched byte / truncated pass) → `exit_group(0xEAC)` via SVC-94 gateway `0xD16A0`. Enforced locally at load. Covers `.plt`; not the RW `.got`/`.got.plt`. | synthetic |
| 6 | Emulator | **native-bridge detection** | root reporter `0x3AD80` → `0xD39DC`; `strstr` `0xD3FF4` | `ro.dalvik.vm.native.bridge` (`__system_property_get`) | Nonempty → `strstr(value,"libzygisk")`. `libzygisk` → longer protected path **and** root record (`0x9591F867`). `libhoudini.so` (Intel-on-ARM translation, common x86-emulator bridge) is read + `strstr`'d but does not match → no record on `libhoudini` alone. | synthetic |
| 7 | Emulator | **build/hardware fingerprint** | hardware-id reporter `0x37E5C` → `0xD1ADC` | `ro.build.date`, `ro.product.manufacturer/model/board/device`, `ro.soc.model`, `ro.hardware`, `ro.build.id`, `ro.build.fingerprint`, `ro.build.version.release`, `ro.bootloader`, `ro.build.version.security_patch` + `android_id` + `PackageInfo.firstInstallTime` | Packaged into hardware record (`0x3FE8E969`, 192 B). No local goldfish/ranchu/qemu comparison found; emulator discrimination (if any) is server-side. | synthetic |
| 8 | /proc + property | **SELinux context write-probe** | root reporter `0x3AD80` → `0xD39DC`; openat `0xD6A50` | `openat("/sys/fs/selinux/context", O_WRONLY)`×3 then `write()` of `u:r:magisk:s0`, `u:object_r:magisk_file:s0`, `u:object_r:magisk_log_file:s0` | Successful Magisk-context write → root record. `openat=-13` skips writes. | synthetic |
| 9 | /proc + property | **Magisk/su filesystem presence** | root reporter `0x3AD80` → `0xD39DC` (`newfstatat`-79 via VM gateway) | `fstatat` on 9 paths (`/sbin/.magisk…`, `/data/adb/magisk`, `/data/adb/modules`, `/system/bin/su`, `/system/xbin/su`, `/vendor/bin/su`); `openat /proc/self/mountinfo` (read+close) | `fstatat` success on any path → root record. `fstatat=-2` → no record. | synthetic |
| 10 | /proc + property | **sandbox path inventory (JNI)** | sandbox reporter `0x3D334` → `0xCF880` | `Context.getFilesDir`, `ApplicationInfo.dataDir/sourceDir/nativeLibraryDir`, APK path | Sandbox record (`0x6023FF3E`, 256 B) — detects relocated/foreign install dirs. | synthetic |
| 11 | Timing | **hardware cycle-counter (CNTVCT_EL0)** | **single** gateway **`0xC917C`** (`mrs x0,cntvct_el0; str x0,[sp,#0x2d0]`) | `CNTVCT_EL0` → virtual X8 (`ctx+0x2D0`) | Exactly one CNTVCT read in the whole image, virtualized. No static B/BL/ADR reaches the gateway (computed `BR` dispatch), so the consuming handler and whether it forms a two-sample delta are **unresolved offline**; not exercised in any documented run. | static |
| 12 | Timing | **wall/monotonic clocks** | `clock_gettime` SVC-113 at `0x6B324` (scheduler `0x6BD60`), `0x6E414/64/94` (PRNG `0x6E340`); `gettimeofday` callers `0x91568/0x9157C` | `CLOCK_MONOTONIC` (scheduler due-time), `CLOCK_REALTIME`×3 (PRNG `0xF1EA5EED` seed) | Task scheduling + PRNG/record-nonce seeding. **Not** observed as an anomaly/delta anti-debug check. | synthetic |
| 13 | Debugger | `ro.debuggable` property | root reporter `0x3AD80` → `0xD39DC` | `ro.debuggable` | `=1` adds an extra `/system/build.prop` open but no record by itself. Debugger-adjacent, folded into the root reporter — **not** a ptrace check. | synthetic |
| 14 | Debugger | ptrace self-attach / anti-attach | — | — | No `ptrace(117)` anywhere (native SVCs, `syscall()` wrapper, imports); never carried by a VM gateway in replay. | **absent** |
| 15 | Debugger | `/proc/self/status` TracerPid | — | — | No `/proc/self/status` / `TracerPid` string (plaintext) or decoded; observed `openat` targets are selinux/maps/smaps/mountinfo/build.prop/module-files only. | **absent** |
| 16 | Debugger | SIGTRAP / signal tricks | — | — | No `rt_sigaction(134)`/`rt_sigprocmask(135)`/`kill(129)`/`tgkill(131)` in readable native code or the wrapper. | **absent** |
| 17 | Emulator | QEMU/goldfish/ranchu artifacts | — | — | No `/proc/cpuinfo`, `goldfish`, `ranchu`, `qemu` strings; none decoded. | **absent** |
| 18 | seccomp | seccomp / syscall-filter awareness | — | — | No `prctl(167)`, `seccomp(277)`, `Seccomp` string, or `/proc/self/status` read. EAC does issue raw SVCs directly (bypassing some libc-level hooks), but shows no probe for an installed filter. | **absent** |

## 2. Confirmed vs static-only

**Confirmed in the synthetic model** (code executed, inputs/branches observed): rows 1, 2, 3, 5, 6, 7, 8, 9, 10, 12, 13 — i.e. the periodic reporter collection paths (maps/smaps/module-inventory, root SELinux+Magisk/su+native-bridge, sandbox+hardware property fingerprints) and the load-time self-checksum with its `exit_group(0xEAC)` route. These are drawn from the reporter-stream artifacts and re-grounded here against the static syscall map.

**Static-only** (present in the image but not reached offline):
- Row 4 — `eac_compare_elf_image_to_live_memory 0x4313C`. It has **no static callers** and was not hit in any integrity-reporter replay (clean smaps, `Anonymous`/`Private_Dirty` perturbations, a flipped `.text` byte). Its live-memory reader `eac_read_self_memory 0x44AD4` is confirmed statically to use `pread64` on a cached `/proc/self/mem` fd (guards `0xC2A14`/`0xC2A18`) or `process_vm_readv` (guards `0xC2A20`/`0xC2A28`). This is the primitive that would detect inline code hooks; the condition that arms it is protected and unresolved.
- Row 11 — the single `CNTVCT_EL0` read at `0xC917C`. Confirmed to exist and be virtualized; its consumer is behind a computed `BR` and was never executed in a documented run.

**Absent / not found**: rows 14–18 — no ptrace, no TracerPid/`/proc/self/status`, no SIGTRAP/signal machinery, no dedicated QEMU-artifact probe, no seccomp awareness. These are negatives over the readable-native SVC inventory, the `syscall()` wrapper, imports, and all decoded strings; a VM gateway could in principle carry such a syscall dynamically, but none was ever observed.

## 3. Static syscall / intrinsic inventory (new)

Whole-image scan (`scripts/envcheck_scan.py` → `scripts/envcheck_static.json`):

- **Hardware system registers**: `CNTVCT_EL0` ×1 (`0xC917C`), `CNTPCT_EL0` ×0, `TPIDR_EL0` ×363 (TLS/stack-canary base — ordinary, not a probe).
- **Readable-native SVC sites**: `openat`(4), `close`(9), `read`(1), `pread64`(6), `fstat`(3), `clock_gettime`(4), `getpid`(1), `process_vm_readv`(1), `fcntl`(3), `ioctl`(1). The `getpid`/`process_vm_readv`/`fcntl`/`ioctl` sites are not probes (see §4 and the socket/thread helpers).
- **libc `syscall()` wrapper (`.syscall 0xB4FE0`) call sites**: `gettid(178)` ×2 (thread bookkeeping at `0x96550`/`0x96590`), `process_vm_readv(270)` ×1 (inside libunwind — §4).
- **43 virtual-X8 SVC gateways** (core `0xC800C`): the VM channel for reporter syscalls; the number lives in virtual X8 (`ctx+0x2D0`), set by a handler. Replays only ever carried `56/57/63/64/79/80/113` and `94` (the `exit_group(0xEAC)` self-destruct via gateway `0xD16A0`).
- **Not present anywhere**: `ptrace(117)`, `prctl(167)`, `seccomp(277)`, `rt_sigaction/rt_sigprocmask`, `kill/tgkill`, `clone/fork`.

## 4. Correction — libunwind, not a probe

`sub_B1A70` / `sub_B4288` look like an anti-hook pointer verifier (they call `dl_iterate_phdr`, walk a module-range table at `off_C29C0`/`off_C29C8`, and `process_vm_readv` their own memory), but decompilation shows they are **statically-linked libunwind**: `sub_B4288` is the `.eh_frame_hdr` parser (it `fprintf`s `"libunwind: unsupported .eh_frame_hdr version: %u at %lx"`), and `sub_B1A70` recognises the signal-return trampoline by reading 8 bytes and comparing to `0xD4000001D2801168` = `mov x8,#0x8b (rt_sigreturn); svc #0`. `off_C29C0/off_C29C8` is libunwind's DWARF frame registry. This accounts for the lone `getpid()` and one of the two `process_vm_readv` sites; it is **not** an environment probe. The genuine anti-tamper live reader is `eac_read_self_memory 0x44AD4` (row 4).

## 5. Files

Created by this stream (new only):

| File | Purpose |
| --- | --- |
| `scripts/envcheck_scan.py` | read-only static scan (CNTVCT/TPIDR, every SVC + syscall number, `syscall()` wrapper numbers, PLT real-caller decode) |
| `scripts/envcheck_static.json` | machine-readable scan output |
| `reports/libeac-envcheck-inventory.json` | structured probe inventory (per-category, with evidence + usage) |
| `reports/libeac-envcheck-report.md` | this report |

Reused (not modified): `scripts/devirt_probe.py`, `scripts/reporters_lib/*`, and the reporter-stream artifacts cited inline.

## 6. Open questions

1. The condition that arms `eac_compare_elf_image_to_live_memory 0x4313C`, and whether it compares `.text`/`.plt`/`.got` of libeac itself, of every enumerated module, or only of flagged ones — needs a faithful protected-code / server-session replay.
2. The consumer of the single `CNTVCT_EL0` read (`0xC917C`): which protected function, and whether it is a two-sample timing delta, a cross-source check against `clock_gettime`, or just an entropy/timestamp source. Requires VM state propagation into the computed-`BR` dispatch.
3. Whether any of the 43 virtual-X8 VM gateways ever carries a syscall outside the observed `56/57/63/64/79/80/113/94` set under real conditions (e.g. `ptrace`/`prctl`), which would change rows 14/18 — only resolvable by on-device or full-session tracing.
4. How the smaps `Anonymous:` attribute and the module inventory are actually consumed (no record was produced offline).
5. Android-runtime confirmation of every row.
