# Direct syscall (`SVC`) surface of `libeac.so`

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`, IDA base 0. Stream "syscalls". Behaviour documentation only; no bypass guidance.

Evidence labels:
- **[static]**: decoded ELF bytes (capstone/pyelftools) and IDA. For inline syscalls the AArch64 number is the `mov w8,#imm` immediately preceding the `svc`.
- **[synthetic]**: the number is the virtual `X8` observed at the `svc` while running the unmodified code in Unicorn with an artificial JNI/libc/file/syscall model (`scripts/model_probe.py`, `scripts/devirt_probe.py`). The restore-context gateways load `X8` from `ctx+0x2D0`, which the obfuscated handlers compute, so the number is only knowable by observation.

Nothing here was observed on an Android device.

## Verdict

The image issues **76 direct `svc #0` instructions** and nothing else (no `svc #imm!=0`). They split into two populations:

- **33 inline syscalls** in ordinary (unprotected) helper functions. Each is a classic `mov w8,#NR; …; svc #0`, so the number is **[static]**. All 33 are resolved.
- **43 syscalls reached through the restore-context "syscall_x8" gateways** (core `0xC800C`; one `svc` copy per original protected syscall site). Here `X8` is restored from the virtual-register slot `ctx+0x2D0` (confirmed: `0xC8114 LDR X8,[SP,#0x2D0]`), written by MBA-obfuscated handler code. These are **[synthetic]**: **29 of 43 resolved** by observation, **14 not reached** in any run (open).

The whole syscall surface is **13 distinct syscalls**:

| nr | name | where |
| ---: | --- | --- |
| 25 | `fcntl` | inline (network) |
| 29 | `ioctl` | inline (network) |
| 56 | `openat` | inline (integrity) + gateway (root/memory) |
| 57 | `close` | inline (integrity/network) + gateway |
| 63 | `read` | inline (integrity) + gateway |
| 64 | `write` | gateway (root SELinux probe) |
| 67 | `pread64` | inline (integrity ELF/mem reader) |
| 79 | `newfstatat` | gateway (root su/magisk path probes) |
| 80 | `fstat` | inline (integrity) |
| 94 | `exit_group` | gateway `0xD16B0` (load-time checksum fail) |
| 113 | `clock_gettime` | inline (PRNG seed, network) + gateway |
| 172 | `getpid` | inline (`process_vm_readv` pid) |
| 270 | `process_vm_readv` | inline (integrity live-memory read) |

**Absent** direct syscalls (checked across all 76 sites and the inline `mov w8,#imm` scan): **`ptrace(117)`, `mprotect(226)`, `mmap(222)`/`munmap(215)`, `futex(98)`, `getrandom(278)`, `socket/connect/sendto`, `execve/clone`**. Threading/locks use libc imports (bionic issues `futex` inside libc, not inside `libeac`); sockets are created through libc PLT imports and `libeac` only configures them with inline `ioctl`/`fcntl`/`close`; randomness comes from `/dev/urandom` (libc `fopen`/`fread`) plus the Jenkins PRNG, not `getrandom`. The only process-termination syscall is `exit_group`, reached solely from the load-time RX self-checksum failure path.

Machine-readable table (all 76 rows, per-site): [libeac-syscalls-table.json](libeac-syscalls-table.json).

## 1. Inline syscalls (33 sites) — [static]

Grouped by containing function. Number = the `mov w8,#imm` right before the `svc`.

### Integrity reporter (ID 74) file/memory readers — 28 sites
These back the integrity reporter's on-disk-ELF / `/proc/self/smaps` / live-memory inventory and its (statically-uncalled) comparator `0x4313C`/`0x44AD4`. See [reporters pipeline §5](libeac-reporters-pipeline.md).

| function | sites | syscalls |
| --- | --- | --- |
| `eac_read_self_memory` (`0x44AD4`) | `0x44B40 pread64`, `0x44BC0 process_vm_readv`, `0x44C38 openat`, `0x44C84 getpid` | reads own live memory via `pread64` on a cached `/proc/self/mem` fd **or** `process_vm_readv(getpid(),…)` |
| `sub_44CAC` (`0x44CAC`) | `0x44F98 openat`, `0x44FB4 fstat`, `0x45014/0x45154/0x45238/0x453DC pread64`, `0x45370/0x45514 close` | on-disk ELF reader: open module file, `fstat`, `pread64` header/phdrs/`PT_DYNAMIC`/`.gnu.hash`/`.dynstr`, close |
| `sub_458C4`/`sub_458D8` | `0x458D0 close`, `0x458F0 close` | fd close helpers |
| `sub_45900` | `0x4592C fstat` | fstat helper |
| `eac_pread_file_range` (`0x45970`) | `0x459D8 pread64` | pread file-range helper |
| `sub_45A00` | `0x45A40 openat`, `0x45A5C fstat`, `0x45A88/0x45AA8 close` | open+fstat+close module-file helper (`openat` `O_CLOEXEC`) |
| `sub_45AD0` | `0x45BD4 openat`, `0x45D20 read`, `0x46254 close` | `/proc/self/smaps` opener/reader/parser |

`openat` inline targets observed: `/proc/self/mem`, the on-disk module ELF (×2 helpers), `/proc/self/smaps`.

### Network / analytics TLS channel (`cHTTPSClient` `0x68A70`, mbedtls) — 4 sites
Separate HTTPS telemetry channel for protocol errors (`Analytics::LogEventsAsync` `0x57E0C`); not on a reporter path.

| function | sites | syscalls |
| --- | --- | --- |
| `sub_693EC` | `0x6942C ioctl` | socket ioctl |
| `sub_698F0` | `0x6992C/0x69954/0x699AC fcntl` | socket fcntl (non-blocking setup) |
| `sub_69ED4` / `sub_6A2DC` | `0x6A01C close`, `0x6A314 close` | socket close |
| `sub_6B2C4` | `0x6B324 clock_gettime` (a0=0, `CLOCK_REALTIME`) | timing |

### PRNG seed — 3 sites
| function | sites | syscalls |
| --- | --- | --- |
| `sub_6E340` (Jenkins small-fast PRNG seed) | `0x6E414/0x6E464/0x6E494 clock_gettime` (a0=0, `CLOCK_REALTIME`) | three `CLOCK_REALTIME` reads mixed into the seed; runs at JNI init and once per report record (4 PRNG calls per record, [reporters pipeline §3](libeac-reporters-pipeline.md)) |

Inline histogram: `pread64`×6, `close`×9, `openat`×4, `clock_gettime`×4, `fstat`×3, `fcntl`×3, `ioctl`×1, `read`×1, `getpid`×1, `process_vm_readv`×1.

## 2. Gateway syscalls (43 sites, core `0xC800C`) — [synthetic]

Each is `ADR X17,#cont; B 0xC800C` (restore 29 GPRs/Q0–Q31 incl. `X8`←`[SP,#0x2D0]`) then `cont: LDUR X17,[SP,#0x78]; ADD SP,#0x340; svc #0`. One copy per original protected syscall instruction, so each site is 1:1 with one number. 29 resolved by observing virtual `X8`; `0xD16B0` is also pinned by [the checksum report](libeac-jni-text-checksum.md) (frame `X8=0x5E`, `X0=0xEAC`).

Almost every resolved gateway belongs to the **root reporter (ID 71)** collection, with a few in the **memory reporter (ID 72)**:

| site | nr | name | observed target / note | reporter |
| --- | ---: | --- | --- | --- |
| `0xC8614` | 79 | newfstatat | `/sbin/.magisk` | root |
| `0xC9718` | 79 | newfstatat | `/debug_ramdisk/.magisk` | root |
| `0xCB9CC` | 79 | newfstatat | `/data/adb/magisk` | root |
| `0xCE444` | 79 | newfstatat | `/debug_ramdisk/.magisk/device/socket` | root |
| `0xD2454` | 79 | newfstatat | `/system/bin/su` | root |
| `0xD3050` | 79 | newfstatat | `/system/xbin/su` | root |
| `0xD6D18` | 79 | newfstatat | `/vendor/bin/su` | root |
| `0xD73D4` | 79 | newfstatat | `/data/adb/modules` | root |
| `0xD7A70` | 79 | newfstatat | `/sbin/.magisk/device/socket` | root |
| `0xC8704` | 56 | openat | `/proc/self/mountinfo` | root |
| `0xCAEF8` | 56 | openat | `/system/build.prop` | root |
| `0xD05C8` | 56 | openat | `/sys/fs/selinux/context` | root (SELinux ctx probe) |
| `0xD1650` | 56 | openat | `/sys/fs/selinux/context` | root |
| `0xD6A50` | 56 | openat | `/sys/fs/selinux/context` | root |
| `0xD45F8` | 56 | openat | `/proc/self/maps` | memory |
| `0xCB900` | 64 | write | writes SELinux ctx `u:object_r:magisk_log_file:s0` | root |
| `0xCBF88` | 64 | write | writes SELinux ctx `u:r:magisk:s0` | root |
| `0xD1840` | 64 | write | writes SELinux ctx `u:object_r:magisk_file:s0` | root |
| `0xCAC68` | 63 | read | (file read-back) | root |
| `0xD0870` | 63 | read | (file read-back) | root |
| `0xD4F30` | 63 | read | (file read-back) | memory (`/proc/self/maps`) |
| `0xC8A0C` | 57 | close | (ctx `u:object_r:magisk_log_file:s0` seen in frame) | root |
| `0xC8D64` | 57 | close | (ctx `u:object_r:magisk_file:s0`) | root |
| `0xCA7B8` | 57 | close | | root |
| `0xD37AC` | 57 | close | (ctx `u:r:magisk:s0`) | root |
| `0xD5704` | 57 | close | | memory |
| `0xD8538` | 57 | close | | root |
| `0xCFBA8` | 113 | clock_gettime | (a0=0 `CLOCK_REALTIME`) | root/record |
| `0xD16B0` | 94 | exit_group | arg `0xEAC`; load-time RX self-checksum mismatch | JNI init checksum |

Gateway histogram (resolved): `newfstatat`×9, `openat`×6, `close`×6, `read`×3, `write`×3, `clock_gettime`×1, `exit_group`×1.

**14 unresolved gateways** (not reached in any synthetic run): `0xC8BA0 0xCBC5C 0xCC030 0xCCD9C 0xCE6B8 0xCF0CC 0xCF9A4 0xD1F08 0xD2244 0xD2B94 0xD2FE0 0xD61BC 0xD6AD8 0xD7DC8`. They are interleaved with the resolved sites inside the single root/memory reporter wrapper block `0xC8xxx–0xD8xxx`. Their numbers are **not statically determinable**: a scan of all 313 `str *,[x20,#0x2D0]` virtual-X8 writes shows the stored value is produced by MBA arithmetic (`madd`/`csel`/`add` chains) in 311 of 313 cases, never a plain immediate near the gateway (`scripts/syscalls_gateway_probe.py` notes). By feeder evidence and address-locality they are additional copies of the **same six classes** already observed in that region (extra per-file `read`/`close`, more SELinux-context `write`/read-back, further path probes, record-build `clock_gettime`); no feeder anywhere carries a syscall-number immediate outside the observed surface.

## 3. Cross-link: syscall → behaviour

- **Root detection (ID 71)** — the heaviest syscall user. `newfstatat` on 9 su/Magisk paths; `openat`+`read`+`close` of `/proc/self/mountinfo`, `/system/build.prop`; `openat`+`write`+read-back+`close` of `/sys/fs/selinux/context` probing Magisk SELinux contexts (`u:r:magisk:s0`, `u:object_r:magisk_file:s0`, `u:object_r:magisk_log_file:s0`). All via gateways. ([reporters pipeline §3](libeac-reporters-pipeline.md))
- **Memory detection (ID 72)** — `openat`+`read`+`close` of `/proc/self/maps`, via gateways.
- **Integrity detection (ID 74)** — `openat`/`read`/`pread64`/`fstat`/`close` of the on-disk module ELF and `/proc/self/smaps`, plus live-memory comparison via `pread64`(`/proc/self/mem`) or `process_vm_readv(getpid(),…)`. All **inline** (`eac_read_self_memory`, `sub_44CAC`, `sub_45A00`, `sub_45AD0`). ([reporters pipeline §5](libeac-reporters-pipeline.md))
- **Load-time RX self-checksum** (protected handlers `0x1DEA88`/`0x295090`) — on mismatch, `exit_group(0xEAC)` via gateway `0xD16B0`. ([checksum report](libeac-jni-text-checksum.md))
- **PRNG / timestamps** — `clock_gettime(CLOCK_REALTIME)` inline (`sub_6E340` ×3 for the Jenkins seed; `sub_6B2C4`) and one gateway (`0xCFBA8`), feeding the per-record 32 random bytes.
- **Analytics HTTPS channel** (`cHTTPSClient`/mbedtls) — `ioctl`/`fcntl`/`close` configuring the TLS socket; not a reporter path.

## 4. Files

- `reports/libeac-syscalls-surface.md` — this note.
- `reports/libeac-syscalls-table.json` — all 76 sites, per-row (address, kind, number, name, evidence, function/behaviour or observed path).
- `scripts/syscalls_gateway_probe.py` — synthetic gateway probe (drives root/memory/integrity/sandbox/hardware callback entries, logs virtual X8 at every SVC pc).
- `scripts/syscalls_gateway_probe.json` — its observations.
- `scripts/syscalls_build.py` — static inline scan + observation merge → the JSON table.
- `scripts/syscalls_merged_obs.json` — merged gateway observations (debug).

## 5. Open questions

1. The 14 unreached gateways (`0xC8BA0 … 0xD7DC8`). They need the specific root/memory sub-branches (per-file read-back and extra SELinux/path probes) that the direct-entry synthetic runs do not drive; a full JNI-init + scheduler replay with branch-forcing inputs, snapshotting `ctx+0x2D0` at each site, would resolve them. Their class is bounded but exact numbers are not proven.
2. Whether any gateway issues a syscall outside the observed 13 (e.g. `ptrace`/`mprotect`) under conditions not modelled. The inline scan rules those out for inline sites; for the 14 open gateways it is inferred, not proven.
3. All syscall **arguments** here are either static (inline) or from the artificial model; real file contents, fd numbers, SELinux results and timing are device-dependent and were not observed on Android.
4. Confirmation that gateway↔number is strictly 1:1 on a real device (held in every synthetic observation here).
