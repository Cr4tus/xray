# Measured results

Measured on 18 December 2026. All of it ran in Podman containers on an Apple silicon Mac: a Linux VM with 5 CPUs and 2 GiB, arm64. The scripts are in [`proof/`](../proof).

## Ordinary library updates

Twelve libraries, taking the newest packages in Alpine 3.20 as old and in Alpine 3.22 as new, aarch64. These are release-to-release upgrades, so most are bigger than a single patch update.

| Old package | New package |
| --- | --- |
| libarchive-3.8.3-r0 | libarchive-3.8.11-r0 |
| libcrypto3-3.3.7-r0 | libcrypto3-3.5.10-r0 |
| libcurl-8.14.1-r2 | libcurl-8.14.1-r4 |
| libexpat-2.8.1-r0 | libexpat-2.11.0-r0 |
| libpng-1.6.57-r0 | libpng-1.6.59-r0 |
| libssl3-3.3.7-r0 | libssl3-3.5.10-r0 |
| libxml2-2.12.10-r0 | libxml2-2.13.9-r2 |
| nghttp2-libs-1.62.1-r0 | nghttp2-libs-1.69.0-r0 |
| pcre2-10.43-r0 | pcre2-10.46-r1 |
| sqlite-libs-3.45.3-r3 | sqlite-libs-3.49.2-r1 |
| zlib-1.3.2-r0 | zlib-1.4-r0 |
| zstd-libs-1.5.6-r0 | zstd-libs-1.6.0-r1 |

malcontent is release v1.28.5. "Added" counts behaviours it reports as added.

| Library | xray | without noise removal | malcontent added (default) | malcontent added (all levels) | of those: reported / old text / missed |
| --- | --- | --- | --- | --- | --- |
| libarchive.so.13 | 6 | 6 | 1 | 2 | 2 / 0 / 0 |
| libcrypto.so.3 | 7 | 62 | 1 | 1 | 0 / 1 / 0 |
| libcurl.so.4 | 0 | 0 | 1 | 1 | 0 / 1 / 0 |
| libexpat.so.1 | 2 | 4 | 0 | 0 | 0 / 0 / 0 |
| libnghttp2.so.14 | 0 | 0 | 0 | 0 | 0 / 0 / 0 |
| libpcre2-8.so.0 | 0 | 0 | 0 | 0 | 0 / 0 / 0 |
| libpng16.so.16 | 0 | 0 | 0 | 0 | 0 / 0 / 0 |
| libsqlite3.so.0 | 3 | 5 | 1 | 1 | 0 / 0 / 1 |
| libssl.so.3 | 21 | 24 | 2 | 2 | 1 / 0 / 1 |
| libxml2.so.2 | 3 | 3 | 0 | 0 | 0 / 0 / 0 |
| libz.so.1 | 0 | 0 | 0 | 0 | 0 / 0 / 0 |
| libzstd.so.1 | 1 | 1 | 0 | 0 | 0 / 0 / 0 |
| **Total** | 43 | 105 | 6 | 7 | 3 / 2 / 2 |

What the numbers say:

- **xray is still much louder than malcontent**: 43 findings against 7 added behaviours.
- **Noise removal takes 105 findings down to 43.** All 62 it drops are by one rule, `environment-not-read`: strings shaped like variable names whose users never read the environment. They are constants such as `OSSL_USER_NOTICE_SYNTAX`. The rules about versions, dates, hashes, build paths and symbol aliases removed nothing here.
- **That rule was written after looking at these twelve pairs**, so 43 is not an independent measurement of how quiet it is.
- The 43 are 35 imports, 5 file paths, 2 variable names and 1 runpath. Not all are meaningful: two of the paths in libcrypto are short random-looking runs (`/axu`, `/TmZ.`), and one of the two names (`PBMAC1_PBKDF2_HMAC`) is a constant in a function that also reads the environment.

### What malcontent found and xray did not

The last column compares each behaviour's matched strings with xray's findings (exact match) and with the old file.

- 3 behaviours rest on a string that xray also reports.
- 2 rest on strings the old file already had (`process/chdir` on `cd` in libcurl, `discover/user/USER` in libcrypto). xray only reports new values.
- 2 rest on strings xray did not report. Both are parts of English error messages: `TERM` in `LAST TERM OF` (SQLite) and `IP address` in `IP address was already set` (libssl).

malcontent also does things this comparison does not measure: it rates risk, names behaviours, and carries thousands of rules.

## xz 5.4.5 to 5.6.1

`liblzma5` for amd64 from [snapshot.debian.org](https://snapshot.debian.org/package/xz-utils/): 5.4.5-0.3, the backdoored 5.6.1-1, and 5.6.2-2 as a clean control. The byte pattern used by the public detection script is present in 5.6.1-1 only. Nothing loaded or ran any of these files.

| Version | SHA-256 of `liblzma.so.5` |
| --- | --- |
| 5.4.5-0.3 | `31011cc5e4f71d6b5750a9796b4ff38d11e80c4d62be038c798c89396088a888` |
| 5.6.1-1 | `605861f833fc181c7cdcabd5577ddb8989bea332648a8f498b4eef89b8f85ad4` |
| 5.6.2-2 | `af9ee7fc50991bec17d04494db73696455261042372ef85d618e44ae4306fbb1` |

### What xray reports for 5.4.5 to 5.6.1

```text
  import          __tls_get_addr
      used by fn@0x1fae0, only through a pointer (indirect call, unresolved): fn@0x1fcc0 -> fn@0x1fae0
  library         ld-linux-x86-64.so.2
  load-time-code  ifunc lzma_crc32
  load-time-code  ifunc lzma_crc64
```

`readelf` confirms all four: 5.4.5 and 5.6.2 have no IFUNC symbols and do not need `ld-linux-x86-64.so.2`, and 5.6.1 has both. The two IFUNC resolvers are how the backdoor gets to run when the library is loaded.

### What xray misses

- **It does not say that anything is wrong.** The four facts are neutral, and each can appear in an honest update. Upstream xz used IFUNC for CRC before this.
- It reports nothing about the injected code itself, what it hooks, or what it does. The payload carries no readable URLs, paths or commands.
- It does not connect the IFUNC resolvers to the code that uses `__tls_get_addr`.

### The control, 5.4.5 to 5.6.2

xray reports three unnamed `init_array` functions, because their number went from two to three and it cannot tell which is new. None of the four facts above appears.

### malcontent on the same files

malcontent raises the file from LOW to CRITICAL. Three signature rules written for this backdoor match (`signature_bkdr_xzutil`, `craiu_unk_liblzma`, `elastic/xzbackdoor`), and `discover/process/runtime_deps` is added for `__tls_get_addr`. It reports no change for the control. **For this case malcontent is clearly the better tool.** Its signatures were written after the backdoor was found, so this does not show what either tool would have caught at the time.

## Existing exports that reach old imports

On 12 Alpine library pairs (arm64 builds of c-ares, FreeType, HarfBuzz, ncurses, libstdc++, librsvg, GLib, libgpg-error, libuv, libwebp, libffi and libunistring, from Alpine 3.19 or 3.21 to 3.22, fetched on 21 December 2026), the `reach` finding appeared 12 times in 4 of the pairs and not at all in the other 8. c-ares had 7 (`ares_reinit` now reaches `pthread_create`, `ares_getnameinfo` reaches `fopen`, `stat` and `getenv`, three exports reach `getrandom`, `rand` and `srand`), libstdc++ had 2 (`openat` and `fdopendir`), libuv had 2 (`fchmod` and `syscall`) and librsvg had 1, `write` reached from 43 of 50 exports, which is marked wide. These are the same imports that a hand-made prototype found in an earlier trial. The pairs are not the original x86-64 ones, so the counts are not comparable with the table above. Nobody has checked whether each finding is a real behaviour change; they are reports of a new route. No script in `proof/` reproduces this run.

In the same run, 2 findings were listed lower as strings that reach no matching call (see the README), both in libunistring, out of 94 findings in all.

## Speed

Recorded before any optimisation. rustc 1.100.1, `cargo bench`, ten samples.

| Library (new file) | Findings | Parse | Diff | Trace users |
| --- | --- | --- | --- | --- |
| libcrypto 3 (Alpine 3.20 to 3.22) | 7 | 11.1 ms | 15.6 ms | 41.8 ms |
| libLLVM, 161 MB (LLVM 18 to 20) | 806 | 268 ms | 437 ms | 1.65 s |

The whole command on the LLVM pair took 2.8 s and 403 MB of memory. The diff column times the comparison before unread variable names are dropped, which happens after tracing.

A [flame graph](flamegraph.svg) of that run, recorded before the rule about variable names was added, has about 2,800 samples at 997 Hz. The largest shares of self time are decoding AArch64 while tracing (17% in xray's own loop and 12% in the decoder), parsing (15%), the rest of tracing (8%) and one ordered-map lookup (6%).

Running the profiler needed `kernel.perf_event_paranoid` lowered to 1 in the VM for the recording, and a container with `PERFMON`, `SYS_ADMIN` and SELinux labelling off.

The reach comparison reads the code of both files again, so a comparison with it takes longer. Whole-command times on this arm64 laptop, before and after adding it, each a single run: libcrypto 0.09 s and 22 MB became 0.17 s and 28 MB, libstdc++ 0.04 s and 11 MB became 0.09 s and 16 MB, and LLVM 19 (144 MB, compared with an identical copy) 1.1 s and 375 MB became 3.9 s and 561 MB.

## Reproduce

```sh
export PODMAN=podman
proof/fetch.sh
proof/pairs.sh out/pairs
proof/xz.sh out/xz          # downloads a backdoored library into a Podman volume
podman volume rm xray-work  # removes it
```

To summarise the pairs, copy `/w/old` and `/w/new` out of the volume and run `python3 -I proof/summarize.py out/pairs old new`. Alpine moves its packages forward, so a later run can compare different versions.
