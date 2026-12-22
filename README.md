# xray

Compares two versions of a native binary or shared library and lists what the new one has that the old one did not, with the place each thing was found.

It is a review aid for dependency and package updates. It is not a malware detector, and an empty report is no verdict on a file.

Status: early, version 0.1.0, not published to crates.io. ELF only, x86-64 and AArch64.

## Measured

These numbers were measured on 18 December 2026, before `reach` findings and the lower strings section existed. They have not been repeated with the current build, so treat them as a record of that version. Later checks are in [`docs/results.md`](docs/results.md).

On twelve ordinary library updates, xray reported 43 new facts where malcontent reported 7 added behaviours. Without noise removal it reported 105; all of the difference comes from dropping variable names that nothing reads, a rule written after looking at these same pairs. For the xz 5.6.1 backdoor, xray showed four neutral facts, including the two IFUNC resolvers the backdoor relies on, while malcontent's signatures flag it as critical. Full tables, the method and the timings are in [`docs/results.md`](docs/results.md).

## Use

```sh
cargo run --release -- diff old.so new.so
cargo run --release -- diff old.so new.so --format json
cargo run --release -- diff old.so new.so --format sarif
cargo run --release -- diff old.so new.so --verbose   # also list what was removed as noise
cargo run --release -- diff old.so new.so --no-noise-filter   # keep the noise, to see what the filter removes
```

`--capabilities FILE` replaces the built-in capability list and `--max-size MIB` (default 512) sets the largest input accepted. `xray diff --help` lists every option.

## Who uses it

For each new import and string, the report names up to three functions that reference it, and a chain of direct calls leading to each from a load-time function, an exported function or the entry point:

```text
  import          connect  [.dynsym @ 0x4a8] (network)
      used by leaf, from export: send_report -> middle -> leaf
```

- Only direct calls and jumps are followed. A function that is reached only through a pointer is reported as such, and the call is not guessed.
- Code is read in order, not executed or recovered as a control-flow graph. On AArch64 an address is followed only through `adrp` with `add` or `ldr`, so a value moved between registers or spilled to the stack is missed.
- "No reference found in the code" means this analysis found none. It does not mean the value is unused.
- Stripped files take function starts from the unwind table (`.eh_frame_hdr`), and unnamed functions appear as `fn@0x...`.

## Existing exports that reach an old import

When the new file imports nothing new but an exported function can now get to an import that both files have, xray reports it as a `reach` finding, once per import:

```text
  reach           pthread_create  [.dynsym @ 0x1228] - now reachable from 1 export by direct calls: ares_reinit; path: ares_reinit -> fn@0x2b360 -> pthread_create
```

- Only imports that have a capability in [`data/capabilities.txt`](data/capabilities.txt), or are in the short list in [`data/reach.txt`](data/reach.txt) (`fopen`, `openat`, `getrandom`, `pthread_create`, `syscall` and similar), are followed. Edit that file to change the list. Memory and string functions, assertion and stack protector hooks are not in it.
- Only direct calls and jumps are followed, as for the call paths above. A new route through a pointer is not seen.
- Names are matched after the alias rule, so `fopen64` and `fopen` are one import. Weak imports and data symbols are not followed. Exports are the defined functions in the dynamic symbol table, so stripped files work.
- Only exports that both files have are compared. A new export that reaches an old import is not reported by this rule.
- When at least 8 exports gain an import, and they are a quarter or more of the exports both files have, the finding is marked wide and sorted below the others. It is labelled "lower priority" and still listed, because that pattern is usually an abort or error path that most of a library ends up in. It can also hide a real change.
- It is a finding like the others: `--policy` needs it covered (`accept reach "fopen" "reason"`), `--fail-on` matches it by the import's capability, and JSON and SARIF carry it as kind `reach`. JSON has a `wide` field on every finding.
- A change of compiler flags alone, such as `-fstack-protector-all`, produces no `reach` finding. The fixture `flagsonly` tests that.
- If either file is linked statically or was only partly read, the comparison is skipped and the report says so.

## Strings listed lower

A new URL, IP address, file path or shell command is listed in a separate section, "Unreferenced or not reaching a matching call", when the trace shows one of two things: no function references it and it is not stored in data, or no function using it reaches by direct calls an import that takes that kind of string. The imports are listed in [`data/sinks.txt`](data/sinks.txt): file calls such as `open`, `fopen` and `stat`, network calls such as `connect` and `getaddrinfo`, and `exec` and `system`. A function that makes a call through a pointer counts as reaching any of them, because where that call goes is not known.

This only moves a string down the page. It is still a finding, it is counted and failed on by `--policy` and `--fail-on` exactly as before, and in JSON it carries `"demoted":"unreferenced"` or `"demoted":"no-matching-call"` (`null` otherwise). Nothing is left out of the output.

Strings are left where they are when the trace could not judge: static files, files that were only partly read, and strings also stored in data. A string passed to a function of another library, or to a file call that is not in `data/sinks.txt`, is demoted wrongly. A function that tail-jumps through a pointer is not seen as making an indirect call. Names of environment variables are not moved by this rule; the `environment-not-read` rule below applies to them as before.

## Policy and exit status

| Status | Meaning |
| --- | --- |
| 0 | Nothing fails. Without `--policy` or `--fail-on`, this is the status whatever was found. |
| 1 | Something is not covered by the policy, or matches `--fail-on`. |
| 2 | The comparison could not run. |

```sh
xray diff old.so new.so --policy xray.policy                  # fail on anything not covered
xray diff old.so new.so --fail-on network,process-execution   # fail on those capabilities only
xray diff old.so new.so --policy xray.policy --format accept  # lines to add, reasons left empty
```

A policy file is kept in your repository:

```text
# What this package is expected to do.
expect capability network
expect url "https://updates.example.com/v1/check"

# Reviewed findings. A reason is required.
accept load-time-code "init_array setup" "registers the codec"
```

In SARIF output, a finding that fails the run has level `error` and the others `note`. Covered findings are marked as suppressed. The level is not a judgement of risk.

Values are matched without addresses or offsets, with the build noise rules below applied, so an entry keeps working when code moves. Capability names are those in the capability file. With both options, `--fail-on` limits failure to those capabilities.

With `--policy` alone, a blind spot that the old file did not have also fails the run, as does a part of the new file that could not be read when the old file had no such problem. If both files are too large to read in full, the unread parts are listed but do not fail the run. Load-time functions are identified by name, so different code under an accepted name is not noticed. Functions without names are identified only by how many there are.

## What it reports

Findings are listed in an order that puts what matters first: new imports that have a capability, existing exports that now reach an old import (`reach`, unless marked wide), load-time code, lost hardening, new needed libraries, then new `RPATH` or `RUNPATH` entries. After a line "Also new:" come imports without a capability, strings and removed search paths. The order is fixed by kind and carries no score, nothing is hidden by it, and JSON and SARIF list findings in the same order.

- New imported symbols, grouped into capabilities by [`data/capabilities.txt`](data/capabilities.txt).
- Existing exports that can now reach an import the old file already had, for imports that matter (see above).
- New URLs, IP addresses, file paths, environment variable names and shell commands.
- New `DT_NEEDED` libraries, and `RPATH` or `RUNPATH` entries added or removed.
- Lost PIE, RELRO, BIND_NOW, non-executable stack or stack protector.
- New code that runs on load: `DT_INIT`, `.preinit_array`, `.init_array` and IFUNC resolvers.
- Blind spots of the new file, marked when the old one did not have them: direct system call instructions, static linking, missing symbols or section headers, writable and executable segments, high-entropy (packed or encrypted) data, and `dlopen` or `dlsym`.

## Noise

A new value is dropped only by one of these rules, and `--verbose` lists every drop.

| Rule | Drops |
| --- | --- |
| `version-number` | A path, command or URL path that matches an old one once numbers such as `1.2.3` are ignored. URL hosts are never ignored. |
| `date` | The same for dates written as `2026-12-18`. |
| `build-hash` | The same for runs of 16 or more hexadecimal digits in file paths. |
| `build-path` | New source file names, and paths under `/build/`, `/builddir/`, `/usr/src/` and `/rustc/`. |
| `toolchain-symbol` | Symbols that compilers add, such as `__gmon_start__`. |
| `libc-alias` | An import that is a fortified or large-file form of an old one, such as `__memcpy_chk` for `memcpy`. |
| `environment-not-read` | A string shaped like a variable name, unless a function using it, or one it calls directly, uses `getenv`, `setenv`, `environ` and the like. Not applied to static or partly read files. |

These rules can hide a real change. A URL whose only change is a version number in its path is dropped, and so is any new path under `/build/`. A name that reaches `getenv` through a table, a pointer or two layers of wrappers is dropped as not read.

## Limits

- The kind of a string is guessed from its shape.
- Strings are ASCII runs of four or more characters in loaded data that is not executable. Strings built at run time, encrypted, UTF-16 or stored in code are not seen. Rust and Go strings are not NUL-terminated, so neighbouring strings can run together.
- Section headers decide which data is scanned for strings. A file whose headers misdescribe its contents can hide strings.
- Static binaries have no imports to compare. Direct system calls, `dlsym` targets and packed code are reported as blind spots, not analysed.
- Code is read in order from the start of each section, so data mixed into x86-64 code can be misread. Packing is guessed from entropy alone.
- Functions without names (static functions in stripped files) cannot be matched between builds. Only a rise in their number is reported, and all of them are listed.
- Android packed relocations are not read.
The report prints a "Could not see" section for the cases the tool can detect.

## Benchmarks

`XRAY_BENCH_DIR=dir cargo bench` times parsing, comparing and tracing on `dir/old` and `dir/new`, for `libcrypto.so.3` and `libLLVM.so`.

## Test

The fixtures in `tests/fixtures/bin` are pairs built from `tests/fixtures/src` in an Alpine container.

```sh
cargo test
PODMAN=podman tests/fixtures/build.sh   # only after changing a fixture source
```

The tests also cut and corrupt fixture files and require that parsing returns without panicking.

Fuzz targets for the ELF parser, the string classifier, the capability file and the policy file are in `fuzz/`. They need a nightly toolchain and `cargo-fuzz`:

```sh
cargo +nightly fuzz run elf -- -max_total_time=60
```

Fuzz runs are short so far: minutes per target on 18 December 2026. One found an arithmetic overflow in the tracer, now fixed, with the input kept in `tests/fixtures/regressions`. The runs after the fix found no crash.

## Continuous integration

`ci/check.sh` is the merge gate: formatting, Clippy with warnings denied, the tests and a type check of the fuzz crate. `ci/check.sh --linux` runs the same steps in a pinned Rust image under Podman. The GitHub workflows call the same scripts. [`docs/ci.md`](docs/ci.md) describes each job, how to run them locally and how to set up branch protection.

## License

MIT. See [LICENSE](LICENSE).
