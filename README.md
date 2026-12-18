# xray

Compares two versions of a native binary or shared library and lists what the new one has that the old one did not, with the place each thing was found.

It is a review aid for dependency and package updates. It is not a malware detector, and an empty report is no verdict on a file.

Status: milestone 1. ELF only, x86-64 and AArch64.

## Use

```sh
cargo run --release -- diff old.so new.so
cargo run --release -- diff old.so new.so --format json
cargo run --release -- diff old.so new.so --verbose   # also list what was removed as noise
```

The exit status is 0 when the comparison ran, whatever it found, and 2 when it could not run.

## What it reports

- New imported symbols, grouped into capabilities by [`data/capabilities.txt`](data/capabilities.txt).
- New URLs, IP addresses, file paths, environment variable names and shell commands.
- New `DT_NEEDED` libraries, and `RPATH` or `RUNPATH` entries added or removed.
- Lost PIE, RELRO, BIND_NOW, non-executable stack or stack protector.
- New code that runs on load: `DT_INIT`, `.preinit_array`, `.init_array` and IFUNC resolvers.
- Blind spots of the new file, marked when the old one did not have them: direct system call instructions, static linking, missing symbols or section headers, writable and executable segments, high-entropy (packed or encrypted) data, and `dlopen` or `dlsym`.

## Build noise

A new value is dropped only by one of these rules, and `--verbose` lists every drop.

| Rule | Drops |
| --- | --- |
| `version-number` | A path, command or URL path that matches an old one once numbers such as `1.2.3` are ignored. URL hosts are never ignored. |
| `date` | The same for dates written as `2026-12-18`. |
| `build-hash` | The same for runs of 16 or more hexadecimal digits in file paths. |
| `build-path` | New source file names, and paths under `/build/`, `/builddir/`, `/usr/src/` and `/rustc/`. |
| `toolchain-symbol` | Symbols that compilers add, such as `__gmon_start__`. |
| `libc-alias` | An import that is a fortified or large-file form of an old one, such as `__memcpy_chk` for `memcpy`. |

These rules can hide a real change. A URL whose only change is a version number in its path is dropped, and so is any new path under `/build/`.

## Limits

- The kind of a string is guessed from its shape. A constant such as `ENABLE_SESSION` is reported as an environment variable name.
- Strings are ASCII runs of four or more characters in loaded data that is not executable. Strings built at run time, encrypted, UTF-16 or stored in code are not seen. Rust and Go strings are not NUL-terminated, so neighbouring strings can run together.
- Section headers decide which data is scanned for strings. A file whose headers misdescribe its contents can hide strings.
- Static binaries have no imports to compare. Direct system calls, `dlsym` targets and packed code are reported as blind spots, not analysed.
- Code is read in order from the start of each section, so data mixed into x86-64 code can be misread. Packing is guessed from entropy alone.
- Functions without names (static functions in stripped files) cannot be matched between builds. Only a rise in their number is reported, and all of them are listed.
- Android packed relocations are not read.
- Nothing says which function uses a new import or string yet.

The report prints a "Could not see" section for the cases the tool can detect.

## Test

The fixtures in `tests/fixtures/bin` are pairs built from `tests/fixtures/src` in an Alpine container.

```sh
cargo test
PODMAN=podman tests/fixtures/build.sh   # only after changing a fixture source
```

The tests also cut and corrupt fixture files and require that parsing returns without panicking.

Fuzz targets for the ELF parser, the string classifier and the capability file are in `fuzz/`. They need a nightly toolchain and `cargo-fuzz`:

```sh
cargo +nightly fuzz run elf -- -max_total_time=60
```

The last run, on 18 December 2026, found no crash: about 260,000 inputs for the parser, 1.3 million for the classifier and 980,000 for the capability file, in under two minutes. That is a short run.

## License

MIT. See [LICENSE](LICENSE).
