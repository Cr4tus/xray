# Prior art

Checked on 18 December 2026.

This tool is not the first to compare what two versions of a program can do.

## malcontent

Source: [chainguard-dev/malcontent](https://github.com/chainguard-dev/malcontent) at commit `92a721e`.

The source was read at that commit. The runs below used release v1.28.5 (image `cgr.dev/chainguard/malcontent:latest`, arm64, pulled 18 December 2026), whose diff matching is the same. The claim about diffs was confirmed by running; the others rest on reading.

| Claim | Result from reading |
| --- | --- |
| A diff matches findings by rule ID, so changed matched strings are not reported | Holds. `fileDiff` in `pkg/action/diff.go` adds a behaviour only when its ID is absent from the other side. `MatchStrings` are never compared. The matching is the same in release v1.28.5. |
| A finding has no address, section or calling function | Holds. See `Behavior` in `pkg/malcontent/malcontent.go`. |
| No coverage of RELRO, non-executable stack, BIND_NOW, `.init_array`, IFUNC or SARIF | Mostly holds, with one exception. The third-party rule `ESET_Libkeyutils_With_Ctor` checks `DT_INIT_ARRAYSZ` and `.ctors`, but only for `libkeyutils.so.1`. No SARIF output was found. |
| Suppression is by rule name or tag, not by one reviewed finding | Holds for the command line (`--ignore-rules`, `--ignore-tags`). The built-in rules in `rules/false_positives` can also lower the risk of rules for files that contain a given string. |

malcontent also skips a file pair in a diff when both sides are below the minimum file risk.

It has strengths this tool will not match: thousands of rules, many languages and formats, archives and container images, and malware signatures.

### Runs

**Two-URL pair.** Two x86-64 shared objects built from the same C function, where the second adds one `puts` of a second HTTPS URL.

- `mal analyze` lists one URL under `url/embedded` for the first file and both for the second.
- `mal diff` reports no added or removed behaviour, including with `--min-risk any --min-file-risk any --format json`.

**Real updates**, taken from the Alpine 3.20 and 3.22 packages:

| Library | Packages | `mal diff` reports | Also changed, not reported |
| --- | --- | --- | --- |
| libcurl | 8.14.1-r2 to 8.14.1-r4 | added `process/chdir`, matched string `cd` | No new imported symbols. 518 new strings by `strings -n 4`, not reviewed |
| SQLite | 3.45.3-r3 to 3.49.2-r1 | added `exec/shell/TERM`, matched string `TERM` | New imports `fsync` and `localtime` |

Both reported findings rest on very short matched strings. Whether they reflect a real change in behaviour was not checked.

## Other tools

These notes come from each project's documentation. None of the tools was run.

| Tool | Compares two versions | What it is good at | Why it does not cover this |
| --- | --- | --- | --- |
| [capa](https://github.com/mandiant/capa) | No diff mode documented | Capabilities in one binary, with the address of the evidence | Single file |
| [checksec](https://github.com/slimm609/checksec) | No | Hardening flags, RPATH and RUNPATH | Single file, no strings or capabilities |
| [abidiff](https://sourceware.org/libabigail/manual/abidiff.html) | Yes | ABI changes in ELF libraries, with suppression files | Answers compatibility, not behaviour |
| [cackle](https://github.com/cackle-rs/cackle) | No | API use per Rust crate | Needs a Cargo build |
| [capslock](https://github.com/google/capslock) | Listed as a use, no mode documented on the README | Capabilities reached through call chains | Go packages only |

### Worth borrowing from cackle

cackle reads relocations from object files and maps each one to a symbol, or to debug information when there is no symbol. It then shows a backtrace of how the code is reached. It permits API use per package in `cackle.toml`, which is close to the policy file planned here.

## How noisy are version diffs?

[Vu et al.](https://arxiv.org/html/2411.11017) (version 3, July 2025) compared Capslock and malcontent on version differences in 10 synthetic Go projects with injected malware, 40 differences in total.

- Both tools had a precision of 0.33.
- Recall was 0.60 for Capslock and 0.40 for malcontent.
- Precision counted per unique alert was 0.09 for Capslock (853 alerts) and 0.28 for malcontent (21 alerts).

The authors call the alert differences noisy and slow to review. The data is small, synthetic and Go only, so it says little about native library updates. The noise level of this tool has to be measured on its own.
