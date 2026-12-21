# Continuous integration

The checks are shell scripts in `ci/`, and the GitHub workflows call them. Anything the workflows check can be run on your machine in the same way before you push.

## What gates a merge

Only the job named `gate` in `.github/workflows/ci.yml`. It depends on three jobs and fails if any of them failed, was cancelled or did not run.

- `check` runs `ci/check.sh` on `ubuntu-24.04`, `ubuntu-24.04-arm` and `macos-latest`. The script runs `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features --locked -- -D warnings`, `cargo test --locked` and `cargo check --manifest-path fuzz/Cargo.toml --locked`. The Rust version is pinned (`RUST_VERSION` in `ci.yml`), because a newer Clippy adds lints and a gate that moves with the toolchain breaks unrelated pull requests. Raising the version is its own commit and fixes whatever the new lints report.
- `deps` runs `cargo deny check bans licenses sources advisories` with the policy in `deny.toml`. Advisories come from the live RustSec database, so this job can fail on a pull request that changed nothing. That is the point of it.
- `fixtures` rebuilds `tests/fixtures/bin` in a temporary copy and compares it with the committed files, but only when something under `tests/fixtures` or `ci/fixtures-check.sh` changed. When nothing changed the job still runs and passes, so `gate` can depend on it. It runs on `ubuntu-24.04-arm` because the committed binaries were checked to reproduce on aarch64. They have not been checked on x86_64 hosts; the nightly workflow does that.

The workflow has no path filters, so every pull request gets every job and `gate` always reports.

## What does not gate a merge

`.github/workflows/nightly.yml` runs on a schedule or by hand and cannot block a pull request.

- Daily: five minutes of fuzzing for each of `elf`, `classify`, `capabilities` and `policy`. The corpus is kept in the Actions cache and grows from run to run. A crash is uploaded as an artifact named `fuzz-crashes-<target>`. To keep one as a regression test, copy it to `tests/fixtures/regressions`.
- Weekly (Sunday): Miri on the library tests, with the three property tests that are too slow under Miri skipped; cargo-mutants on the changes to `src` (on a branch, against `main`; on `main`, against a week ago), report only; cargo-llvm-cov line coverage, report only, no threshold; the fixtures check on both x86_64 and aarch64; `cargo deny check advisories`.
- Each job can also be started from the Actions tab with "Run workflow".

Dependabot opens one pull request a week for Cargo dependencies, one for the fuzz crate and one for GitHub Actions. Its pull requests go through the same gate.

## Run the checks locally

Install Podman if you want the Linux run and the fixtures check. On macOS or Windows start its machine first with `podman machine start`. If Podman is stopped, the scripts that need it stop with a message instead of skipping.

```sh
ci/check.sh            # the gate, with the Rust toolchain installed on this machine
ci/check.sh --linux    # the same steps in the pinned Rust image
ci/fixtures-check.sh   # rebuild the fixtures and compare them with the committed ones
ci/lint.sh             # shellcheck, actionlint and zizmor, from pinned container images
cargo deny check       # needs cargo-deny
```

If `podman` is not on your `PATH`, set `PODMAN` to the binary. `ci/check.sh --linux` keeps its cargo registry, Rust toolchain and build output in the named volumes `xray-ci-cargo`, `xray-ci-rustup-<digest>` and `xray-ci-target`, and builds with two jobs to stay inside a small Podman machine. The source is mounted read-only. The `fuzz` crate is not checked in that container, because `libfuzzer-sys` compiles C++ and the slim image has no C++ compiler; the native run does it.

### Run it before every push

```sh
ci/install-hooks.sh
```

This copies `ci/hooks/pre-push` to your hooks directory. It does not change any git setting. On each push, for every branch being pushed, the hook exports the pushed commit with `git archive` into a temporary directory, runs `ci/check.sh`, and, if Podman is running, `ci/check.sh --linux`. It skips branch deletions. Uncommitted changes are never part of the check. Build output goes to `~/.cache/xray-prepush-target` (or `$XDG_CACHE_HOME`) so dependencies are not rebuilt each time. The only way to skip it is git's own `git push --no-verify`. Run `ci/install-hooks.sh` again after the hook changes; it refuses to overwrite a different hook that is already installed.

## Update the pinned versions

Nothing third-party floats. Dependabot proposes new action versions; the rest is by hand.

- Actions: each `uses:` line is a full commit SHA with the release in a comment. To update one, find the tag's commit with `gh api repos/<owner>/<repo>/git/ref/tags/<tag>`. If the object type is `tag`, follow it with `gh api repos/<owner>/<repo>/git/tags/<sha>` to get the commit. Check that `gh api repos/<owner>/<repo>/commits/<sha>` finds it, then edit the line and the comment.
- Rust version: change `IMAGE` in `ci/check.sh`, `RUST_VERSION` in both workflows, and fix any new lints in the same commit. Take the digest of the image index, not of one platform; the command is in the comment in `ci/check.sh`.
- Nightly: change `NIGHTLY` in `nightly.yml` to a date for which `https://static.rust-lang.org/dist/<date>/channel-rust-nightly.toml` exists and lists `miri-preview`.
- Tools installed with `cargo install --locked`: change the `*_VERSION` variable of the job (`cargo-deny`, `cargo-fuzz`, `cargo-mutants`, `cargo-llvm-cov`). The version is part of the cache key.
- Container images for `ci/lint.sh` and the fixtures: same rule as the Rust image, with the digest of the index. The fixtures image is in `tests/fixtures/build.sh`. After changing it, run `ci/fixtures-check.sh`. If the bytes change, the script prints the clang version; rebuild with `tests/fixtures/build.sh` and review the test results before committing the new binaries. The `clang` and `lld` packages themselves are not pinned and come from the Alpine 3.22 repository.

## What cannot be reproduced locally

- The GitHub runners: their images, installed tools, CPU and the exact Podman version. `ci/check.sh --linux` approximates Linux on the architecture of your own machine.
- macOS on x86_64. `macos-latest` is aarch64, and nothing in this repository runs on Intel macOS.
- Token permissions, `persist-credentials`, secrets, and the effect of branch protection. The workflows request `contents: read` only and use no secrets.
- Caching behaviour. `Swatinem/rust-cache` saves only on `main`, so pull requests read the cache but do not write it.
- `zizmor` runs with `--offline` in `ci/lint.sh`, so the checks that need GitHub's API (for example whether a pinned SHA is on a real tag) do not run.
- The workflows themselves. They are linted but have not run, because there is no GitHub repository yet. Expect to fix small things on the first runs, for example whether Podman is installed on the arm runner image.

## Recommended branch protection

For `main`, once the repository exists:

- Require a pull request before merging.
- Require status checks to pass, and select only `gate`. Do not select the matrix jobs by name; their names change when the matrix does.
- Require branches to be up to date before merging.
- Block force pushes and deletion of `main`.
- In Actions settings, set the default workflow token to read-only and require approval for workflow runs from outside collaborators.

## Before the first push of a public repository

- Scan the whole history for secrets, not only the current tree, for example with `gitleaks git` or `trufflehog git file://.`. Anything found is public once pushed, so rewrite the history first, before anyone clones it.
- Commit author and committer emails are published with the history. Check what the history contains with `git log --format='%ae %ce' | sort -u`. To use a GitHub noreply address from now on, turn on "Keep my email addresses private" in your GitHub email settings and set `git config user.email <id>+<name>@users.noreply.github.com`. Commits that already exist keep their old address unless you rewrite them.
- Check that no file contains paths, names or hostnames you do not want to publish. The files under `proof/` download and build third-party code, including a backdoored library; nothing in CI runs them.
- Confirm that `LICENSE` and the `license` field in `Cargo.toml` agree, and that `data/` and `tests/fixtures/src` hold only files you may publish.
