Regular CI provides fast feedback on checks, formatting, docs, tests and examples
across Linux, macOS and Windows. Daily and unstable workflows cover additional
platforms, feature combinations and expensive suites; run them manually when needed.

Keep independent jobs parallel, share scarce runners, and cancel obsolete work.
Optimize execution before reducing coverage. The workflows in `.github/workflows/`
are the source of truth for schedules, matrices and runner allocation.

Local checks (requires just, uv, actionlint, Bash and jq):

- `just scripts/ci/qa` lints workflows and tests the CI helpers.
- `just check-http-features` verifies HTTP feature boundaries without compiling.

Keep helpers small and test their behavior rather than duplicating workflow policy.

## Pages toolchains

The book, Roto examples and site assembly use stable Rust. Only the API
reference uses a dated nightly for `doc(cfg)` feature and platform labels.

Review the [`RUSTDOC_TOOLCHAIN` pin](../../.github/workflows/mdbook.yml)
when updating the workspace `rust-version`. Advance it to a recent nightly
once the locked Linux, macOS and Windows rustdoc builds and the assembled
Pages site pass in the PR.

## Before tagging a release

Run `just publish-dry-run` from a clean checkout to package and build the
workspace with the lockfile and vendored protoc. Cargo skips the upload.

To test the CLI release builds on that branch, select **Build Rama CLI Releases**
in Actions, choose the branch, leave the tag blank and keep **Dry run** enabled.
The equivalent command for main is:

```sh
gh workflow run RamaCLIRelease.yaml --ref main -f dry_run=true
```

Dry runs keep the build artifacts in Actions. They skip signing, notarization,
GitHub release uploads, container publication and Homebrew updates. Tag pushes
still publish. For a manual release retry, turn off **Dry run** and supply an
existing release tag.

## Retry Snap or WinGet distribution

Stable CLI releases publish [rama](https://snapcraft.io/rama) after the Linux
uploads and open a [WinGet PR](https://github.com/microsoft/winget-pkgs/pulls?q=is%3Apr+Plabayo.Rama)
after both signed Windows uploads. Only the latest release can update Snap stable.

To reuse published archives without rebuilding, set `distribute_only` to
`snap`, `winget` or `both`. Inspect the Actions artifacts before repeating
with `dry_run=false`.

```sh
gh workflow run RamaCLIRelease.yaml --ref main -f tag=rama-0.5.0 -f distribute_only=both -f dry_run=true
```

If credentials expire, rotate `SNAPCRAFT_STORE_CREDENTIALS` (scoped to
`rama` on stable) or `WINGET_TOKEN` (classic `public_repo` token for the
winget-pkgs fork owner) in Actions secrets.

To prepare artifacts locally, use `just scripts/ci/pack-snap rama-0.5.0 amd64`
(or `arm64`) with `snap pack`, or `just scripts/ci/generate-winget rama-0.5.0`
on Windows with Git Bash. Both use `gh` and `jq` and write to
`target/distribution`. Neither publishes. The scripts in
[`distribute-cli/`](distribute-cli/) take the tag first and an optional
artifact directory second. Run `test-snap.sh` only on a disposable Linux host.
