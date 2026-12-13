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

## Distribute published CLI archives

Stable releases feed Snap after Linux uploads and WinGet after both signed
Windows uploads. Each path is independent of Homebrew and Docker. Prereleases
skip distribution. Missing publisher credentials leave a warning and the
generated packages in Actions.

To backfill a stable version, choose **Build Rama CLI Releases**, set
**distribute_only** to `snap`, `winget` or `both`, and enter the full tag.
This ignores the build switches and never replaces release assets. For example:

```sh
gh workflow run RamaCLIRelease.yaml --ref main -f tag=rama-0.5.0 -f distribute_only=both -f dry_run=true
```

Inspect the artifacts, then repeat with `dry_run=false` for the desired target.

- Register `rama` in the [Snap Store](https://snapcraft.io/register). Store the
  output of `snapcraft export-login --snaps=rama --channels=stable --acls=package_access,package_push,package_release -`
  in the Actions secret `SNAPCRAFT_STORE_CREDENTIALS`. Only the latest GitHub
  release can update stable. Check both architectures in the Store after upload.
- Configure `WINGET_TOKEN` with a dedicated
  [WinGet Create token](https://github.com/microsoft/winget-create/blob/main/doc/token.md)
  (classic, public_repo). Use an account with a fork of microsoft/winget-pkgs.
  WinGet Create generates Plabayo.Rama manifests from both ZIPs. A separate
  job tries to sync the fork, then commits only the three manifests on a
  new branch and opens the upstream PR. If upstream workflow changes block
  sync, the fork can still supply the base for the new files. Existing
  versions and open submissions are skipped.
