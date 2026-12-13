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
