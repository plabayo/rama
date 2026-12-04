"""Merged-run cleanup must not cancel live or unrelated work."""

import contextlib
import io
import unittest

from datetime import datetime, timezone

from cancel_merged_pr_runs import ACTIVE, Reaper


REPO = "plabayo/rama"
SOURCE = {"id": 42, "owner": {"login": "plabayo"}}


def run(**changes):
    value = {"id": 7, "event": "pull_request", "status": "in_progress",
             "head_repository": SOURCE, "head_branch": "patch/ci", "head_sha": "abc",
             "created_at": "2026-10-22T10:00:00Z", "pull_requests": []}
    value.update(changes)
    return value


def pull(**changes):
    value = {"number": 70, "state": "closed", "merged_at": "2026-10-23T10:00:00Z",
             "created_at": "2026-10-21T10:00:00Z",
             "head": {"repo": SOURCE, "ref": "patch/ci", "sha": "abc"},
             "base": {"repo": {"full_name": REPO}}}
    value.update(changes)
    return value


class MatchingTests(unittest.TestCase):
    def reaper(self, candidates):
        def request(path, **kwargs):
            if "pulls?" in path:
                return [[pr] for pr in candidates]
            return next(pr for pr in candidates if path.endswith(f"/{pr['number']}"))
        return Reaper(REPO, "main", 99, request=request, sleep=lambda _: None)

    def test_merged_pr_run_is_obsolete(self):
        self.assertTrue(self.reaper([pull()]).obsolete(run()))

    def test_unrelated_and_live_work_is_preserved(self):
        cases = [
            (run(event="push"), [pull()]),
            (run(event="schedule"), [pull()]),
            (run(event="workflow_run"), [pull()]),
            (run(event="workflow_dispatch", head_branch="main"), [pull()]),
            (run(head_repository=None), [pull()]),
            (run(), [pull(state="open", merged_at=None)]),
            (run(), [pull(merged_at=None)]),
            (run(), []),
            (run(created_at="2026-10-20T10:00:00Z"), [pull()]),
            (run(created_at="2026-10-24T10:00:00Z", head_sha="new"), [pull()]),
            (run(), [pull(), pull(number=71, state="open", merged_at=None)]),
            (run(), [pull(head={"repo": {"id": 43}, "ref": "patch/ci", "sha": "abc"})]),
            (run(), [pull(head={"repo": None, "ref": "patch/ci", "sha": "abc"})]),
            (run(), [pull(base={"repo": {"full_name": "another/repo"}})]),
        ]
        for candidate, pulls in cases:
            with self.subTest(run=candidate, pulls=pulls):
                self.assertFalse(self.reaper(pulls).obsolete(candidate))


class SweepTests(unittest.TestCase):
    def test_empty_sweep_uses_only_active_run_list_reads(self):
        calls = []

        def request(path, method="GET", paginate=False):
            calls.append((path, method, paginate))
            return [{"workflow_runs": []}]

        reaper = Reaper(REPO, "main", 99, request=request)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(reaper.sweep(), [])
        self.assertIn("Merged PR runs: []", output.getvalue())
        self.assertEqual(calls, [(f"repos/{REPO}/actions/runs?status={status}&per_page=100",
                                  "GET", True) for status in ACTIVE])

    def test_rejected_cancel_errors_unless_the_run_completes_or_has_no_jobs(self):
        conflict = "Cannot cancel a workflow run that has not been queued yet. (HTTP 409)"
        stale = "2020-01-01T00:00:00Z"
        fresh = datetime.now(timezone.utc).isoformat()
        cases = (
            ("completed", 0, stale, conflict, True),
            ("queued", 0, stale, conflict, True),
            ("queued", 0, fresh, conflict, False),
            ("queued", 1, stale, conflict, False),
            ("in_progress", 0, stale, conflict, False),
            ("queued", 0, stale, "Server Error (HTTP 502)", False),
        )
        for status, jobs, updated, error, returns_success in cases:
            with self.subTest(status=status, jobs=jobs, updated=updated, error=error):
                methods = []

                def request(path, method="GET", paginate=False):
                    if method == "POST":
                        methods.append(path.rsplit("/", 1)[-1])
                        raise RuntimeError(error)
                    if path.endswith("/jobs?per_page=1"):
                        return {"total_count": jobs, "jobs": [{}] * jobs}
                    return {"status": status, "updated_at": updated}

                reaper = Reaper(REPO, "main", 99, request=request, sleep=lambda _: None)
                with contextlib.redirect_stdout(io.StringIO()):
                    if returns_success:
                        reaper.cancel([7])
                    else:
                        with self.assertRaisesRegex(RuntimeError, r"Runs still unfinished: \[7\]"):
                            reaper.cancel([7])
                self.assertEqual(methods, ["cancel"] if status == "completed"
                                  else ["cancel", "force-cancel"])
