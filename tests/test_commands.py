"""Exercise real command parsing, private output, and exact approval boundaries."""
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import unittest
from unittest.mock import patch

from test_engine import Fixture
import _cli as cli
import _core as core


class Commands(Fixture):
    def call(self, *arguments, success=True):
        result = subprocess.run([sys.executable, str(core.BASE / "scripts/swipr.py"), *map(str, arguments)],
                                cwd=self.base, text=True, capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 0 if success else 2, result.stdout + result.stderr)
        return result

    def data(self, *arguments):
        response = self.call(*arguments, "--json")
        result = json.loads(response.stdout)
        self.assertTrue(result["ok"])
        return result["result"]

    def save_audit(self, name="audit.json"):
        output = self.base / name
        result = self.data("scan", "developer", "--root", self.root, "--output", output)
        return output, result

    def test_help_and_version_have_no_filesystem_side_effects(self):
        before = set(self.base.rglob("*"))
        self.assertIn("scan", self.call("help").stdout)
        for path in (("scan", "quick"), ("find", "large"), ("inspect", "apps"),
                     ("plan", "remove"), ("clean", "remove"), ("verify",),
                     ("report", "operation"), ("history", "save"), ("profile", "save"), ("catalog", "list")):
            with self.subTest(path=path):
                self.assertIn("usage:", self.call("help", *path).stdout)
        self.assertIn(core.VERSION, self.call("--version").stdout)
        self.assertEqual(before, set(self.base.rglob("*")))

    def test_demo_scans_only_fixtures_and_cleans_up(self):
        temporary_parent = self.base / "demo-temp"
        temporary_parent.mkdir()
        marker = self.root / "user-file-keep.txt"
        marker.write_text("do not touch", encoding="utf-8")
        with patch.dict(os.environ, {key: str(temporary_parent) for key in ("TMP", "TEMP", "TMPDIR")}):
            demo = self.data("demo")
            readable = self.call("demo").stdout
        self.assertEqual(demo["files_found"], 4)
        self.assertTrue(demo["sample_only"])
        self.assertTrue(demo["coverage_complete"])
        self.assertFalse(demo["user_files_scanned"])
        self.assertFalse(demo["execution_authorized"])
        self.assertEqual([(row["folder"], row["logical_bytes"]) for row in demo["directories"]],
                         [("Downloads", 384 * 1024), ("Build output", 96 * 1024), ("Notes", 16 * 1024)])
        self.assertNotIn(str(temporary_parent), json.dumps(demo))
        self.assertIn("384 KiB", readable)
        self.assertEqual(list(temporary_parent.iterdir()), [])
        self.assertEqual(marker.read_text(encoding="utf-8"), "do not touch")
        self.call("demo", "--root", self.root, success=False)

    def test_scan_saves_private_machine_result_and_readable_summary(self):
        output = self.base / "audit.json"
        response = self.call("scan", "quick", "--root", self.root, "--output", output)
        self.assertIn("Storage Audit", response.stdout)
        self.assertIn("Full JSON saved", response.stdout)
        self.assertNotIn(str(self.root), response.stdout)
        result = json.loads(output.read_text())["result"]
        self.assertFalse(result["execution_authorized"])
        self.assertTrue(result["inventory"]["entries"])
        self.assertFalse(self.state.exists())
        if os.name == "posix":
            self.assertEqual(output.stat().st_mode & 0o777, 0o600)

    def test_compact_discovery_omits_paths_and_saves_full_inventory(self):
        specimen = self.root / "private-fixture-filename.txt"
        specimen.write_text("synthetic", encoding="utf-8")
        output = self.base / "audit.json"
        response = self.call("find", "large", "--root", self.root, "--summary-json",
                             "--private", "--output", output)
        self.assertNotIn(str(self.root), response.stdout)
        self.assertNotIn(specimen.name, response.stdout)
        summary = json.loads(response.stdout)["result"]
        self.assertTrue(summary["full_result_saved"])
        self.assertTrue(summary["coverage_complete"])
        self.assertFalse(summary["execution_authorized"])
        self.assertGreater(summary["displayed_match_count"], 0)
        self.assertNotIn("inventory", summary)
        paths = [item["path"] for item in json.loads(output.read_text())["result"]["inventory"]["entries"]]
        self.assertIn(str(specimen), paths)
        targeted = self.call("scan", "quick", "--root", self.root, "--summary-json")
        self.assertFalse(json.loads(targeted.stdout)["result"]["full_result_saved"])
        error = self.call("find", "large", "--summary-json", success=False)
        self.assertEqual(json.loads(error.stdout)["error"]["code"], "REFUSED")

    def test_compact_stdout_skips_unused_cleanup_proposal_and_guidance(self):
        parser = cli.parser()
        plain = parser.parse_args(["scan", "quick", "--root", str(self.root), "--summary-json"])
        saved = parser.parse_args(["scan", "quick", "--root", str(self.root), "--summary-json",
                                   "--output", str(self.base / "audit.json")])
        with patch.object(cli.audit, "recommendations", wraps=cli.audit.recommendations) as proposals, \
             patch.object(cli.guide, "next_steps", wraps=cli.guide.next_steps) as guidance:
            compact = cli.dispatch(plain)
            proposals.assert_not_called()
            guidance.assert_not_called()
            self.assertNotIn("proposal", compact)
            self.assertNotIn("guidance", compact)
            full = cli.dispatch(saved)
            proposals.assert_called_once()
            guidance.assert_called_once()
        self.assertIn("proposal", full)
        self.assertIn("guidance", full)
        self.assertEqual(cli.compact_audit_summary(compact), cli.compact_audit_summary(full))

    def test_duplicate_preview_uses_group_numbers_not_content_fingerprints(self):
        digest = "a" * 64
        reference = "b" * 24
        other = "c" * 24
        result = cli.render_matches("duplicates", [{"sha256": digest, "reference_candidate_id": reference,
                                                   "candidate_ids": [reference, other]}], [str(self.root)])
        self.assertIn(f"| 1 | 2 | {reference} | {other} |", result)
        self.assertNotIn(digest[:16], result)
        self.assertIn("PROTECTED", result)

    def test_guide_never_inspects_folders_or_assumes_scope(self):
        before = set(self.base.rglob("*"))
        missing = self.base / "does-not-exist"
        result = self.data("start", "--guide", "--goal", "developer", "--root", missing)
        self.assertFalse(result["scope_required"])
        self.assertIn(str(missing), result["suggested_arguments"])
        self.assertFalse(result["execution_authorized"])
        default = self.data("start", "--guide")
        self.assertFalse(default["scope_required"])
        self.assertEqual(default["suggested_arguments"][0], "start")
        self.assertNotIn("--root", default["suggested_arguments"])
        self.assertTrue(self.data("start", "--guide", "--goal", "quick")["scope_required"])
        duplicates = self.data("start", "--guide", "--goal", "duplicates")
        self.assertNotIn("--allow-content-read", duplicates["suggested_arguments"])
        self.call("start", "--guide", "--root", "", success=False)
        self.assertEqual(before, set(self.base.rglob("*")))

    def test_find_renders_readable_matches_without_absolute_paths(self):
        distinctive = self.root / "fixture-private-name"
        distinctive.mkdir()
        (distinctive / "fixture-private-file.txt").write_text("test", encoding="utf-8")
        large = self.call("find", "large", "--root", self.root, "--min-bytes", "0").stdout
        self.assertIn("| ID | Logical bytes | Modified (UTC) | Classification | Location |", large)
        self.assertNotIn(distinctive.name, large)
        self.assertNotIn("fixture-private-file", large)
        named = self.call("find", "large", "--root", self.root, "--private").stdout
        self.assertIn(distinctive.name, named)
        self.assertIn("fixture-private-file", named)
        self.assertNotIn(str(self.root), named)
        self.assertNotIn(str(self.root), large)
        self.assertNotIn('"identity"', large)
        directories = self.call("find", "directories", "--root", self.root).stdout
        self.assertIn("| Directory | Files | Logical bytes | Coverage |", directories)
        self.assertNotIn(str(self.root), directories)
        self.assertNotIn(distinctive.name, directories)
        named_dirs = self.call("find", "directories", "--root", self.root, "--private").stdout
        self.assertIn(distinctive.name, named_dirs)
        empty = self.call("find", "large", "--root", self.root, "--min-bytes", str(2**60)).stdout
        self.assertIn("Matches: none within the recorded scope.", empty)

    def test_empty_find_reports_partial_coverage_when_scan_hits_a_limit(self):
        result = self.call("find", "large", "--root", self.root, "--min-bytes", str(2**60),
                           "--max-entries", "1").stdout
        self.assertIn("Matches: none found in the results checked. Coverage is partial.", result)
        self.assertNotIn("Matches: none within the recorded scope.", result)

    def test_explain_uses_saved_evidence_without_touching_changed_files(self):
        file, scanned = self.save_audit()
        selected = self.candidate(scanned["inventory"])["id"]
        # Removing the live file cannot turn an explanation into a fresh validation.
        self.bytecode.unlink()
        result = self.data("explain", "--input", file, "--candidate", selected)
        candidate = result["candidates"][0]
        self.assertIn("source_identity", candidate["recorded_evidence_fields"])
        self.assertNotIn(str(self.root), json.dumps(result))
        self.assertEqual(candidate["current_eligibility"], "not-checked")
        self.assertFalse(result["execution_authorized"])
        private = self.data("explain", "--input", file, "--candidate", selected, "--private")
        self.assertEqual(private["candidates"][0]["evidence"]["source"], str(self.source))
        self.assertFalse(self.state.exists())

    def test_explain_refuses_prefixes_unknown_and_duplicate_ids(self):
        file, scanned = self.save_audit()
        selected = self.candidate(scanned["inventory"])["id"]
        for values in ([selected[:8]], ["f" * 24], [selected, selected]):
            with self.subTest(values=values):
                args = [item for value in values for item in ("--candidate", value)]
                self.call("explain", "--input", file, *args, success=False)
        self.assertFalse(self.state.exists())

    def test_scan_guidance_preserves_protected_files_and_reports_partial_coverage(self):
        import _guide as guide
        protected = self.base / "documents"; protected.mkdir()
        (protected / "keep.txt").write_text("keep")
        result = self.data("scan", "quick", "--root", protected)
        self.assertEqual(result["guidance"]["recorded_removal_candidates"], 0)
        self.assertFalse(result["guidance"]["suggested_arguments"])
        self.assertIn("Preserve protected", result["guidance"]["message"])
        audit_result = self.inventory(max_entries=1)
        guidance = guide.next_steps(audit_result)
        self.assertFalse(guidance["coverage_complete"])
        self.assertIn("partial", guidance["message"])
        self.assertGreaterEqual(guide.next_steps(self.inventory())["recorded_removal_candidates"], 1)

    def test_scan_guidance_supplies_exact_review_arguments_without_approval(self):
        file, scanned = self.save_audit()
        selected = self.candidate(scanned["inventory"])["id"]
        guidance = scanned["guidance"]
        self.assertIn(["explain", "--input", str(file), "--candidate", selected], guidance["suggested_arguments"])
        self.assertFalse(guidance["execution_authorized"])
        self.assertTrue(self.bytecode.exists())
        self.assertFalse(self.state.exists())

    def test_missing_roots_and_approval_flags_fail_before_state_creation(self):
        self.call("scan", "quick", success=False)
        self.call("clean", "remove", "--state-dir", self.state, "--input", self.base / "missing.json", "--digest", "fake", "--candidate", "fake", success=False)
        self.call("verify", "--state-dir", self.state, success=False)
        self.assertFalse(self.state.exists())
        self.assertTrue(self.source.exists())

    def test_filtered_discovery_uses_full_inventory(self):
        old = self.root / "old.zip"; old.write_bytes(b"x" * 200)
        fresh = self.root / "new.zip"; fresh.write_bytes(b"x" * 200)
        other = self.root / "old.txt"; other.write_bytes(b"x" * 200)
        timestamp = time.time() - 40 * 86400
        os.utime(old, (timestamp, timestamp)); os.utime(other, (timestamp, timestamp))
        result = self.data("find", "large", "--root", self.root, "--min-bytes", 128, "--older-than-days", 30, "--extension", "ZIP")
        self.assertEqual([x["path"] for x in result["matches"]], [str(old)])

    def test_directory_discovery_and_catalog_filters(self):
        result = self.data("find", "directories", "--root", self.root, "--top", 1)
        self.assertEqual(result["matches"][0]["path"], str(self.root))
        result = self.data("catalog", "list", "--platform", "linux", "--category", "package-cache")
        self.assertTrue(result["rules"])
        self.assertTrue(all("linux" in r["platforms"] and r["category"] == "package-cache" for r in result["rules"]))

    def test_duplicates_require_separate_content_read_permission(self):
        result = self.call("find", "duplicates", "--root", self.root, "--json", success=False)
        self.assertEqual(json.loads(result.stdout)["error"]["code"], "REFUSED")

    @unittest.skipUnless(os.name == "posix", "Safe content handles are POSIX-only")
    def test_duplicate_command_hashes_only_with_approval(self):
        for name in ("a.bin", "b.bin"):
            (self.root / name).write_bytes(b"same-content")
        result = self.data("find", "duplicates", "--root", self.root, "--allow-content-read")
        self.assertEqual(len(result["matches"]), 1)
        self.assertFalse(result["matches"][0]["automatic_removal"])

    @unittest.skipUnless(os.name == "posix", "Safe content handles are POSIX-only")
    def test_duplicate_matches_respect_top_and_bound_terminal_preview(self):
        for index in range(8):
            (self.root / f"copy-{index}.bin").write_bytes(b"saw a duplicate")
        for name in ("other-a.bin", "other-b.bin"):
            (self.root / name).write_bytes(b"another duplicate group")
        args = ("find", "duplicates", "--root", self.root, "--allow-content-read", "--top", "1")
        result = self.data(*args)
        self.assertEqual(len(result["matches"]), 1)
        self.assertEqual(len(result["analysis"]["duplicates"]), 2)
        self.assertIn("+2 more", self.call(*args[:-2]).stdout)

    def test_native_commands_refuse_without_scope_permission(self):
        for name in ("apps", "storage", "docker"):
            with self.subTest(name=name):
                result = self.call("inspect", name, "--json", success=False)
                self.assertEqual(json.loads(result.stdout)["error"]["code"], "REFUSED")

    def test_trash_policy_exclusions_are_enforced(self):
        trash = self.root / ".Trash"; trash.mkdir()
        (trash / "keep.txt").write_text("keep")
        policy = self.base / "policy.json"
        policy.write_text(json.dumps({"exclude": [str(trash / "keep.txt")]}))
        result = self.data("inspect", "trash", "--root", trash, "--confirm-scope", "--policy", policy)
        self.assertTrue(all(e["classification"] == "PROTECTED" for e in result["inventory"]["entries"]))
        self.assertFalse(result["inventory"]["entries"])
        self.assertFalse(result["emptying_authorized"])
        outside_policy = self.base / "outside-policy.json"
        outside_policy.write_text(json.dumps({"roots": [str(self.base / "elsewhere")]}))
        self.call("inspect", "trash", "--root", trash, "--confirm-scope", "--policy", outside_policy, success=False)

    def test_existing_output_is_refused_before_dispatch(self):
        output = self.base / "keep.json"; output.write_text("preserve")
        captured = io.StringIO()
        with patch.object(cli, "dispatch", side_effect=AssertionError("must not run")), contextlib.redirect_stdout(captured):
            code = cli.main(["clean", "remove", "--state-dir", str(self.state), "--input", str(output), "--digest", "fake", "--candidate", "fake", "--confirm-permanent", "--output", str(output), "--json"])
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(captured.getvalue())["error"]["code"], "ALREADY_EXISTS")
        self.assertEqual(output.read_text(), "preserve")
        self.assertFalse(self.state.exists())

    def test_invalid_input_is_sanitized_without_traceback(self):
        file = self.base / "invalid.json"; file.write_text('{"PRIVATE_SECRET": no}')
        result = self.call("report", "audit", "--input", file, "--json", success=False)
        self.assertFalse(json.loads(result.stdout)["ok"])
        self.assertNotIn("PRIVATE_SECRET", result.stdout + result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_budget_errors_are_explicit(self):
        result = self.call("scan", "quick", "--root", self.root, "--top", "0", "--json", success=False)
        self.assertIn("--top", result.stdout)
        self.call("scan", "quick", "--root", self.root, "--max-seconds", "nan", success=False)
        self.call("scan", "quick", "--root", "", success=False)

    def test_invalid_policy_cannot_implicitly_widen_scope_or_budget(self):
        file = self.base / "invalid-policy.json"
        for value in ({"roots": []}, {"roots": [""]}, {"max_seconds": float("nan")}, {"max_depth": -1}, {"max_entries": True}):
            with self.subTest(value=value):
                file.write_text(json.dumps(value))
                result = self.call("profile", "validate", "--input", file, "--json", success=False)
                self.assertEqual(json.loads(result.stdout)["error"]["code"], "REFUSED")

    def test_report_default_is_shareable_markdown(self):
        file, _ = self.save_audit()
        output = self.base / "report.md"
        result = self.call("report", "audit", "--input", file, "--output", output)
        self.assertTrue(output.read_text().startswith("# Swipr Storage Audit"))
        self.assertNotIn(str(self.root), result.stdout)

    def test_reports_reject_injected_storage_measurements(self):
        verified = self.base / "verified.json"; plan = self.base / "plan.json"
        operation = {"verified_at": "fixture", "all_verified": True, "before_free": "![image](https://example.invalid)", "after_free": 0, "observed_free_delta": 0}
        verified.write_text(json.dumps(operation)); plan.write_text("{}")
        result = self.call("report", "operation", "--input", verified, "--plan", plan, "--json", success=False)
        self.assertEqual(json.loads(result.stdout)["error"]["code"], "REFUSED")
        self.assertNotIn("example.invalid", result.stdout)

    @unittest.skipUnless(os.name == "posix", "POSIX links and nonblocking input")
    def test_input_redirects_and_fifos_are_refused(self):
        file = self.base / "data.json"; file.write_text("{}")
        link = self.base / "link.json"; link.symlink_to(file)
        fifo = self.base / "input.fifo"; os.mkfifo(fifo)
        for path in (link, fifo):
            with self.subTest(path=path):
                result = self.call("report", "audit", "--input", path, "--json", success=False)
                self.assertEqual(json.loads(result.stdout)["error"]["code"], "REFUSED")

    @unittest.skipUnless(os.name == "posix", "Private signed state is POSIX-only")
    def test_profile_snapshot_and_comparison_commands(self):
        file, _ = self.save_audit()
        policy = self.base / "policy.json"
        policy.write_text(json.dumps({"roots": [str(self.root)], "max_entries": 1, "never_permanently_delete": True}))
        self.data("profile", "validate", "--input", policy)
        profile = self.data("profile", "save", "--input", policy, "--state-dir", self.state, "--confirm")
        self.assertFalse(self.data("profile", "show", "--state-dir", self.state, "--profile-id", profile["id"])["execution_authorized"])
        limited = self.data("scan", "custom", "--root", self.root, "--profile-id", profile["id"], "--state-dir", self.state)
        self.assertEqual(limited["inventory"]["entries_visited"], 1)
        stored_scope = self.data("scan", "custom", "--profile-id", profile["id"], "--state-dir", self.state)
        self.assertEqual(stored_scope["inventory"]["roots"], [str(self.root)])
        snapshot = self.data("history", "save", "--input", file, "--state-dir", self.state, "--confirm")
        self.assertEqual(self.data("history", "show", "--state-dir", self.state, "--snapshot-id", snapshot["id"])["id"], snapshot["id"])
        self.assertFalse(self.data("history", "compare", "--before", file, "--after", file)["changed"])

    @unittest.skipUnless(core.removal_supported() and os.name == "posix", "Fixture ownership is native on POSIX; Windows removal is covered in test_remove")
    def test_full_command_lifecycle_with_exact_permanent_approval(self):
        file, scanned = self.save_audit()
        selected = self.candidate(scanned["inventory"])["id"]
        plan_file = self.base / "plan.json"
        plan = self.data("plan", "remove", "--input", file, "--candidate", selected, "--output", plan_file)
        self.assertTrue(self.bytecode.exists())
        self.call("clean", "remove", "--state-dir", self.state, "--input", plan_file, "--digest", "0" * 64, "--candidate", selected, "--confirm-permanent", success=False)
        self.assertTrue(self.bytecode.exists())
        operation = self.data("clean", "remove", "--state-dir", self.state, "--input", plan_file, "--digest", plan["digest"], "--candidate", selected, "--confirm-permanent")
        self.assertTrue(operation["all_verified"])
        verified_file = self.base / "verified.json"
        verified = self.data("verify", "--state-dir", self.state, "--operation-id", operation["id"], "--output", verified_file)
        self.assertTrue(verified["all_verified"])
        self.assertIn("verified: 1", self.call("report", "operation", "--input", verified_file, "--plan", plan_file).stdout)
        self.assertEqual(self.data("history", "operations", "--state-dir", self.state)["operations"][0]["status"], "complete")
        self.call("clean", "remove", "--state-dir", self.state, "--input", plan_file, "--digest", plan["digest"], "--candidate", selected, "--confirm-permanent", success=False)
        self.assertTrue(self.source.exists())
        self.assertFalse(self.bytecode.exists())

if __name__ == "__main__":
    unittest.main()
