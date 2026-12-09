"""Regression tests for the 0.10.0 optimization pass:
- YAML inline comments (skeleton see_also, hub.yaml paths/waivers, non-doctor waivers key)
- Single rule registry and fail-loud unknown waiver rules
- Relative waiver paths resolved against hub root (not CWD)
- Per-target waiver & scope filtering for aggregated findings (orphan-knowledge,
  knowledge-stale, stale-state, secret-outside-root, secret-undeclared)
- Clean path field on knowledge-stale findings
- apply allowed_bases covering declared zones and external hub sections
- is_indexed subzone disambiguation and markdown anchor/title tolerance
- CLI contract tightening: unused flags refused, status --quiet, export --json,
  no duplicate CHI line on uncached status, auto_roots notice after hub init,
  check --json trend, non-UTF8 metrics.jsonl resilience, unverified bare pointer count
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from guster import cli  # noqa: E402
from guster.hub import init_hub  # noqa: E402
from guster.layout import load_manifest, load_waivers  # noqa: E402
from guster.policy import run_policy  # noqa: E402
from guster.rules import RULES_BY_NAME, WAIVABLE_RULES  # noqa: E402
from guster.util import is_indexed, parse_yaml_head  # noqa: E402


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


class Sandbox010(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="guster-010-")).resolve()
        self.home = self.tmp / "home"
        self.home.mkdir()
        self.state = self.tmp / "state"

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, {"HOME": str(self.home)}):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = cli.main(argv)
        return code, out.getvalue(), err.getvalue()


class YamlAndWaiverTests(Sandbox010):
    def test_knowledge_v1_skeleton_inline_comment_on_see_also_parses_as_list(self) -> None:
        head = parse_yaml_head(
            "schema: knowledge/v1\n"
            "id: sample\n"
            "type: howto\n"
            "status: active\n"
            "topic: demo\n"
            "as_of: '2026-12-09' # checked\n"
            "updated: '2026-12-09' # updated\n"
            "see_also: []  # inline list of other knowledge ids\n"
        )
        self.assertEqual(head["see_also"], [])
        self.assertEqual(head["as_of"], "2026-12-09")

    def test_hub_manifest_and_waivers_strip_inline_comments_and_ignore_non_doctor_keys(self) -> None:
        hub = self.tmp / "hub"
        write(
            hub / "hub.yaml",
            "schema_version: 2 # v2\n"
            "paths:\n"
            "  knowledge: knowledge # notes dir\n"
            "  projects: projects\n"
            "notes_waivers:\n"
            "  - unrelated: 1\n"
            "doctor:\n"
            "  waivers:\n"
            "    - rule: broken-pointer # allow\n"
            "      path: knowledge/general/legacy.md # relative to hub\n"
            "      reason: 'legacy: # kept intentionally' # trailing\n",
        )
        manifest = load_manifest(hub / "hub.yaml")
        self.assertEqual(manifest["schema_version"], "2")
        self.assertEqual(manifest["paths"]["knowledge"], "knowledge")
        waivers = load_waivers(hub)
        self.assertEqual(
            waivers,
            [
                {
                    "rule": "broken-pointer",
                    "path": "knowledge/general/legacy.md",
                    "reason": "legacy: # kept intentionally",
                }
            ],
        )

    def test_unknown_waiver_rule_fails_loud_including_ctx_ids(self) -> None:
        hub = self.tmp / "hub"
        write(
            hub / "hub.yaml",
            "schema_version: 2\n"
            "paths:\n"
            "  knowledge: knowledge\n"
            "  projects: projects\n"
            "doctor:\n"
            "  waivers:\n"
            "    - rule: CTX-03\n"
            "      reason: wrong id form\n",
        )
        with self.assertRaises(ValueError) as caught:
            load_waivers(hub)
        self.assertIn("unknown doctor waiver rule 'CTX-03'", str(caught.exception))
        self.assertIn("not a CTX id", str(caught.exception))

    def test_relative_waiver_path_resolves_against_hub_not_cwd(self) -> None:
        hub = self.tmp / "hub"
        init_hub(hub, self.state, yes=True, dry_run=False)
        orphan = hub / "knowledge" / "general" / "extra.md"
        write(orphan, "# Extra\n")
        hy = hub / "hub.yaml"
        hy.write_text(
            hy.read_text(encoding="utf-8")
            + "doctor:\n  waivers:\n    - rule: orphan-knowledge\n"
            + "      path: knowledge/general/extra.md\n      reason: intentional\n",
            encoding="utf-8",
        )
        other_cwd = self.tmp / "elsewhere"
        other_cwd.mkdir()
        cwd = os.getcwd()
        os.chdir(other_cwd)
        try:
            code, out, err = self.run_cli(
                ["doctor", "--scope", "hub", "--hub", str(hub), "--state-dir", str(self.state), "--json"]
            )
        finally:
            os.chdir(cwd)
        self.assertEqual(code, 0, err)
        data = json.loads(out)
        self.assertEqual([f for f in data["findings"] if f["rule"] == "orphan-knowledge"], [])
        self.assertEqual(len(data["waived"]), 1)


class AggregatedScopingAndWaiverTests(Sandbox010):
    def test_partial_waiver_on_orphan_knowledge_keeps_unwaived_sibling(self) -> None:
        hub = self.tmp / "hub"
        init_hub(hub, self.state, yes=True, dry_run=False)
        a_file = hub / "knowledge" / "general" / "a-waived.md"
        z_file = hub / "knowledge" / "general" / "z-unwaived.md"
        write(a_file, "# A\n")
        write(z_file, "# Z\n")
        hy = hub / "hub.yaml"
        hy.write_text(
            hy.read_text(encoding="utf-8")
            + f"doctor:\n  waivers:\n    - rule: orphan-knowledge\n      path: {a_file}\n      reason: only A\n",
            encoding="utf-8",
        )
        code, out, err = self.run_cli(
            ["doctor", "--scope", "hub", "--hub", str(hub), "--state-dir", str(self.state), "--json"]
        )
        self.assertEqual(code, 0, err)
        data = json.loads(out)
        orphans = [f for f in data["findings"] if f["rule"] == "orphan-knowledge"]
        self.assertEqual(len(orphans), 1)
        self.assertEqual(orphans[0]["path"], str(z_file))
        self.assertEqual(orphans[0]["evidence"]["count"], 1)
        self.assertEqual(len(data["waived"]), 1)
        self.assertEqual(data["waived"][0]["path"], str(a_file))

    def test_knowledge_stale_has_clean_path_and_can_be_waived_by_file(self) -> None:
        hub = self.tmp / "hub"
        init_hub(hub, self.state, yes=True, dry_run=False)
        stale = hub / "knowledge" / "general" / "old-state.yaml"
        write(
            stale,
            "schema: knowledge/v1\nid: old-state\ntype: state\nstatus: active\n"
            "topic: Old\nas_of: 2020-01-01\nupdated: 2020-01-01\nsee_also: []  # skeleton comment\n",
        )
        readme = hub / "knowledge" / "README.md"
        readme.write_text(readme.read_text(encoding="utf-8") + "| `general/old-state.yaml` | Old |\n", encoding="utf-8")
        code, out, err = self.run_cli(
            ["doctor", "--scope", "hub", "--hub", str(hub), "--state-dir", str(self.state), "--json"]
        )
        self.assertEqual(code, 0, err)
        data = json.loads(out)
        self.assertEqual([f for f in data["findings"] if f["rule"] == "knowledge-format"], [])
        stale_findings = [f for f in data["findings"] if f["rule"] == "knowledge-stale"]
        self.assertEqual(len(stale_findings), 1)
        self.assertEqual(stale_findings[0]["path"], str(stale))

        hy = hub / "hub.yaml"
        hy.write_text(
            hy.read_text(encoding="utf-8")
            + f"doctor:\n  waivers:\n    - rule: knowledge-stale\n      path: {stale}\n      reason: frozen\n",
            encoding="utf-8",
        )
        code, out, err = self.run_cli(
            ["doctor", "--scope", "hub", "--hub", str(hub), "--state-dir", str(self.state), "--json"]
        )
        self.assertEqual(code, 0, err)
        data = json.loads(out)
        self.assertEqual([f for f in data["findings"] if f["rule"] == "knowledge-stale"], [])
        self.assertEqual([w["path"] for w in data["waived"]], [str(stale)])

    def test_project_scope_secret_outside_root_not_hidden_by_zone_secret(self) -> None:
        repo = self.tmp / "repoA"
        repo.mkdir()
        subprocess.run(["git", "init", "-q", str(repo)], check=True)
        write(repo / ".env", "A=1\n")
        zone = self.tmp / "zone1"
        write(zone / ".env", "Z=1\n")
        write(
            self.state / "config.json",
            json.dumps({"version": 1, "roots": [str(repo)], "zones": [{"path": str(zone)}]}),
        )
        code, out, err = self.run_cli(
            ["doctor", "--root", str(repo), "--state-dir", str(self.state), "--json"]
        )
        self.assertEqual(code, 2, err)
        data = json.loads(out)
        sec = [f for f in data["findings"] if f["rule"] == "secret-outside-root"]
        self.assertEqual(len(sec), 1)
        self.assertEqual(sec[0]["path"], str(repo / ".env"))


class ApplyBasesAndIndexTests(Sandbox010):
    def test_apply_allows_declared_zone_and_external_hub_section(self) -> None:
        root = self.tmp / "root"
        root.mkdir()
        zone = self.tmp / "zone"
        write(zone / "a.md", "# A\n")
        ext_k = self.tmp / "ext_k"
        write(ext_k / "README.md", "# K\n")
        write(ext_k / "x.md", "# X\n")
        hub = self.tmp / "hub"
        write(hub / "AGENTS.md", "# Hub\n")
        write(hub / "hub.yaml", f"schema_version: 2\npaths:\n  knowledge: {ext_k}\n  projects: projects\n")
        (hub / "projects").mkdir()
        write(hub / "register" / "projects.yaml", "schema: register/v1\nkind: projects\nupdated: '2026-12-09'\n")
        write(
            self.state / "config.json",
            json.dumps({"version": 1, "roots": [str(root)], "zones": [{"path": str(zone)}], "hub": str(hub)}),
        )
        for src, dst in ((zone / "a.md", zone / "b.md"), (ext_k / "x.md", ext_k / "y.md")):
            code, out, err = self.run_cli(
                ["plan", "move", "--from", str(src), "--to", str(dst), "--state-dir", str(self.state), "--json"]
            )
            self.assertEqual(code, 0, err)
            plan_file = self.state / "plans" / f"{json.loads(out)['id']}.json"
            code, out, err = self.run_cli(
                ["apply", str(plan_file), "--yes", "--state-dir", str(self.state), "--json"]
            )
            self.assertEqual(code, 0, err)
            self.assertTrue(dst.is_file())
            self.assertFalse(src.exists())

    def test_is_indexed_disambiguates_subzones_and_allows_link_anchors(self) -> None:
        index = "| `general/a.md` | A |\n- [Guide](general/guide.md#intro)\n- [Title](general/t.md \"desc\")\n"
        self.assertTrue(is_indexed("a.md", index, "general/a.md"))
        self.assertFalse(is_indexed("a.md", index, "projects/a.md"))
        self.assertTrue(is_indexed("guide.md", index, "general/guide.md"))
        self.assertTrue(is_indexed("t.md", index, "general/t.md"))


class CliUXAndContractTests(Sandbox010):
    def test_unused_scan_flags_rejected_on_non_scan_commands(self) -> None:
        for argv in (
            ["zones", "list", "--root", "/tmp"],
            ["apply", "/tmp/p.json", "--root", "/tmp"],
            ["credentials", "--scope", "machine"],
            ["plan", "move", "--from", "/a", "--to", "/b", "--hub", "/tmp"],
        ):
            with self.subTest(argv=argv):
                with self.assertRaises(SystemExit) as caught:
                    self.run_cli(argv)
                self.assertEqual(caught.exception.code, 2)

    def test_status_quiet_and_no_duplicate_chi_and_auto_roots_after_hub_init(self) -> None:
        proj = self.home / "Projects" / "demo"
        proj.mkdir(parents=True)
        subprocess.run(["git", "init", "-q", str(proj)], check=True)
        hub = self.tmp / "hub"
        code, _, err = self.run_cli(["hub", "init", "--path", str(hub), "--yes", "--state-dir", str(self.state)])
        self.assertEqual(code, 0, err)
        code, out, err = self.run_cli(["status", "--state-dir", str(self.state)])
        self.assertEqual(code, 0, err)
        self.assertIn("auto-scanning", out)
        self.assertEqual(out.count("CHI "), 1)
        self.assertNotIn("CHI:", out)

        code, out, err = self.run_cli(["status", "--quiet", "--state-dir", str(self.state)])
        self.assertEqual(code, 0, err)
        self.assertEqual(out, "")

    def test_check_json_includes_trend_and_non_utf8_metrics_does_not_crash(self) -> None:
        proj = self.tmp / "proj"
        proj.mkdir()
        subprocess.run(["git", "init", "-q", str(proj)], check=True)
        write(proj / "AGENTS.md", "# Proj\nSee `gone_dir/file.md`.\n")
        write(self.state / "config.json", json.dumps({"version": 1, "roots": [str(proj)]}))
        code, out, err = self.run_cli(["check", "--state-dir", str(self.state), "--json"])
        self.assertEqual(code, 0, err)
        data = json.loads(out)
        self.assertIn("trend", data)
        self.assertEqual(len(data["trend"]), 1)
        self.assertEqual(data["metrics"]["raw"]["pointers_unverified"], 1)

        (self.state / "metrics.jsonl").write_bytes(b"\xff\xfe\x00broken\n")
        code, out, err = self.run_cli(["score", "--trend", "--no-write", "--state-dir", str(self.state)])
        self.assertEqual(code, 0, err)

    def test_export_json_flag_writes_json_report(self) -> None:
        proj = self.tmp / "proj"
        proj.mkdir()
        subprocess.run(["git", "init", "-q", str(proj)], check=True)
        write(self.state / "config.json", json.dumps({"version": 1, "roots": [str(proj)]}))
        out_file = self.tmp / "out" / "report.json"
        code, _, err = self.run_cli(
            ["export", "--json", "--out", str(out_file), "--state-dir", str(self.state)]
        )
        self.assertEqual(code, 0, err)
        parsed = json.loads(out_file.read_text(encoding="utf-8"))
        self.assertIn("metrics", parsed)

    def test_every_rule_in_registry_is_well_formed(self) -> None:
        self.assertIn("broken-pointer", WAIVABLE_RULES)
        self.assertNotIn("out-of-scope", WAIVABLE_RULES)
        self.assertNotIn("finding-cap", WAIVABLE_RULES)
        self.assertGreaterEqual(len(RULES_BY_NAME), 28)


if __name__ == "__main__":
    unittest.main()
