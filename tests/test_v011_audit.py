"""Regression tests for all 11 Guster 0.11.0 cross-audit findings."""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from guster import cli  # noqa: E402
from guster.discover import ScanConfig, dedupe_artifacts, scan  # noqa: E402
from guster.discover_aux import _version_sort_key  # noqa: E402
from guster.hub import init_hub  # noqa: E402
from guster.metrics import compute_metrics  # noqa: E402
from guster.policy import run_policy  # noqa: E402
from guster.report import render_report  # noqa: E402
from guster.yaml_lite import parse_frontmatter, parse_note_header, parse_register_rows  # noqa: E402


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def init_git(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", str(repo)], check=True)


def commit_all(repo: Path) -> None:
    subprocess.run(
        ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.com", "add", "-A"],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "init"],
        check=True,
        capture_output=True,
    )


class AuditSandbox(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="guster-011-audit-")).resolve()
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


class Audit1HubPrunerAndScanIncompleteTests(AuditSandbox):
    def test_untracked_hub_state_dir_and_unreadable_dir_are_not_blindly_pruned(self) -> None:
        hub = self.tmp / "hub"
        init_hub(hub, self.state, yes=True, dry_run=False)
        init_git(hub)
        write(hub / ".gitignore", "/projects/workspaces/\n")
        commit_all(hub)

        write(hub / "projects" / "drafts" / "new-card.md", "# Draft\n\nverified_at: 2026-12-12\n")
        write(hub / "projects" / "workspaces" / "ws-a" / "old.md", "# Ignored\n\nupdated: 2019-01-01\n")

        cfg = ScanConfig(home=self.home, hub=hub, roots=[], state_dir=self.state, scope="hub")
        reg = scan(cfg)
        rels = {a["rel"] for a in reg["artifacts"]}
        self.assertIn("projects/drafts/new-card.md", rels)
        self.assertNotIn("projects/workspaces/ws-a/old.md", rels)

        locked = hub / "projects" / "locked-state"
        write(locked / "secret-card.md", "# Locked\n")
        os.chmod(locked, 0o000)
        try:
            reg_locked = scan(cfg)
            pol_locked = run_policy(reg_locked, cfg)
        finally:
            os.chmod(locked, 0o755)
        incomplete = [f for f in pol_locked["findings"] if f["rule"] == "scan-incomplete"]
        self.assertEqual(len(incomplete), 1)
        self.assertEqual(incomplete[0]["path"], str(locked.resolve()))


class Audit2FastFailUsageExitCodeTests(AuditSandbox):
    def test_invalid_filter_and_prune_flags_exit_2_before_scanning(self) -> None:
        for argv in (
            ["doctor", "--severity", "foo", "--state-dir", str(self.state)],
            ["doctor", "--severity", "", "--state-dir", str(self.state)],
            ["doctor", "--rule", "not-a-rule", "--state-dir", str(self.state)],
            ["doctor", "--rule", "", "--state-dir", str(self.state)],
            ["check", "--limit", "0", "--state-dir", str(self.state)],
            ["check", "--limit", "-3", "--state-dir", str(self.state), "--json"],
            ["state", "prune", "--keep-days", "-1", "--state-dir", str(self.state)],
            ["state", "prune", "--keep-plans", "-1", "--state-dir", str(self.state)],
            ["state", "prune", "--max-metrics-lines", "-1", "--state-dir", str(self.state)],
        ):
            with self.subTest(argv=argv):
                with mock.patch("guster.cli_state.do_scan", side_effect=AssertionError("scan must not run")):
                    code, out, err = self.run_cli(argv)
                self.assertEqual(code, 2, f"{argv} -> code={code} out={out} err={err}")


class Audit3YamlChompingIndicatorsTests(unittest.TestCase):
    def test_frontmatter_note_header_and_register_rows_support_chomping_indicators(self) -> None:
        for indicator, expected in (
            (">-", "Folded line one line two."),
            (">+", "Folded line one line two."),
            ("|-", "Folded line one\nline two."),
            ("|+", "Folded line one\nline two."),
        ):
            fm, body = parse_frontmatter(
                f"---\nname: demo\ndescription: {indicator}\n    Folded line one\n    line two.\n---\n# Body\n"
            )
            self.assertEqual(fm["description"], expected)
            self.assertEqual(body, "# Body")

            nh = parse_note_header(
                f"---\ntype: howto\nupdated: 2026-12-12\ndescription: {indicator}\n  Folded line one\n  line two.\n---\n"
            )
            self.assertIsNotNone(nh)
            assert nh is not None
            self.assertEqual(nh["description"], expected)

        rows = parse_register_rows(
            "entries:\n"
            "- id: pre-app\n"
            "  status: active\n"
            "  as_of: '2026-12-12'\n"
            "  name: Pre App\n"
            "  spec:\n"
            "    path: ./projects/pre-app/\n"
            "  notes: >-\n"
            "    2026-12-12 立项，\n"
            "    仓未建，落位 ./projects/pre-app/\n",
            include_spec=True,
        )
        self.assertEqual(len(rows), 1)
        self.assertIn("仓未建", rows[0]["notes"])


class Audit4And5RegisterPlannedAndSiblingEmptySpecTests(AuditSandbox):
    def test_historical_pre_repo_prose_is_not_exempted_from_dead_row_drift(self) -> None:
        hub = self.tmp / "hub"
        init_hub(hub, self.state, yes=True, dry_run=False)
        (hub / "register" / "projects.yaml").write_text(
            "schema: register/v1\nkind: projects\nupdated: '2026-12-12'\nentries:\n"
            "- id: old-shipped\n  status: active\n  as_of: '2026-12-12'\n  name: Shipped\n"
            "  spec:\n    path: ./projects/missing-shipped/\n"
            "  notes: 2026-10-01 从仓未建状态转入正式开发，现已上线\n"
            "- id: real-planned\n  status: active\n  as_of: '2026-12-12'\n  name: Planned\n"
            "  spec:\n    path: ./projects/future-app/\n"
            "  notes: >-\n    2026-12-10 立项，\n    仓未建，落位 ./projects/future-app/\n",
            encoding="utf-8",
        )
        cfg = ScanConfig(home=self.home, hub=hub, roots=[], state_dir=self.state, scope="hub")
        policy = run_policy(scan(cfg), cfg)
        dead = [
            f for f in policy["findings"] if f["rule"] == "registry-drift" and "do not exist" in f["title"]
        ]
        self.assertEqual(len(dead), 1)
        self.assertEqual(dead[0]["evidence"]["rows"], ["./projects/missing-shipped/"])

    def test_sibling_register_rejects_empty_required_spec_fields(self) -> None:
        hub = self.tmp / "hub"
        init_hub(hub, self.state, yes=True, dry_run=False)
        write(
            hub / "register" / "mini-pc.yaml",
            "schema: register/v1\nkind: mini-pc\nupdated: '2026-12-12'\nentries:\n"
            "- id: box-a\n  status: active\n  as_of: '2026-12-10'\n  name: Box A\n"
            "  spec:\n    ssh: ''\n    ip: ''\n    account: dev\n    role: builder\n    hardware: mini\n",
        )
        write(
            hub / "register" / "launchd.yaml",
            "schema: register/v1\nkind: launchd\nupdated: '2026-12-12'\nentries:\n"
            "- id: com.example.job\n  status: active\n  as_of: '2026-12-10'\n  name: Job\n"
            "  spec:\n    label: ''\n    host: ''\n    schedule:\n      kind: resident\n      when: KeepAlive\n"
            "    command: ''\n    log: /tmp/a.log\n",
        )
        write(
            hub / "register" / "ports.yaml",
            "schema: register/v1\nkind: ports\nupdated: '2026-12-12'\nentries:\n"
            "- id: bad-port\n  status: active\n  as_of: '2026-12-10'\n  name: Bad Port\n"
            "  spec:\n    port: ''\n    host: 127.0.0.1\n    type: http\n    url: https://example.com\n    project: demo\n",
        )
        cfg = ScanConfig(home=self.home, hub=hub, roots=[], state_dir=self.state, scope="hub")
        policy = run_policy(scan(cfg), cfg)
        by_kind = {
            f["evidence"]["kind"]: f["message"]
            for f in policy["findings"]
            if f["rule"] == "registry-format" and "kind" in f.get("evidence", {})
        }
        self.assertIn("empty spec.ssh", by_kind["mini-pc"])
        self.assertIn("spec.label '' must equal id", by_kind["launchd"])
        self.assertIn("spec.host '' not in", by_kind["launchd"])
        self.assertIn("empty spec.command", by_kind["launchd"])
        self.assertIn("spec.port '' is not a port or range", by_kind["ports"])


class Audit6DeepUmbrellaContainerTests(AuditSandbox):
    def test_umbrella_repo_with_nested_repos_two_levels_down_discovers_all(self) -> None:
        hub = self.tmp / "hub"
        init_hub(hub, self.state, yes=True, dry_run=False)
        init_git(hub)
        commit_all(hub)

        umbrella = hub / "projects" / "personal" / "umbrella"
        init_git(umbrella)
        write(umbrella / "README.md", "# Umbrella\n")
        commit_all(umbrella)

        pkg_a = umbrella / "packages" / "pkg-a"
        init_git(pkg_a)
        write(pkg_a / "AGENTS.md", "# Pkg A\n")
        commit_all(pkg_a)

        cfg = ScanConfig(home=self.home, hub=hub, roots=[hub], state_dir=self.state, max_depth=6)
        reg = scan(cfg)
        paths = {Path(p["path"]).resolve() for p in reg["projects"]}
        self.assertIn(umbrella.resolve(), paths)
        self.assertIn(pkg_a.resolve(), paths)


class Audit7StatePruneFailLoudAndRecursiveMtimeTests(AuditSandbox):
    def test_state_prune_checks_nested_mtime_and_fails_loud_on_permission_error(self) -> None:
        old_ts = time.time() - 30 * 86400
        active_scoped = self.state / "scoped" / "nestedfresh"
        write(active_scoped / "sub" / "fresh.json", "{}\n")
        os.utime(active_scoped / "sub", (old_ts, old_ts))
        os.utime(active_scoped, (old_ts, old_ts))

        code, out, err = self.run_cli(["state", "prune", "--keep-days", "14", "--state-dir", str(self.state), "--json"])
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["scoped_pruned"], 0)
        self.assertTrue(active_scoped.is_dir())

        stale_plan = self.state / "plans" / "stale.json"
        write(stale_plan, "{}\n")
        os.utime(stale_plan, (old_ts, old_ts))
        os.chmod(self.state / "plans", 0o555)
        try:
            code_fail, out_fail, _ = self.run_cli(
                ["state", "prune", "--keep-days", "14", "--state-dir", str(self.state), "--json"]
            )
        finally:
            os.chmod(self.state / "plans", 0o755)
        self.assertEqual(code_fail, 1)
        self.assertFalse(json.loads(out_fail)["ok"])


class Audit8And10MultiPluginSkillsAndCodexParsingTests(AuditSandbox):
    def test_multi_plugin_same_skill_keeps_distinct_keys_even_when_shadowed_by_host(self) -> None:
        write(
            self.home / ".agents" / "skills" / "cli" / "SKILL.md",
            "---\nname: cli\ndescription: Loose host cli skill.\n---\n",
        )
        p1 = self.home / ".zcode" / "cli" / "plugins" / "cache" / "m" / "alpha-cli" / "1.0.0"
        p2 = self.home / ".zcode" / "cli" / "plugins" / "cache" / "m" / "beta-cli" / "1.0.0"
        write(p1 / "skills" / "cli" / "SKILL.md", "---\nname: cli\ndescription: Alpha plugin cli.\n---\n")
        write(p2 / "skills" / "cli" / "SKILL.md", "---\nname: cli\ndescription: Beta plugin cli.\n---\n")
        write(
            self.home / ".zcode" / "cli" / "plugins" / "installed_plugins.json",
            json.dumps(
                {
                    "plugins": [
                        {"id": "alpha-cli@m", "name": "alpha-cli", "installPath": str(p1)},
                        {"id": "beta-cli@m", "name": "beta-cli", "installPath": str(p2)},
                    ]
                }
            ),
        )
        c_base = self.home / ".codex" / "plugins" / "cache" / "mkt" / "gamma"
        write(c_base / "1.0.0-rc.1" / "skills" / "g" / "SKILL.md", "---\nname: g\ndescription: rc\n---\n")
        write(c_base / "1.0.0" / "skills" / "g" / "SKILL.md", "---\nname: g\ndescription: final\n---\n")
        write(c_base / "9999999abcdef" / "skills" / "g" / "SKILL.md", "---\nname: g\ndescription: sha\n---\n")
        write(
            self.home / ".codex" / "config.toml",
            "[plugins.'gamma@mkt'] # trailing comment\nenabled = true # active\n",
        )

        self.assertLess(_version_sort_key("9999999abcdef"), _version_sort_key("0.1.0"))
        self.assertLess(_version_sort_key("1.0.0-rc.1"), _version_sort_key("1.0.0"))

        ws = self.tmp / "ws"
        init_git(ws / "r")
        write(ws / "r" / "AGENTS.md", "# R\n")
        commit_all(ws / "r")
        cfg = ScanConfig(home=self.home, hub=None, roots=[ws], state_dir=self.state)
        reg = scan(cfg)
        by_name = {s["name"]: s for s in reg["skills"]}
        self.assertEqual(set(by_name), {"alpha-cli:cli", "beta-cli:cli", "cli", "g"})
        self.assertEqual(by_name["g"]["description"], "final")

        pol = run_policy(reg, cfg)
        shadows = [f for f in pol["findings"] if f["rule"] == "skill-plugin-shadow"]
        self.assertEqual(len(shadows), 1)
        self.assertIn("zcode-plugin:alpha-cli", shadows[0]["message"])
        self.assertIn("zcode-plugin:beta-cli", shadows[0]["message"])


class Audit9And11ReportBannerExitCodeAndSymlinkDedupeTests(AuditSandbox):
    def test_markdown_report_shows_filter_banner_and_limit_preserves_matched_exit_code(self) -> None:
        repo = self.tmp / "repo"
        init_git(repo)
        write(repo / "AGENTS.md", "# Repo\nSee [broken](./missing.md).\n")
        commit_all(repo)
        write(self.state / "config.json", json.dumps({"version": 1, "roots": [str(repo)]}))

        code, out, err = self.run_cli(
            ["doctor", "--no-write", "--state-dir", str(self.state), "--rule", "stale-state"]
        )
        self.assertEqual(code, 0, err)
        self.assertIn("Filtered view (rule=stale-state)", out)
        self.assertIn("No findings matching active filters.", out)

        cfg = ScanConfig(home=self.home, hub=None, roots=[repo], state_dir=self.state)
        reg = scan(cfg)
        pol = run_policy(reg, cfg)
        pol["findings"] = [
            {
                "id": "F0001",
                "rule": "naked-pointer",
                "severity": "medium",
                "title": "Med",
                "path": "a",
                "message": "m",
                "suggestion": "s",
                "evidence": {},
            },
            {
                "id": "F0002",
                "rule": "broken-pointer",
                "severity": "high",
                "title": "High",
                "path": "b",
                "message": "m",
                "suggestion": "s",
                "evidence": {},
            },
        ]
        view, matched = cli.filter_policy_result(pol, limit=1)
        self.assertEqual(len(view["findings"]), 1)
        self.assertEqual(cli.doctor_exit_code(matched), 2)
        md = render_report(reg, view, compute_metrics(reg, pol))
        self.assertIn("Filtered view (limit=1): showing **1** of **2** matched", md)

    def test_dedupe_artifacts_resolves_symlinks(self) -> None:
        real_dir = self.tmp / "real"
        write(real_dir / "AGENTS.md", "# Tool\n")
        link_dir = self.tmp / "link"
        os.symlink(real_dir, link_dir)

        items = [
            {"path": str(link_dir / "AGENTS.md"), "kind": "tool"},
            {"path": str(real_dir / "AGENTS.md"), "kind": "instruction"},
        ]
        deduped = dedupe_artifacts(items)
        self.assertEqual(len(deduped), 1)
        self.assertEqual(deduped[0]["kind"], "instruction")


if __name__ == "__main__":
    unittest.main()
