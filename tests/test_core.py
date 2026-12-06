from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from guster import __version__, cli  # noqa: E402
from guster.discover import (  # noqa: E402
    ScanConfig,
    default_roots,
    extra_skill_roots,
    scan,
    scan_local_wiki,
)
from guster.executor import ApplyError, apply_plan, init_home, preflight  # noqa: E402
from guster.hub import attach_hub, init_hub, validate_hub  # noqa: E402
from guster.metrics import compute_metrics  # noqa: E402
from guster.planner import load_plan, plan_init_project, plan_move  # noqa: E402
from guster.policy import extract_filename_date, extract_verified_date, run_policy  # noqa: E402
from guster.util import note_header_date  # noqa: E402
from guster.report import next_actions, render_report  # noqa: E402
from guster.util import extract_naked_pointers, extract_pointers  # noqa: E402


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


class Fixture:
    def __init__(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="guster-test-"))
        self.home = self.tmp / "home"
        self.workspace = self.tmp / "workspace"
        self.hub = self.tmp / "hub"
        self.project = self.workspace / "proj1"
        self.state = self.tmp / "state"

        write(self.home / ".zcode" / "AGENTS.md", "# User rules\n\nKeep it short.\n")
        write(
            self.home / ".agents" / "skills" / "foo" / "SKILL.md",
            "---\nname: foo\ndescription: " + ("x" * 600) + "\n---\n\n# Foo\n",
        )
        write(
            self.home / ".codex" / "skills" / "foo" / "SKILL.md",
            "---\nname: foo\ndescription: a different description\n---\n\n# Foo\n",
        )
        write(self.home / ".agents" / "wiki" / "README.md", "# Wiki\n\n| note |\n|---|\n| `note.md` |\n")
        write(self.home / ".agents" / "wiki" / "note.md", "# Note\n")
        write(self.home / ".zcode" / "secrets" / "token", "secret-value\n")
        write(self.home / ".codex" / "config.toml", "[mcp_servers.foo]\nAuthorization = \"Bearer abcdefghijklmnop\"\n")

        (self.project / ".git").mkdir(parents=True)
        write(self.project / "AGENTS.md", "# Project\n\nSee [`knowledge/missing.md`](knowledge/missing.md).\n")
        write(self.project / ".agents" / "README.md", "# Index\n\n| plan |\n|---|\n| `plans/plan.md` |\n")
        write(self.project / ".agents" / "plans" / "plan.md", "# Plan\n\n**最后更新**: 2026-11-01\n")
        write(self.project / ".agents" / "wiki" / "note.md", "# Unindexed note\n")
        write(self.project / ".agents" / "task-x" / "a.md", "# Task evidence\n")
        write(self.project / ".agents" / "tmp" / "old.md", "# Old scratch\n")
        write(self.project / ".env", "TOKEN=not-a-real-token\n")

        write(self.hub / "AGENTS.md", "# Hub\n")
        write(self.hub / "knowledge" / "README.md", "# Knowledge\n\n| a |\n|---|\n| `general/a.md` |\n")
        write(self.hub / "knowledge" / "general" / "a.md", "# A\n")
        write(self.hub / "knowledge" / "general" / "b.md", "# B\n")
        write(self.hub / "projects" / "p.md", "# Project P\n\n**状态**: active\n")

    def config(self) -> ScanConfig:
        return ScanConfig(
            home=self.home,
            hub=self.hub,
            roots=[self.workspace],
            state_dir=self.state,
            plugin_root=ROOT,
            max_depth=3,
            now="2026-11-03T00:00:00+08:00",
        )

    def registry(self):
        return scan(self.config())

    def cleanup(self) -> None:
        import shutil

        shutil.rmtree(self.tmp, ignore_errors=True)


class GusterCoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.fx = Fixture()

    def tearDown(self) -> None:
        self.fx.cleanup()

    def test_scan_finds_projects_skills_and_artifacts(self) -> None:
        registry = self.fx.registry()
        self.assertEqual(registry["summary"]["projects"], 1)
        self.assertEqual(registry["summary"]["agents_dirs"], 1)
        self.assertGreaterEqual(registry["summary"]["skills"], 1)
        names = [skill["name"] for skill in registry["skills"]]
        self.assertIn("foo", names)
        self.assertTrue(any(item["kind"] == "knowledge" for item in registry["artifacts"]))
        paths = [item["path"] for item in registry["artifacts"]]
        self.assertEqual(len(paths), len(set(paths)), "artifacts must be unique per path")

    def test_policy_finds_drift_budget_and_secrets(self) -> None:
        # mtime fallback (0.9.0) rescues dateless state docs, so the basket test
        # carries an explicitly stale one to keep the rule covered.
        write(self.fx.hub / "handoff" / "2020-01-01-old.md", "# Old handoff\n")
        registry = self.fx.registry()
        result = run_policy(registry, self.fx.config())
        rules = {item["rule"] for item in result["findings"]}
        self.assertIn("skill-budget", rules)
        self.assertIn("skill-copy-drift", rules)
        self.assertIn("orphan-knowledge", rules)
        self.assertIn("broken-pointer", rules)
        self.assertIn("misplaced-artifact", rules)
        self.assertIn("stale-state", rules)
        self.assertIn("secret-outside-root", rules)
        self.assertIn("secret-inline", rules)

    def test_metrics_are_bounded_and_reproducible(self) -> None:
        registry = self.fx.registry()
        policy = run_policy(registry, self.fx.config())
        first = compute_metrics(registry, policy)
        second = compute_metrics(registry, policy)
        self.assertEqual(first["metrics"], second["metrics"])
        self.assertGreaterEqual(first["chi"], 0)
        self.assertLessEqual(first["chi"], 100)
        for value in first["scores"].values():
            self.assertGreaterEqual(value, 0)
            self.assertLessEqual(value, 100)

    def test_init_project_creates_standard_layout(self) -> None:
        target = self.fx.tmp / "new-project"
        plan = plan_init_project(target)
        result = apply_plan(plan, self.fx.state, dry_run=False, yes=True, extra_bases=[self.fx.tmp])
        self.assertTrue(result["ok"])
        for slot in ("plans", "wiki", "evidence", "skills", "tmp", "archive"):
            self.assertTrue((target / ".agents" / slot).is_dir())
        self.assertTrue((target / ".agents" / "README.md").is_file())
        self.assertTrue((target / "AGENTS.md").is_file())

    def test_init_project_never_rewrites_an_established_instruction_file_or_index(self) -> None:
        target = self.fx.tmp / "established-project"
        write(target / "AGENTS.md", "# House rules\n\nKeep this text exactly as it is.\n")
        write(target / ".agents" / "README.md", "# House index\n\n| `plans/a.md` |\n")
        established = {
            path: path.read_bytes()
            for path in (target / "AGENTS.md", target / ".agents" / "README.md")
        }
        plan = plan_init_project(target)
        writes = [op["path"] for op in plan["operations"] if op["kind"] == "write"]
        self.assertEqual(writes, [], writes)
        result = apply_plan(plan, self.fx.state, dry_run=False, yes=True, extra_bases=[self.fx.tmp])
        self.assertTrue(result["ok"], result)
        for path, content in established.items():
            self.assertEqual(path.read_bytes(), content)
        for slot in ("plans", "wiki", "evidence", "skills", "tmp", "archive"):
            self.assertTrue((target / ".agents" / slot).is_dir(), slot)

    def test_plan_move_creates_backup_without_pointer(self) -> None:
        src = self.fx.project / ".agents" / "task-x"
        dst = self.fx.project / ".agents" / "evidence" / "task-x"
        plan = plan_move(src, dst)
        result = apply_plan(plan, self.fx.state, dry_run=False, yes=True, extra_bases=[self.fx.tmp])
        self.assertTrue(result["ok"])
        self.assertTrue((dst / "a.md").is_file())
        self.assertFalse((self.fx.project / ".agents" / "task-x.moved.md").exists())
        self.assertEqual(list(src.parent.glob("*.moved.md")), [])
        self.assertTrue((Path(result["backup"]) / "002-task-x" / "a.md").is_file())

    def _failing_batch(self) -> dict:
        # a fresh move, a fresh write, then a write onto a directory the second
        # op just created — the batch always fails at op 3 and must roll back.
        agents = self.fx.project / ".agents"
        return {
            "id": "batch-fail",
            "title": "failing batch",
            "created_at": "2026-11-19T00:00:00+08:00",
            "notes": "",
            "version": 1,
            "operations": [
                {
                    "kind": "move",
                    "src": str(agents / "task-x"),
                    "dst": str(agents / "evidence" / "task-x"),
                },
                {"kind": "write", "path": str(agents / "kb" / "n.md"), "content": "# n\n"},
                {"kind": "write", "path": str(agents / "kb"), "content": "x"},
            ],
        }

    def test_apply_rollback_undoes_every_operation(self) -> None:
        agents = self.fx.project / ".agents"
        with self.assertRaises(ApplyError) as caught:
            apply_plan(
                self._failing_batch(), self.fx.state, dry_run=False, yes=True,
                extra_bases=[self.fx.tmp],
            )
        self.assertIn("rolled back", str(caught.exception))
        self.assertTrue((agents / "task-x" / "a.md").is_file())  # source restored
        self.assertFalse((agents / "evidence" / "task-x").exists())  # destination gone
        self.assertFalse((agents / "kb" / "n.md").exists())  # fresh write undone too
        self.assertEqual(list(agents.glob("*.moved.md")), [])  # no stubs left behind

    def test_apply_rollback_restores_existing_files(self) -> None:
        agents = self.fx.project / ".agents"
        existing = agents / "kb" / "n.md"
        write(existing, "old content\n")
        # op 1 overwrites the existing file; op 2 then fails at runtime (its
        # destination sits *under* that file), so the batch must roll back and
        # restore the original content.
        plan = {
            "id": "restore-check",
            "title": "restore check",
            "created_at": "2026-11-19T00:00:00+08:00",
            "notes": "",
            "version": 1,
            "operations": [
                {"kind": "write", "path": str(existing), "content": "new\n"},
                {
                    "kind": "move",
                    "src": str(agents / "task-x"),
                    "dst": str(existing / "child" / "m.md"),
                },
            ],
        }
        with self.assertRaises(ApplyError):
            apply_plan(plan, self.fx.state, dry_run=False, yes=True, extra_bases=[self.fx.tmp])
        self.assertEqual(existing.read_text(encoding="utf-8"), "old content\n")
        self.assertTrue((agents / "task-x" / "a.md").is_file())

    def test_dry_run_does_not_write(self) -> None:
        target = self.fx.tmp / "dry-project"
        plan = plan_init_project(target)
        result = apply_plan(plan, self.fx.state, dry_run=True, yes=False)
        self.assertTrue(result["dry_run"])
        self.assertFalse((target / ".agents").exists())

    def test_init_home_writes_detected_roots_and_requires_a_candidate(self) -> None:
        state = self.fx.tmp / "fresh-state"
        home = self.fx.tmp / "fresh-home"
        (home / "code").mkdir(parents=True)
        result = init_home(state, yes=True, dry_run=False, home=home)
        self.assertTrue(result["ok"])
        config = json.loads((state / "config.json").read_text(encoding="utf-8"))
        self.assertEqual(config["roots"], [str((home / "code").resolve())])
        self.assertNotIn("~", json.dumps(config))

    def test_init_home_fails_loud_without_any_candidate(self) -> None:
        home = self.fx.tmp / "bare-home"
        home.mkdir()
        with self.assertRaises(ValueError) as caught:
            init_home(self.fx.tmp / "bare-state", yes=True, dry_run=False, home=home)
        self.assertIn("--root", str(caught.exception))

    def test_manifest_versions_match(self) -> None:
        package = json.loads((ROOT / "package.json").read_text(encoding="utf-8"))
        codex = json.loads((ROOT / ".codex-plugin" / "plugin.json").read_text(encoding="utf-8"))
        zcode = json.loads((ROOT / ".zcode-plugin" / "plugin.json").read_text(encoding="utf-8"))
        pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertEqual(package["version"], __version__)
        self.assertEqual(package["version"], codex["version"])
        self.assertEqual(package["version"], zcode["version"])
        self.assertIn(f'version = "{__version__}"', pyproject)

    def test_every_self_checked_manifest_ships_in_the_files_list(self) -> None:
        from guster.discover import scan_plugin_manifests

        package = json.loads((ROOT / "package.json").read_text(encoding="utf-8"))
        shipped = [str(ROOT / entry.rstrip("/")) for entry in package["files"]]
        for value in scan_plugin_manifests(ROOT).values():
            manifest = str(Path(value["path"]))
            covered = any(
                manifest == base or manifest.startswith(base + os.sep) for base in shipped
            )
            self.assertTrue(
                covered,
                f"{Path(manifest).relative_to(ROOT)} is read by the self-check "
                "but absent from the package.json files list",
            )

    def test_governance_doc_declared_empty_entry_fails_loud(self) -> None:
        write(self.fx.hub / "hub.yaml", 'schema_version: 1\ngovernance_docs:\n  - ""\n')
        with self.assertRaises(ValueError):
            self.fx.registry()

    def test_hub_init_creates_a_lightweight_contract(self) -> None:
        target = self.fx.tmp / "lite-hub"
        state = self.fx.tmp / "lite-state"
        result = init_hub(target, state, yes=True, dry_run=False)
        self.assertTrue(result["ok"], result)
        for rel in (
            ".gitignore",
            "AGENTS.md",
            "README.md",
            "hub.yaml",
            "knowledge/README.md",
            "register/projects.yaml",
            "tools/README.md",
        ):
            self.assertTrue((target / rel).is_file(), rel)
        self.assertTrue((target / "knowledge" / "general" / "start-here.md").is_file())
        self.assertEqual(
            sorted(path.name for path in (target / "tools").iterdir()),
            ["README.md"],
        )
        self.assertFalse((target / "handoff").exists())
        self.assertFalse((target / "reports").exists())
        config = json.loads((state / "config.json").read_text(encoding="utf-8"))
        self.assertEqual(config["hub"], str(target.resolve()))
        self.assertTrue(validate_hub(target)["ok"])

    def test_hub_init_refuses_non_empty_target(self) -> None:
        target = self.fx.tmp / "occupied-hub"
        target.mkdir()
        (target / "keep.md").write_text("# Keep\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            init_hub(target, self.fx.tmp / "occupied-state", yes=True, dry_run=False)
        self.assertTrue((target / "keep.md").is_file())

    def test_hub_init_supports_custom_layout_paths(self) -> None:
        target = self.fx.tmp / "custom-hub"
        state = self.fx.tmp / "custom-state"
        result = init_hub(
            target,
            state,
            yes=True,
            dry_run=False,
            knowledge="notes",
            projects="work",
            tools="scripts",
        )
        self.assertTrue(result["ok"])
        for rel in (
            "notes/README.md",
            "notes/general/start-here.md",
            "register/projects.yaml",
            "scripts/README.md",
        ):
            self.assertTrue((target / rel).is_file(), rel)
        self.assertFalse((target / "knowledge").exists())
        self.assertFalse((target / "projects").exists())
        self.assertFalse((target / "tools").exists())
        info = validate_hub(target)
        self.assertTrue(info["ok"], info)
        self.assertEqual(
            info["paths"],
            {"knowledge": "notes", "projects": "work", "tools": "scripts"},
        )

    def test_custom_hub_layout_is_scanned(self) -> None:
        target = self.fx.tmp / "custom-scan-hub"
        state = self.fx.tmp / "custom-scan-state"
        home = self.fx.tmp / "custom-scan-home"
        home.mkdir()
        init_hub(
            target,
            state,
            yes=True,
            dry_run=False,
            knowledge="notes",
            projects="work",
            tools="scripts",
        )
        write(target / "notes" / "general" / "extra.md", "# Extra\n")
        index = target / "notes" / "README.md"
        index.write_text(
            index.read_text(encoding="utf-8") + "| `extra.md` | Extra |\n",
            encoding="utf-8",
        )
        write(
            target / "work" / "card.md",
            "# Card\n\n**最后更新**: 2026-11-03\n",
        )
        config = ScanConfig(
            home=home,
            hub=target,
            roots=[],
            state_dir=state,
            plugin_root=ROOT,
            max_depth=3,
            scope="hub",
            now="2026-11-03T00:00:00+08:00",
        )
        registry = scan(config)
        policy = run_policy(registry, config)
        self.assertEqual(policy["stats"]["knowledge_total"], 2)
        self.assertEqual(policy["stats"]["knowledge_indexed"], 2)
        self.assertEqual(policy["stats"]["state_docs_total"], 2)
        self.assertEqual(policy["stats"]["state_docs_fresh"], 2)
        severities = {item["severity"] for item in policy["findings"]}
        self.assertNotIn("high", severities)
        self.assertNotIn("critical", severities)

    def test_hub_init_rejects_escaping_layout_path(self) -> None:
        target = self.fx.tmp / "escape-hub"
        with self.assertRaises(ValueError):
            init_hub(
                target,
                self.fx.tmp / "escape-state",
                yes=True,
                dry_run=False,
                knowledge="../outside",
            )
        self.assertFalse(target.exists())

    def test_hub_validate_rejects_manifest_path_escape(self) -> None:
        target = self.fx.tmp / "manifest-escape-hub"
        init_hub(target, self.fx.tmp / "manifest-escape-state", yes=True, dry_run=False)
        manifest = target / "hub.yaml"
        manifest.write_text(
            manifest.read_text(encoding="utf-8").replace(
                "  knowledge: knowledge", "  knowledge: ../outside"
            ),
            encoding="utf-8",
        )
        info = validate_hub(target)
        self.assertFalse(info["ok"])
        self.assertTrue(any("invalid hub layout" in item for item in info["errors"]))

    def test_hub_validate_catches_unindexed_knowledge(self) -> None:
        target = self.fx.tmp / "indexed-hub"
        init_hub(target, self.fx.tmp / "indexed-state", yes=True, dry_run=False)
        (target / "knowledge" / "general" / "extra.md").write_text("# Extra\n", encoding="utf-8")
        info = validate_hub(target)
        self.assertFalse(info["ok"])
        self.assertTrue(any("not indexed" in item for item in info["errors"]))

    def test_hub_validate_tolerates_absent_root_readme(self) -> None:
        target = self.fx.tmp / "no-readme-hub"
        init_hub(target, self.fx.tmp / "no-readme-state", yes=True, dry_run=False)
        (target / "README.md").unlink()
        info = validate_hub(target)
        self.assertTrue(info["ok"], info)

    def test_hub_attach_backs_up_existing_config(self) -> None:
        target = self.fx.tmp / "attached-hub"
        state = self.fx.tmp / "attached-state"
        init_hub(target, state, yes=True, dry_run=False)
        config_path = state / "config.json"
        config_path.write_text('{"version": 1, "roots": ["/tmp/old"]}\n', encoding="utf-8")
        result = attach_hub(state, target)
        self.assertTrue(result["ok"])
        self.assertTrue(Path(result["backup"]).is_file())
        config = json.loads(config_path.read_text(encoding="utf-8"))
        self.assertEqual(config["hub"], str(target.resolve()))
        self.assertEqual(config["roots"], ["/tmp/old"])

    def test_legacy_hub_can_be_attached_without_lite_manifest(self) -> None:
        target = self.fx.tmp / "legacy-hub"
        write(target / "AGENTS.md", "# Legacy Hub\n")
        write(target / "knowledge" / "README.md", "# Knowledge\n\n| a |\n|---|\n| `a.md` |\n")
        write(target / "knowledge" / "general" / "a.md", "# A\n")
        write(target / "projects" / "alpha.md", "# Alpha\n\n**最后更新**: 2026-11-03\n")
        write(
            target / "register" / "projects.yaml",
            "schema: register/v1\nkind: projects\nupdated: '2026-11-03'\n",
        )
        relaxed = validate_hub(target, strict=False)
        self.assertTrue(relaxed["ok"], relaxed)
        self.assertEqual(relaxed["manifest"], {})
        self.assertTrue(relaxed["warnings"])
        self.assertFalse(validate_hub(target, strict=True)["ok"])
        result = attach_hub(self.fx.tmp / "legacy-state", target)
        self.assertTrue(result["ok"])

    def test_fresh_lite_hub_passes_hub_scope_policy(self) -> None:
        target = self.fx.tmp / "clean-hub"
        state = self.fx.tmp / "clean-state"
        home = self.fx.tmp / "clean-home"
        home.mkdir()
        init_hub(target, state, yes=True, dry_run=False)
        config = ScanConfig(
            home=home,
            hub=target,
            roots=[],
            state_dir=state,
            plugin_root=ROOT,
            max_depth=3,
            scope="hub",
            now="2026-11-03T00:00:00+08:00",
        )
        registry = scan(config)
        policy = run_policy(registry, config)
        severities = {item["severity"] for item in policy["findings"]}
        self.assertNotIn("high", severities)
        self.assertNotIn("critical", severities)
        stats = policy["stats"]
        self.assertEqual(stats["knowledge_total"], stats["knowledge_indexed"])
        self.assertEqual(stats["state_docs_total"], stats["state_docs_fresh"])

    def test_hub_scope_excludes_local_wiki_and_machine_secrets(self) -> None:
        config = ScanConfig(
            home=self.fx.home,
            hub=self.fx.hub,
            roots=[],
            state_dir=self.fx.tmp / "hub-only-state",
            plugin_root=ROOT,
            max_depth=3,
            scope="hub",
            now="2026-11-03T00:00:00+08:00",
        )
        registry = scan(config)
        paths = [item["path"] for item in registry["artifacts"]]
        self.assertFalse(any(str(self.fx.home / ".agents" / "wiki") in path for path in paths))
        self.assertEqual(registry["skills"], [])
        secret_paths = [item["path"] for item in registry["secrets"]["files"]]
        self.assertFalse(any(str(self.fx.home / ".zcode" / "secrets") in path for path in secret_paths))
        policy = run_policy(registry, config)
        self.assertEqual(policy["stats"]["scoped_hidden_findings"], 0)
        self.assertNotIn("out-of-scope", {item["rule"] for item in policy["findings"]})

    def test_hub_scope_report_lists_only_scored_dimensions(self) -> None:
        config = ScanConfig(
            home=self.fx.home,
            hub=self.fx.hub,
            roots=[],
            state_dir=self.fx.tmp / "report-state",
            plugin_root=ROOT,
            max_depth=3,
            scope="hub",
            now="2026-11-03T00:00:00+08:00",
        )
        registry = scan(config)
        policy = run_policy(registry, config)
        metrics = compute_metrics(registry, policy)
        report = render_report(registry, policy, metrics)
        self.assertEqual(metrics["dims"], ["ssr", "icr", "frs", "phr"])
        for label in ("Single source", "Index coverage", "State freshness", "Pointer health"):
            self.assertIn(f"| {label} |", report)
        for label in ("Resident budget", "Placement", "Secret isolation"):
            self.assertNotIn(f"| {label} |", report)
        self.assertNotIn("Governance simplicity", report)

    def test_machine_scope_report_lists_every_scored_dimension(self) -> None:
        registry = self.fx.registry()
        policy = run_policy(registry, self.fx.config())
        metrics = compute_metrics(registry, policy)
        report = render_report(registry, policy, metrics)
        for label in (
            "Single source",
            "Resident budget",
            "Placement",
            "Index coverage",
            "State freshness",
            "Pointer health",
            "Secret isolation",
        ):
            self.assertIn(f"| {label} |", report)

    def test_project_scope_denominators_match_the_findings_boundary(self) -> None:
        config = ScanConfig(
            home=self.fx.home,
            hub=self.fx.hub,
            roots=[self.fx.project],
            state_dir=self.fx.tmp / "project-scope-state",
            plugin_root=ROOT,
            max_depth=3,
            scope="project",
            now="2026-11-03T00:00:00+08:00",
        )
        registry = scan(config)
        policy = run_policy(registry, config)
        stats = policy["stats"]
        root = self.fx.project.resolve()
        for item in registry["artifacts"]:
            self.assertIn(root, Path(item["path"]).resolve().parents, item["path"])
        knowledge = [item for item in registry["artifacts"] if item["kind"] == "knowledge"]
        self.assertEqual(stats["knowledge_total"], len(knowledge))
        self.assertTrue(knowledge)
        # Project plans are state-plane documents and must stay in the FRS
        # denominator; hub project cards are out of scope and must not.
        state = [item for item in registry["artifacts"] if item.get("plane") == "state"]
        self.assertEqual(stats["state_docs_total"], len(state))
        self.assertEqual(stats["state_docs_total"], 1)
        self.assertEqual(stats["state_docs_fresh"], 1)
        self.assertEqual(
            Path(state[0]["path"]).resolve().parent,
            (self.fx.project / ".agents" / "plans").resolve(),
        )
        hub = str(self.fx.hub.resolve())
        for item in policy["findings"]:
            if item["rule"] == "out-of-scope":
                continue
            self.assertNotIn(hub, item["path"])
        self.assertGreaterEqual(stats["scoped_hidden_findings"], 1)
        metrics = compute_metrics(registry, policy)
        self.assertEqual(metrics["raw"]["agents_indexed"], stats["agents_indexed"])
        report = render_report(registry, policy, metrics)
        self.assertIn(f".agents index {stats['agents_indexed']}/{stats['agents_dirs_total']}", report)

    def test_group_scope_denominators_match_the_findings_boundary(self) -> None:
        config = ScanConfig(
            home=self.fx.home,
            hub=self.fx.hub,
            roots=[self.fx.workspace],
            state_dir=self.fx.tmp / "group-scope-state",
            plugin_root=ROOT,
            max_depth=3,
            scope="group",
            now="2026-11-03T00:00:00+08:00",
        )
        registry = scan(config)
        policy = run_policy(registry, config)
        workspace = self.fx.workspace.resolve()
        for item in registry["artifacts"]:
            self.assertIn(workspace, Path(item["path"]).resolve().parents, item["path"])
        state = [item for item in registry["artifacts"] if item.get("plane") == "state"]
        self.assertEqual(policy["stats"]["state_docs_total"], len(state))
        self.assertEqual(policy["stats"]["state_docs_total"], 1)
        self.assertEqual(policy["stats"]["state_docs_fresh"], 1)
        self.assertGreaterEqual(policy["stats"]["knowledge_total"], 1)

    def test_project_scope_frs_drops_for_a_stale_plan(self) -> None:
        write(
            self.fx.project / ".agents" / "plans" / "plan.md",
            "# Plan\n\n**最后更新**: 2020-01-15\n",
        )
        config = ScanConfig(
            home=self.fx.home,
            hub=self.fx.hub,
            roots=[self.fx.project],
            state_dir=self.fx.tmp / "stale-plan-state",
            plugin_root=ROOT,
            max_depth=3,
            scope="project",
            now="2026-11-03T00:00:00+08:00",
        )
        registry = scan(config)
        policy = run_policy(registry, config)
        stats = policy["stats"]
        self.assertEqual(stats["state_docs_total"], 1)
        self.assertEqual(stats["state_docs_fresh"], 0)
        metrics = compute_metrics(registry, policy)
        self.assertEqual(metrics["scores"]["frs"], 0.0)
        report = render_report(registry, policy, metrics)
        self.assertIn("| State freshness | 0.0 | 0.0 | 0/1 fresh", report)
        self.assertTrue(
            any(
                item["rule"] == "stale-state" and "older than" in item["title"]
                for item in policy["findings"]
            )
        )

    def test_group_scope_frs_counts_each_projects_plans(self) -> None:
        second = self.fx.workspace / "proj2"
        (second / ".git").mkdir(parents=True)
        write(second / "AGENTS.md", "# Project 2\n")
        write(second / ".agents" / "README.md", "# Index\n")
        write(
            second / ".agents" / "plans" / "plan.md",
            "# Plan\n\n**最后更新**: 2020-01-15\n",
        )
        config = ScanConfig(
            home=self.fx.home,
            hub=self.fx.hub,
            roots=[self.fx.workspace],
            state_dir=self.fx.tmp / "group-plans-state",
            plugin_root=ROOT,
            max_depth=3,
            scope="group",
            now="2026-11-03T00:00:00+08:00",
        )
        registry = scan(config)
        policy = run_policy(registry, config)
        stats = policy["stats"]
        self.assertEqual(stats["state_docs_total"], 2)
        self.assertEqual(stats["state_docs_fresh"], 1)
        metrics = compute_metrics(registry, policy)
        self.assertEqual(metrics["scores"]["frs"], 50.0)
        report = render_report(registry, policy, metrics)
        self.assertIn("| State freshness | 0.5 | 50.0 | 1/2 fresh", report)

    def test_project_plan_falls_back_to_owning_repo_git_date(self) -> None:
        import subprocess

        project = self.fx.tmp / "git-plan-project"
        write(project / "AGENTS.md", "# Git plan project\n")
        write(project / ".agents" / "plans" / "plan.md", "# Plan\n")
        subprocess.run(["git", "init", "-q", str(project)], check=True)
        subprocess.run(["git", "-C", str(project), "add", "-A"], check=True)
        subprocess.run(
            [
                "git",
                "-C",
                str(project),
                "-c",
                "user.email=test@example.com",
                "-c",
                "user.name=test",
                "commit",
                "-q",
                "-m",
                "init",
            ],
            check=True,
        )
        config = ScanConfig(
            home=self.fx.home,
            hub=None,
            roots=[project],
            state_dir=self.fx.tmp / "git-plan-state",
            plugin_root=ROOT,
            max_depth=3,
            scope="project",
            now="2026-11-03T00:00:00+08:00",
        )
        registry = scan(config)
        policy = run_policy(registry, config)
        stats = policy["stats"]
        self.assertEqual(stats["state_docs_total"], 1)
        self.assertEqual(stats["state_docs_fresh"], 1)
        self.assertEqual(stats["state_docs_fresh_from_git"], 1)
        self.assertNotIn("stale-state", {item["rule"] for item in policy["findings"]})

    def test_empty_state_denominator_is_not_a_perfect_score(self) -> None:
        hub = self.fx.tmp / "empty-state-hub"
        write(hub / "AGENTS.md", "# Hub\n")
        write(hub / "knowledge" / "README.md", "# Knowledge\n")
        write(hub / "tools" / "README.md", "# Tools\n")
        config = ScanConfig(
            home=self.fx.tmp / "empty-state-home",
            hub=hub,
            roots=[],
            state_dir=self.fx.tmp / "empty-state-state",
            plugin_root=ROOT,
            max_depth=3,
            scope="hub",
            now="2026-11-03T00:00:00+08:00",
        )
        registry = scan(config)
        policy = run_policy(registry, config)
        self.assertEqual(policy["stats"]["state_docs_total"], 0)
        metrics = compute_metrics(registry, policy)
        self.assertIsNone(metrics["scores"]["frs"])
        self.assertIn("frs", metrics["unscored_dims"])
        report = render_report(registry, policy, metrics)
        self.assertIn("| State freshness | n/a | n/a | 0/0 fresh", report)
        self.assertIn("No evidence: SSR, ICR, FRS, PHR", report)

    def test_empty_icr_child_is_excluded_not_counted_as_one(self) -> None:
        hub = self.fx.tmp / "zero-icr-hub"
        state = self.fx.tmp / "zero-icr-state"
        init_hub(hub, state, yes=True, dry_run=False)
        write(hub / "knowledge" / "general" / "extra.md", "# Extra\n")
        config = ScanConfig(
            home=self.fx.tmp / "zero-icr-home",
            hub=hub,
            roots=[],
            state_dir=state,
            plugin_root=ROOT,
            max_depth=3,
            scope="hub",
            now="2026-11-03T00:00:00+08:00",
        )
        registry = scan(config)
        policy = run_policy(registry, config)
        metrics = compute_metrics(registry, policy)
        self.assertEqual(metrics["raw"]["knowledge_total"], 2)
        self.assertEqual(metrics["raw"]["knowledge_indexed"], 1)
        self.assertEqual(metrics["raw"]["agents_dirs_total"], 0)
        self.assertEqual(metrics["metrics"]["icr"], 0.5)
        self.assertNotIn("icr", metrics["unscored_dims"])
        report = render_report(registry, policy, metrics)
        self.assertIn("knowledge 1/2; .agents index 0/0", report)

    def test_hub_scope_report_counts_register_entries_and_omits_empty_workspaces(self) -> None:
        hub = self.fx.tmp / "three-card-hub"
        state = self.fx.tmp / "three-card-state"
        init_hub(hub, state, yes=True, dry_run=False)
        rows = ""
        for slug in ("alpha", "beta", "gamma"):
            write(hub / "projects" / f"{slug}.md", f"# {slug}\n\n**最后更新**: 2026-11-01\n")
            rows += f"- id: {slug}\n  status: active\n  as_of: '2026-11-01'\n  name: {slug}\n  spec:\n    path: ./projects/{slug}.md\n"
        register = hub / "register" / "projects.yaml"
        register.write_text(register.read_text(encoding="utf-8") + rows, encoding="utf-8")
        config = ScanConfig(
            home=self.fx.tmp / "three-card-home",
            hub=hub,
            roots=[],
            state_dir=state,
            plugin_root=ROOT,
            max_depth=3,
            scope="hub",
            now="2026-11-03T00:00:00+08:00",
        )
        registry = scan(config)
        policy = run_policy(registry, config)
        metrics = compute_metrics(registry, policy)
        report = render_report(registry, policy, metrics)
        self.assertEqual(registry["summary"]["projects"], 0)
        self.assertEqual(registry["summary"]["registry_entries"], 3)
        self.assertIn("- Registered projects: **3** (scanned roots: 0)", report)
        self.assertNotIn("> Workspaces:", report)
        self.assertIn("state: 4", report)

    def test_hub_doctor_reports_register_entries_not_zero(self) -> None:
        hub = self.fx.tmp / "doctor-card-hub"
        state = self.fx.tmp / "doctor-card-state"
        init_hub(hub, state, yes=True, dry_run=False)
        rows = ""
        for slug in ("alpha", "beta", "gamma"):
            write(hub / "projects" / f"{slug}.md", f"# {slug}\n\n**最后更新**: 2026-11-01\n")
            rows += f"- id: {slug}\n  status: active\n  as_of: '2026-11-01'\n  name: {slug}\n  spec:\n    path: ./projects/{slug}.md\n"
        register = hub / "register" / "projects.yaml"
        register.write_text(register.read_text(encoding="utf-8") + rows, encoding="utf-8")
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(
                [
                    "doctor",
                    "--scope",
                    "hub",
                    "--hub",
                    str(hub),
                    "--state-dir",
                    str(state),
                ]
            )
        text = out.getvalue()
        self.assertEqual(code, 0, err.getvalue())
        self.assertIn("- Registered projects: **3** (scanned roots: 0)", text)
        self.assertNotIn("> Workspaces:", text)

    def test_hub_scan_covers_extended_areas(self) -> None:
        hub = self.fx.tmp / "extended-hub"
        write(hub / "AGENTS.md", "# Hub\n")
        write(hub / "knowledge" / "README.md", "# Knowledge\n")
        write(
            hub / "register" / "projects.yaml",
            "schema: register/v1\nkind: projects\nupdated: '2026-11-03'\n",
        )
        write(hub / "tools" / "README.md", "# Tools\n")
        write(hub / "openspec" / "changes" / "x.md", "# Change\n")
        write(hub / "archive" / "old.md", "# Old\n")
        write(hub / "strategy.md", "# Strategy\n")
        config = ScanConfig(
            home=self.fx.tmp / "extended-home",
            hub=hub,
            roots=[],
            state_dir=self.fx.tmp / "extended-state",
            plugin_root=ROOT,
            max_depth=3,
            scope="hub",
            now="2026-11-03T00:00:00+08:00",
        )
        registry = scan(config)
        rels = {item["rel"] for item in registry["artifacts"]}
        for rel in (
            "register/projects.yaml",
            "strategy.md",
        ):
            self.assertIn(rel, rels)
        # Hub directories outside the documented sections are not scanned.
        for rel in ("openspec/changes/x.md", "archive/old.md"):
            self.assertNotIn(rel, rels)

    def test_state_freshness_uses_filename_date(self) -> None:
        hub = self.fx.tmp / "dated-hub"
        write(hub / "AGENTS.md", "# Hub\n")
        write(hub / "knowledge" / "README.md", "# Knowledge\n")
        write(
            hub / "register" / "projects.yaml",
            "schema: register/v1\nkind: projects\nupdated: '2026-11-03'\n",
        )
        write(hub / "tools" / "README.md", "# Tools\n")
        write(hub / "handoff" / "20261101-1200-demo.md", "# Handoff\n")
        config = ScanConfig(
            home=self.fx.tmp / "dated-home",
            hub=hub,
            roots=[],
            state_dir=self.fx.tmp / "dated-state",
            plugin_root=ROOT,
            max_depth=3,
            scope="hub",
            now="2026-11-03T00:00:00+08:00",
        )
        registry = scan(config)
        policy = run_policy(registry, config)
        self.assertEqual(policy["stats"]["state_docs_total"], 2)
        self.assertEqual(policy["stats"]["state_docs_fresh"], 2)
        self.assertNotIn("stale-state", {item["rule"] for item in policy["findings"]})

    def test_state_freshness_falls_back_to_git_commit_date(self) -> None:
        import subprocess

        hub = self.fx.hub
        write(hub / "projects" / "p.md", "# Project P\n\n**状态**: active\n")
        subprocess.run(["git", "init", "-q", str(hub)], check=True)
        subprocess.run(["git", "-C", str(hub), "add", "-A"], check=True)
        subprocess.run(
            [
                "git",
                "-C",
                str(hub),
                "-c",
                "user.email=test@example.com",
                "-c",
                "user.name=test",
                "commit",
                "-q",
                "-m",
                "init",
            ],
            check=True,
        )
        registry = self.fx.registry()
        policy = run_policy(registry, self.fx.config())
        self.assertGreaterEqual(policy["stats"]["state_docs_fresh_from_git"], 1)
        rules = {item["rule"] for item in policy["findings"]}
        self.assertNotIn("stale-state", rules)

    def test_credential_registry_tracks_registered_and_missing_files(self) -> None:
        write(
            self.fx.home / ".agents" / "credentials" / "registry.md",
            "# 凭据索引\n\n"
            "| ID | 归属 | 站点 | 账号 | 类型 | 存放位置 | 变量名 | 使用方 | 状态 |\n"
            "|---|---|---|---|---|---|---|---|---|\n"
            "| t1 | company | Token | me | 令牌 | ~/.zcode/secrets/token | - | tool | canonical |\n"
            "| t2 | personal | Gone | me | 口令 | ~/.zcode/secrets/gone.env | - | tool | canonical |\n",
        )
        registry = self.fx.registry()
        policy = run_policy(registry, self.fx.config())
        stats = policy["stats"]
        self.assertEqual(stats["credentials_registered"], 2)
        self.assertEqual(stats["credentials_by_scope"]["company"], 1)
        self.assertEqual(stats["credentials_missing"], 1)
        rules = {item["rule"] for item in policy["findings"]}
        self.assertIn("secret-undeclared", rules)
        self.assertIn("secret-missing", rules)

    def test_without_a_credential_registry_the_two_registry_checks_stay_off(self) -> None:
        registry = self.fx.registry()
        self.assertIsNone(registry["secrets"]["registry"]["path"])
        policy = run_policy(registry, self.fx.config())
        # unregistered credential files exist, so the check would have something to flag
        self.assertGreaterEqual(policy["stats"]["secret_total"], 1)
        rules = {item["rule"] for item in policy["findings"]}
        self.assertNotIn("secret-undeclared", rules)
        self.assertNotIn("secret-missing", rules)
        self.assertEqual(policy["stats"]["credentials_registered"], 0)

    def test_extract_pointers_ignores_file_templates(self) -> None:
        text = (
            "产出 `sites/sNNN.md`、`videos/vNNN.md`、`media/NNN.mp4`，"
            "日报 `Guster/reports/daily-YYYY-MM-DD.md`，草稿 `content/zhihu/draft-NNN.md`，"
            "模板 `./0X-xxx.md`。\n"
            "真正的指针 `plans/real-plan.md` 仍要保留。\n"
        )
        self.assertEqual(extract_pointers(text), ["plans/real-plan.md"])

    def test_home_agents_state_dir_is_not_a_project(self) -> None:
        home = self.fx.tmp / "fresh-home"
        write(home / ".agents" / "guster" / "config.json", "{}\n")
        config = ScanConfig(
            home=home,
            hub=None,
            roots=[home],
            state_dir=self.fx.tmp / "fresh-state",
            plugin_root=ROOT,
            max_depth=3,
            now="2026-11-03T00:00:00+08:00",
        )
        registry = scan(config)
        self.assertEqual(registry["projects"], [])
        policy = run_policy(registry, config)
        self.assertNotIn("misplaced-artifact", {item["rule"] for item in policy["findings"]})

    def test_home_with_agents_md_is_still_a_project(self) -> None:
        home = self.fx.tmp / "project-home"
        write(home / "AGENTS.md", "# Home project\n")
        config = ScanConfig(
            home=home,
            hub=None,
            roots=[home],
            state_dir=self.fx.tmp / "project-home-state",
            plugin_root=ROOT,
            max_depth=3,
            now="2026-11-03T00:00:00+08:00",
        )
        registry = scan(config)
        self.assertEqual([project["path"] for project in registry["projects"]], [str(home)])

    def test_project_and_hub_index_pointers_are_checked(self) -> None:
        write(self.fx.project / ".agents" / "README.md", "# Index\n\n| `plans/gone.md` |\n")
        write(self.fx.hub / "knowledge" / "README.md", "# Knowledge\n\n| `general/gone.md` |\n")
        policy = run_policy(self.fx.registry(), self.fx.config())
        paths = {item["path"] for item in policy["findings"] if item["rule"] == "broken-pointer"}
        self.assertIn(str((self.fx.project / ".agents" / "README.md").resolve()), paths)
        self.assertIn(str((self.fx.hub / "knowledge" / "README.md").resolve()), paths)

    def test_extract_pointers_counts_each_target_once(self) -> None:
        text = "See [`knowledge/a.md`](knowledge/a.md) and `knowledge/b.md`.\n"
        self.assertEqual(extract_pointers(text), ["knowledge/a.md", "knowledge/b.md"])

    def test_extract_pointers_ignores_home_paths_in_remote_commands(self) -> None:
        text = (
            "远程主机上的跑法：`ssh buildhost` 后 "
            "`VIDEOEDIT_FFMPEG=~/videoedit/bin/ffmpeg python3 ~/videoedit/videoedit.py run`\n"
            "本机路径 `~/.agents/skills/watch-video` 仍然校验。\n"
        )
        self.assertEqual(extract_pointers(text), ["~/.agents/skills/watch-video"])

    def test_extract_naked_pointers_flags_prose_paths_only(self) -> None:
        text = (
            "Naked ones: read docs/setup.md first, then 见tools/run.py:42 直接跑。\n"
            "Covered ones: [`wiki/a.md`](wiki/a.md) and `wiki/b.md` stay invisible.\n"
            "Noise: https://example.com/page.md, draft-NNN.md, package.json, "
            "and the bare directory ~/work/some-repo are not file pointers.\n"
        )
        self.assertEqual(extract_naked_pointers(text), ["docs/setup.md", "tools/run.py"])

    def test_extract_naked_pointers_ignores_code_and_links_entirely(self) -> None:
        text = (
            "```bash\npython3 tools/run.py docs/setup.md\n```\n"
            "Link [setup](docs/setup.md) and code `tools/run.py` are covered forms.\n"
        )
        self.assertEqual(extract_naked_pointers(text), [])

    def test_naked_pointer_finding_fires_on_instruction_docs(self) -> None:
        write(self.fx.project / "AGENTS.md", "# Project\n\nBefore coding read docs/setup.md.\n")
        policy = run_policy(self.fx.registry(), self.fx.config())
        hits = [item for item in policy["findings"] if item["rule"] == "naked-pointer"]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["severity"], "medium")
        self.assertEqual(hits[0]["evidence"]["paths"], ["docs/setup.md"])
        self.assertEqual(policy["stats"]["naked_pointers"], 1)

    def test_waivers_silence_only_the_named_rule_and_path(self) -> None:
        write(
            self.fx.hub / "hub.yaml",
            "name: Test Hub\nschema: 1\nprofile: full\n"
            "doctor:\n"
            "  waivers:\n"
            "    - rule: broken-pointer\n"
            f"      path: {self.fx.project}\n"
            "      reason: upstream-owned AGENTS.md\n",
        )
        policy = run_policy(self.fx.registry(), self.fx.config())
        rules = {item["rule"] for item in policy["findings"]}
        self.assertNotIn("broken-pointer", rules)
        self.assertIn("misplaced-artifact", rules)
        self.assertEqual(len(policy["waived"]), 1)
        self.assertEqual(policy["waived"][0]["waiver_reason"], "upstream-owned AGENTS.md")

    def test_a_path_scoped_waiver_covers_only_the_findings_under_that_path(self) -> None:
        # the same rule fires inside the waived path (the project) and outside it (the hub index)
        write(self.fx.hub / "knowledge" / "README.md", "# Knowledge\n\n| `general/gone.md` |\n")
        write(
            self.fx.hub / "hub.yaml",
            "name: Test Hub\nschema: 1\n"
            "doctor:\n"
            "  waivers:\n"
            "    - rule: broken-pointer\n"
            f"      path: {self.fx.project}\n"
            "      reason: upstream-owned AGENTS.md\n",
        )
        policy = run_policy(self.fx.registry(), self.fx.config())
        kept = [item["path"] for item in policy["findings"] if item["rule"] == "broken-pointer"]
        self.assertEqual(kept, [str((self.fx.hub / "knowledge" / "README.md").resolve())])
        self.assertEqual(
            [item["path"] for item in policy["waived"]],
            [str((self.fx.project / "AGENTS.md").resolve())],
        )
        self.assertEqual(policy["waived"][0]["waiver_reason"], "upstream-owned AGENTS.md")

    def test_waiver_without_reason_fails_loud(self) -> None:
        write(
            self.fx.hub / "hub.yaml",
            "profile: full\ndoctor:\n  waivers:\n    - rule: broken-pointer\n",
        )
        with self.assertRaises(ValueError):
            run_policy(self.fx.registry(), self.fx.config())

    def test_chi_is_the_documented_weighted_sum(self) -> None:
        registry = {"scope": "machine", "topics": {"total": 10, "multi": 2}}
        stats = {
            "resident_bytes": 10_000,
            "skill_chars": 3_000,
            "agents_dirs_total": 10,
            "agents_dirs_compliant": 9,
            "agents_indexed": 9,
            "knowledge_total": 10,
            "knowledge_indexed": 8,
            "state_docs_total": 10,
            "state_docs_fresh": 6,
            "pointers_checked": 10,
            "pointers_valid": 5,
            "secret_total": 4,
            "secret_undeclared_outside": 1,
            "secret_in_git": 0,
            "secret_tracking_unknown": 0,
            "inline_bearers": 0,
            "governance_docs": 4,
        }
        metrics = compute_metrics(registry, {"stats": stats})
        self.assertEqual(metrics["scores"]["ssr"], 80.0)
        self.assertEqual(metrics["scores"]["rbr"], 100.0)
        self.assertEqual(metrics["scores"]["pcr"], 90.0)
        self.assertEqual(metrics["scores"]["icr"], 85.0)
        self.assertEqual(metrics["scores"]["frs"], 60.0)
        self.assertEqual(metrics["scores"]["phr"], 50.0)
        self.assertEqual(metrics["scores"]["sir"], 75.0)
        expected = (
            0.20 * 0.8
            + 0.15 * 1.0
            + 0.15 * 0.9
            + 0.15 * 0.85
            + 0.15 * 0.6
            + 0.10 * 0.5
            + 0.10 * 0.75
        ) * 100
        self.assertAlmostEqual(metrics["chi"], expected, delta=0.1)

    def test_filename_date_only_counts_a_leading_date(self) -> None:
        self.assertEqual(extract_filename_date(Path("2026-11-05-daily.md")), "2026-11-05")
        self.assertEqual(extract_filename_date(Path("20261101-1200-demo.md")), "2026-11-01")
        self.assertEqual(extract_filename_date(Path("ticket-20261105-notes.md")), "")
        self.assertEqual(extract_filename_date(Path("2026-13-45-nope.md")), "")

    def test_verified_date_ignores_prose_below_the_header(self) -> None:
        body = "\n".join(["# Doc", ""] + ["filler"] * 60 + ["见 old.md，最后更新：2020-01-01"])
        self.assertEqual(extract_verified_date(body), "")
        self.assertEqual(
            extract_verified_date("# Doc\n\n**最后更新**: 2026-02-01\n"), "2026-02-01"
        )

    def test_verified_date_accepts_single_and_double_quoted_values(self) -> None:
        for quoted in ("'2026-12-05'", '"2026-12-05"'):
            with self.subTest(quoted=quoted):
                self.assertEqual(extract_verified_date(f"# Doc\n\nupdated: {quoted}\n"), "2026-12-05")
                self.assertEqual(extract_verified_date(f"# Doc\n\nverified_at: {quoted}\n"), "2026-12-05")
                self.assertEqual(
                    extract_verified_date(f"# Doc\n\n**最后更新**: {quoted}\n"), "2026-12-05"
                )

    def test_directory_pointers_are_checked(self) -> None:
        self.assertEqual(extract_pointers("见 `knowledge/general/`"), ["knowledge/general/"])

    def test_registered_outside_credentials_do_not_lower_sir(self) -> None:
        project = self.fx.tmp / "plain-project"
        write(project / "AGENTS.md", "# Plain\n")
        env_path = project / ".env"
        write(env_path, "TOKEN=x\n")
        write(
            self.fx.home / ".agents" / "credentials" / "registry.md",
            "# 凭据索引\n\n"
            "| ID | 归属 | 站点 | 账号 | 类型 | 存放位置 | 变量名 | 使用方 | 状态 |\n"
            "|---|---|---|---|---|---|---|---|---|\n"
            f"| t1 | company | Local | me | env | {env_path} | - | tool | canonical |\n",
        )
        config = ScanConfig(
            home=self.fx.home,
            hub=self.fx.hub,
            roots=[project],
            state_dir=self.fx.tmp / "plain-state",
            plugin_root=ROOT,
            max_depth=3,
            scope="project",
            now="2026-11-03T00:00:00+08:00",
        )
        registry = scan(config)
        policy = run_policy(registry, config)
        stats = policy["stats"]
        self.assertEqual(stats["secret_total"], 1)
        self.assertEqual(stats["secret_undeclared_outside"], 0)
        self.assertEqual(stats["secret_tracking_unknown"], 0)
        metrics = compute_metrics(registry, policy)
        self.assertEqual(metrics["scores"]["sir"], 50.0)

    def test_failed_git_probe_is_loud_and_fails_closed(self) -> None:
        registry = self.fx.registry()
        policy = run_policy(registry, self.fx.config())
        rules = {item["rule"] for item in policy["findings"]}
        self.assertIn("git-unavailable", rules)
        self.assertEqual(policy["stats"]["secret_tracking_unknown"], 1)
        self.assertEqual([project["git_state"] for project in registry["projects"]], ["error"])

    def test_a_credential_of_unknown_tracked_state_costs_sir(self) -> None:
        home = self.fx.tmp / "probe-home"
        registry_md = home / ".agents" / "credentials" / "registry.md"

        def declare(env_path: Path) -> None:
            write(
                registry_md,
                "# Registry\n\n"
                "| ID | scope | site | account | kind | locations | keys |\n"
                "|---|---|---|---|---|---|---|\n"
                f"| t1 | company | Local | me | env | {env_path} | - |\n",
            )

        def scores(project: Path) -> dict:
            config = ScanConfig(
                home=home,
                hub=None,
                roots=[project],
                state_dir=self.fx.tmp / "probe-state",
                plugin_root=ROOT,
                max_depth=3,
                now="2026-11-03T00:00:00+08:00",
            )
            registry = scan(config)
            return compute_metrics(registry, run_policy(registry, config))

        # git cannot answer for a bare .git directory: the one credential is registered
        # and not in git as far as anyone can tell, yet its tracked state is unverified
        unknown = self.fx.tmp / "unknown"
        write(unknown / "AGENTS.md", "# Plain\n")
        (unknown / ".git").mkdir(parents=True)
        env_path = unknown / ".env"
        write(env_path, "TOKEN=x\n")
        declare(env_path)
        metrics = scores(unknown)
        self.assertEqual(
            {key: metrics["raw"][key] for key in ("secret_total", "secret_undeclared_outside", "secret_in_git", "inline_bearers", "secret_tracking_unknown")},
            {"secret_total": 1, "secret_undeclared_outside": 0, "secret_in_git": 0, "inline_bearers": 0, "secret_tracking_unknown": 1},
        )
        self.assertEqual((metrics["metrics"]["sir"], metrics["scores"]["sir"]), (0.0, 0.0))
        self.assertIn("1 unverifiable", render_report({}, {"findings": [], "waived": [], "stats": {}}, metrics))

        # the same file in a repository git does answer for, untracked: verified clean
        verified = self.fx.tmp / "verified"
        write(verified / "AGENTS.md", "# Plain\n")
        subprocess.run(["git", "init", "-q", str(verified)], check=True)
        env_path = verified / ".env"
        write(env_path, "TOKEN=x\n")
        declare(env_path)
        metrics = scores(verified)
        self.assertEqual(metrics["raw"]["secret_tracking_unknown"], 0)
        self.assertEqual(metrics["scores"]["sir"], 100.0)

    def test_env_files_are_found_beyond_one_level(self) -> None:
        deep = self.fx.project / "server" / "config" / ".env"
        write(deep, "TOKEN=x\n")
        registry = self.fx.registry()
        paths = {item["path"] for item in registry["secrets"]["files"]}
        self.assertIn(str(deep), paths)

    def test_status_reports_the_snapshot_instead_of_mixing_a_stale_scan(self) -> None:
        state = self.fx.tmp / "status-state"
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"HOME": str(self.fx.home)}):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                first = cli.main(
                    ["scan", "--root", str(self.fx.workspace), "--hub", str(self.fx.hub), "--state-dir", str(state)]
                )
                second = cli.main(
                    ["status", "--root", str(self.fx.workspace), "--hub", str(self.fx.hub), "--state-dir", str(state)]
                )
        self.assertEqual(first, 0)
        self.assertEqual(second, 0)
        self.assertIn("cached registry", out.getvalue())

    def test_score_fail_under_gates_the_exit_code(self) -> None:
        state = self.fx.tmp / "gate-state"
        argv = ["score", "--root", str(self.fx.workspace), "--hub", str(self.fx.hub), "--state-dir", str(state), "--no-write"]
        with mock.patch.dict(os.environ, {"HOME": str(self.fx.home)}):
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                passing = cli.main(argv + ["--fail-under", "0"])
                failing = cli.main(argv + ["--fail-under", "100"])
        self.assertEqual(passing, 0)
        self.assertEqual(failing, 2)

    def test_workspace_container_is_not_scored_as_a_project(self) -> None:
        ws = self.fx.tmp / "ws"
        write(ws / "AGENTS.md", "# Workspace\n")
        write(ws / ".agents" / "plans" / "p.md", "# Plan\n")
        inner = ws / "inner"
        (inner / ".git").mkdir(parents=True)
        write(inner / "AGENTS.md", "# Inner\n")
        write(inner / ".agents" / "README.md", "# Index\n")
        for slot in ("plans", "wiki", "evidence", "skills", "tmp", "archive"):
            (inner / ".agents" / slot).mkdir(parents=True, exist_ok=True)
        config = ScanConfig(
            home=self.fx.home,
            hub=None,
            roots=[ws],
            state_dir=self.fx.tmp / "ws-state",
            plugin_root=ROOT,
            max_depth=3,
            scope="project",
            now="2026-11-03T00:00:00+08:00",
        )
        registry = scan(config)
        containers = [Path(p["path"]).name for p in registry["projects"] if p["container"]]
        self.assertEqual(containers, ["ws"])
        self.assertEqual(registry["summary"]["containers"], 1)
        policy = run_policy(registry, config)
        self.assertEqual(policy["stats"]["agents_dirs_total"], 1)
        self.assertEqual(policy["stats"]["agents_dirs_compliant"], 1)
        metrics = compute_metrics(registry, policy)
        self.assertEqual(metrics["scores"]["pcr"], 100.0)
        report = render_report(registry, policy, metrics)
        self.assertIn("Projects: **1** (workspace containers: 1)", report)

    def test_placement_reasons_are_reported(self) -> None:
        registry = self.fx.registry()
        policy = run_policy(registry, self.fx.config())
        stats = policy["stats"]
        self.assertEqual(stats["agents_dirs_total"], 1)
        self.assertEqual(stats["agents_dirs_compliant"], 0)
        self.assertEqual(
            stats["agents_dirs_missing_slots"]
            + stats["agents_dirs_missing_index"]
            + stats["agents_dirs_extra_entries"],
            stats["agents_dirs_total"] - stats["agents_dirs_compliant"],
        )
        metrics = compute_metrics(registry, policy)
        report = render_report(registry, policy, metrics)
        self.assertIn("0/1 compliant", report)

    def test_local_wiki_ignores_compatibility_symlinks(self) -> None:
        wiki = self.fx.home / ".agents" / "wiki"
        write(wiki / "code-standards" / "api.md", "# API\n")
        (wiki / "api-alias.md").symlink_to(wiki / "code-standards" / "api.md")
        names = [
            Path(item["path"]).name
            for item in scan_local_wiki(self.fx.home, {})
        ]
        self.assertIn("api.md", names)
        self.assertNotIn("api-alias.md", names)


class PlanValidationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="guster-plan-test-"))
        self.state = self.tmp / "state"
        self.home = self.tmp / "home"
        self.home.mkdir()

    def tearDown(self) -> None:
        import shutil

        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, {"HOME": str(self.home)}):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = cli.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_load_plan_rejects_non_object(self) -> None:
        path = self.tmp / "list-plan.json"
        write(path, "[]")
        with self.assertRaises(ValueError):
            load_plan(path)

    def test_preflight_reports_malformed_operations(self) -> None:
        errors = preflight({"operations": [{"kind": "move"}]})
        self.assertEqual(errors, ["op 1: move needs string field(s): src, dst"])
        errors = preflight({"operations": [{"kind": ["move"]}]})
        self.assertEqual(errors, ["op 1: missing operation kind"])

    def test_apply_reports_a_non_object_plan_without_a_traceback(self) -> None:
        path = self.tmp / "list-plan.json"
        write(path, "[]")
        code, _, err = self.run_cli(["apply", str(path), "--state-dir", str(self.state)])
        self.assertEqual(code, 1)
        self.assertIn("plan must be a JSON object", err)
        self.assertNotIn("Traceback", err)

    def test_apply_reports_a_malformed_operation_without_a_traceback(self) -> None:
        path = self.tmp / "bad-op.json"
        write(
            path,
            json.dumps(
                {
                    "id": "bad-op",
                    "title": "bad op",
                    "created_at": "2026-11-19T00:00:00+08:00",
                    "notes": "",
                    "version": 1,
                    "operations": [{"kind": "move"}],
                }
            ),
        )
        code, out, err = self.run_cli(["apply", str(path), "--state-dir", str(self.state)])
        self.assertEqual(code, 1)
        self.assertIn("move operation needs", err)
        self.assertNotIn("Traceback", err)

    def test_apply_reports_an_unreadable_plan_path(self) -> None:
        code, _, err = self.run_cli(["apply", str(self.tmp), "--state-dir", str(self.state)])
        self.assertEqual(code, 1)
        self.assertIn("cannot read plan", err)
        self.assertNotIn("Traceback", err)

    def test_apply_labels_a_refused_plan_as_failed(self) -> None:
        path = self.tmp / "refused-plan.json"
        write(
            path,
            json.dumps(
                {
                    "id": "refused",
                    "title": "refused plan",
                    "created_at": "2026-11-19T00:00:00+08:00",
                    "notes": "",
                    "version": 1,
                    "operations": [
                        {"kind": "move", "src": str(self.tmp / "missing"), "dst": str(self.tmp / "moved")}
                    ],
                }
            ),
        )
        code, out, _ = self.run_cli(
            ["apply", str(path), "--yes", "--state-dir", str(self.state)]
        )
        self.assertEqual(code, 4)
        self.assertIn("FAILED", out)
        self.assertNotIn("APPLIED", out)

    def test_apply_without_yes_stays_a_dry_run(self) -> None:
        target = self.state / "created"  # apply may only write inside its allowed bases
        path = self.tmp / "mkdir-plan.json"
        write(
            path,
            json.dumps(
                {
                    "id": "mkdir",
                    "title": "mkdir plan",
                    "created_at": "2026-11-19T00:00:00+08:00",
                    "notes": "",
                    "version": 1,
                    "operations": [{"kind": "mkdir", "path": str(target)}],
                }
            ),
        )
        code, out, _ = self.run_cli(["apply", str(path), "--state-dir", str(self.state)])
        self.assertEqual(code, 0)
        self.assertIn("DRY RUN", out)
        self.assertFalse(target.exists())

    def test_build_config_rejects_a_missing_root(self) -> None:
        missing = self.tmp / "missing-root"
        args = cli.build_parser().parse_args(
            ["scan", "--root", str(missing), "--state-dir", str(self.state)]
        )
        with mock.patch.dict(os.environ, {"HOME": str(self.home)}):
            with self.assertRaises(ValueError) as caught:
                cli.build_config(args)
        self.assertIn("workspace root does not exist", str(caught.exception))

    def test_build_config_rejects_a_corrupt_config(self) -> None:
        write(self.state / "config.json", "{broken")
        args = cli.build_parser().parse_args(["scan", "--state-dir", str(self.state)])
        with mock.patch.dict(os.environ, {"HOME": str(self.home)}):
            with self.assertRaises(ValueError) as caught:
                cli.build_config(args)
        self.assertIn("cannot read Guster config", str(caught.exception))


class ExtraSkillRootTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="guster-xroots-"))

    def tearDown(self) -> None:
        import shutil

        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_parses_extra_roots_from_env(self):
        alpha = self.tmp / "alpha"
        beta = self.tmp / "beta"
        alpha.mkdir()
        beta.mkdir()
        value = os.pathsep.join([f"alpha={alpha}", f"beta={beta}"])
        with mock.patch.dict(os.environ, {"GUSTER_EXTRA_SKILL_ROOTS": value}):
            roots = extra_skill_roots()
        self.assertEqual(roots, [("alpha", alpha), ("beta", beta)])

    def test_malformed_entries_fail_loud(self):
        for bad in ("oops", "=missing-name", "name="):
            with self.subTest(entry=bad):
                with mock.patch.dict(os.environ, {"GUSTER_EXTRA_SKILL_ROOTS": bad}):
                    with self.assertRaises(ValueError) as caught:
                        extra_skill_roots()
                self.assertIn("GUSTER_EXTRA_SKILL_ROOTS", str(caught.exception))
                self.assertIn("name=path", str(caught.exception))

    def test_missing_host_directory_fails_loud(self):
        gone = self.tmp / "gone"
        with mock.patch.dict(os.environ, {"GUSTER_EXTRA_SKILL_ROOTS": f"host={gone}"}):
            with self.assertRaises(ValueError) as caught:
                extra_skill_roots()
        self.assertIn("host 'host'", str(caught.exception))
        self.assertIn("does not exist", str(caught.exception))

    def test_empty_segments_stay_cosmetic(self):
        host = self.tmp / "host"
        host.mkdir()
        with mock.patch.dict(os.environ, {"GUSTER_EXTRA_SKILL_ROOTS": f":host={host}::"}):
            roots = extra_skill_roots()
        self.assertEqual(roots, [("host", host)])


class StructuredNoteHeaderTests(unittest.TestCase):
    """CTX-09: opt-in structured note headers (Obsidian properties convention)."""

    def setUp(self) -> None:
        self.fx = Fixture()

    def tearDown(self) -> None:
        self.fx.cleanup()

    def _note(self, rel: str, text: str) -> None:
        write(self.fx.hub / "knowledge" / "general" / rel, text)

    def _policy(self):
        return run_policy(self.fx.registry(), self.fx.config())

    def test_parse_note_header_variants(self) -> None:
        from guster.util import parse_note_header

        self.assertIsNone(parse_note_header("# No front-matter\n"))
        self.assertIsNone(parse_note_header("---\ntitle: x\n---\n"))  # no type: not opted in
        header = parse_note_header(
            "---\ntype: pointer\nupdated: 2026-11-09\ntags:\n- a\n- b\n---\n"
        )
        self.assertEqual(header["type"], "pointer")
        self.assertEqual(header["tags"], ["a", "b"])
        self.assertEqual(note_header_date(header), "2026-11-09")
        bad = parse_note_header("---\ntype: pointer\nupdated: 2026-11-09\n")
        self.assertTrue(bad and bad.get("_malformed"))  # fence never closed
        bad_line = parse_note_header("---\ntype: pointer\nnot a pair\n---\n")
        self.assertTrue(bad_line and bad_line.get("_malformed"))
        foam = parse_note_header('---\ntype: "[[pointer]]"\ndate: 2026-11-09\n---\n')
        self.assertEqual(foam["type"], "[[pointer]]")  # Foam-style link value accepted

    def test_well_formed_header_counts_and_passes(self) -> None:
        self._note(
            "card.md",
            "---\ntype: pointer\nupdated: 2026-11-09\n---\n\n# Card\n\n"
            "Truth: [a note](a.md).\n",
        )
        policy = self._policy()
        self.assertGreaterEqual(policy["stats"]["note_headers_total"], 1)
        self.assertFalse(
            [f for f in policy["findings"] if f["rule"] == "note-header-malformed"]
        )

    def test_header_without_date_is_malformed(self) -> None:
        self._note("nodate.md", "---\ntype: fact\n---\n\n# No date\n")
        policy = self._policy()
        hits = [
            f for f in policy["findings"]
            if f["rule"] == "note-header-malformed" and "nodate.md" in f["path"]
        ]
        self.assertEqual(len(hits), 1)
        self.assertIn("date", hits[0]["message"])

    def test_structured_note_body_links_join_pointer_scan(self) -> None:
        self._note(
            "deadlink.md",
            "---\ntype: pointer\nupdated: 2026-11-09\n---\n\n# Dead\n\n"
            "Truth: [missing](./missing.md).\n",
        )
        policy = self._policy()
        hits = [
            f for f in policy["findings"]
            if f["rule"] == "broken-pointer" and "deadlink.md" in f["path"]
        ]
        self.assertEqual(len(hits), 1)

    def test_plain_note_without_header_stays_untouched(self) -> None:
        self._note("plain.md", "# Plain prose\n\nMentions nope/missing.md path?\n")
        policy = self._policy()
        self.assertFalse(
            [f for f in policy["findings"] if "plain.md" in f.get("path", "")]
        )

    def test_parse_note_header_opt_in_wins_over_malformed(self) -> None:
        from guster.util import parse_note_header

        # CTX-09: no type: declared -> not opted in -> None, never malformed,
        # whatever the fence looks like (legacy prose notes must stay silent).
        for text in (
            "---\ntitle: x\n",                              # fence never closed
            "---\nsome prose here\nmore prose\n---\n",      # prose inside the fence
            "----\ntitle: x\n----\n",                       # four-dash opener is no fence
            "----\ntype: pointer\n----\n",                  # same, even with a type line
            "---\nplain prose line\n---\n",                 # non key:value line
        ):
            self.assertIsNone(parse_note_header(text), text)
        # Opted-in headers keep reporting malformedness.
        bad = parse_note_header("---\ntype: pointer\nupdated: 2026-11-09\n")
        self.assertTrue(bad and bad.get("_malformed"))
        bad = parse_note_header("---\ntype: pointer\nnot a pair\n---\n")
        self.assertTrue(bad and bad.get("_malformed"))

    def test_prose_fence_note_without_type_is_not_flagged(self) -> None:
        self._note("prose.md", "---\nsome prose here\nmore prose\n---\n\n# Prose\n")
        policy = self._policy()
        self.assertFalse(
            [f for f in policy["findings"] if f["rule"] == "note-header-malformed"]
        )
        self.assertEqual(policy["stats"].get("note_headers_total", 0), 0)

    def test_parse_note_header_supports_block_scalars(self) -> None:
        from guster.util import parse_note_header

        literal = parse_note_header(
            "---\ntype: pointer\nupdated: |\n  2026-11-11\n---\n\nbody\n"
        )
        self.assertIsNotNone(literal)
        self.assertEqual(literal["updated"], "2026-11-11")
        self.assertEqual(note_header_date(literal), "2026-11-11")
        folded = parse_note_header("---\ntype: pointer\nupdated: >\n  2026-11-11\n---\n")
        self.assertEqual(folded["updated"], "2026-11-11")

    def test_block_scalar_note_counts_and_passes(self) -> None:
        self._note(
            "block.md",
            "---\ntype: pointer\nupdated: |\n  2026-11-09\n---\n\n# Block\n\n"
            "Truth: [a note](a.md).\n",
        )
        policy = self._policy()
        self.assertGreaterEqual(policy["stats"]["note_headers_total"], 1)
        self.assertFalse(
            [f for f in policy["findings"] if f["rule"] == "note-header-malformed"]
        )

    def test_parse_note_header_accepts_metadata_keys(self) -> None:
        from guster.util import parse_note_header

        header = parse_note_header(
            "---\n"
            "type: pointer\n"
            "name: deploy-runbook\n"
            "description: How this repo ships to production\n"
            "superseded_by: notes/deploy-v1.md\n"
            "updated: 2026-11-14\n"
            "---\n"
        )
        self.assertEqual(header["name"], "deploy-runbook")
        self.assertEqual(header["description"], "How this repo ships to production")
        self.assertEqual(header["superseded_by"], "notes/deploy-v1.md")
        self.assertEqual(note_header_date(header), "2026-11-14")

    def test_metadata_keys_note_passes_clean(self) -> None:
        self._note(
            "meta.md",
            "---\n"
            "type: pointer\n"
            "name: deploy-runbook\n"
            "description: How this repo ships to production\n"
            "updated: 2026-11-14\n"
            "superseded_by: notes/deploy-v1.md\n"
            "---\n\n# Meta\n\nTruth: [a note](a.md).\n",
        )
        write(
            self.fx.hub / "knowledge" / "README.md",
            "# Knowledge\n\n| a |\n|---|\n| `general/a.md` |\n"
            "| `general/meta.md` |\n",
        )
        policy = self._policy()
        self.assertGreaterEqual(policy["stats"]["note_headers_total"], 1)
        self.assertFalse(
            [f for f in policy["findings"] if "meta.md" in f.get("path", "")]
        )

    def test_superseded_by_stays_out_of_pointer_scan(self) -> None:
        self._note(
            "superseded.md",
            "---\n"
            "type: pointer\n"
            "updated: 2026-11-14\n"
            "superseded_by: general/deploy-v1.md\n"
            "---\n\n# Superseded\n\nTruth: [a note](a.md).\n",
        )
        policy = self._policy()
        hits = [
            f for f in policy["findings"]
            if f["rule"] in {"broken-pointer", "naked-pointer"}
            and "superseded.md" in f.get("path", "")
        ]
        self.assertFalse(hits)

    def test_backtick_superseded_by_stays_out_of_pointer_scan(self) -> None:
        # Backticks make the value a code span the scan would otherwise pick
        # up; front-matter is metadata, so the spelling must not matter.
        self._note(
            "superseded.md",
            "---\n"
            "type: pointer\n"
            "updated: 2026-11-14\n"
            "superseded_by: `~/.agents/tmp/gone-deploy.md`\n"
            "---\n\n# Superseded\n\nTruth: [a note](a.md).\n",
        )
        policy = self._policy()
        hits = [
            f for f in policy["findings"]
            if f["rule"] in {"broken-pointer", "naked-pointer"}
            and "superseded.md" in f.get("path", "")
        ]
        self.assertFalse(hits)



class DeclarativeHubZoneTests(unittest.TestCase):
    """Schema-2 hubs and machine zones: declared, not prescribed."""

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="guster-decl-"))
        self.hub = self.tmp / "hub"
        self.state = self.tmp / "state"
        self.home = self.tmp / "home"
        self.home.mkdir()
        init_hub(self.hub, self.state, yes=True, dry_run=False)

    def tearDown(self) -> None:
        import shutil

        shutil.rmtree(self.tmp, ignore_errors=True)

    def _manifest(self) -> Path:
        return self.hub / "hub.yaml"

    def _scan_config(self, **overrides) -> ScanConfig:
        values = dict(
            home=self.home,
            hub=self.hub,
            roots=[],
            state_dir=self.state,
            plugin_root=ROOT,
            max_depth=3,
            now="2026-11-14T00:00:00+08:00",
        )
        values.update(overrides)
        return ScanConfig(**values)

    def test_schema2_hub_without_tools_validates(self) -> None:
        manifest = self._manifest().read_text(encoding="utf-8")
        self.assertIn("schema_version: 2", manifest)
        manifest = "\n".join(
            line for line in manifest.splitlines() if not line.startswith("  tools:")
        )
        self._manifest().write_text(manifest, encoding="utf-8")
        info = validate_hub(self.hub)
        self.assertTrue(info["ok"], info["errors"])
        self.assertNotIn("tools", info["paths"])

    def test_schema2_external_tools_section(self) -> None:
        external = self.tmp / "external-tools"
        write(external / "README.md", "# External tools\n")
        write(external / "wrench" / "AGENTS.md", "# Wrench\n")
        write(external / "wrench" / "README.md", "# Wrench readme\n")
        manifest = self._manifest().read_text(encoding="utf-8").replace(
            "  tools: tools", f"  tools: {external}"
        )
        self._manifest().write_text(manifest, encoding="utf-8")
        info = validate_hub(self.hub)
        self.assertTrue(info["ok"], info["errors"])
        # External sections belong to the machine view: a hub-scoped run
        # filters artifacts it cannot raise findings about.
        registry = scan(self._scan_config())
        tool_paths = [
            item["path"]
            for item in registry["artifacts"]
            if item.get("kind") == "tool" and item.get("scope") == "project"
        ]
        self.assertTrue(any(path.startswith(str(external.resolve())) for path in tool_paths))

    def test_schema2_missing_core_section_rejected(self) -> None:
        manifest = self._manifest().read_text(encoding="utf-8")
        manifest = "\n".join(
            line for line in manifest.splitlines() if not line.startswith("  knowledge:")
        )
        self._manifest().write_text(manifest, encoding="utf-8")
        info = validate_hub(self.hub)
        self.assertFalse(info["ok"])
        self.assertTrue(any("knowledge" in item for item in info["errors"]))

    def test_machine_zone_light_scan_governs_without_slots(self) -> None:
        zone = self.tmp / "zones" / "tools"
        write(
            zone / "common" / "hammer" / "AGENTS.md",
            "# Hammer\n\nSee ~/zones/tools/common/hammer/gone.md for details.\n",
        )
        write(zone / "common" / "hammer" / "README.md", "# Hammer readme\n")
        write(zone / "company" / "saw" / "README.md", "# Saw readme\n")
        write(zone / "company" / "saw" / ".env", "TOKEN=not-a-real-token\n")
        config = self._scan_config(
            zones=[{"path": str(zone), "profile": "light"}],
        )
        registry = scan(config)
        self.assertEqual(registry["zones"][0]["tools"], 2)
        zone_artifacts = [
            item for item in registry["artifacts"] if item.get("scope") == "zone"
        ]
        self.assertEqual(len(zone_artifacts), 3)
        secret_paths = {item["path"] for item in registry["secrets"]["files"]}
        self.assertTrue(any(path.endswith("saw/.env") for path in secret_paths))
        policy = run_policy(registry, config)
        reached = [
            item
            for item in policy["findings"]
            if item["rule"] == "naked-pointer" and "hammer" in item["path"]
        ]
        self.assertTrue(
            reached,
            "zone entry docs must reach pointer checks: the naked ~/path in the "
            "AGENTS.md is only findable if the zone artifact was scanned",
        )

    def test_default_roots_uses_generic_candidates_without_home_fallback(self) -> None:
        (self.home / "IdeaProjects").mkdir()
        self.assertEqual(default_roots(self.home), [])
        (self.home / "code").mkdir()
        (self.home / "dev").mkdir()
        self.assertEqual([root.name for root in default_roots(self.home)], ["code", "dev"])
        (self.home / "Projects").mkdir()
        self.assertEqual(
            [root.name for root in default_roots(self.home)],
            ["Projects", "code", "dev"],
        )

    def test_zone_config_fails_loud_on_missing_path(self) -> None:
        from argparse import Namespace

        self.state.mkdir(parents=True, exist_ok=True)
        (self.state / "config.json").write_text(
            json.dumps({"zones": [{"path": str(self.tmp / "nope"), "profile": "light"}]}),
            encoding="utf-8",
        )
        args = Namespace(hub=None, root=[], scope="auto", state_dir=str(self.state))
        with self.assertRaises(ValueError):
            cli.build_config(args)



class FirstRunCoreCommandTests(unittest.TestCase):
    """0.9.0 phase 1: first-run detection, config discipline, check/zones."""

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="guster-p1-"))
        self.home = self.tmp / "home"
        self.code = self.home / "code"
        self.proj = self.code / "app"
        (self.proj / ".git").mkdir(parents=True)
        write(self.proj / "AGENTS.md", "# App\n")
        write(self.proj / ".agents" / "README.md", "# Index\n")
        self.state = self.tmp / "state"

    def tearDown(self) -> None:
        import shutil

        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_cli(self, argv, home=None):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, {"HOME": str(home or self.home)}):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = cli.main(argv)
        return code, out.getvalue(), err.getvalue()

    def write_config(self, payload) -> None:
        self.state.mkdir(parents=True, exist_ok=True)
        (self.state / "config.json").write_text(json.dumps(payload), encoding="utf-8")

    def scan_state(self):
        return self.run_cli(["scan", "--state-dir", str(self.state)])

    def test_first_run_status_auto_scans_code_with_banner(self) -> None:
        code, out, err = self.run_cli(["status", "--state-dir", str(self.state)])
        self.assertEqual(code, 0, err)
        self.assertIn(f"workspaces: {self.code}", out)
        self.assertIn("auto-scanning", out)
        self.assertIn("`guster init`", out)
        self.assertIn("no hub attached", out)
        code, out, _ = self.run_cli(["status", "--json", "--state-dir", str(self.state)])
        data = json.loads(out)
        self.assertEqual(data["registry"]["workspaces"], [str(self.code)])

    def test_export_json_writes_only_the_json_report(self) -> None:
        code, _, err = self.run_cli(
            ["export", "--format", "json", "--state-dir", str(self.state)]
        )
        self.assertEqual(code, 0, err)
        self.assertTrue((self.state / "context-health.json").is_file())
        self.assertFalse((self.state / "context-health.md").exists())
        data = json.loads((self.state / "context-health.json").read_text(encoding="utf-8"))
        self.assertIn("metrics", data)

    def test_export_md_default_writes_only_the_markdown_report(self) -> None:
        code, _, err = self.run_cli(["export", "--state-dir", str(self.state)])
        self.assertEqual(code, 0, err)
        self.assertTrue((self.state / "context-health.md").is_file())
        self.assertFalse((self.state / "context-health.json").exists())

    def test_zero_candidates_fail_loud_and_point_to_init(self) -> None:
        bare = self.tmp / "bare-home"
        bare.mkdir()
        code, _, err = self.run_cli(
            ["status", "--state-dir", str(self.tmp / "bare-state")], home=bare
        )
        self.assertEqual(code, 1)
        self.assertIn("guster init --root", err)
        self.assertFalse((self.tmp / "bare-state" / "registry.json").exists())

    def test_roots_string_config_is_a_type_error_not_per_character(self) -> None:
        self.write_config({"version": 1, "roots": str(self.code)})
        code, _, err = self.scan_state()
        self.assertEqual(code, 1)
        self.assertIn("must be a list", err)
        self.assertFalse((self.state / "registry.json").exists())

    def test_roots_bad_shapes_fail_loud(self) -> None:
        cases = [
            ({"roots": []}, "at least one"),
            ({"roots": [str(self.tmp / "gone")]}, "does not exist"),
            ({"roots": ["relative/dir"]}, "absolute"),
            ({"roots": [123]}, "non-empty strings"),
            ({"roots": [str(self.code)], "hub": str(self.tmp / "gone-hub")}, "hub directory does not exist"),
        ]
        for payload, needle in cases:
            with self.subTest(payload=payload):
                self.write_config({"version": 1, **payload})
                code, _, err = self.scan_state()
                self.assertEqual(code, 1, err)
                self.assertIn(needle, err)
                self.assertFalse((self.state / "registry.json").exists())

    def test_non_object_config_fails_loud(self) -> None:
        self.state.mkdir(parents=True, exist_ok=True)
        (self.state / "config.json").write_text("[1]", encoding="utf-8")
        code, _, err = self.scan_state()
        self.assertEqual(code, 1)
        self.assertIn("must be a JSON object", err)

    def test_check_runs_the_full_chain_and_carries_doctor_exit(self) -> None:
        code, out, err = self.run_cli(
            ["check", "--root", str(self.proj), "--scope", "project", "--state-dir", str(self.state)]
        )
        self.assertEqual(code, 2, err)  # fake .git dir -> git-unavailable HIGH
        self.assertIn("# Guster Context Health", out)
        self.assertIn("Recent trend:", out)
        for name in ("registry.json", "findings.json", "metrics.jsonl"):
            self.assertTrue((self.state / name).is_file(), name)

    def test_check_clean_project_returns_zero(self) -> None:
        import subprocess

        clean = self.tmp / "clean" / "app"
        write(clean / "AGENTS.md", "# Clean\n")
        write(clean / ".agents" / "README.md", "# Index\n")
        for slot in ("plans", "wiki", "evidence", "skills", "tmp", "archive"):
            (clean / ".agents" / slot).mkdir(parents=True)
        subprocess.run(["git", "init", "-q", str(clean)], check=True)
        subprocess.run(["git", "-C", str(clean), "add", "-A"], check=True)
        subprocess.run(
            ["git", "-C", str(clean), "-c", "user.email=t@example.com", "-c", "user.name=t",
             "commit", "-q", "-m", "init"],
            check=True,
        )
        code, out, err = self.run_cli(
            ["check", "--root", str(clean), "--scope", "project", "--state-dir", str(self.state)]
        )
        self.assertEqual(code, 0, out + err)

    def test_link_subcommand_is_gone(self) -> None:
        with self.assertRaises(SystemExit) as caught:
            self.run_cli(["link", "--state-dir", str(self.state)])
        self.assertEqual(caught.exception.code, 2)

    def test_score_headline_shows_dim_coverage_without_a_duplicate_block(self) -> None:
        code, out, err = self.run_cli(
            ["score", "--root", str(self.proj), "--scope", "project", "--state-dir", str(self.state)]
        )
        self.assertEqual(code, 0, err)
        self.assertRegex(out, r"Guster Context Health: [0-9.]+ / 100 \(\d/5 dims scored\)")
        self.assertNotIn("CHI ", out)  # the per-dim list above must not be repeated
        self.assertRegex(out, r"Definitions & targets: \S*skills/guster/reference/metrics\.md")
        self.assertNotIn("None", out)

    def test_score_trend_renders_na_for_null_chi_snapshots(self) -> None:
        self.state.mkdir(parents=True, exist_ok=True)
        (self.state / "metrics.jsonl").write_text(
            '{"at": "2026-01-01T00:00:00+08:00", "chi": null}\n', encoding="utf-8"
        )
        code, out, err = self.run_cli(
            [
                "score",
                "--root",
                str(self.proj),
                "--scope",
                "project",
                "--state-dir",
                str(self.state),
                "--no-write",
                "--trend",
            ]
        )
        self.assertEqual(code, 0, err)
        self.assertIn("CHI n/a", out)
        self.assertNotIn("None", out)

    def test_init_home_dry_run_lists_the_files_it_would_create(self) -> None:
        fresh = self.tmp / "dry-init-state"
        code, out, err = self.run_cli(
            ["init", "--root", str(self.code), "--state-dir", str(fresh)]
        )
        self.assertEqual(code, 0, err)
        self.assertIn("DRY RUN: init", out)
        self.assertIn(f"mkdir {fresh}", out)
        self.assertIn(f"write {fresh / 'config.json'}", out)
        self.assertFalse((fresh / "config.json").exists())

    def test_zones_add_list_remove_roundtrip(self) -> None:
        zone = self.tmp / "tools-zone"
        write(zone / "hammer" / "AGENTS.md", "# Hammer\n")
        code, out, err = self.run_cli(["zones", "add", str(zone), "--state-dir", str(self.state)])
        self.assertEqual(code, 0, err)
        config = json.loads((self.state / "config.json").read_text(encoding="utf-8"))
        self.assertEqual(config["zones"], [{"path": str(zone)}])

        code, out, _ = self.run_cli(["zones", "list", "--state-dir", str(self.state)])
        self.assertEqual(code, 0)
        self.assertIn(str(zone), out)
        self.assertNotIn("profile", out)
        self.assertIn("tools=1", out)

        code, out, _ = self.run_cli(["scan", "--json", "--state-dir", str(self.state)])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["zones"][0]["tools"], 1)

        code, _, err = self.run_cli(["zones", "add", str(zone), "--state-dir", str(self.state)])
        self.assertEqual(code, 1)
        self.assertIn("already configured", err)
        code, _, err = self.run_cli(
            ["zones", "add", str(self.tmp / "nope"), "--state-dir", str(self.state)]
        )
        self.assertEqual(code, 1)
        self.assertIn("does not exist", err)

        code, out, _ = self.run_cli(["zones", "remove", str(zone), "--state-dir", str(self.state)])
        self.assertEqual(code, 0)
        config = json.loads((self.state / "config.json").read_text(encoding="utf-8"))
        self.assertNotIn("zones", config)
        code, _, err = self.run_cli(["zones", "remove", str(zone), "--state-dir", str(self.state)])
        self.assertEqual(code, 1)
        self.assertIn("not configured", err)

    def test_zones_empty_list_is_quiet(self) -> None:
        code, out, err = self.run_cli(["zones", "list", "--state-dir", str(self.state)])
        self.assertEqual(code, 0, err)
        self.assertIn("no zones configured", out)

    def test_no_hub_status_exits_zero(self) -> None:
        code, out, err = self.run_cli(["hub", "status", "--state-dir", str(self.state)])
        self.assertEqual(code, 0, err)
        self.assertIn("no hub attached", out)
        code, out, _ = self.run_cli(["hub", "status", "--json", "--state-dir", str(self.state)])
        self.assertEqual(json.loads(out), {"attached": False, "hub": None})

    def test_hub_status_after_init_reports_manifest(self) -> None:
        hub = self.tmp / "hub"
        hub_state = self.tmp / "hub-state"
        init_hub(hub, hub_state, yes=True, dry_run=False)
        code, out, err = self.run_cli(["hub", "status", "--state-dir", str(hub_state)])
        self.assertEqual(code, 0, err)
        self.assertIn("Checks: OK", out)
        self.assertNotIn("(missing)", out)
        self.assertNotIn("profile", out)

    def test_hub_attach_hints_a_rescan(self) -> None:
        hub = self.tmp / "hint-hub"
        hub_state = self.tmp / "hint-state"
        init_hub(hub, hub_state, yes=True, dry_run=False)
        code, out, err = self.run_cli(
            ["hub", "attach", "--path", str(hub), "--state-dir", str(hub_state)]
        )
        self.assertEqual(code, 0, err)
        self.assertIn("run `guster scan` to refresh", out)

    def test_hub_init_defaults_to_a_generic_path(self) -> None:
        code, out, err = self.run_cli(["hub", "init", "--yes", "--state-dir", str(self.state)])
        self.assertEqual(code, 0, err)
        self.assertTrue((self.home / "guster-hub" / "hub.yaml").is_file())
        self.assertFalse((self.home / "IdeaProjects").exists())

    def test_validate_hub_wording_says_absent(self) -> None:
        empty = self.tmp / "empty-hub"
        empty.mkdir()
        info = validate_hub(empty)
        self.assertFalse(info["ok"])
        self.assertTrue(any("absent" in item for item in info["errors"]))
        self.assertFalse(any("missing" in item for item in info["errors"]))

    def test_scoped_status_labels_the_state_dir(self) -> None:
        code, out, err = self.run_cli(["status", "--root", str(self.proj)])
        self.assertEqual(code, 0, err)
        self.assertRegex(out, r"scope: project \(state: .*/\.agents/guster/scoped/[0-9a-f]{10}\)")
        code, out, _ = self.run_cli(["status", "--root", str(self.proj), "--json"])
        data = json.loads(out)
        self.assertEqual(data["scope"], "project")
        self.assertIn("/scoped/", data["state_dir"])

    def test_init_project_dry_run_lists_the_missing_tree(self) -> None:
        target = (self.tmp / "no" / "such" / "deep" / "proj").resolve()
        code, out, err = self.run_cli(
            ["init", "--project", str(target), "--state-dir", str(self.state)]
        )
        self.assertEqual(code, 0, err)
        self.assertIn("will be created", out)
        for missing in (target.parent.parent, target.parent, target):
            self.assertIn(str(missing), out)
        self.assertIn("DRY RUN: init", out)
        # six mkdir and two write operations, each listed exactly once
        listed = [
            line.strip() for line in out.splitlines() if ". mkdir " in line or ". write " in line
        ]
        self.assertEqual(len(listed), 8)
        self.assertEqual(len(set(listed)), 8)
        self.assertIn(f"1. mkdir {target / '.agents' / 'plans'}", listed)
        self.assertFalse(target.exists())

    def test_bare_init_pins_detected_roots_and_requires_root_when_empty(self) -> None:
        code, out, err = self.run_cli(["init", "--yes", "--state-dir", str(self.state)])
        self.assertEqual(code, 0, err)
        config = json.loads((self.state / "config.json").read_text(encoding="utf-8"))
        self.assertEqual(config["roots"], [str(self.code.resolve())])

        bare = self.tmp / "bare-home"
        bare.mkdir()
        code, _, err = self.run_cli(
            ["init", "--yes", "--state-dir", str(self.tmp / "bare2-state")], home=bare
        )
        self.assertEqual(code, 1)
        self.assertIn("--root", err)

        fresh_state = self.tmp / "rooted-state"
        code, out, err = self.run_cli(
            ["init", "--yes", "--root", str(self.code), "--state-dir", str(fresh_state)]
        )
        self.assertEqual(code, 0, err)
        config = json.loads((fresh_state / "config.json").read_text(encoding="utf-8"))
        self.assertEqual(config["roots"], [str(self.code)])

    def test_doctor_report_shows_first_run_banner(self) -> None:
        code, out, err = self.run_cli(["doctor", "--state-dir", str(self.state)])
        self.assertEqual(code, 2, err)
        self.assertIn("**Unconfigured:** auto-scanning", out)
        self.assertIn("`guster init`", out)
        self.assertIn("**No hub attached**", out)


class DataAndConcurrencyTests(unittest.TestCase):
    """0.9.0 phase 2: atomic writes, state lock, ids, TOCTOU, freshness ladder."""

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="guster-p2-"))
        self.home = self.tmp / "home"
        self.home.mkdir()
        self.state = self.tmp / "state"

    def tearDown(self) -> None:
        import shutil

        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, {"HOME": str(self.home)}):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = cli.main(argv)
        return code, out.getvalue(), err.getvalue()

    def make_project(self, *parts, git=False, plan_text="# Plan\n") -> Path:
        project = self.tmp.joinpath(*parts)
        write(project / "AGENTS.md", "# App\n")
        write(project / ".agents" / "README.md", "# Index\n")
        write(project / ".agents" / "plans" / "plan.md", plan_text)
        if git:
            (project / ".git").mkdir(parents=True)
        return project

    def scan_config(self, roots, scope="project", state=None):
        return ScanConfig(
            home=self.home,
            hub=None,
            roots=roots,
            state_dir=state or (self.tmp / "scan-state"),
            plugin_root=ROOT,
            max_depth=3,
            scope=scope,
            now="2026-11-14T00:00:00+08:00",
        )

    def test_concurrent_writers_and_reader_never_tear_the_registry(self):
        import subprocess
        import sys

        from guster.util import save_json

        state = self.tmp / "con-state"
        state.mkdir(parents=True)
        target = state / "registry.json"
        blob = "x" * 40_000
        save_json(target, {"writer": "init", "seq": 0, "blob": ""})
        writer_src = (
            "import sys\n"
            "from pathlib import Path\n"
            f"sys.path.insert(0, {str(ROOT / 'src')!r})\n"
            "from guster.util import save_json\n"
            f"target = Path({str(target)!r})\n"
            f"blob = {blob!r}\n"
            "for seq in range(200):\n"
            "    save_json(target, {'writer': sys.argv[1], 'seq': seq, 'blob': blob})\n"
        )
        stop = self.tmp / "reader-stop.flag"
        reader_src = (
            "import json, sys, time\n"
            "from pathlib import Path\n"
            f"target = Path({str(target)!r})\n"
            f"stop = Path({str(stop)!r})\n"
            "deadline = time.time() + 30\n"
            "reads = 0\n"
            "while time.time() < deadline:\n"
            "    payload = json.loads(target.read_text(encoding='utf-8'))\n"
            "    assert payload['writer'] in ('init', 'A', 'B'), payload['writer']\n"
            "    assert len(payload['blob']) in (0, 40000), len(payload['blob'])\n"
            "    reads += 1\n"
            "    if stop.exists():\n"
            "        break\n"
            "print(reads)\n"
        )
        writers = [
            subprocess.Popen([sys.executable, "-c", writer_src, who])
            for who in ("A", "B")
        ]
        reader = subprocess.Popen([sys.executable, "-c", reader_src], stdout=subprocess.PIPE, text=True)
        for writer in writers:
            self.assertEqual(writer.wait(timeout=60), 0)
        stop.write_text("done", encoding="utf-8")
        reader_out = reader.communicate(timeout=60)
        self.assertEqual(reader.returncode, 0, reader_out)
        self.assertGreater(int(reader_out[0].strip()), 0)
        final = json.loads(target.read_text(encoding="utf-8"))
        self.assertIn(final["writer"], ("A", "B"))
        self.assertEqual(len(final["blob"]), 40_000)

    def test_state_lock_serializes_concurrent_processes(self):
        import subprocess
        import sys
        import time

        from guster.util import state_lock

        state = self.tmp / "lock-state"
        flag = self.tmp / "lock-held.flag"
        holder_src = (
            "import sys, time\n"
            "from pathlib import Path\n"
            f"sys.path.insert(0, {str(ROOT / 'src')!r})\n"
            "from guster.util import state_lock\n"
            f"with state_lock(Path({str(state)!r})):\n"
            f"    Path({str(flag)!r}).write_text('held')\n"
            "    time.sleep(1.5)\n"
        )
        holder = subprocess.Popen([sys.executable, "-c", holder_src])
        deadline = time.monotonic() + 10
        while not flag.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertTrue(flag.exists(), "holder never acquired the lock")
        started = time.monotonic()
        with state_lock(state):
            waited = time.monotonic() - started
        self.assertGreaterEqual(waited, 0.8, "lock acquisition should block until the holder releases")
        self.assertEqual(holder.wait(timeout=10), 0)

    def test_doctor_and_score_no_write_leave_no_state_files(self):
        project = self.make_project("nw", "app", git=True, plan_text="# Plan\n\n**最后更新**: 2026-11-01\n")
        code, _, err = self.run_cli(
            ["doctor", "--no-write", "--root", str(project), "--scope", "project", "--state-dir", str(self.state)]
        )
        self.assertEqual(code, 2, err)  # fake .git dir -> git-unavailable HIGH
        code, _, err = self.run_cli(
            ["score", "--no-write", "--root", str(project), "--scope", "project", "--state-dir", str(self.state)]
        )
        self.assertEqual(code, 0, err)
        for name in ("registry.json", "findings.json", "metrics.jsonl"):
            self.assertFalse((self.state / name).exists(), name)

    def test_corrupt_registry_warns_then_rescans(self):
        project = self.make_project("cr", "app", plan_text="# Plan\n\n**最后更新**: 2026-11-01\n")
        self.state.mkdir(parents=True, exist_ok=True)
        (self.state / "registry.json").write_text("{broken", encoding="utf-8")
        argv = ["status", "--root", str(project), "--scope", "project", "--state-dir", str(self.state)]
        code, _, err = self.run_cli(argv)
        self.assertEqual(code, 0, err)
        self.assertIn("corrupt", err)
        data = json.loads((self.state / "registry.json").read_text(encoding="utf-8"))
        self.assertIn("generated_at", data)

        (self.state / "registry.json").unlink()
        code, _, err = self.run_cli(argv)
        self.assertEqual(code, 0, err)
        self.assertNotIn("corrupt", err)

        (self.state / "registry.json").write_text("[]", encoding="utf-8")
        code, _, err = self.run_cli(argv)
        self.assertEqual(code, 0, err)
        self.assertIn("not a JSON object", err)

    def test_same_name_projects_get_distinct_ids(self):
        from guster.discover import unique_project_id

        first = unique_project_id("app", Path("/ws/a/app"))
        second = unique_project_id("app", Path("/ws/b/app"), {first})
        self.assertEqual(first, "app")
        self.assertRegex(second, r"^app-[0-9a-f]{8}$")

        ws = self.tmp / "groups"
        for group in ("a", "b"):
            self.make_project(
                "groups", group, "app", git=True, plan_text="# Plan\n\n**最后更新**: 2026-11-01\n"
            )
        registry = scan(self.scan_config([ws], scope="group"))
        ids = [project["id"] for project in registry["projects"]]
        self.assertEqual(len(ids), 2)
        self.assertEqual(len(set(ids)), 2, "project:{id} keys must not overwrite each other")
        plans = [item for item in registry["artifacts"] if item["kind"] == "plan"]
        self.assertEqual(len({item["project"] for item in plans}), 2)

    def test_zero_commit_repo_is_not_git_unavailable(self):
        import subprocess

        from guster.util import git_last_commit_dates

        project = self.make_project("fresh", "app", plan_text="# Plan\n")
        subprocess.run(["git", "init", "-q", str(project)], check=True)
        self.assertEqual(git_last_commit_dates(project), ({}, None))
        registry = scan(self.scan_config([project]))
        self.assertEqual(registry["projects"][0]["git_state"], "ok")
        policy = run_policy(registry, self.scan_config([project]))
        self.assertNotIn("git-unavailable", {item["rule"] for item in policy["findings"]})
        # git has no dates for an untracked plan either -> mtime tier carries it
        self.assertEqual(policy["stats"]["state_docs_fresh_from_mtime"], 1)

    def test_index_rows_need_backticks_not_substrings(self):
        from guster.util import is_indexed

        self.assertFalse(is_indexed("a.md", "see `data.md` for details"))
        self.assertTrue(is_indexed("a.md", "| `a.md` | note |"))
        self.assertTrue(is_indexed("start-here.md", "| `general/start-here.md` | how |"))

        hub = self.tmp / "icr-hub"
        write(hub / "AGENTS.md", "# Hub\n")
        write(hub / "knowledge" / "README.md", "# Knowledge\n\n| File |\n|---|\n| `data.md` |\n")
        write(hub / "knowledge" / "general" / "data.md", "# Data\n")
        write(hub / "knowledge" / "general" / "a.md", "# A\n")
        config = ScanConfig(
            home=self.home,
            hub=hub,
            roots=[],
            state_dir=self.tmp / "icr-state",
            plugin_root=ROOT,
            max_depth=3,
            scope="hub",
            now="2026-11-14T00:00:00+08:00",
        )
        registry = scan(config)
        knowledge = {
            Path(item["path"]).name: item["indexed"]
            for item in registry["artifacts"]
            if item["kind"] == "knowledge"
        }
        self.assertIs(knowledge["data.md"], True)
        self.assertIs(knowledge["a.md"], False)
        policy = run_policy(registry, config)
        orphans = [
            example
            for finding in policy["findings"]
            if finding["rule"] == "orphan-knowledge"
            for example in finding["evidence"].get("examples", [])
        ]
        self.assertTrue(any("a.md" in example for example in orphans))

    def test_english_date_keys_are_recognized(self):
        self.assertEqual(extract_verified_date("# Doc\n\nLast updated: 2026-02-01\n"), "2026-02-01")
        self.assertEqual(extract_verified_date("# Doc\n\n**Updated**: 2026-03-04\n"), "2026-03-04")
        hub = self.tmp / "en-hub"
        state = self.tmp / "en-state"
        init_hub(hub, state, yes=True, dry_run=False)
        register = hub / "register" / "projects.yaml"
        register.write_text(
            register.read_text(encoding="utf-8").replace("updated: '", "updated: "),
            encoding="utf-8",
        )
        info = validate_hub(hub)
        self.assertFalse(any("no updated date" in item for item in info["errors"]), info["errors"])

    def test_the_quoted_register_date_counts_as_declared_freshness(self):
        import time

        hub = self.tmp / "quoted-hub"
        init_hub(hub, self.tmp / "quoted-state", yes=True, dry_run=False)
        register = hub / "register" / "projects.yaml"
        self.assertIn("updated: '", register.read_text(encoding="utf-8"))
        old = time.time() - 200 * 86400
        os.utime(register, (old, old))
        config = ScanConfig(
            home=self.home, hub=hub, roots=[], state_dir=self.tmp / "quoted-cfg",
            plugin_root=ROOT, max_depth=3, scope="hub",
        )
        with mock.patch.dict(os.environ, {"HOME": str(self.home)}):
            policy = run_policy(scan(config), config)
        self.assertEqual(policy["stats"]["state_docs_fresh_declared"], 1)
        self.assertEqual(policy["stats"]["state_docs_fresh_from_mtime"], 0)
        self.assertFalse([item for item in policy["findings"] if item["rule"] == "stale-state"])

    def test_frontmatter_updated_key_counts_as_declared(self):
        from guster.discover import artifact_record

        project = self.tmp / "fm" / "app"
        padding = "".join(f"filler{i}: x\n" for i in range(45))
        plan = project / ".agents" / "plans" / "plan.md"
        write(plan, f"---\n{padding}updated: 2026-11-01\n---\n\n# Plan\n")
        record = artifact_record(plan, "plan", "state", "project", None, None)
        self.assertEqual(record["verified_at"], "2026-11-01")
        # the frontmatter sits deeper than the 40-line body scan, so the
        # declared date can only come from the parsed header
        self.assertEqual(extract_verified_date(plan.read_text(encoding="utf-8")), "")
        registry = scan(self.scan_config([project]))
        policy = run_policy(registry, self.scan_config([project]))
        self.assertEqual(policy["stats"]["state_docs_fresh_declared"], 1)

    def test_state_freshness_falls_back_to_mtime(self):
        import time

        project = self.tmp / "mtime" / "app"
        write(project / "AGENTS.md", "# App\n")
        write(project / ".agents" / "plans" / "plan.md", "# Plan\n")
        old = project / ".agents" / "plans" / "old.md"
        write(old, "# Old\n")
        stamp = time.mktime((2020, 1, 6, 0, 0, 0, 0, 0, -1))
        os.utime(old, (stamp, stamp))
        registry = scan(self.scan_config([project]))
        policy = run_policy(registry, self.scan_config([project]))
        stats = policy["stats"]
        self.assertEqual(stats["state_docs_total"], 2)
        self.assertEqual(stats["state_docs_fresh"], 1)
        self.assertEqual(stats["state_docs_fresh_from_mtime"], 1)
        self.assertTrue(
            any(
                item["rule"] == "stale-state" and "older than" in item["title"]
                for item in policy["findings"]
            )
        )
        metrics = compute_metrics(registry, policy)
        self.assertEqual(metrics["raw"]["state_docs_fresh_from_mtime"], 1)
        self.assertIn("1 from mtime", render_report(registry, policy, metrics))

    def test_vanishing_file_records_zero_not_a_crash(self):
        from guster.discover import artifact_record

        gone = self.tmp / "gone.md"
        with mock.patch.object(Path, "exists", return_value=True), mock.patch.object(
            Path, "stat", side_effect=OSError("vanished between exists and stat")
        ):
            record = artifact_record(gone, "plan", "state", "project", "p", None)
        self.assertEqual(record["mtime"], 0)
        self.assertEqual(record["size"], 0)

    def test_pointer_anchors_follow_config_roots_and_drop_private_dirs(self):
        from guster.util import resolve_pointer

        base = self.tmp / "notes" / "doc.md"
        write(base, "# Doc\n")
        ws = self.tmp / "ws"
        write(ws / "pkg" / "target.md", "# Target\n")
        resolved = resolve_pointer("pkg/target.md", base, hub=None, home=self.home, config_roots=[ws])
        self.assertEqual(resolved, (ws / "pkg" / "target.md").resolve())
        write(self.home / "IdeaProjects" / "pkg" / "target.md", "# Private layout\n")
        self.assertIsNone(
            resolve_pointer("pkg/target.md", base, hub=None, home=self.home),
            "~/IdeaProjects is no longer a hardcoded pointer anchor",
        )

    def test_walk_permission_errors_are_counted_into_stats(self):
        wiki = self.home / ".agents" / "wiki"
        write(wiki / "README.md", "# Wiki\n")
        write(wiki / "open" / "note.md", "# Note\n")
        locked = wiki / "locked"
        locked.mkdir()
        (locked / "hidden.md").write_text("# Locked\n", encoding="utf-8")
        os.chmod(locked, 0o000)
        try:
            config = self.scan_config([], scope="machine")
            registry = scan(config)
            self.assertGreaterEqual(registry["scan_errors"]["count"], 1)
            policy = run_policy(registry, config)
            self.assertGreaterEqual(policy["stats"]["scan_walk_errors"], 1)
            metrics = compute_metrics(registry, policy)
            self.assertGreaterEqual(metrics["raw"]["scan_walk_errors"], 1)
            incomplete = [
                item for item in policy["findings"] if item["rule"] == "scan-incomplete"
            ]
            self.assertEqual([item["path"] for item in incomplete], [str(locked.resolve())])
            self.assertEqual(incomplete[0]["severity"], "high")
            self.assertIn("Permission denied", incomplete[0]["message"])
        finally:
            os.chmod(locked, 0o755)

    def test_unreadable_project_subdirectory_is_a_finding_not_a_skip(self):
        import subprocess

        project = self.make_project("locked", "app", plan_text="# Plan\n\n**最后更新**: 2026-11-01\n")
        subprocess.run(["git", "init", "-q", str(project)], check=True)
        locked = project / "vendor" / "locked"
        write(locked / "AGENTS.md", "# Hidden\n")
        os.chmod(locked, 0o000)
        try:
            config = self.scan_config([project])
            registry = scan(config)
            policy = run_policy(registry, config)
        finally:
            os.chmod(locked, 0o755)
        self.assertEqual(registry["scan_errors"]["count"], 1)
        [example] = registry["scan_errors"]["examples"]
        self.assertTrue(example.endswith(": Permission denied"), example)
        self.assertEqual(Path(example.rsplit(": ", 1)[0]).resolve(), locked.resolve())
        incomplete = [item for item in policy["findings"] if item["rule"] == "scan-incomplete"]
        self.assertEqual(len(incomplete), 1)
        self.assertEqual(incomplete[0]["path"], str(locked.resolve()))
        self.assertEqual(incomplete[0]["evidence"]["count"], 1)

    def test_scoped_run_reports_only_in_scope_unreadable_directories(self):
        locked = self.home / ".agents" / "wiki" / "locked"
        locked.mkdir(parents=True)
        (locked / "hidden.md").write_text("# Locked\n", encoding="utf-8")
        project = self.make_project("scoped", "app", plan_text="# Plan\n\n**最后更新**: 2026-11-01\n")
        os.chmod(locked, 0o000)
        try:
            config = self.scan_config([project])
            registry = scan(config)
            policy = run_policy(registry, config)
        finally:
            os.chmod(locked, 0o755)
        self.assertEqual(registry["scan_errors"]["count"], 1)
        self.assertNotIn("scan-incomplete", {item["rule"] for item in policy["findings"]})

    def test_doctor_names_unreadable_directories_and_exits_2(self):
        import subprocess

        project = self.make_project("quiet", "app", plan_text="# Plan\n\n**最后更新**: 2026-11-01\n")
        subprocess.run(["git", "init", "-q", str(project)], check=True)
        write(project / ".agents" / "wiki" / "note.md", "# Note\n")
        agents = project / ".agents"
        # the index points into the directories that are about to become unreadable
        write(agents / "README.md", "# Index\n\n| File |\n|---|\n| `plans/plan.md` |\n| `wiki/note.md` |\n")
        for slot in ("wiki", "plans"):
            os.chmod(agents / slot, 0o000)
        try:
            code, out, err = self.run_cli(
                ["doctor", "--root", str(project), "--scope", "project", "--state-dir", str(self.state)]
            )
        finally:
            for slot in ("wiki", "plans"):
                os.chmod(agents / slot, 0o755)
        self.assertEqual(code, 2, err)
        self.assertNotIn("Errno", err)
        self.assertIn("scan-incomplete", out)
        for slot in ("wiki", "plans"):
            self.assertIn(str((agents / slot).resolve()), out)
        self.assertIn("Permission denied", out)
        self.assertIn("Restore read access", out)


class GitProbeReasonTests(unittest.TestCase):
    """Why git could not answer travels with the failure: `git-unavailable`
    names the cause and claims only the answers that are really missing."""

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="guster-git-")).resolve()
        self.home = self.tmp / "home"
        self.home.mkdir()
        self.project = self.tmp / "ws" / "app"
        self.make_project(self.project, repository=True)

    def tearDown(self) -> None:
        import shutil

        shutil.rmtree(self.tmp, ignore_errors=True)

    def make_project(self, project: Path, repository: bool) -> None:
        write(project / "AGENTS.md", "# App\n")
        write(project / ".agents" / "README.md", "# Index\n")
        # no declared date: the freshness ladder asks git for this document
        write(project / ".agents" / "plans" / "plan.md", "# Plan\n")
        write(project / ".env", "TOKEN=not-a-real-token\n")
        if repository:
            subprocess.run(["git", "init", "-q", str(project)], check=True)
            git = ["git", "-C", str(project), "-c", "user.name=t", "-c", "user.email=t@example.com"]
            subprocess.run(git + ["add", "-A"], check=True, capture_output=True)
            subprocess.run(git + ["commit", "-qm", "init"], check=True, capture_output=True)
        else:
            (project / ".git").mkdir(parents=True)

    def config(self, roots=None) -> ScanConfig:
        return ScanConfig(
            home=self.home,
            hub=None,
            roots=roots or [self.project],
            state_dir=self.tmp / "state",
            plugin_root=ROOT,
            max_depth=3,
            scope="project",
        )

    def run_with_git_shim(self, handler, work):
        """`work()` with every git query routed through `handler`, which raises
        or returns a replacement CompletedProcess; anything else runs for real."""
        real_run = subprocess.run

        def shim(args, **kwargs):
            if list(args)[:1] == ["git"]:
                replacement = handler(list(args), kwargs)
                if replacement is not None:
                    return replacement
            return real_run(args, **kwargs)

        with mock.patch("guster.util.subprocess.run", side_effect=shim):
            return work()

    def git_unavailable(self, policy) -> dict:
        [finding] = [item for item in policy["findings"] if item["rule"] == "git-unavailable"]
        return finding

    def test_a_missing_git_binary_is_named_as_the_cause(self) -> None:
        import errno

        from guster.util import GIT_NOT_FOUND, git_last_commit_dates, git_tracked

        def missing(args, kwargs):
            raise FileNotFoundError(errno.ENOENT, "No such file or directory", "git")

        def work():
            registry = scan(self.config())
            policy = run_policy(registry, self.config())
            return registry, policy, git_tracked(self.project), git_last_commit_dates(self.project)

        registry, policy, tracked, dates = self.run_with_git_shim(missing, work)
        repo = str(self.project)
        self.assertEqual(tracked, (None, GIT_NOT_FOUND))
        self.assertEqual(dates, (None, GIT_NOT_FOUND))
        project = registry["projects"][0]
        self.assertEqual((project["git_state"], project["git_error"]), ("error", GIT_NOT_FOUND))
        finding = self.git_unavailable(policy)
        self.assertEqual((finding["severity"], finding["path"]), ("high", repo))
        self.assertEqual(
            finding["message"],
            "1 repository could not be queried: git is not installed or not on PATH "
            "(git ls-files, git log). Tracked state and commit dates are unknown for it.",
        )
        self.assertIn("Install git or put it on PATH, then re-run", finding["suggestion"])
        self.assertEqual(
            finding["evidence"],
            {
                "count": 1,
                "repos": [repo],
                "causes": [f"{GIT_NOT_FOUND} (git ls-files, git log)"],
                "errors": {repo: {"ls-files": GIT_NOT_FOUND, "log": GIT_NOT_FOUND}},
            },
        )
        self.assertEqual(policy["stats"]["git_probe_failures"], 1)
        self.assertEqual(policy["stats"]["secret_tracking_unknown"], 1)

    def test_a_timed_out_commit_log_does_not_claim_tracked_state_is_unknown(self) -> None:
        from guster.util import git_last_commit_dates

        def slow_log(args, kwargs):
            if "log" in args:
                raise subprocess.TimeoutExpired(args, kwargs["timeout"])

        def work():
            registry = scan(self.config())
            policy = run_policy(registry, self.config())
            return registry, policy, git_last_commit_dates(self.project)

        registry, policy, dates = self.run_with_git_shim(slow_log, work)
        repo = str(self.project)
        self.assertEqual(dates, (None, "timed out after 30 seconds"))
        project = registry["projects"][0]
        self.assertEqual((project["git_state"], project["git_error"]), ("ok", None))
        finding = self.git_unavailable(policy)
        self.assertEqual(
            finding["message"],
            "1 repository could not be queried: timed out after 30 seconds (git log). "
            "Its tracked files were read; only the commit dates are unknown.",
        )
        self.assertEqual(
            finding["evidence"],
            {
                "count": 1,
                "repos": [repo],
                "causes": ["timed out after 30 seconds (git log)"],
                "errors": {repo: {"log": "timed out after 30 seconds"}},
            },
        )
        self.assertIn("SIR is unaffected; FRS falls back to file dates", finding["suggestion"])
        # ls-files answered at scan time: the committed .env is still judged
        self.assertIn("secret-in-git", {item["rule"] for item in policy["findings"]})
        self.assertEqual(policy["stats"]["secret_tracking_unknown"], 0)
        self.assertEqual(policy["stats"]["state_docs_fresh_from_mtime"], 1)

    def test_a_failed_query_carries_the_exit_status_and_gits_own_reason(self) -> None:
        project = self.tmp / "ws" / "fake"
        self.make_project(project, repository=False)  # a .git directory that is no repository
        config = self.config([project])
        registry = scan(config)
        policy = run_policy(registry, config)
        git_says = subprocess.run(
            ["git", "-C", str(project), "ls-files", "-z"], capture_output=True, check=False
        )
        reason = registry["projects"][0]["git_error"]
        self.assertEqual(git_says.returncode, 128)
        self.assertEqual(
            reason,
            "exited with status 128: " + git_says.stderr.decode("utf-8").strip().splitlines()[0],
        )
        finding = self.git_unavailable(policy)
        self.assertEqual(finding["evidence"]["causes"], [f"{reason} (git ls-files, git log)"])
        self.assertIn("Fix git access for these repositories and re-run", finding["suggestion"])

    def test_a_path_git_prints_as_non_utf8_no_longer_stops_the_run(self) -> None:
        def bad_bytes(args, kwargs):
            if "log" in args:
                return subprocess.CompletedProcess(
                    args, 0, stdout=b"\x002026-01-01T00:00:00+00:00\n\xff\xfe.md\n", stderr=b""
                )

        out, err = io.StringIO(), io.StringIO()

        def work():
            with mock.patch.dict(os.environ, {"HOME": str(self.home)}):
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    return cli.main(
                        [
                            "doctor", "--root", str(self.project), "--scope", "project",
                            "--json", "--state-dir", str(self.tmp / "cli-state"),
                        ]
                    )

        code = self.run_with_git_shim(bad_bytes, work)
        # exit 3 is the committed .env; the run itself completes with one JSON document
        self.assertEqual(code, 3, err.getvalue())
        self.assertEqual(err.getvalue(), "")
        findings = json.loads(out.getvalue())["findings"]
        self.assertNotIn("git-unavailable", {item["rule"] for item in findings})


class ReportPlanRegistryTests(unittest.TestCase):
    """0.9.0 phase 3: registry drift, dynamic next actions, plan plumbing."""

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="guster-p3-"))
        self.home = self.tmp / "home"
        self.home.mkdir()
        self.state = self.tmp / "state"

    def tearDown(self) -> None:
        import shutil

        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, {"HOME": str(self.home)}):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = cli.main(argv)
        return code, out.getvalue(), err.getvalue()

    def make_project(self, *parts, git=False) -> Path:
        project = self.tmp.joinpath(*parts)
        write(project / "AGENTS.md", "# App\n")
        write(project / ".agents" / "README.md", "# Index\n")
        write(project / ".agents" / "plans" / "plan.md", "# Plan\n\n**最后更新**: 2026-11-14\n")
        if git:
            (project / ".git").mkdir(parents=True)
        return project

    def drift_rules(self, policy_result):
        return [
            item for item in policy_result["findings"] if item["rule"] == "registry-drift"
        ]

    def test_registry_drift_tracks_the_human_table(self) -> None:
        hub = self.tmp / "dr-hub"
        hub_state = self.tmp / "dr-hub-state"
        init_hub(hub, hub_state, yes=True, dry_run=False)
        ws = self.tmp / "dr-ws"
        self.make_project("dr-ws", "app", git=True)
        outside = self.tmp / "dr-outside"
        outside.mkdir()
        register = hub / "register" / "projects.yaml"

        def run_policy_now():
            config = ScanConfig(
                home=self.home,
                hub=hub,
                roots=[ws],
                state_dir=self.tmp / "dr-policy-state",
                plugin_root=ROOT,
                max_depth=3,
                scope="machine",
                now="2026-11-14T00:00:00+08:00",
            )
            return run_policy(scan(config), config)

        def row(row_id, path):
            return (
                f"- id: {row_id}\n  status: active\n  as_of: '2026-11-14'\n"
                f"  name: {row_id}\n  spec:\n    path: {path}\n"
            )

        base = register.read_text(encoding="utf-8")
        registered = base + row("app", "../dr-ws/app/")
        register.write_text(registered, encoding="utf-8")
        self.assertEqual(self.drift_rules(run_policy_now()), [])

        # tamper one row -> dead-path finding appears; restoring removes it
        tampered = base + row("app", "../dr-ws/gone/")
        register.write_text(tampered, encoding="utf-8")
        drift = self.drift_rules(run_policy_now())
        self.assertTrue(any("do not exist" in item["title"] for item in drift))
        register.write_text(registered, encoding="utf-8")
        self.assertEqual(self.drift_rules(run_policy_now()), [])

        # a row outside the scan roots exists but the machine never sees it
        outside_row = registered + row("tool", "../dr-outside/")
        register.write_text(outside_row, encoding="utf-8")
        drift = self.drift_rules(run_policy_now())
        self.assertTrue(any("outside the machine scan" in item["title"] for item in drift))

        # deleting the row leaves the scanned project unregistered
        register.write_text(base + row("tool", "../dr-outside/"), encoding="utf-8")
        drift = self.drift_rules(run_policy_now())
        self.assertTrue(any("not registered" in item["title"] for item in drift))
        self.assertTrue(any("outside the machine scan" not in item["title"] for item in drift))

        # a remote `host:/path` row names another machine: counted apart,
        # never drifted against the local disk
        remote_row = registered + row("garden", "garden:/Users/Shared/garden")
        register.write_text(remote_row, encoding="utf-8")
        result = run_policy_now()
        drift = self.drift_rules(result)
        self.assertFalse(
            any("do not exist" in item["title"] for item in drift),
            [item["title"] for item in drift],
        )
        self.assertEqual(result["stats"]["registry_rows_remote"], 1)

    def test_machine_registry_drift_without_a_hub(self) -> None:
        import subprocess
        import sys

        from guster.util import save_json

        ws = self.tmp / "st-ws"
        self.make_project("st-ws", "app", git=True)
        state = self.tmp / "st-state"
        state.mkdir(parents=True)
        (state / "config.json").write_text(
            json.dumps({"version": 1, "roots": [str(ws)]}), encoding="utf-8"
        )
        env = {"HOME": str(self.home), "PATH": os.environ.get("PATH", "")}
        # a real git repo keeps git-unavailable out of the picture
        subprocess.run([sys.executable, "-c", "pass"], env=env, check=True)
        save_json(
            state / "registry.json",
            {"version": 1, "projects": [{"path": str(ws / "gone")}], "summary": {}},
        )
        code, out, err = self.run_cli(["doctor", "--no-write", "--state-dir", str(state), "--json"])
        self.assertEqual(code, 2, err)  # git-unavailable HIGH from the fake .git
        policy = json.loads(out)
        drift = [item for item in policy["findings"] if item["rule"] == "registry-drift"]
        self.assertTrue(any("out of date" in item["title"] for item in drift), drift)

        # The write run compares against the pre-overwrite baseline, so the
        # stale-table drift is still reported once; the next run — whose
        # baseline is now the fresh table — converges to silence.
        code, out, err = self.run_cli(["doctor", "--state-dir", str(state), "--json"])
        self.assertEqual(code, 2, err)
        policy = json.loads(out)
        drift = [item for item in policy["findings"] if item["rule"] == "registry-drift"]
        self.assertTrue(any("out of date" in item["title"] for item in drift), drift)

        code, out, err = self.run_cli(["doctor", "--state-dir", str(state), "--json"])
        self.assertEqual(code, 2, err)
        policy = json.loads(out)
        self.assertEqual(
            [item for item in policy["findings"] if item["rule"] == "registry-drift"],
            [],
        )

    def test_hub_pointing_at_a_plain_directory_is_a_finding(self) -> None:
        ws = self.tmp / "pm-ws"
        self.make_project("pm-ws", "app", git=True)
        state = self.tmp / "pm-state"
        state.mkdir(parents=True)
        (state / "config.json").write_text(
            json.dumps({"version": 1, "roots": [str(ws)]}), encoding="utf-8"
        )
        plain = self.tmp / "plain-dir"
        plain.mkdir()
        code, out, err = self.run_cli(
            ["doctor", "--hub", str(plain), "--state-dir", str(state), "--json"]
        )
        self.assertEqual(code, 2, err)
        policy = json.loads(out)
        rules = {item["rule"] for item in policy["findings"]}
        self.assertIn("hub-manifest-missing", rules)

    def test_doctor_exit_codes_are_critical_3_high_2(self) -> None:
        import subprocess

        # HIGH: a fake .git dir cannot answer git -> git-unavailable
        high_proj = self.make_project("exit", "fake-git", git=True)
        code, _, err = self.run_cli(
            ["doctor", "--root", str(high_proj), "--scope", "project", "--state-dir", str(self.tmp / "exit-h")]
        )
        self.assertEqual(code, 2, err)

        # CRITICAL: a committed .env is secret-in-git
        crit_proj = self.make_project("exit", "leaky")
        write(crit_proj / ".env", "TOKEN=not-a-real-token\n")
        subprocess.run(["git", "init", "-q", str(crit_proj)], check=True)
        subprocess.run(["git", "-C", str(crit_proj), "add", "-A"], check=True)
        subprocess.run(
            [
                "git", "-C", str(crit_proj),
                "-c", "user.email=t@example.com", "-c", "user.name=t",
                "commit", "-q", "-m", "init",
            ],
            check=True,
        )
        code, _, err = self.run_cli(
            ["doctor", "--root", str(crit_proj), "--scope", "project", "--state-dir", str(self.tmp / "exit-c")]
        )
        self.assertEqual(code, 3, err)

    def test_scan_no_write_leaves_no_state_files(self) -> None:
        project = self.make_project("nw3", "app", git=True)
        state = self.tmp / "nw3-state"
        expected = {"scan": 0, "doctor": 2, "score": 0}  # doctor: fake .git -> git-unavailable HIGH
        for command in ("scan", "doctor", "score"):
            code, _, err = self.run_cli(
                [command, "--no-write", "--root", str(project), "--scope", "project", "--state-dir", str(state)]
            )
            self.assertEqual(code, expected[command], f"{command}: {err}")
        for name in ("registry.json", "findings.json", "metrics.jsonl"):
            self.assertFalse((state / name).exists(), name)

    def test_next_actions_follow_actual_findings(self) -> None:
        healthy = next_actions([])
        self.assertEqual(len(healthy), 1)
        self.assertIn("No open findings", healthy[0])
        self.assertIn("guster score", healthy[0])

        def finding(rule, severity):
            return {
                "rule": rule,
                "severity": severity,
                "title": "t",
                "path": "p",
                "message": "m",
                "suggestion": "s",
            }

        actions = next_actions(
            [
                finding("secret-in-git", "critical"),
                finding("broken-pointer", "high"),
                finding("stale-state", "medium"),
                finding("out-of-scope", "info"),
            ]
        )
        joined = "\n".join(actions)
        self.assertIn("critical", joined)
        self.assertIn("secret-in-git", joined)
        self.assertIn("broken-pointer", joined)
        self.assertIn("stale-state", joined)
        self.assertIn("plan findings", joined)
        self.assertNotIn("out-of-scope", joined)

        report = render_report(
            {"summary": {}},
            {"findings": [], "waived": [], "stats": {}},
            {"metrics": {}, "scores": {}, "raw": {}, "dims": [], "unscored_dims": []},
        )
        self.assertIn("No findings.", report)
        self.assertIn("No open findings", report)
        self.assertNotIn("Fix critical findings first", report)

    def test_load_plan_errors_carry_the_expected_schema(self) -> None:
        def load(text):
            path = self.tmp / "plan.json"
            path.write_text(text, encoding="utf-8")
            return load_plan(path)

        with self.assertRaises(ValueError) as ctx:
            load("{}")
        message = str(ctx.exception)
        self.assertIn("unsupported plan version: None", message)
        self.assertIn('"version": 1', message)
        self.assertIn('"operations"', message)

        with self.assertRaises(ValueError) as ctx:
            load('{"version": 2}')
        self.assertIn("unsupported plan version: 2", str(ctx.exception))

        with self.assertRaises(ValueError) as ctx:
            load('{"version": 1}')
        message = str(ctx.exception)
        self.assertIn("operations", message)
        self.assertIn("kind", message)

        with self.assertRaises(ValueError) as ctx:
            load("[]")
        self.assertIn("must be a JSON object", str(ctx.exception))

    def test_plan_ids_and_hub_config_backups_survive_the_same_second(self) -> None:
        from guster.planner import new_plan_id

        ids = {new_plan_id("same title") for _ in range(5)}
        self.assertEqual(len(ids), 5)

        hub = self.tmp / "u-hub"
        hub_state = self.tmp / "u-state"
        init_hub(hub, hub_state, yes=True, dry_run=False)
        attach_hub(hub_state, hub)
        attach_hub(hub_state, hub)
        backups = list((hub_state / "backups").glob("hub-config-*.json"))
        self.assertEqual(len(backups), 2)

    def test_plan_mid_failure_rolls_back_written_ops(self) -> None:
        state = self.tmp / "rb-state"
        state.mkdir(parents=True)
        target = self.tmp / "rb" / "conflicted.md"
        write(target, "orig\n")
        src = self.tmp / "rb" / "src.md"
        write(src, "data\n")
        plan = {
            "version": 1,
            "id": "rb",
            "created_at": "",
            "title": "t",
            "notes": "",
            "operations": [
                {"kind": "write", "path": str(target), "content": "new\n"},
                # dst.parent is the file written above -> mkdir fails mid-run
                {"kind": "move", "src": str(src), "dst": str(target / "child" / "m.md")},
            ],
        }
        with self.assertRaises(ApplyError) as ctx:
            apply_plan(plan, state, dry_run=False, yes=True, extra_bases=[self.tmp])
        self.assertIn("rolled back", str(ctx.exception))
        self.assertEqual(target.read_text(encoding="utf-8"), "orig\n")
        self.assertTrue(src.is_file())
        self.assertFalse((target / "child").exists())

    def test_rollback_failure_surfaces_both_errors(self) -> None:
        state = self.tmp / "rb2-state"
        state.mkdir(parents=True)
        target = self.tmp / "rb2" / "conflicted.md"
        write(target, "orig\n")
        src = self.tmp / "rb2" / "src.md"
        write(src, "data\n")
        plan = {
            "version": 1,
            "id": "rb2",
            "created_at": "",
            "title": "t",
            "notes": "",
            "operations": [
                {"kind": "write", "path": str(target), "content": "new\n"},
                {"kind": "move", "src": str(src), "dst": str(target / "child" / "m.md")},
            ],
        }
        with mock.patch("guster.executor.rollback", side_effect=RuntimeError("undo broken")):
            with self.assertRaises(ApplyError) as ctx:
                apply_plan(plan, state, dry_run=False, yes=True, extra_bases=[self.tmp])
        message = str(ctx.exception)
        self.assertIn("apply failed", message)
        self.assertIn("rollback also failed", message)
        self.assertIn("undo broken", message)
        self.assertIsNotNone(ctx.exception.__cause__)

    def test_backups_retention_keeps_the_newest_ten(self) -> None:
        import time

        state = self.tmp / "bk-state"
        backups = state / "backups"
        backups.mkdir(parents=True)
        for index in range(12):
            item = backups / f"plan-{index:02d}"
            item.mkdir()
            (item / "f.txt").write_text("x", encoding="utf-8")
            stamp = time.time() - (100 - index)
            os.utime(item, (stamp, stamp))
        (backups / "hub-config-abc123.json").write_text("{}", encoding="utf-8")
        plan = {
            "version": 1,
            "id": "bk",
            "created_at": "",
            "title": "t",
            "notes": "",
            "operations": [{"kind": "write", "path": str(self.tmp / "bk-out.md"), "content": "x"}],
        }
        result = apply_plan(plan, state, dry_run=False, yes=True, extra_bases=[self.tmp])
        dirs = {item.name for item in backups.iterdir() if item.is_dir()}
        self.assertEqual(len(dirs), 10)
        self.assertIn("plan-11", dirs)
        self.assertIn("bk", dirs)
        self.assertNotIn("plan-00", dirs)
        self.assertNotIn("plan-02", dirs)
        self.assertTrue((backups / "hub-config-abc123.json").is_file())
        self.assertEqual(len(result["pruned_backups"]), 3)

    def test_credential_registry_parse_warnings_and_labels(self) -> None:
        from guster.discover import scan_credential_registry

        registry = self.home / ".agents" / "credentials" / "registry.md"
        write(
            registry,
            "# Registry\n"
            "\n"
            "| ID | scope | site | account | kind | locations | keys |\n"
            "|---|---|---|---|---|---|---|\n"
            "| a1 | company | example.com | me | token | ~/.agents/credentials/a1 | k1 |\n"
            "| bad | personal | only-three |\n",
        )
        data = scan_credential_registry(self.home)
        self.assertEqual(len(data["entries"]), 1)
        self.assertEqual(data["entries"][0]["id"], "a1")
        self.assertEqual(len(data["parse_warnings"]), 1)
        self.assertIn("line 6", data["parse_warnings"][0])
        self.assertIn("got 3", data["parse_warnings"][0])

        ws = self.tmp / "cred-ws"
        self.make_project("cred-ws", "app", git=True)
        state = self.tmp / "cred-state"
        state.mkdir(parents=True)
        (state / "config.json").write_text(
            json.dumps({"version": 1, "roots": [str(ws)]}), encoding="utf-8"
        )
        code, out, err = self.run_cli(["credentials", "--state-dir", str(state)])
        self.assertEqual(code, 0, err)
        self.assertIn("company 公司（1）", out)
        self.assertIn("warning: line 6", out)

    def test_age_days_unknown_when_stat_fails(self) -> None:
        from guster.util import age_days

        gone = self.tmp / "vanished.md"
        with mock.patch.object(Path, "stat", side_effect=OSError("gone")):
            self.assertIsNone(age_days(gone))


class ConfigDisciplineSweepTests(unittest.TestCase):
    """0.9.0 closeout sweep: entry points the phase-1 config discipline missed —
    scan_max_depth typing, hub key presence over truthiness, --scope hub guard,
    zone/--root absolute paths, attach vs corrupt config, metrics tail health,
    and the de-privatized resident-budget suggestion."""

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="guster-sweep-"))
        self.home = self.tmp / "home"
        self.code = self.home / "code"
        self.proj = self.code / "app"
        (self.proj / ".git").mkdir(parents=True)
        write(self.proj / "AGENTS.md", "# App\n")
        self.state = self.tmp / "state"

    def tearDown(self) -> None:
        import shutil

        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_cli(self, argv, home=None):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, {"HOME": str(home or self.home)}):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = cli.main(argv)
        return code, out.getvalue(), err.getvalue()

    def write_config(self, payload, state=None) -> None:
        state = state or self.state
        state.mkdir(parents=True, exist_ok=True)
        (state / "config.json").write_text(json.dumps(payload), encoding="utf-8")

    def scan_state(self):
        return self.run_cli(["scan", "--state-dir", str(self.state)])

    def test_scan_max_depth_bad_shapes_fail_loud(self) -> None:
        cases = [None, True, "3", -2, 0, 2.5]
        for value in cases:
            with self.subTest(value=value):
                self.write_config(
                    {"version": 1, "roots": [str(self.code)], "scan_max_depth": value}
                )
                code, _, err = self.scan_state()
                self.assertEqual(code, 1, err)
                self.assertIn("'scan_max_depth'", err)
                self.assertIn("positive integer", err)
                self.assertFalse((self.state / "registry.json").exists())

    def test_scan_max_depth_positive_int_is_accepted(self) -> None:
        self.write_config({"version": 1, "roots": [str(self.code)], "scan_max_depth": 2})
        code, _, err = self.scan_state()
        self.assertEqual(code, 0, err)

    def test_hub_key_presence_over_truthiness(self) -> None:
        for value in ("", None):
            with self.subTest(value=value):
                self.write_config({"version": 1, "roots": [str(self.code)], "hub": value})
                code, _, err = self.scan_state()
                self.assertEqual(code, 1, err)
                self.assertIn("'hub' must be a path string", err)
                self.assertFalse((self.state / "registry.json").exists())

    def test_hub_subcommand_reads_attached_hub_by_presence(self) -> None:
        self.write_config({"version": 1, "hub": ""})
        code, _, err = self.run_cli(["hub", "status", "--state-dir", str(self.state)])
        self.assertEqual(code, 1)
        self.assertIn("'hub' must be a path string", err)

    def test_scope_hub_without_a_hub_fails_loud(self) -> None:
        code, _, err = self.run_cli(["scan", "--scope", "hub", "--state-dir", str(self.state)])
        self.assertEqual(code, 1)
        self.assertIn("--scope hub needs", err)
        self.assertFalse((self.state / "registry.json").exists())

        plain = self.tmp / "plain-hub"
        plain.mkdir()
        code, _, err = self.run_cli(
            ["scan", "--scope", "hub", "--hub", str(plain), "--state-dir", str(self.state)]
        )
        self.assertEqual(code, 0, err)

    def test_config_zone_paths_must_be_absolute(self) -> None:
        (self.tmp / "relzone").mkdir()
        self.write_config(
            {
                "version": 1,
                "roots": [str(self.code)],
                "zones": [{"path": "relzone", "profile": "light"}],
            }
        )
        code, _, err = self.scan_state()
        self.assertEqual(code, 1, err)
        self.assertIn("'zones' entries must be absolute paths", err)
        self.assertFalse((self.state / "registry.json").exists())

    def test_zones_add_refuses_a_relative_path(self) -> None:
        (self.tmp / "relws").mkdir()
        fresh = self.tmp / "fresh-state"
        cwd = os.getcwd()
        os.chdir(self.tmp)
        try:
            code, _, err = self.run_cli(["zones", "add", "relws", "--state-dir", str(fresh)])
        finally:
            os.chdir(cwd)
        self.assertEqual(code, 1, err)
        self.assertIn("absolute", err)
        self.assertFalse((fresh / "config.json").exists())

    def test_cli_root_and_init_root_must_be_absolute(self) -> None:
        code, _, err = self.run_cli(["scan", "--root", "relws", "--state-dir", str(self.state)])
        self.assertEqual(code, 1)
        self.assertIn("--root paths must be absolute", err)

        code, _, err = self.run_cli(["init", "--yes", "--root", "relws", "--state-dir", str(self.state)])
        self.assertEqual(code, 1)
        self.assertIn("--root paths must be absolute", err)
        self.assertFalse((self.state / "config.json").exists())

    def test_attach_hub_refuses_a_corrupt_config(self) -> None:
        hub = self.tmp / "mini-hub"
        init_hub(hub, self.tmp / "mini-hub-state", yes=True, dry_run=False)
        truncated = '{"version": 1, "roots": ["' + str(self.code) + '"], "zones": [{"path"'
        self.state.mkdir(parents=True, exist_ok=True)
        (self.state / "config.json").write_text(truncated, encoding="utf-8")

        with self.assertRaises(ValueError) as caught:
            attach_hub(self.state, hub)
        self.assertIn("cannot read Guster config", str(caught.exception))
        # the damaged config stays on disk untouched instead of being reset
        self.assertEqual((self.state / "config.json").read_text(encoding="utf-8"), truncated)

        code, _, err = self.run_cli(["hub", "attach", "--path", str(hub), "--state-dir", str(self.state)])
        self.assertEqual(code, 1)
        self.assertIn("cannot read Guster config", err)
        self.assertEqual((self.state / "config.json").read_text(encoding="utf-8"), truncated)

    def test_status_warns_when_the_metrics_tail_is_unusable(self) -> None:
        code, _, err = self.run_cli(["score", "--root", str(self.code), "--state-dir", str(self.state)])
        self.assertEqual(code, 0, err)
        metrics_path = self.state / "metrics.jsonl"
        self.assertTrue(metrics_path.is_file())

        with metrics_path.open("a", encoding="utf-8") as handle:
            handle.write('{"at": "broken\n')
        code, _, err = self.run_cli(["status", "--root", str(self.code), "--state-dir", str(self.state)])
        self.assertEqual(code, 0, err)
        self.assertIn("[guster] warning:", err)
        self.assertIn("corrupt", err)

        lines = metrics_path.read_text(encoding="utf-8").splitlines()
        lines[-1] = "[1]"
        metrics_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        code, _, err = self.run_cli(["status", "--root", str(self.code), "--state-dir", str(self.state)])
        self.assertEqual(code, 0, err)
        self.assertIn("not a JSON object", err)

    def test_resident_budget_hub_suggestion_is_generic(self) -> None:
        fx = Fixture()
        try:
            write(fx.hub / "AGENTS.md", "# Hub\n" + "\n".join(f"rule {i}" for i in range(60)) + "\n")
            result = run_policy(fx.registry(), fx.config())
            hits = [
                item
                for item in result["findings"]
                if item["rule"] == "resident-budget"
                and str(fx.hub / "AGENTS.md") in item["path"]
                and "soft line budget" in item["title"]
            ]
            self.assertEqual(len(hits), 1)
            self.assertNotIn("guster-hub-reference", hits[0]["suggestion"])
            self.assertIn("knowledge/general", hits[0]["suggestion"])
        finally:
            fx.cleanup()


class KnowledgeV1ContractTests(unittest.TestCase):
    """0.9.4: dynamic knowledge subzones, register/v1 ledger, knowledge/v1 format rules."""

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="guster-v1-"))
        self.home = self.tmp / "home"
        self.home.mkdir()

    def tearDown(self) -> None:
        import shutil

        shutil.rmtree(self.tmp, ignore_errors=True)

    def make_hub(self, name: str = "v1-hub") -> Path:
        hub = self.tmp / name
        init_hub(hub, self.tmp / f"{name}-state", yes=True, dry_run=False)
        return hub

    def config(self, hub: Path) -> ScanConfig:
        return ScanConfig(
            home=self.home,
            hub=hub,
            roots=[],
            state_dir=self.tmp / "cfg-state",
            plugin_root=ROOT,
            max_depth=3,
            scope="hub",
            now="2026-11-19T00:00:00+08:00",
        )

    def index(self, hub: Path, filename: str, topic: str = "t") -> None:
        idx = hub / "knowledge" / "README.md"
        idx.write_text(
            idx.read_text(encoding="utf-8") + f"| `{filename}` | {topic} |\n",
            encoding="utf-8",
        )

    def test_dynamic_subzone_is_scanned_and_index_checked(self) -> None:
        hub = self.make_hub()
        doc = (
            "schema: knowledge/v1\nid: pina-ops\ntype: state\nstatus: active\ntopic: ops\n"
            "as_of: '2026-11-19'\nupdated: '2026-11-19'\nsee_also: []\nbody:\n  - h: t\n    text: |\n      x\n"
        )
        write(hub / "knowledge" / "machines" / "pina-ops.yaml", doc)
        registry = scan(self.config(hub))
        pairs = {(item["kind"], item["scope"]) for item in registry["artifacts"]}
        self.assertIn(("knowledge", "machines"), pairs)
        policy = run_policy(registry, self.config(hub))
        orphans = [f for f in policy["findings"] if f["rule"] == "orphan-knowledge"]
        self.assertTrue(any("pina-ops.yaml" in str(f) for f in orphans))
        self.assertEqual(orphans[0]["severity"], "medium")
        self.index(hub, "pina-ops.yaml", "ops")
        policy = run_policy(scan(self.config(hub)), self.config(hub))
        self.assertFalse(
            [f for f in policy["findings"] if f["rule"] == "orphan-knowledge" and "pina-ops" in str(f)]
        )
        info = validate_hub(hub)
        self.assertFalse(any("not indexed" in e for e in info["errors"]), info["errors"])

    def test_strict_validate_flags_unindexed_yaml_note(self) -> None:
        hub = self.make_hub()
        write(hub / "knowledge" / "machines" / "unindexed.yaml", "# plain\n")
        info = validate_hub(hub, strict=True)
        self.assertTrue(any("unindexed.yaml" in e for e in info["errors"]))

    def test_hub_output_alias_is_scanned_as_evidence(self) -> None:
        hub = self.make_hub()
        write(hub / "output" / "shot.png.md", "# Shot\n")
        registry = scan(self.config(hub))
        rels = {item["rel"] for item in registry["artifacts"]}
        self.assertIn("output/shot.png.md", rels)
        kinds = {item["kind"] for item in registry["artifacts"] if item["rel"] == "output/shot.png.md"}
        self.assertIn("evidence", kinds)

    def test_knowledge_v1_format_see_also_and_stale_rules(self) -> None:
        hub = self.make_hub()
        good = (
            "schema: knowledge/v1\nid: good-doc\ntype: howto\nstatus: active\ntopic: t\n"
            "as_of: '2026-11-19'\nupdated: '2026-11-19'\nsee_also: []\nbody:\n  - h: t\n"
        )
        bad = (
            "schema: knowledge/v1\nid: wrong-stem\ntype: novel\nstatus: weird\ntopic: ''\n"
            "as_of: '2026-13-99'\nupdated: '2020-01-01'\nsee_also: not-a-list\nbody:\n  - h: t\n"
        )
        stale = (
            "schema: knowledge/v1\nid: stale-state\ntype: state\nstatus: active\ntopic: t\n"
            "as_of: '2026-01-01'\nupdated: '2026-01-02'\nsee_also: [ghost-id]\nbody:\n  - h: t\n"
        )
        dormant = stale.replace("id: stale-state", "id: dormant-state").replace("status: active", "status: dormant")
        for filename, text in (
            ("good-doc.yaml", good),
            ("bad-doc.yaml", bad),
            ("stale-state.yaml", stale),
            ("dormant-state.yaml", dormant),
        ):
            write(hub / "knowledge" / "general" / filename, text)
            self.index(hub, filename)
        registry = scan(self.config(hub))
        policy = run_policy(registry, self.config(hub))
        rules = {f["rule"] for f in policy["findings"]}
        self.assertIn("knowledge-format", rules)
        self.assertIn("see-also-broken", rules)
        self.assertIn("knowledge-stale", rules)
        fmt = [f for f in policy["findings"] if f["rule"] == "knowledge-format"][0]
        self.assertIn("does not match file stem", str(fmt))
        stale_finding = [f for f in policy["findings"] if f["rule"] == "knowledge-stale"][0]
        self.assertIn("stale-state", str(stale_finding))
        self.assertNotIn("dormant-state", str(stale_finding))

    def test_duplicate_knowledge_id_across_subzones(self) -> None:
        hub = self.make_hub()
        for subzone in ("general", "machines"):
            text = (
                f"schema: knowledge/v1\nid: shared-id\ntype: howto\nstatus: active\ntopic: t\n"
                f"as_of: '2026-11-19'\nupdated: '2026-11-19'\nsee_also: []\nbody:\n  - h: t\n"
            )
            write(hub / "knowledge" / subzone / f"shared-id.yaml", text)
        registry = scan(self.config(hub))
        policy = run_policy(registry, self.config(hub))
        dup = [f for f in policy["findings"] if f["rule"] == "duplicate-knowledge-id"]
        self.assertEqual(len(dup), 1)
        self.assertIn("shared-id", str(dup[0]["evidence"]))

    def test_upgrade_from_093_registry_md_is_rejected_with_hint(self) -> None:
        hub = self.make_hub("old-hub")
        # restore the 0.9.3 shape: _registry.md present, register removed
        write(hub / "projects" / "_registry.md", "# Registry\n\n**最后更新**: 2026-11-03\n")
        (hub / "register" / "projects.yaml").unlink()
        info = validate_hub(hub)
        self.assertFalse(info["ok"])
        self.assertTrue(
            any("migrate from projects/_registry.md" in e for e in info["errors"]),
            info["errors"],
        )
        config = self.config(hub)
        policy = run_policy(scan(config), config)
        absent = [
            f
            for f in policy["findings"]
            if f["rule"] == "registry-drift" and "no register/projects.yaml" in f["title"]
        ]
        self.assertEqual(len(absent), 1)

    def test_block_style_see_also_is_reported(self) -> None:
        hub = self.make_hub()
        doc = (
            "schema: knowledge/v1\nid: block-see\ntype: howto\nstatus: active\ntopic: t\n"
            "as_of: '2026-11-19'\nupdated: '2026-11-19'\nsee_also:\n  - some-id\nbody:\n  - h: t\n"
        )
        write(hub / "knowledge" / "general" / "block-see.yaml", doc)
        self.index(hub, "block-see.yaml")
        config = self.config(hub)
        policy = run_policy(scan(config), config)
        fmt = [f for f in policy["findings"] if f["rule"] == "knowledge-format"]
        self.assertTrue(fmt)
        self.assertIn("inline list", str(fmt[0]))

    def test_a_list_valued_type_is_a_format_finding_not_a_crash(self) -> None:
        hub = self.make_hub("list-type-hub")
        head = "schema: knowledge/v1\nstatus: active\ntopic: t\nas_of: '2026-11-19'\nupdated: '2026-11-19'\n"
        docs = {
            "list-howto.yaml": head + "id: list-howto\ntype: [howto]\n",
            "list-state.yaml": head + "id: list-state\ntype: [state]\n",
        }
        for filename, text in docs.items():
            write(hub / "knowledge" / "general" / filename, text)
            self.index(hub, filename)
        config = self.config(hub)
        policy = run_policy(scan(config), config)
        fmt = [f for f in policy["findings"] if f["rule"] == "knowledge-format"]
        self.assertEqual(len(fmt), 1)
        self.assertEqual(
            fmt[0]["path"], str((hub / "knowledge" / "general" / "list-howto.yaml").resolve())
        )
        for filename in docs:
            self.assertIn(f"{filename}: type must be a scalar", str(fmt[0]["evidence"]))

    def test_indented_register_rows_are_parsed(self) -> None:
        from guster.util import parse_register_rows

        rows = parse_register_rows(
            "projects:\n  - id: app\n    status: active\n"
            "    spec:\n      path: ~/code/app\n"
            "deps:\n    - id: nested\n      spec:\n        path: ~/x\n"
        )
        self.assertEqual(len(rows), 1, rows)
        self.assertEqual(rows[0]["id"], "app")
        self.assertEqual(rows[0]["path"], "~/code/app")

    def test_parsers_strip_bom(self) -> None:
        from guster.util import parse_register_rows, parse_yaml_head

        head = parse_yaml_head("\ufeffschema: knowledge/v1\nid: x\n")
        self.assertEqual(head["schema"], "knowledge/v1")
        rows = parse_register_rows("\ufeff- id: a\n  spec:\n    path: ~/a\n")
        self.assertEqual(len(rows), 1)

    def test_quoted_values_with_trailing_comments(self) -> None:
        from guster.util import parse_register_rows, parse_yaml_head

        head = parse_yaml_head('type: "state" # main\n')
        self.assertEqual(head["type"], "state")
        rows = parse_register_rows('- id: "alpha" # main\n  spec:\n    path: ~/a\n')
        self.assertEqual(rows[0]["id"], "alpha")

    def test_scope_gate_survives_orphan_groups(self) -> None:
        hub = self.make_hub("scope-hub")
        write(hub / "knowledge" / "general" / "orphan.md", "# orphan, not indexed\n")
        register = hub / "register" / "projects.yaml"
        register.write_text(
            register.read_text(encoding="utf-8")
            + (
                "- id: outside\n  status: active\n  as_of: '2026-11-19'\n  name: Outside\n"
                "  spec:\n    path: ../outside-root/\n"
            ),
            encoding="utf-8",
        )
        outside = self.tmp / "outside-root"
        outside.mkdir()
        config = ScanConfig(
            home=self.home,
            hub=hub,
            roots=[],
            state_dir=self.tmp / "scope-state",
            plugin_root=ROOT,
            max_depth=3,
            scope="machine",
            now="2026-11-19T00:00:00+08:00",
        )
        policy = run_policy(scan(config), config)
        self.assertTrue(
            any("outside the machine scan" in f["title"] for f in policy["findings"]),
            [f["title"] for f in policy["findings"]],
        )

    def test_validate_and_doctor_agree_on_json_knowledge(self) -> None:
        hub = self.make_hub("json-hub")
        write(hub / "knowledge" / "general" / "data.json", "{}\n")
        info = validate_hub(hub, strict=True)
        self.assertTrue(any("data.json" in e for e in info["errors"]), info["errors"])

    def test_v1_header_is_opt_in_for_plain_notes(self) -> None:
        hub = self.make_hub()
        write(hub / "knowledge" / "general" / "plain.md", "# Plain note, no contract\n")
        self.index(hub, "plain.md")
        registry = scan(self.config(hub))
        policy = run_policy(registry, self.config(hub))
        self.assertEqual(policy["stats"]["knowledge_v1_total"], 0)
        self.assertFalse([f for f in policy["findings"] if f["rule"] == "knowledge-format"])

    def test_register_format_and_drift_findings(self) -> None:
        hub = self.make_hub()
        register = hub / "register" / "projects.yaml"
        rows = (
            "- id: app\n  status: active\n  as_of: '2026-11-19'\n  name: App\n"
            "  spec:\n    path: ./projects/app/\n"
            "- id: app\n  status: active\n  as_of: '2026-11-19'\n  name: App again\n"
            "  spec:\n    path: ./projects/app/\n"
        )
        register.write_text(
            "schema: wrong/v9\nkind: things\nupdated: '2026-11-19'\n" + rows,
            encoding="utf-8",
        )
        registry = scan(self.config(hub))
        policy = run_policy(registry, self.config(hub))
        fmt = [f for f in policy["findings"] if f["rule"] == "registry-format"]
        self.assertEqual(len(fmt), 1)
        ev = str(fmt[0]["evidence"])
        self.assertIn("register/v1", ev)
        self.assertIn("appears 2 times", ev)
        drift = [f for f in policy["findings"] if f["rule"] == "registry-drift"]
        self.assertTrue(any("do not exist" in f["title"] for f in drift))

    def test_valid_register_rows_keep_drift_quiet(self) -> None:
        hub = self.make_hub()
        write(hub / "projects" / "app" / "AGENTS.md", "# App\n")
        register = hub / "register" / "projects.yaml"
        register.write_text(
            register.read_text(encoding="utf-8")
            + (
                "- id: app\n  status: active\n  as_of: '2026-11-19'\n  name: App\n"
                "  spec:\n    path: ./projects/app/\n"
            ),
            encoding="utf-8",
        )
        config = ScanConfig(
            home=self.home,
            hub=hub,
            roots=[hub / "projects"],
            state_dir=self.tmp / "dr-state",
            plugin_root=ROOT,
            max_depth=3,
            scope="machine",
            now="2026-11-19T00:00:00+08:00",
        )
        policy = run_policy(scan(config), config)
        drift = [
            f
            for f in policy["findings"]
            if f["rule"] == "registry-drift" and "not registered" in f["title"]
        ]
        # hub-scope scan sees no roots, so drift stays quiet about the register row
        self.assertFalse([f for f in drift if "projects/app" in str(f.get("evidence"))])

    def test_register_absent_fires_and_an_empty_table_stays_quiet(self) -> None:
        hub = self.make_hub("sentinel-hub")
        register = hub / "register" / "projects.yaml"
        config = self.config(hub)

        policy = run_policy(scan(config), config)
        self.assertEqual(policy["stats"]["registry_rows"], 0)  # template ships header-only
        self.assertFalse(
            [f for f in policy["findings"] if f["rule"] in {"registry-format", "registry-drift"}]
        )

        register.unlink()
        policy = run_policy(scan(self.config(hub)), self.config(hub))
        absent = [
            f
            for f in policy["findings"]
            if f["rule"] == "registry-drift" and "no register/projects.yaml" in f["title"]
        ]
        self.assertEqual(len(absent), 1)

    def test_knowledge_schema_typo_fires_info_and_stays_out_of_v1(self) -> None:
        hub = self.make_hub("typo-hub")
        doc = (
            "schema: knowledge/v2\nid: typo-doc\ntype: novel\nstatus: weird\n"
            "topic: ''\nas_of: '2026-13-99'\nupdated: '2026-13-99'\n"
        )
        write(hub / "knowledge" / "general" / "typo-doc.yaml", doc)
        self.index(hub, "typo-doc.yaml")
        config = self.config(hub)
        policy = run_policy(scan(config), config)
        self.assertEqual(policy["stats"]["knowledge_v1_total"], 0)
        typo = [
            f
            for f in policy["findings"]
            if f["rule"] == "knowledge-format" and "unsupported schema" in f["title"]
        ]
        self.assertEqual(len(typo), 1)
        self.assertEqual(typo[0]["severity"], "info")
        self.assertIn("knowledge/v2", typo[0]["message"])

    def test_register_status_vocabulary_is_enforced(self) -> None:
        hub = self.make_hub("status-hub")
        register = hub / "register" / "projects.yaml"

        def rows_with(status: str) -> str:
            return (
                "schema: register/v1\nkind: projects\nupdated: '2026-11-19'\n"
                f"- id: app\n  status: {status}\n  as_of: '2026-11-19'\n"
                "  name: App\n  spec:\n    path: ./\n"
            )

        for status in ("pending", "on-hold"):
            with self.subTest(status=status):
                register.write_text(rows_with(status), encoding="utf-8")
                policy = run_policy(scan(self.config(hub)), self.config(hub))
                self.assertFalse(
                    [f for f in policy["findings"] if f["rule"] == "registry-format"]
                )

        register.write_text(rows_with("paused"), encoding="utf-8")
        policy = run_policy(scan(self.config(hub)), self.config(hub))
        fmt = [f for f in policy["findings"] if f["rule"] == "registry-format"]
        self.assertEqual(len(fmt), 1)
        self.assertIn("status 'paused' not in vocabulary", str(fmt[0]["message"]))

    def test_register_flat_map_zero_rows_fire_but_header_only_stays_quiet(self) -> None:
        hub = self.make_hub("flat-map-hub")
        register = hub / "register" / "projects.yaml"
        register.write_text(
            "schema: register/v1\nkind: projects\nupdated: '2026-11-19'\n"
            "id: app\nname: App\nspec:\n  path: ./\n",
            encoding="utf-8",
        )
        config = self.config(hub)
        policy = run_policy(scan(config), config)
        self.assertEqual(policy["stats"]["registry_rows"], 0)
        fmt = [f for f in policy["findings"] if f["rule"] == "registry-format"]
        self.assertEqual(len(fmt), 1)
        self.assertIn("no project rows parsed", str(fmt[0]["message"]))

    def test_register_rows_the_reader_skips_are_reported_not_counted_as_none(self) -> None:
        from guster.util import count_unread_row_items

        hub = self.make_hub("skipped-rows-hub")
        register = hub / "register" / "projects.yaml"
        config = self.config(hub)
        header = "schema: register/v1\nkind: projects\nupdated: '2026-11-19'\n"
        bodies = {
            "indented past two spaces": (
                "projects:\n    - id: app\n      status: active\n      as_of: '2026-11-19'\n"
                "      spec:\n        path: ./\n"
            ),
            "first key is not id": (
                "projects:\n  - name: App\n    id: app\n    status: active\n"
                "    as_of: '2026-11-19'\n    spec:\n      path: ./\n"
            ),
        }
        for label, body in bodies.items():
            with self.subTest(shape=label):
                register.write_text(header + body, encoding="utf-8")
                policy = run_policy(scan(config), config)
                self.assertEqual(policy["stats"]["registry_rows"], 0)
                self.assertEqual(policy["stats"]["registry_format_bad"], 1)
                fmt = [f for f in policy["findings"] if f["rule"] == "registry-format"]
                self.assertEqual(len(fmt), 1)
                self.assertEqual(fmt[0]["severity"], "medium")
                self.assertIn("1 list item(s) were not read as project rows", fmt[0]["message"])
                self.assertIn("indented 0-2 spaces", fmt[0]["message"])

        for label, text in {
            "header only": header,
            "two-space row": "projects:\n  - id: app\n",
            "zero-indent row": "- id: app\n",
            "block list inside a row": "projects:\n  - id: app\n    aliases:\n      - a\n",
            "commented example": "# projects:\n# - id: example\n",
        }.items():
            with self.subTest(quiet=label):
                self.assertEqual(count_unread_row_items(text), 0)

    def test_register_sibling_table_with_a_foreign_kind_is_info(self) -> None:
        hub = self.make_hub("sibling-hub")
        write(
            hub / "register" / "tools.yaml",
            "schema: register/v1\nkind: tools\nupdated: '2026-11-19'\n",
        )
        config = self.config(hub)
        policy = run_policy(scan(config), config)
        sibling = [
            f
            for f in policy["findings"]
            if f["rule"] == "registry-format" and "tools.yaml" in f["path"]
        ]
        self.assertEqual(len(sibling), 1)
        self.assertEqual(sibling[0]["severity"], "info")
        self.assertIn("kind v1 does not validate", sibling[0]["title"])

    def test_see_also_distinguishes_undeclared_v1_files_from_unknown_ids(self) -> None:
        hub = self.make_hub("see-hub")
        target = "# Plain note without a v1 header\n"
        write(hub / "knowledge" / "general" / "target.yaml", target)
        refer = (
            "schema: knowledge/v1\nid: refer-doc\ntype: howto\nstatus: active\ntopic: t\n"
            "as_of: '2026-11-19'\nupdated: '2026-11-19'\nsee_also: [target, ghost-id]\n"
            "body:\n  - h: t\n"
        )
        write(hub / "knowledge" / "general" / "refer-doc.yaml", refer)
        self.index(hub, "target.yaml")
        self.index(hub, "refer-doc.yaml")
        config = self.config(hub)
        policy = run_policy(scan(config), config)
        broken = [f for f in policy["findings"] if f["rule"] == "see-also-broken"]
        self.assertEqual(len(broken), 1)
        self.assertIn("target (file exists but does not declare knowledge/v1)", broken[0]["message"])
        self.assertIn("ghost-id", broken[0]["message"])

    def test_register_with_a_foreign_kind_is_flagged(self) -> None:
        hub = self.make_hub("kind-hub")
        register = hub / "register" / "projects.yaml"
        register.write_text(
            "schema: register/v1\nkind: tools\nupdated: '2026-11-19'\n"
            "- id: app\n  status: active\n  as_of: '2026-11-19'\n"
            "  name: App\n  spec:\n    path: ./\n",
            encoding="utf-8",
        )
        config = self.config(hub)
        policy = run_policy(scan(config), config)
        fmt = [f for f in policy["findings"] if f["rule"] == "registry-format"]
        self.assertEqual(len(fmt), 1)
        self.assertIn("kind is 'tools', expected 'projects'", str(fmt[0]["message"]))



if __name__ == "__main__":
    unittest.main()
