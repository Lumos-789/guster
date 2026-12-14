"""Regression tests for Guster 0.11.0 upgrades."""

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

from guster import __version__, cli  # noqa: E402
from guster.discover import ScanConfig, scan  # noqa: E402
from guster.hub import init_hub  # noqa: E402
from guster.metrics import compute_metrics  # noqa: E402
from guster.policy import run_policy  # noqa: E402
from guster.util import extract_pointers, resolve_pointer_status  # noqa: E402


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


class Sandbox011(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="guster-011-")).resolve()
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


class LauncherAndVersionTests(Sandbox011):
    def test_version_is_0111_and_bin_guster_writes_no_pycache(self) -> None:
        self.assertEqual(__version__, "0.11.1")
        plugin_copy = self.tmp / "plugin-cache-copy"
        shutil.copytree(
            ROOT,
            plugin_copy,
            ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc", ".pytest_cache", "out", ".agents"),
        )
        proc = subprocess.run(
            ["bash", str(plugin_copy / "bin" / "guster"), "--version"],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("0.11.1", proc.stdout)
        pycaches = list(plugin_copy.rglob("__pycache__")) + list(plugin_copy.rglob("*.pyc"))
        self.assertEqual(pycaches, [])


class NestedHubGitAndKnowledgeTests(Sandbox011):
    def test_hub_as_git_repo_discovers_nested_projects_and_prunes_untracked_workspaces(self) -> None:
        hub = self.tmp / "hub"
        init_hub(hub, self.state, yes=True, dry_run=False)
        init_git(hub)
        write(hub / ".gitignore", "/projects/personal/\n")
        write(hub / "knowledge" / "general" / "subdir" / "README.md", "# Subdir Index\n")
        commit_all(hub)

        nested_app = hub / "projects" / "personal" / "example-app"
        init_git(nested_app)
        write(nested_app / "AGENTS.md", "# Example App\n")
        for slot in ("plans", "wiki", "evidence", "skills", "tmp", "archive"):
            (nested_app / ".agents" / slot).mkdir(parents=True)
        write(nested_app / ".agents" / "README.md", "# Index\n")
        write(nested_app / ".agents" / "todos.yaml", "items: []\n")
        (nested_app / ".agents" / "mabb").mkdir()
        commit_all(nested_app)

        non_git_ws = hub / "projects" / "personal" / "scratch-ws"
        write(non_git_ws / "old-note.md", "# Old\n\nupdated: 2019-01-01\n")

        reg_path = hub / "register" / "projects.yaml"
        reg_path.write_text(
            "schema: register/v1\nkind: projects\nupdated: '2026-12-12'\nentries:\n"
            "- id: example-app\n  status: active\n  as_of: '2026-12-12'\n  name: Example App\n"
            "  spec:\n    path: ./projects/personal/example-app/\n"
            "- id: scratch-ws\n  status: active\n  as_of: '2026-12-12'\n  name: Scratch Workspace\n"
            "  spec:\n    path: ./projects/personal/scratch-ws/\n"
            "- id: future-app\n  status: planned\n  as_of: '2026-12-12'\n  name: Future App\n"
            "  spec:\n    path: ./projects/personal/future-app/\n",
            encoding="utf-8",
        )
        commit_all(hub)

        cfg = ScanConfig(
            home=self.home,
            hub=hub,
            roots=[hub],
            state_dir=self.state,
            plugin_root=ROOT,
            scope="machine",
        )
        registry = scan(cfg)
        proj_paths = {Path(p["path"]).resolve() for p in registry["projects"]}
        self.assertIn(hub.resolve(), proj_paths)
        self.assertIn(nested_app.resolve(), proj_paths)

        policy = run_policy(registry, cfg)
        metrics = compute_metrics(registry, policy)
        rules = [f["rule"] for f in policy["findings"]]
        self.assertNotIn("registry-drift", rules, policy["findings"])
        self.assertNotIn("stale-state", rules, policy["findings"])
        self.assertNotIn("misplaced-artifact", rules, policy["findings"])
        self.assertEqual(metrics["scores"]["pcr"], 100.0)
        self.assertEqual(metrics["scores"]["icr"], 100.0)


class PluginSkillAndShadowTests(Sandbox011):
    def test_plugin_skills_config_assets_and_shadow_collision(self) -> None:
        write(
            self.home / ".agents" / "skills" / "demo-skill" / "SKILL.md",
            "---\nname: demo-skill\ndescription: Loose host copy of demo-skill.\n---\n# Demo\n",
        )
        write(
            self.home / ".config" / "custom-cli" / "assets" / "skills" / "asset-skill" / "SKILL.md",
            "---\nname: asset-skill\ndescription: Custom CLI asset skill.\n---\n# Asset\n",
        )
        z_cache = self.home / ".zcode" / "cli" / "plugins" / "cache" / "market" / "demo-pkg" / "1.0.0"
        write(
            z_cache / "skills" / "demo-skill" / "SKILL.md",
            "---\nname: demo-skill\ndescription: Enabled ZCode plugin copy of demo-skill.\n---\n# Plugin Demo\n",
        )
        dis_cache = self.home / ".zcode" / "cli" / "plugins" / "cache" / "market" / "off-pkg" / "1.0.0"
        write(
            dis_cache / "skills" / "off-skill" / "SKILL.md",
            "---\nname: off-skill\ndescription: Disabled plugin skill.\n---\n# Off\n",
        )
        write(
            self.home / ".zcode" / "cli" / "plugins" / "installed_plugins.json",
            json.dumps(
                {
                    "version": 1,
                    "plugins": [
                        {"id": "demo-pkg@market", "name": "demo-pkg", "installPath": str(z_cache)},
                        {"id": "off-pkg@market", "name": "off-pkg", "installPath": str(dis_cache)},
                    ],
                }
            ),
        )
        write(
            self.home / ".zcode" / "cli" / "config.json",
            json.dumps({"plugins": {"enabledPlugins": {"demo-pkg@market": True, "off-pkg@market": False}}}),
        )
        c_cache = self.home / ".codex" / "plugins" / "cache" / "local-mkt" / "codex-pkg" / "0.2.0"
        write(
            c_cache / "skills" / "codex-only" / "SKILL.md",
            "---\nname: codex-only\ndescription: Enabled Codex plugin skill.\n---\n# Codex\n",
        )
        write(
            self.home / ".codex" / "config.toml",
            '[plugins."codex-pkg@local-mkt"]\nenabled = true\n',
        )

        ws = self.tmp / "workspace"
        init_git(ws / "repo")
        write(ws / "repo" / "AGENTS.md", "# Repo\n")
        commit_all(ws / "repo")
        cfg = ScanConfig(home=self.home, hub=None, roots=[ws], state_dir=self.state, plugin_root=ROOT)
        registry = scan(cfg)
        skill_names = {s["name"] for s in registry["skills"]}
        self.assertEqual(skill_names, {"asset-skill", "codex-only", "demo-skill"})
        self.assertNotIn("off-skill", skill_names)

        policy = run_policy(registry, cfg)
        shadows = [f for f in policy["findings"] if f["rule"] == "skill-plugin-shadow"]
        self.assertEqual(len(shadows), 1)
        self.assertIn("demo-skill", shadows[0]["message"])
        self.assertGreater(policy["stats"]["skill_chars_plugin"], 0)


class RegisterSiblingsPointersAndBudgetTests(Sandbox011):
    def test_sibling_register_tables_validated_cleanly_and_bad_host_caught(self) -> None:
        hub = self.tmp / "hub"
        init_hub(hub, self.state, yes=True, dry_run=False)
        write(
            hub / "register" / "mini-pc.yaml",
            "schema: register/v1\nkind: mini-pc\nupdated: '2026-12-12'\nentries:\n"
            "- id: box-a\n  status: active\n  as_of: '2026-12-10'\n  name: Box A\n"
            "  spec:\n    ssh: box-a\n    ip: 10.0.0.2\n    account: dev\n    role: builder\n    hardware: mini\n",
        )
        write(
            hub / "register" / "servers.yaml",
            "schema: register/v1\nkind: servers\nupdated: '2026-12-12'\nentries:\n"
            "- id: srv-1\n  status: active\n  as_of: '2026-12-10'\n  name: Server 1\n"
            "  spec:\n    ssh: srv-1\n    ip: 10.0.0.3\n    account: ops\n    role: runner\n    hardware: vm\n",
        )
        write(
            hub / "register" / "ports.yaml",
            "schema: register/v1\nkind: ports\nupdated: '2026-12-12'\nentries:\n"
            "- id: web-ui\n  status: retired\n  as_of: '2026-12-10'\n  name: Legacy port\n"
            "  spec:\n    port: 8080-8081\n    host: ''\n    type: reference\n    url: ''\n    project: demo\n",
        )
        write(
            hub / "register" / "launchd.yaml",
            "schema: register/v1\nkind: launchd\nupdated: '2026-12-12'\nentries:\n"
            "- id: com.example.agent\n  status: active\n  as_of: '2026-12-10'\n  name: Agent\n"
            "  spec:\n    label: com.example.agent\n    host: box-a\n"
            "    schedule:\n      kind: resident\n      when: KeepAlive\n"
            "    command: /usr/bin/true\n    log: /tmp/agent.log\n",
        )
        cfg = ScanConfig(home=self.home, hub=hub, roots=[], state_dir=self.state, scope="hub")
        policy = run_policy(scan(cfg), cfg)
        self.assertEqual([f for f in policy["findings"] if f["rule"] == "registry-format"], [])

        write(
            hub / "register" / "launchd.yaml",
            (hub / "register" / "launchd.yaml").read_text(encoding="utf-8").replace("host: box-a", "host: unknown-box"),
        )
        policy_bad = run_policy(scan(cfg), cfg)
        fmt = [f for f in policy_bad["findings"] if f["rule"] == "registry-format"]
        self.assertEqual(len(fmt), 1)
        self.assertEqual(fmt[0]["severity"], "medium")
        self.assertIn("unknown-box", fmt[0]["message"])

    def test_pointer_prose_retirement_and_hub_agents_convention_and_custom_budgets(self) -> None:
        hub = self.tmp / "hub"
        init_hub(hub, self.state, yes=True, dry_run=False)
        (hub / ".agents" / "mabb").mkdir(parents=True)
        agents_text = (
            "# Hub\n\n"
            "- Project todos live in `.agents/todos.yaml`; see [`register/projects.yaml`](register/projects.yaml).\n"
            "- Legacy area（原 `knowledge/workgroups/` 区已删）moved elsewhere.\n"
        )
        write(hub / "AGENTS.md", agents_text)
        self.assertNotIn("knowledge/workgroups/", extract_pointers(agents_text))
        resolved, unverified = resolve_pointer_status(".agents/todos.yaml", hub / "AGENTS.md", hub, self.home)
        self.assertIsNone(resolved)
        self.assertFalse(unverified)

        write(self.home / ".zcode" / "AGENTS.md", "# Global\n" + ("a" * 25_000) + "\n")
        repo = self.tmp / "repo"
        init_git(repo)
        for slot in ("plans", "wiki", "evidence", "skills", "tmp", "archive"):
            (repo / ".agents" / slot).mkdir(parents=True)
        write(repo / ".agents" / "README.md", "# Index\n")
        (repo / ".agents" / "custom-slot").mkdir()
        write(repo / ".agents" / "random-dump.md", "# Stray\n")
        commit_all(repo)

        write(
            self.state / "config.json",
            json.dumps(
                {
                    "version": 1,
                    "roots": [str(repo)],
                    "hub": str(hub),
                    "doctor": {
                        "resident_byte_budget": 40_000,
                        "extra_agents_slots": ["custom-slot"],
                    },
                }
            ),
        )
        code, out, err = self.run_cli(["doctor", "--no-write", "--state-dir", str(self.state), "--json"])
        self.assertEqual(code, 0, err)
        data = json.loads(out)
        self.assertEqual([f for f in data["findings"] if f["rule"] == "resident-budget"], [])
        self.assertEqual([f for f in data["findings"] if f["rule"] == "broken-pointer"], [])
        misplaced = [f for f in data["findings"] if f["rule"] == "misplaced-artifact"]
        self.assertEqual(len(misplaced), 1)
        self.assertEqual(misplaced[0]["evidence"]["entries"], ["random-dump.md"])


class FilteringAndStatePruneTests(Sandbox011):
    def test_doctor_and_check_filters_compact_and_exit_codes(self) -> None:
        repo = self.tmp / "repo"
        init_git(repo)
        write(repo / "AGENTS.md", "# Repo\nSee [gone](./missing.md) and naked docs/guide.md.\n")
        commit_all(repo)
        write(self.state / "config.json", json.dumps({"version": 1, "roots": [str(repo)]}))

        code_all, _, _ = self.run_cli(["doctor", "--no-write", "--state-dir", str(self.state), "--compact"])
        self.assertEqual(code_all, 2)

        code_med, out_med, err = self.run_cli(
            [
                "doctor",
                "--no-write",
                "--state-dir",
                str(self.state),
                "--rule",
                "naked-pointer",
                "--compact",
            ]
        )
        self.assertEqual(code_med, 0, err)
        self.assertIn("naked-pointer", out_med)
        self.assertNotIn("broken-pointer", out_med)

        code_hi, out_hi, err = self.run_cli(
            [
                "check",
                "--no-write",
                "--state-dir",
                str(self.state),
                "--severity",
                "high",
                "--limit",
                "1",
                "--compact",
                "--json",
            ]
        )
        self.assertEqual(code_hi, 2, err)
        self.assertEqual(len(out_hi.strip().splitlines()), 1)
        parsed = json.loads(out_hi)
        self.assertEqual(len(parsed["policy"]["findings"]), 1)
        self.assertEqual(parsed["policy"]["findings"][0]["severity"], "high")
        self.assertEqual(parsed["policy"]["filter"]["returned"], 1)

    def test_state_prune_dry_run_and_live_cleanup(self) -> None:
        old_ts = time.time() - 30 * 86400
        old_scoped = self.state / "scoped" / "oldhash123"
        fresh_scoped = self.state / "scoped" / "newhash456"
        write(old_scoped / "registry.json", '{"version": 1}\n')
        write(fresh_scoped / "registry.json", '{"version": 1}\n')
        os.utime(old_scoped / "registry.json", (old_ts, old_ts))
        os.utime(old_scoped, (old_ts, old_ts))

        for idx in range(5):
            p = self.state / "plans" / f"plan-{idx}.json"
            write(p, '{"version": 1}\n')
            if idx < 2:
                os.utime(p, (old_ts, old_ts))

        old_bak = self.state / "backups" / "old-plan"
        write(old_bak / "file.txt", "backup-bytes")
        os.utime(old_bak / "file.txt", (old_ts, old_ts))
        os.utime(old_bak, (old_ts, old_ts))

        metrics_lines = [json.dumps({"at": f"2026-12-{i:02d}", "chi": 80 + i}) for i in range(1, 10)]
        metrics_lines.append("corrupt-line")
        write(self.state / "metrics.jsonl", "\n".join(metrics_lines) + "\n")

        code, out_dry, err = self.run_cli(
            [
                "state",
                "prune",
                "--dry-run",
                "--keep-days",
                "14",
                "--keep-plans",
                "2",
                "--max-metrics-lines",
                "3",
                "--state-dir",
                str(self.state),
                "--json",
            ]
        )
        self.assertEqual(code, 0, err)
        dry = json.loads(out_dry)
        self.assertTrue(dry["dry_run"])
        self.assertEqual(dry["scoped_pruned"], 1)
        self.assertEqual(dry["plans_pruned"], 3)
        self.assertEqual(dry["backups_pruned"], 1)
        self.assertEqual(dry["metrics_lines_after"], 3)
        self.assertTrue(old_scoped.is_dir())

        code, out_live, err = self.run_cli(
            [
                "state",
                "prune",
                "--keep-days",
                "14",
                "--keep-plans",
                "2",
                "--max-metrics-lines",
                "3",
                "--state-dir",
                str(self.state),
                "--json",
            ]
        )
        self.assertEqual(code, 0, err)
        live = json.loads(out_live)
        self.assertFalse(live["dry_run"])
        self.assertFalse(old_scoped.exists())
        self.assertTrue(fresh_scoped.is_dir())
        self.assertEqual(len(list((self.state / "plans").glob("*.json"))), 2)
        self.assertFalse(old_bak.exists())
        kept_metrics = (self.state / "metrics.jsonl").read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(kept_metrics), 3)


if __name__ == "__main__":
    unittest.main()
