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
from typing import Iterator, List, Tuple
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from guster import cli  # noqa: E402
from guster.discover import ScanConfig, count_zone_tools, extra_skill_roots, scan  # noqa: E402
from guster.policy import run_policy  # noqa: E402
from guster.util import find_git_roots, git_last_commit_dates, git_tracked  # noqa: E402

DENIED = "Permission denied"
UNKNOWN_REPO = f"cannot tell whether it is a git repository: {DENIED}"


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


class Unreadable(unittest.TestCase):
    """A machine in a temporary directory: a home with agent context roots, a
    workspace of two git projects, a hub and a tool zone. One directory at a
    time is made unreadable and the scan is asked what it saw. The suite runs
    on Python 3.9 and 3.14 alike, so every test pins both answers to one."""

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="guster-unreadable-")).resolve()
        # Registered first so it runs last; `lock` restores the mode itself.
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.home = self.tmp / "home"
        self.ws = self.tmp / "ws"
        self.hub = self.tmp / "hub"
        self.zone = self.tmp / "zone"
        self.state = self.tmp / "state"
        write(self.home / ".agents" / "wiki" / "README.md", "# Wiki\n\n| note |\n|---|\n| `note.md` |\n")
        write(self.home / ".agents" / "wiki" / "note.md", "# Note\n")
        write(self.home / ".agents" / "skills" / "alpha" / "SKILL.md", "---\nname: alpha\ndescription: a\n---\n")
        write(self.home / ".agents" / "credentials" / "registry.md", "# Credentials\n")
        write(self.home / ".zcode" / "AGENTS.md", "# User rules\n")
        self.projects: List[Path] = []
        for relative in ("proj", "deeper/proj2"):
            project = self.ws / relative
            write(project / "AGENTS.md", "# App\n")
            write(project / ".agents" / "README.md", "# Index\n\n| File |\n|---|\n| `plans/plan.md` |\n")
            write(project / ".agents" / "plans" / "plan.md", "# Plan\n\n**最后更新**: 2026-12-01\n")
            write(project / ".agents" / "wiki" / "note.md", "# Note\n")
            write(project / "skills" / "alpha" / "SKILL.md", "---\nname: app-alpha\ndescription: b\n---\n")
            write(project / "tools" / "t1" / "README.md", "# T1\n")
            subprocess.run(["git", "init", "-q", str(project)], check=True)
            self.projects.append(project)
        write(self.hub / "AGENTS.md", "# Hub\n")
        write(self.hub / "hub.yaml", "schema_version: 1\n")
        write(self.hub / "knowledge" / "README.md", "# Knowledge\n\n| a |\n|---|\n| `general/a.md` |\n")
        write(self.hub / "knowledge" / "general" / "a.md", "# A\n")
        write(self.hub / "register" / "projects.yaml", "")
        write(self.zone / "vendor" / "acme" / "README.md", "# acme\n")
        write(self.zone / "toolx" / "AGENTS.md", "# toolx\n")

    @contextlib.contextmanager
    def lock(self, target: Path, mode: int = 0o000) -> Iterator[Path]:
        """`target` unreadable for the block, created when it does not exist yet."""
        if not target.exists():
            write(target / "hidden.md", "# Hidden\n")
        os.chmod(target, mode)
        self.addCleanup(os.chmod, target, 0o755)
        try:
            yield target
        finally:
            os.chmod(target, 0o755)

    def config(self, roots, **overrides) -> ScanConfig:
        values = dict(
            home=self.home,
            hub=None,
            roots=roots,
            state_dir=self.state,
            plugin_root=ROOT,
            max_depth=3,
            scope="machine",
        )
        values.update(overrides)
        return ScanConfig(**values)

    def evaluate(self, config):
        registry = scan(config)
        return registry, run_policy(registry, config)

    def assertOneUnreadable(self, registry, policy, locked: Path) -> None:
        """One directory, one `<directory>: Permission denied` entry, one high finding."""
        entry = f"{locked.resolve()}: {DENIED}"
        self.assertEqual(registry["scan_errors"], {"count": 1, "examples": [entry], "errors": [entry]})
        [finding] = [item for item in policy["findings"] if item["rule"] == "scan-incomplete"]
        self.assertEqual((finding["severity"], finding["path"]), ("high", str(locked.resolve())))
        self.assertEqual(policy["stats"]["scan_walk_errors"], 1)

    def run_cli(self, argv) -> Tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, {"HOME": str(self.home)}):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = cli.main(argv)
        return code, out.getvalue(), err.getvalue()

    def assertExit2Naming(self, command: str, argv, locked: Path) -> None:
        code, out, err = self.run_cli([command, "--json"] + argv)
        self.assertEqual(code, 2, err or out)
        data = json.loads(out)
        findings = data["policy"]["findings"] if "policy" in data else data["findings"]
        [finding] = [item for item in findings if item["rule"] == "scan-incomplete"]
        self.assertEqual(finding["path"], str(locked.resolve()))
        self.assertIn(f"{locked.resolve()}: {DENIED}", finding["message"])

    def write_config(self, payload) -> None:
        self.state.mkdir(parents=True, exist_ok=True)
        write(self.state / "config.json", json.dumps(payload))


class DiscoveryStageTests(Unreadable):
    def test_an_unreadable_directory_under_a_root_is_reported_not_dropped(self) -> None:
        # A git project, a project one level down, or a plain directory: whichever
        # the scan cannot list is named instead of leaving the report without it.
        for relative in ("ws/proj", "ws/deeper/proj2", "ws/scratch"):
            with self.subTest(relative=relative):
                with self.lock(self.tmp / relative) as locked:
                    registry, policy = self.evaluate(self.config([self.ws]))
                self.assertOneUnreadable(registry, policy, locked)
                self.assertNotIn(str(locked), [item["path"] for item in registry["projects"]])

    def test_a_root_that_is_itself_unreadable_is_reported(self) -> None:
        for root, relative in ((self.ws, "ws"), (self.projects[0], "ws/proj")):
            with self.subTest(root=root.name):
                with self.lock(self.tmp / relative) as locked:
                    registry, policy = self.evaluate(self.config([root]))
                self.assertOneUnreadable(registry, policy, locked)
                self.assertEqual(registry["projects"], [])

    def test_an_unreadable_user_skill_directory_is_reported(self) -> None:
        with self.lock(self.home / ".agents" / "skills" / "alpha") as locked:
            registry, policy = self.evaluate(self.config([self.ws]))
        self.assertOneUnreadable(registry, policy, locked)
        self.assertEqual(registry["skills"], [])

    def test_an_unreadable_zone_is_reported_at_both_depths(self) -> None:
        zones = [{"path": str(self.zone)}]
        for relative, tools in (("zone", 0), ("zone/vendor/acme", 1)):
            with self.subTest(relative=relative):
                with self.lock(self.tmp / relative) as locked:
                    registry, policy = self.evaluate(self.config([self.ws], zones=zones))
                self.assertOneUnreadable(registry, policy, locked)
                self.assertEqual(registry["zones"], [{"path": str(self.zone), "tools": tools}])

    def test_unreadable_project_directories_count_once_each(self) -> None:
        # A walk, a listing and several probes all meet the same directory.
        for relative in ("ws/proj/.agents", "ws/proj/skills/alpha", "ws/proj/tools/t1"):
            with self.subTest(relative=relative):
                with self.lock(self.tmp / relative) as locked:
                    registry, policy = self.evaluate(self.config([self.projects[0]]))
                self.assertOneUnreadable(registry, policy, locked)

    def test_an_unreadable_credentials_directory_is_reported(self) -> None:
        with self.lock(self.home / ".agents" / "credentials") as locked:
            registry, policy = self.evaluate(self.config([self.ws]))
        self.assertOneUnreadable(registry, policy, locked)
        self.assertIsNone(registry["secrets"]["registry"]["path"])

    def test_the_unreadable_user_context_root_is_reported_once(self) -> None:
        # Wiki, skills and credentials all sit under it: three refusals, one directory.
        with self.lock(self.home / ".agents") as locked:
            registry, policy = self.evaluate(self.config([self.ws]))
        self.assertOneUnreadable(registry, policy, locked)

    def test_an_unreadable_hub_is_reported_in_hub_scope_and_to_git(self) -> None:
        with self.lock(self.hub) as locked:
            registry, policy = self.evaluate(self.config([], hub=self.hub, scope="hub"))
            tracked = git_tracked(self.hub)
            dates = git_last_commit_dates(self.hub)
        self.assertOneUnreadable(registry, policy, locked)
        self.assertEqual((tracked, dates), ((None, UNKNOWN_REPO), (None, UNKNOWN_REPO)))

    def test_unreadable_hub_sections_do_not_stop_the_scan(self) -> None:
        write(self.hub / "hub.yaml", "schema_version: 1\ngovernance_docs:\n  - governance.md\n")
        for relative in ("hub/register", "hub/knowledge/general"):
            with self.subTest(relative=relative):
                with self.lock(self.tmp / relative) as locked:
                    registry, policy = self.evaluate(self.config([self.ws], hub=self.hub))
                self.assertOneUnreadable(registry, policy, locked)
                self.assertEqual(registry["governance_docs"], [])

    def test_a_readable_but_unsearchable_directory_refuses_its_files(self) -> None:
        # 0444: the walk lists plan.md and then cannot stat or read it. No record
        # of that file is invented, and the directory is the one named.
        with self.lock(self.projects[0] / ".agents" / "plans", mode=0o444) as locked:
            registry, policy = self.evaluate(self.config([self.projects[0]]))
        self.assertOneUnreadable(registry, policy, locked)
        under_plans = [item["path"] for item in registry["artifacts"] if "plans" in Path(item["path"]).parts]
        self.assertEqual(under_plans, [])

    def test_resident_entry_directories_are_reported_too(self) -> None:
        for name in (".zcode", ".claude"):
            with self.subTest(name=name):
                with self.lock(self.home / name) as locked:
                    registry, policy = self.evaluate(self.config([self.ws]))
                self.assertOneUnreadable(registry, policy, locked)

    def test_two_unreadable_directories_count_two(self) -> None:
        first, second = self.projects[0] / ".agents", self.home / ".agents" / "skills" / "alpha"
        with self.lock(first), self.lock(second):
            registry, policy = self.evaluate(self.config([self.ws]))
        self.assertEqual(registry["scan_errors"]["count"], 2)
        self.assertEqual(
            sorted(registry["scan_errors"]["examples"]), sorted([f"{first}: {DENIED}", f"{second}: {DENIED}"])
        )
        [finding] = [item for item in policy["findings"] if item["rule"] == "scan-incomplete"]
        self.assertEqual(finding["evidence"]["count"], 2)

    def test_a_scoped_run_reports_only_its_own_directories(self) -> None:
        with self.lock(self.home / ".agents"):
            registry, policy = self.evaluate(self.config([self.projects[0]], scope="project"))
        self.assertEqual(registry["scan_errors"]["count"], 1)
        self.assertNotIn("scan-incomplete", {item["rule"] for item in policy["findings"]})


class CommandLevelTests(Unreadable):
    def test_doctor_and_check_exit_2_and_name_the_directory(self) -> None:
        self.write_config({"roots": [str(self.ws)], "zones": [{"path": str(self.zone)}]})
        cases = (
            ("ws/proj", ["--root", str(self.ws)]),
            ("ws/proj", ["--root", str(self.projects[0])]),
            ("home/.agents/skills/alpha", ["--root", str(self.ws), "--scope", "machine"]),
            ("zone", ["--state-dir", str(self.state)]),
        )
        for relative, argv in cases:
            with self.subTest(relative=relative):
                with self.lock(self.tmp / relative) as locked:
                    for command in ("doctor", "check"):
                        self.assertExit2Naming(command, argv, locked)

    def test_hub_scope_doctor_exits_2_for_an_unreadable_hub(self) -> None:
        with self.lock(self.hub) as locked:
            self.assertExit2Naming("doctor", ["--hub", str(self.hub), "--scope", "hub"], locked)

    def test_doctor_exits_2_for_a_readable_but_unsearchable_slot(self) -> None:
        with self.lock(self.projects[0] / ".agents" / "plans", mode=0o444) as locked:
            self.assertExit2Naming("doctor", ["--root", str(self.projects[0])], locked)

    def test_a_no_write_run_reports_the_unreadable_user_context_root(self) -> None:
        # The state directory sits inside ~/.agents: --no-write never needs it.
        with self.lock(self.home / ".agents") as locked:
            self.assertExit2Naming(
                "doctor", ["--root", str(self.ws), "--scope", "machine", "--no-write"], locked
            )
        self.assertFalse((self.home / ".agents" / "guster").exists())

    def test_scan_records_the_directory_without_being_a_gate(self) -> None:
        with self.lock(self.projects[0]) as locked:
            code, out, err = self.run_cli(["scan", "--json", "--root", str(self.ws), "--state-dir", str(self.state)])
        self.assertEqual(code, 0, err)
        entry = f"{locked}: {DENIED}"
        self.assertEqual(
            json.loads(out)["scan_errors"], {"count": 1, "examples": [entry], "errors": [entry]}
        )


class DeclaredPathTests(Unreadable):
    def test_a_declared_directory_under_an_unreadable_parent_is_refused_as_unknown(self) -> None:
        # "does not exist" would be false: the directory is there and cannot be reached.
        hidden = self.projects[0]
        write(self.state / "config.json", "{}")
        refusals = (
            ("workspace root", lambda: cli.resolve_root(hidden)),
            ("configured zone", lambda: cli.parse_zones([{"path": str(hidden)}], self.state / "config.json")),
            ("hub", lambda: cli.build_config(cli.build_parser().parse_args(["scan", "--hub", str(hidden)]))),
            ("zone directory", lambda: cli.cmd_zones(cli.build_parser().parse_args(["zones", "add", str(hidden)]))),
            ("GUSTER_EXTRA_SKILL_ROOTS host 'extra' directory", lambda: self.extra_skill_root(str(hidden))),
        )
        with self.lock(self.ws):
            for label, refuse in refusals:
                with self.subTest(label=label):
                    with mock.patch.dict(os.environ, {"HOME": str(self.home)}):
                        with self.assertRaises(ValueError) as caught:
                            refuse()
                    self.assertEqual(str(caught.exception), f"{label} cannot be checked: {hidden} ({DENIED})")

    def extra_skill_root(self, path: str):
        with mock.patch.dict(os.environ, {"GUSTER_EXTRA_SKILL_ROOTS": f"extra={path}"}):
            return extra_skill_roots()

    def test_absent_and_wrong_type_keep_their_messages(self) -> None:
        gone = self.tmp / "gone"
        with self.assertRaises(ValueError) as caught:
            cli.resolve_root(gone)
        self.assertEqual(str(caught.exception), f"workspace root does not exist: {gone}")
        with self.assertRaises(ValueError) as caught:
            cli.resolve_root(self.projects[0] / "AGENTS.md")
        self.assertIn("workspace root is not a directory", str(caught.exception))


class ProbePrimitiveTests(Unreadable):
    def primitives(self):
        from guster.probe import list_dir, probe_exists, probe_is_dir, probe_is_file, stat_entry

        return list_dir, probe_exists, probe_is_dir, probe_is_file, stat_entry

    def test_stat_entry_separates_absent_from_unanswerable(self) -> None:
        list_dir, probe_exists, probe_is_dir, probe_is_file, stat_entry = self.primitives()
        write(self.ws / "file", "x")
        loop = self.ws / "loop"
        loop.symlink_to(loop)
        with self.lock(self.ws / "locked") as locked:
            self.assertIsNone(stat_entry(self.ws / "missing"))
            self.assertIsNone(stat_entry(self.ws / "file" / "child"))
            self.assertIsNone(stat_entry(loop))
            self.assertEqual(stat_entry(self.ws / "file").st_size, 1)
            with self.assertRaises(PermissionError):
                stat_entry(locked / "child")

    def test_a_probe_names_the_directory_it_could_not_look_into(self) -> None:
        list_dir, probe_exists, probe_is_dir, probe_is_file, stat_entry = self.primitives()
        errors: List[str] = []
        with self.lock(self.ws / "locked") as locked:
            self.assertFalse(probe_is_file(locked / "AGENTS.md", errors))
            self.assertFalse(probe_is_dir(locked / "a" / "b", errors))
            self.assertFalse(probe_exists(locked / "a", errors))
            self.assertFalse(probe_is_file(self.ws / "nope.md", errors))
        self.assertEqual(errors, [f"{locked}: {DENIED}"])

    def test_probes_and_listings_do_not_swallow_without_a_sink(self) -> None:
        list_dir, probe_exists, probe_is_dir, probe_is_file, stat_entry = self.primitives()
        with self.lock(self.ws / "locked") as locked:
            probes = (
                lambda: probe_is_file(locked / "AGENTS.md"),
                lambda: probe_is_dir(locked / "a"),
                lambda: list_dir(locked),
            )
            for probe in probes:
                with self.subTest(probe=probe), self.assertRaises(PermissionError):
                    probe()
            errors: List[str] = []
            self.assertEqual(list_dir(locked, errors), [])
            self.assertEqual(errors, [f"{locked}: {DENIED}"])
        self.assertEqual([item.name for item in list_dir(self.ws)], sorted(os.listdir(self.ws)))

    def test_git_probes_answer_unknown_for_an_unreadable_repository(self) -> None:
        plain = self.ws / "plain"
        plain.mkdir()
        with self.lock(self.projects[0]):
            self.assertEqual(git_tracked(self.projects[0]), (None, UNKNOWN_REPO))
            self.assertEqual(git_last_commit_dates(self.projects[0]), (None, UNKNOWN_REPO))
        self.assertEqual(git_tracked(plain), (set(), None))
        self.assertEqual(git_last_commit_dates(plain), ({}, None))

    def test_find_git_roots_reports_the_directory_it_could_not_list(self) -> None:
        errors: List[str] = []
        with self.lock(self.projects[0]) as locked:
            self.assertEqual(find_git_roots([self.ws], max_depth=3, errors=errors), [self.projects[1]])
            with self.assertRaises(PermissionError):
                find_git_roots([self.ws], max_depth=3)
        self.assertEqual(errors, [f"{locked}: {DENIED}"])

    def test_zone_tool_count_raises_without_a_sink_and_reports_with_one(self) -> None:
        errors: List[str] = []
        with self.lock(self.zone / "vendor" / "acme") as locked:
            with self.assertRaises(PermissionError):
                count_zone_tools(self.zone)
            self.assertEqual(count_zone_tools(self.zone, errors), 1)
        self.assertEqual(errors, [f"{locked}: {DENIED}"])

    def test_credentials_refuses_a_registry_it_cannot_look_for(self) -> None:
        with self.lock(self.home / ".agents" / "credentials") as locked:
            argv = ["credentials", "--json", "--state-dir", str(self.state)]
            code, out, err = self.run_cli(argv)
        self.assertEqual(code, 1, out or err)
        self.assertEqual(json.loads(out), {"ok": False, "error": f"[Errno 13] {DENIED}: '{locked / 'registry.md'}'"})
        self.assertFalse(self.state.exists())


if __name__ == "__main__":
    unittest.main()
