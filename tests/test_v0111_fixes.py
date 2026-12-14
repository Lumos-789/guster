"""Regression tests for the 0.11.1 review fixes.

- Path waivers on aggregated findings apply per target (F1)
- knowledge/v1 impossible calendar dates are findings, not crashes (F2)
- `plan move` never follows a final symlink (F3)
- `hub validate` and the scanner exempt the same index files (F4)
- `spec.path: ./` placeholder rows are never "unscanned" (F5)
- register/v1 empty scalars are validated; ports checks host and url (F6)
- An absent `schema_version` means schema 1 everywhere (F7)
- README describes hub-repo descent; scoped scan-incomplete uses every error;
  `state prune` help states that both plan limits apply (quick wins)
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
import time
import unittest
from pathlib import Path
from typing import List, Optional, Sequence, Tuple
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from guster import cli  # noqa: E402
from guster.discover import ScanConfig, scan  # noqa: E402
from guster.executor import apply_plan  # noqa: E402
from guster.hub import init_hub, validate_hub  # noqa: E402
from guster.layout import resolve_hub_layout  # noqa: E402
from guster.planner import plan_move  # noqa: E402
from guster.policy import run_policy  # noqa: E402
from guster.policy_checks import (  # noqa: E402
    check_governance_overlap,
    check_plugin_manifests,
    check_scan_completeness,
    check_skill_copy_drift,
)
from guster.policy_register import _validate_sibling_register  # noqa: E402
from guster.yaml_lite import parse_register_rows  # noqa: E402


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def init_git(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", str(repo)], check=True)


def v1_doc(doc_id: str, **head: str) -> str:
    fields = {
        "schema": "knowledge/v1",
        "id": doc_id,
        "type": "howto",
        "status": "active",
        "topic": "t",
        "as_of": "2026-11-19",
        "updated": "2026-11-19",
        "see_also": "[]",
    }
    fields.update(head)
    return "".join(f"{key}: {value}\n" for key, value in fields.items()) + "body:\n  - h: t\n"


def sibling_table(kind: str, rows: Sequence[str]) -> str:
    return f"schema: register/v1\nkind: {kind}\nupdated: '2026-12-14'\nentries:\n" + "".join(rows)


class Sandbox(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="guster-0111-")).resolve()
        self.home = self.tmp / "home"
        self.home.mkdir()
        self.state = self.tmp / "state"

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def hub(self, name: str = "hub") -> Path:
        hub = self.tmp / name
        init_hub(hub, self.tmp / f"{name}-state", yes=True, dry_run=False)
        return hub

    def config(
        self,
        hub: Optional[Path] = None,
        roots: Sequence[Path] = (),
        scope: str = "machine",
    ) -> ScanConfig:
        return ScanConfig(
            home=self.home,
            hub=hub,
            roots=list(roots),
            state_dir=self.tmp / "cfg-state",
            plugin_root=ROOT,
            max_depth=3,
            scope=scope,
        )

    def evaluate(self, config: ScanConfig):
        registry = scan(config)
        return registry, run_policy(registry, config)

    def waive(self, hub: Path, entries: Sequence[Tuple[str, Path, str]]) -> None:
        lines = ["doctor:", "  waivers:"]
        for rule, path, reason in entries:
            lines += [f"    - rule: {rule}", f"      path: {path}", f"      reason: {reason}"]
        manifest = hub / "hub.yaml"
        manifest.write_text(manifest.read_text(encoding="utf-8") + "\n".join(lines) + "\n", encoding="utf-8")

    def index(self, hub: Path, filename: str) -> None:
        readme = hub / "knowledge" / "README.md"
        readme.write_text(readme.read_text(encoding="utf-8") + f"| `general/{filename}` | t |\n", encoding="utf-8")

    def run_cli(self, argv: List[str]) -> Tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, {"HOME": str(self.home)}):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = cli.main(argv)
        return code, out.getvalue(), err.getvalue()


class AggregatedWaiverTests(Sandbox):
    """F1: a path waiver removes its own target from an aggregated finding and
    leaves every other target reported."""

    def by_rule(self, policy, rule: str) -> List[dict]:
        return [item for item in policy["findings"] if item["rule"] == rule]

    def waived_for(self, policy, rule: str) -> List[dict]:
        return [item for item in policy["waived"] if item["rule"] == rule]

    def test_knowledge_format_waiver_keeps_the_unwaived_file(self) -> None:
        hub = self.hub()
        general = hub / "knowledge" / "general"
        a, b = general / "a.yaml", general / "b.yaml"
        write(a, v1_doc("wrong-a"))
        write(b, v1_doc("wrong-b"))
        self.index(hub, "a.yaml")
        self.index(hub, "b.yaml")
        self.waive(hub, [("knowledge-format", a, "only A")])
        _, policy = self.evaluate(self.config(hub, scope="hub"))
        fmt = self.by_rule(policy, "knowledge-format")
        self.assertEqual([(item["path"], item["evidence"]["count"]) for item in fmt], [(str(b), 1)])
        self.assertEqual(fmt[0]["evidence"]["issues"], ["b.yaml: id 'wrong-b' does not match file stem 'b'"])
        self.assertEqual([item["path"] for item in self.waived_for(policy, "knowledge-format")], [str(a)])

    def test_see_also_broken_waiver_keeps_the_unwaived_file(self) -> None:
        hub = self.hub()
        general = hub / "knowledge" / "general"
        a, b = general / "a.yaml", general / "b.yaml"
        write(a, v1_doc("a", see_also="[ghost-a]"))
        write(b, v1_doc("b", see_also="[ghost-b]"))
        self.index(hub, "a.yaml")
        self.index(hub, "b.yaml")
        self.waive(hub, [("see-also-broken", a, "only A")])
        _, policy = self.evaluate(self.config(hub, scope="hub"))
        broken = self.by_rule(policy, "see-also-broken")
        self.assertEqual([(item["path"], item["evidence"]["count"]) for item in broken], [(str(b), 1)])
        self.assertIn("ghost-b", broken[0]["message"])
        self.assertNotIn("ghost-a", broken[0]["message"])
        self.assertEqual([item["path"] for item in self.waived_for(policy, "see-also-broken")], [str(a)])

    def test_duplicate_knowledge_id_waiver_removes_only_the_waived_file(self) -> None:
        hub = self.hub()
        general, machines, reference = (hub / "knowledge" / name for name in ("general", "machines", "reference"))
        for subzone in (general, machines):
            write(subzone / "shared.yaml", v1_doc("shared"))
            write(subzone / "twice.yaml", v1_doc("twice"))
            write(subzone / "triple.yaml", v1_doc("triple"))
        write(reference / "triple.yaml", v1_doc("triple"))
        self.waive(
            hub,
            [
                ("duplicate-knowledge-id", machines / "shared.yaml", "archived copy"),
                ("duplicate-knowledge-id", general / "triple.yaml", "generated copy"),
            ],
        )
        _, policy = self.evaluate(self.config(hub, scope="hub"))
        dup = self.by_rule(policy, "duplicate-knowledge-id")
        self.assertEqual(len(dup), 1)
        self.assertEqual(dup[0]["evidence"]["count"], 2)
        self.assertEqual(dup[0]["evidence"]["ids"], ["triple", "twice"])
        self.assertEqual(dup[0]["path"], str(machines / "triple.yaml"))
        self.assertEqual(
            dup[0]["message"],
            f"2 id(s) are duplicated; triple: {[str(machines / 'triple.yaml'), str(reference / 'triple.yaml')]}.",
        )
        self.assertNotIn("shared", dup[0]["message"])
        self.assertEqual(
            sorted(item["path"] for item in self.waived_for(policy, "duplicate-knowledge-id")),
            sorted([str(machines / "shared.yaml"), str(general / "triple.yaml")]),
        )

    def test_duplicate_canonical_waiver_keeps_the_other_topic(self) -> None:
        hub = self.hub()
        for subzone in ("general", "machines"):
            write(hub / "knowledge" / subzone / "guide.md", f"# Guide {subzone}\n")
            write(hub / "knowledge" / subzone / "manual.md", f"# Manual {subzone}\n")
        waived_file = hub / "knowledge" / "machines" / "guide.md"
        self.waive(hub, [("duplicate-canonical", waived_file, "generated copy")])
        _, policy = self.evaluate(self.config(hub, scope="hub"))
        dup = self.by_rule(policy, "duplicate-canonical")
        self.assertEqual(len(dup), 1)
        self.assertEqual(dup[0]["evidence"]["count"], 1)
        self.assertEqual(dup[0]["evidence"]["topics"], ["manual"])
        self.assertTrue(dup[0]["evidence"]["examples"])
        self.assertTrue(all("guide" not in path for path in dup[0]["evidence"]["examples"]))
        self.assertEqual([item["path"] for item in self.waived_for(policy, "duplicate-canonical")], [str(waived_file)])

    def test_tmp_overdue_waiver_keeps_the_other_projects_files(self) -> None:
        hub = self.hub()
        ws = self.tmp / "ws"
        old = time.time() - 30 * 86400
        stale = []
        for name in ("a", "b"):
            project = ws / name
            init_git(project)
            write(project / "AGENTS.md", "# App\n")
            path = project / ".agents" / "tmp" / "old.txt"
            write(path, "scratch\n")
            os.utime(path, (old, old))
            stale.append(path)
        self.waive(hub, [("tmp-overdue", ws / "a", "kept on purpose")])
        _, policy = self.evaluate(self.config(hub, roots=[ws]))
        overdue = self.by_rule(policy, "tmp-overdue")
        self.assertEqual([(item["path"], item["evidence"]["count"]) for item in overdue], [(str(stale[1]), 1)])
        self.assertEqual([item["path"] for item in self.waived_for(policy, "tmp-overdue")], [str(stale[0])])

    def test_git_unavailable_waiver_keeps_the_other_repository(self) -> None:
        hub = self.hub()
        ws = self.tmp / "ws"
        repos = []
        for name in ("a", "b"):
            repo = ws / name
            write(repo / "AGENTS.md", "# App\n")
            (repo / ".git").mkdir()
            repos.append(repo)
        self.waive(hub, [("git-unavailable", repos[0], "broken checkout, known")])
        _, policy = self.evaluate(self.config(hub, roots=[ws]))
        unavailable = self.by_rule(policy, "git-unavailable")
        self.assertEqual([(item["path"], item["evidence"]["count"]) for item in unavailable], [(str(repos[1]), 1)])
        self.assertEqual(list(unavailable[0]["evidence"]["errors"]), [str(repos[1])])
        self.assertEqual([item["path"] for item in self.waived_for(policy, "git-unavailable")], [str(repos[0])])

    def test_scan_incomplete_waiver_keeps_the_other_unreadable_directory(self) -> None:
        hub = self.hub()
        ws = self.tmp / "ws"
        locked = []
        for name in ("a", "b"):
            project = ws / name
            init_git(project)
            write(project / "AGENTS.md", "# App\n")
            write(project / ".agents" / "README.md", "# Index\n")
            locked.append(project / ".agents")
        self.waive(hub, [("scan-incomplete", locked[0], "locked by another tool")])
        for path in locked:
            os.chmod(path, 0o000)
        try:
            registry, policy = self.evaluate(self.config(hub, roots=[ws]))
        finally:
            for path in locked:
                os.chmod(path, 0o755)
        self.assertEqual(registry["scan_errors"]["count"], 2)
        incomplete = self.by_rule(policy, "scan-incomplete")
        self.assertEqual([(item["severity"], item["path"], item["evidence"]["count"]) for item in incomplete], [("high", str(locked[1]), 1)])
        self.assertEqual([item["path"] for item in self.waived_for(policy, "scan-incomplete")], [str(locked[0])])

    def test_governance_overlap_waiver_drops_only_the_waived_document(self) -> None:
        docs = [self.tmp / f"governance-{index}.md" for index in range(6)]
        waivers = [{"rule": "governance-overlap", "path": str(docs[0]), "reason": "a facet, not a framework"}]

        def run(count: int) -> Tuple[List[dict], List[dict]]:
            waived: List[dict] = []
            findings = check_governance_overlap({"governance_docs": [str(path) for path in docs[:count]]}, waivers, None, waived)
            return findings, waived

        findings, waived = run(5)
        self.assertEqual(findings, [])
        self.assertEqual([(item["path"], item["waiver_reason"]) for item in waived], [(str(docs[0]), "a facet, not a framework")])
        findings, waived = run(6)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["path"], str(docs[1]))
        self.assertIn("5 primary framework documents", findings[0]["message"])
        self.assertEqual([item["path"] for item in waived], [str(docs[0])])

    def test_skill_waivers_apply_per_host_copy(self) -> None:
        hosts = [self.tmp / host / "skills" / "foo" for host in (".agents", ".codex", ".claude")]
        copies = [
            {"host": host, "source": "host", "plugin": None, "root": str(root), "hash": digest}
            for host, root, digest in zip(("agents", "codex", "claude"), hosts, ("h1", "h2", "h3"))
        ]
        copies.append({"host": "zcode-plugin:p", "source": "plugin", "plugin": "p", "root": str(self.tmp / "plugin" / "foo"), "hash": "h1"})
        skills = [{"name": "foo", "skill_name": "foo", "source": "mixed", "root": str(hosts[0]), "copies": copies}]

        def run(paths: Sequence[Path]) -> Tuple[List[dict], List[dict]]:
            waived: List[dict] = []
            waivers = [
                {"rule": rule, "path": str(path), "reason": "vendored copy"}
                for path in paths
                for rule in ("skill-copy-drift", "skill-plugin-shadow")
            ]
            return check_skill_copy_drift(skills, waivers=waivers, waived_out=waived), waived

        findings, waived = run([hosts[0]])
        [drift] = [item for item in findings if item["rule"] == "skill-copy-drift"]
        [shadow] = [item for item in findings if item["rule"] == "skill-plugin-shadow"]
        remaining = sorted(str(host) for host in hosts[1:])
        self.assertEqual(sorted(copy["root"] for copy in drift["evidence"]["copies"]), remaining)
        self.assertEqual(drift["path"], str(hosts[1]))
        self.assertEqual(sorted(copy["root"] for copy in shadow["evidence"]["host_copies"]), remaining)
        self.assertEqual(shadow["path"], remaining[0])
        self.assertEqual(
            sorted((item["rule"], item["path"]) for item in waived),
            sorted((rule, str(hosts[0])) for rule in ("skill-copy-drift", "skill-plugin-shadow")),
        )
        findings, waived = run(hosts)
        self.assertEqual(findings, [])
        self.assertEqual(len(waived), 6)

    def test_manifest_disagreement_waiver_applies_per_manifest(self) -> None:
        plugin = self.tmp / "plugin"
        manifests = {
            "codex": {"path": str(plugin / ".codex-plugin" / "plugin.json"), "exists": True, "version": "0.11.1"},
            "zcode": {"path": str(plugin / ".zcode-plugin" / "plugin.json"), "exists": True, "version": "0.11.0"},
            "package": {"path": str(plugin / "package.json"), "exists": True, "version": "0.11.2"},
        }
        registry = {"plugin_manifests": manifests}

        def run(paths: Sequence[str]) -> Tuple[List[dict], List[dict]]:
            waived: List[dict] = []
            waivers = [{"rule": "host-manifest-drift", "path": path, "reason": "released later"} for path in paths]
            return check_plugin_manifests(registry, waivers=waivers, waived_out=waived), waived

        findings, waived = run([manifests["zcode"]["path"]])
        [disagree] = [item for item in findings if "disagree" in item["title"]]
        self.assertEqual(disagree["evidence"]["versions"], {"codex": "0.11.1", "package": "0.11.2"})
        self.assertEqual(disagree["path"], manifests["package"]["path"])
        self.assertEqual([(item["path"], item["evidence"]["versions"]) for item in waived], [(manifests["zcode"]["path"], {"zcode": "0.11.0"})])
        findings, waived = run([manifests["zcode"]["path"], manifests["package"]["path"]])
        self.assertEqual(findings, [])
        self.assertEqual(len(waived), 2)


class KnowledgeCalendarDateTests(Sandbox):
    """F2: an impossible date is a knowledge-format issue, never a crash."""

    def test_impossible_calendar_dates_are_reported_not_raised(self) -> None:
        hub = self.hub()
        cases = {
            "feb-31.yaml": {"type": "state", "updated": "2026-02-31"},
            "feb-30.yaml": {"type": "state", "updated": "2026-02-30"},
            "apr-31.yaml": {"as_of": "2026-04-31"},
            "month-13.yaml": {"updated": "2026-13-01"},
        }
        for name, head in cases.items():
            write(hub / "knowledge" / "general" / name, v1_doc(name[:-5], **head))
            self.index(hub, name)
        config = self.config(hub, scope="hub")
        policy = run_policy(scan(config), config)
        fmt = [item for item in policy["findings"] if item["rule"] == "knowledge-format"]
        self.assertEqual(len(fmt), 1)
        self.assertEqual(fmt[0]["evidence"]["count"], 4)
        self.assertEqual(
            fmt[0]["evidence"]["issues"],
            [
                "apr-31.yaml: as_of is not a real calendar date: '2026-04-31'",
                "feb-30.yaml: updated is not a real calendar date: '2026-02-30'",
                "feb-31.yaml: updated is not a real calendar date: '2026-02-31'",
                "month-13.yaml: updated is missing or not YYYY-MM-DD: '2026-13-01'",
            ],
        )
        self.assertEqual(policy["stats"]["knowledge_stale"], 0)

    def test_doctor_reports_the_finding_instead_of_exiting_1(self) -> None:
        hub = self.hub()
        write(hub / "knowledge" / "general" / "bad-date.yaml", v1_doc("bad-date", type="state", updated="2026-02-31"))
        self.index(hub, "bad-date.yaml")
        code, out, err = self.run_cli(["doctor", "--scope", "hub", "--hub", str(hub), "--state-dir", str(self.state), "--json"])
        self.assertEqual(code, 0, err or out)
        rules = {item["rule"] for item in json.loads(out)["findings"]}
        self.assertEqual(rules, {"knowledge-format"})

    def test_valid_dates_still_drive_ordering_and_staleness(self) -> None:
        hub = self.hub()
        general = hub / "knowledge" / "general"
        write(general / "ordered.yaml", v1_doc("ordered", as_of="2026-11-19", updated="2026-01-01"))
        write(general / "old-state.yaml", v1_doc("old-state", type="state", as_of="2020-01-01", updated="2020-01-01"))
        config = self.config(hub, scope="hub")
        policy = run_policy(scan(config), config)
        fmt = [item for item in policy["findings"] if item["rule"] == "knowledge-format"]
        self.assertEqual([item["path"] for item in fmt], [str(general / "ordered.yaml")])
        self.assertIn("updated 2026-01-01 predates as_of 2026-11-19", str(fmt[0]["evidence"]))
        stale = [item for item in policy["findings"] if item["rule"] == "knowledge-stale"]
        self.assertEqual([item["path"] for item in stale], [str(general / "old-state.yaml")])


class PlanMoveSymlinkTests(Sandbox):
    """F3: `plan move` names the link, never the file it points at."""

    def test_plan_move_keeps_a_symlink_source_as_the_link(self) -> None:
        root = self.tmp / "root"
        real = root / "real.md"
        write(real, "# Real\n")
        link = root / "link.md"
        link.symlink_to(real)
        moved = root / "moved" / "link.md"
        plan = plan_move(link, moved)
        [move] = [op for op in plan["operations"] if op["kind"] == "move"]
        self.assertEqual((move["src"], move["dst"]), (str(link), str(moved)))
        result = apply_plan(plan, self.state, dry_run=False, yes=True, extra_bases=[root])
        self.assertTrue(result["ok"], result.get("errors"))
        self.assertTrue(moved.is_symlink())
        self.assertEqual(os.readlink(moved), str(real))
        self.assertEqual(real.read_text(encoding="utf-8"), "# Real\n")
        self.assertFalse(link.is_symlink() or link.exists())

    def test_cli_plan_move_records_the_link_itself(self) -> None:
        root = self.tmp / "root"
        write(root / "real.md", "# Real\n")
        link = root / "link.md"
        link.symlink_to(root / "real.md")
        code, out, err = self.run_cli(
            ["plan", "move", "--from", str(link), "--to", str(root / "moved.md"), "--json", "--state-dir", str(self.state)]
        )
        self.assertEqual(code, 0, err)
        plan = json.loads(out)
        [move] = [op for op in plan["operations"] if op["kind"] == "move"]
        self.assertEqual((move["src"], move["dst"]), (str(link), str(root / "moved.md")))

    def test_symlinked_parent_directories_are_still_resolved(self) -> None:
        root = self.tmp / "root"
        write(root / "realdir" / "note.md", "# Note\n")
        (root / "alias").symlink_to(root / "realdir", target_is_directory=True)
        plan = plan_move(root / "alias" / "note.md", root / "alias" / "sub" / ".." / "note2.md")
        [move] = [op for op in plan["operations"] if op["kind"] == "move"]
        self.assertEqual(
            (move["src"], move["dst"]),
            (str(root / "realdir" / "note.md"), str(root / "realdir" / "note2.md")),
        )

    def test_a_dangling_symlink_destination_is_refused(self) -> None:
        root = self.tmp / "root"
        write(root / "real.md", "# Real\n")
        link = root / "link.md"
        link.symlink_to(root / "real.md")
        dangling = root / "dangling.md"
        dangling.symlink_to(root / "missing.md")
        self.assertFalse(dangling.exists())
        with self.assertRaises(FileExistsError) as caught:
            plan_move(link, dangling)
        self.assertEqual(str(caught.exception), f"destination already exists: {dangling}")
        self.assertTrue(dangling.is_symlink())
        self.assertTrue(link.is_symlink())


class CommonKnowledgeNameTests(Sandbox):
    """F4: `hub validate` and the scanner exempt the same index files."""

    def test_hub_validate_and_doctor_agree_on_index_exemptions(self) -> None:
        hub = self.hub()
        general = hub / "knowledge" / "general"
        for name in ("AGENTS.md", "index.md", "SKILL.md", "notes.md"):
            write(general / name, f"# {name}\n")
        info = validate_hub(hub, strict=True)
        self.assertEqual(
            [error for error in info["errors"] if "not indexed" in error],
            ["knowledge note is not indexed: knowledge/general/notes.md"],
        )
        _, policy = self.evaluate(self.config(hub, scope="hub"))
        orphans = [item for item in policy["findings"] if item["rule"] == "orphan-knowledge"]
        self.assertEqual([item["path"] for item in orphans], [str(general / "notes.md")])
        # the denominator counts start-here.md (indexed) and notes.md, never the three index files
        self.assertEqual(policy["stats"]["knowledge_total"], 2)


class RegisterPlaceholderTests(Sandbox):
    """F5: `spec.path: ./` owns no directory, so it can never be unscanned."""

    ROW = "- id: {row_id}\n  status: active\n  as_of: '2026-12-14'\n  name: {name}\n  spec:\n    path: {path}\n"

    def unscanned(self, policy) -> List[dict]:
        return [item for item in policy["findings"] if item["rule"] == "registry-drift" and "outside the machine scan" in item["title"]]

    def test_placeholder_rows_on_a_git_hub_outside_the_roots_are_not_unscanned(self) -> None:
        hub = self.hub()
        init_git(hub)
        register = hub / "register" / "projects.yaml"
        register.write_text(
            register.read_text(encoding="utf-8")
            + self.ROW.format(row_id="hub-entry", name="Hub entry", path="./")
            + self.ROW.format(row_id="alias-entry", name="Alias entry", path="."),
            encoding="utf-8",
        )
        ws = self.tmp / "ws"
        write(ws / "app" / "AGENTS.md", "# App\n")
        _, policy = self.evaluate(self.config(hub, roots=[ws]))
        self.assertEqual(self.unscanned(policy), [])

    def test_a_real_repository_outside_the_roots_is_still_unscanned(self) -> None:
        hub = self.hub()
        init_git(hub)
        outside = self.tmp / "outside" / "tool"
        init_git(outside)
        write(outside / "AGENTS.md", "# Tool\n")
        register = hub / "register" / "projects.yaml"
        register.write_text(
            register.read_text(encoding="utf-8")
            + self.ROW.format(row_id="tool", name="Tool", path="../outside/tool/")
            + self.ROW.format(row_id="hub-entry", name="Hub entry", path="./"),
            encoding="utf-8",
        )
        ws = self.tmp / "ws"
        write(ws / "app" / "AGENTS.md", "# App\n")
        _, policy = self.evaluate(self.config(hub, roots=[ws]))
        unscanned = self.unscanned(policy)
        self.assertEqual(len(unscanned), 1)
        self.assertEqual(unscanned[0]["evidence"]["rows"], ["../outside/tool/"])


class RegisterEmptyValueTests(Sandbox):
    """F6: an empty spec value is flagged however it is spelled."""

    def test_parser_distinguishes_empty_scalars_from_nested_blocks(self) -> None:
        rows = parse_register_rows(
            "entries:\n"
            "- id: quoted\n  spec:\n    ssh: ''\n"
            "- id: bare\n  spec:\n    ssh:\n    ip: 10.0.0.2\n"
            "- id: trailing\n  spec:\n    ssh:\n"
            "- id: commented\n  spec:\n    ssh:\n      # TODO fill in\n"
            "- id: blank\n  spec:\n    ssh:\n\n      - x\n"
            "- id: listed\n  spec:\n    tags:\n      - a\n      - b\n"
            "- id: mapped\n  spec:\n    schedule:\n      kind: resident\n"
            "- id: literal\n  spec:\n    notes: |\n      line one\n",
            include_spec=True,
        )
        by_id = {row["id"]: row for row in rows}
        self.assertEqual([row["id"] for row in rows], ["quoted", "bare", "trailing", "commented", "blank", "listed", "mapped", "literal"])
        self.assertEqual(by_id["quoted"]["spec.ssh"], "")
        self.assertEqual(by_id["bare"]["spec.ssh"], "")
        self.assertEqual(by_id["bare"]["spec.ip"], "10.0.0.2")
        self.assertEqual(by_id["trailing"]["spec.ssh"], "")
        self.assertEqual(by_id["commented"]["spec.ssh"], "")
        self.assertEqual(by_id["blank"]["spec.ssh"], "<block>")
        self.assertEqual(by_id["listed"]["spec.tags"], "<block>")
        self.assertEqual(by_id["mapped"]["spec.schedule"], "<block>")
        self.assertEqual(by_id["literal"]["spec.notes"], "line one")

    def validate(self, hub: Path, kind: str, rows: Sequence[str]) -> Optional[dict]:
        path = hub / "register" / f"{kind}.yaml"
        write(path, sibling_table(kind, rows))
        return _validate_sibling_register(path, {"local", "box-a"})

    def test_unquoted_empty_required_values_are_flagged(self) -> None:
        hub = self.hub()
        finding = self.validate(
            hub,
            "mini-pc",
            ["- id: box-a\n  status: active\n  as_of: '2026-12-10'\n  name: Box A\n  spec:\n    ssh:\n    ip: 10.0.0.2\n    account: dev\n    role: builder\n    hardware: mini\n"],
        )
        self.assertIsNotNone(finding)
        self.assertIn("row box-a empty spec.ssh", finding["message"])

    def test_ports_active_rows_check_both_host_and_url(self) -> None:
        hub = self.hub()
        finding = self.validate(
            hub,
            "ports",
            [
                "- id: bare\n  status: active\n  as_of: '2026-12-10'\n  name: Bare\n  spec:\n    port: 8080\n    host:\n    type: http\n    url:\n    project: demo\n",
                "- id: quoted\n  status: active\n  as_of: '2026-12-10'\n  name: Quoted\n  spec:\n    port: 8081\n    host: ''\n    type: http\n    url: ''\n    project: demo\n",
            ],
        )
        self.assertIsNotNone(finding)
        self.assertEqual(
            finding["evidence"]["issues"],
            [
                "row bare empty spec.host",
                "row bare empty spec.url",
                "row quoted empty spec.host",
                "row quoted empty spec.url",
            ],
        )

    def test_retired_port_rows_may_leave_host_and_url_empty(self) -> None:
        hub = self.hub()
        finding = self.validate(
            hub,
            "ports",
            ["- id: legacy\n  status: retired\n  as_of: '2026-12-10'\n  name: Legacy\n  spec:\n    port: 8080\n    host:\n    type: reference\n    url:\n    project: demo\n"],
        )
        self.assertIsNone(finding)

    def test_launchd_command_empty_is_flagged_but_a_nested_schedule_is_a_value(self) -> None:
        hub = self.hub()
        rows = [
            "- id: com.example.job\n  status: active\n  as_of: '2026-12-10'\n  name: Job\n  spec:\n    label: com.example.job\n    host: box-a\n    schedule:\n      kind: resident\n      when: KeepAlive\n    command:\n    log: /tmp/a.log\n"
        ]
        finding = self.validate(hub, "launchd", rows)
        self.assertIsNotNone(finding)
        self.assertIn("row com.example.job empty spec.command", finding["message"])
        self.assertNotIn("schedule", finding["message"])
        rows[0] = rows[0].replace("command:\n", "command: |\n      /usr/bin/env\n")
        self.assertIsNone(self.validate(hub, "launchd", rows))


class HubSchemaDefaultTests(Sandbox):
    """F7: an absent `schema_version` is schema 1 for validate, scan and doctor alike."""

    def test_absent_schema_version_is_schema_1_everywhere(self) -> None:
        hub = self.hub()
        (hub / "hub.yaml").write_text("name: Demo\n", encoding="utf-8")
        info = validate_hub(hub)
        self.assertTrue(info["ok"], info["errors"])
        self.assertEqual(info["warnings"], [])
        self.assertEqual(
            {key: str(value) for key, value in resolve_hub_layout(hub).items()},
            {key: str(hub / key) for key in ("knowledge", "projects", "tools")},
        )
        code, out, err = self.run_cli(["doctor", "--scope", "hub", "--hub", str(hub), "--state-dir", str(self.state), "--json"])
        self.assertEqual(code, 0, err or out)
        self.assertEqual(json.loads(out)["findings"], [])

    def test_an_unsupported_schema_version_is_still_rejected(self) -> None:
        hub = self.hub()
        (hub / "hub.yaml").write_text("schema_version: 3\nname: Demo\n", encoding="utf-8")
        info = validate_hub(hub)
        self.assertEqual([error for error in info["errors"] if "schema" in error], ["unsupported hub schema: 3"])


class ScanCompletenessAndDocsTests(Sandbox):
    """Quick wins: scoped scan-incomplete sees every error; docs match behavior."""

    def test_scoped_scan_incomplete_uses_the_complete_error_list(self) -> None:
        project = self.tmp / "ws" / "app"
        inside = project / ".agents" / "plans"
        outside = [self.tmp / "home" / ".agents" / "skills" / f"s{index:02d}" for index in range(12)]
        errors = [f"{path}: Permission denied" for path in outside + [inside]]
        registry = {"scan_errors": {"count": len(errors), "examples": errors[:10], "errors": errors}}
        [finding] = check_scan_completeness(registry, [project])
        self.assertEqual((finding["path"], finding["evidence"]["count"]), (str(inside), 1))

    def test_scoped_scan_incomplete_counts_beyond_the_tenth_error(self) -> None:
        project = self.tmp / "ws" / "app"
        errors = [f"{project / f'dir-{index:02d}'}: Permission denied" for index in range(12)]
        registry = {"scan_errors": {"count": 12, "examples": errors[:10], "errors": errors}}
        [finding] = check_scan_completeness(registry, [project])
        self.assertEqual(finding["evidence"]["count"], 12)
        self.assertIn("12 directories are unreadable", finding["message"])
        [unscoped] = check_scan_completeness(registry, None)
        self.assertEqual(unscoped["evidence"]["count"], 12)

    def test_registry_keeps_every_unreadable_directory(self) -> None:
        skills = [self.home / ".agents" / "skills" / f"s{index:02d}" for index in range(12)]
        for path in skills:
            write(path / "SKILL.md", "---\nname: s\ndescription: d\n---\n")
            os.chmod(path, 0o000)
        try:
            registry = scan(self.config(None, roots=[self.tmp / "ws"], scope="project"))
        finally:
            for path in skills:
                os.chmod(path, 0o755)
        self.assertEqual(registry["scan_errors"]["count"], 12)
        self.assertEqual(len(registry["scan_errors"]["examples"]), 10)
        self.assertEqual(len(registry["scan_errors"]["errors"]), 12)

    def test_readme_describes_hub_repository_descent(self) -> None:
        cases = (
            ("README.md", "the walk stops at its git root, so audit it by adding its parent directory as a root", "keeps descending"),
            ("README_CN.md", "遍历到它的 git 根即止，要审计它就把其上级目录加为扫描根", "继续下钻"),
        )
        for name, stale, current in cases:
            with self.subTest(name=name):
                text = (ROOT / name).read_text(encoding="utf-8")
                self.assertNotIn(stale, text)
                self.assertIn(current, text)

    def test_prune_keeps_a_plan_only_when_both_limits_allow_it(self) -> None:
        old = time.time() - 30 * 86400
        plans = []
        for index in range(4):
            path = self.state / "plans" / f"plan-{index}.json"
            write(path, '{"version": 1}\n')
            stamp = old if index == 0 else time.time() + index
            os.utime(path, (stamp, stamp))
            plans.append(path)
        result = cli.prune_state_dir(self.state, dry_run=True, keep_days=14, keep_plans=10)
        self.assertEqual(result["paths"]["plans"], [str(plans[0])])
        result = cli.prune_state_dir(self.state, dry_run=True, keep_days=60, keep_plans=2)
        self.assertEqual(result["paths"]["plans"], [str(plans[1]), str(plans[0])])
        result = cli.prune_state_dir(self.state, dry_run=True, keep_days=60, keep_plans=10)
        self.assertEqual(result["paths"]["plans"], [])

    def test_prune_help_states_that_both_plan_limits_apply(self) -> None:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as caught:
            cli.main(["state", "prune", "--help"])
        self.assertEqual(caught.exception.code, 0)
        help_text = " ".join(out.getvalue().split())
        self.assertIn(
            "Age in days that scoped state, plans and backups must be younger than to survive (default: 14).",
            help_text,
        )
        self.assertIn(
            "Plans kept at most, newest first; a plan must also be younger than --keep-days to survive (default: 20).",
            help_text,
        )


if __name__ == "__main__":
    unittest.main()
