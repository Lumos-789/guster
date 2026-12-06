from __future__ import annotations

import contextlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from guster import cli  # noqa: E402
from guster.discover import ScanConfig, scan  # noqa: E402
from guster.hub import init_hub  # noqa: E402
from guster.policy import run_policy  # noqa: E402
from guster.util import is_indexed  # noqa: E402


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


REDACTED_SHAPE = re.compile(r"^[A-Za-z0-9._\-]{1,4}\.\.\.[A-Za-z0-9._\-]{1,4}$")


class ScanEngineSandbox(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="guster-scan-"))
        self.home = self.tmp / "home"
        self.ws = self.tmp / "ws"
        self.state = self.tmp / "state"
        for base in (self.home, self.ws, self.state):
            base.mkdir(parents=True)

    def tearDown(self) -> None:
        import shutil

        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, {"HOME": str(self.home)}):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = cli.main(argv)
        return code, out.getvalue(), err.getvalue()

    def scan_argv(self, *extra):
        return [
            "scan", "--json", "--scope", "machine", "--root", str(self.ws),
            "--state-dir", str(self.state), *extra,
        ]

    def doctor_argv(self, *extra):
        return [
            "doctor", "--json", "--scope", "machine", "--root", str(self.ws),
            "--state-dir", str(self.state), *extra,
        ]


class InlineBearerRegressionTests(ScanEngineSandbox):
    """An sk- shaped key in any inline config entry is exactly the case the
    detector exists for: it must surface redacted, never crash the scan."""

    SK_TOKEN = "sk-abcdef0123456789fedcba"

    def test_sk_bearer_in_every_inline_config_entry(self) -> None:
        seen = []
        for rel in (".codex/config.toml", ".zcode/cli/config.json", ".dsh/cordis.patch.yml"):
            with self.subTest(entry=rel):
                write(self.home / rel, f'[mcp]\napi_key = "{self.SK_TOKEN}"\n')
                code, out, err = self.run_cli(self.scan_argv())
                self.assertEqual(code, 0, err)
                self.assertNotIn("Traceback", out + err)
                self.assertNotIn(self.SK_TOKEN, out)
                data = json.loads(out)
                record = next(
                    item
                    for item in data["secrets"]["inline_bearers"]
                    if item["path"] == str(self.home / rel)
                )
                self.assertEqual(record["redacted"], ["sk-a...dcba"])
                seen.append(rel)
        self.assertEqual(len(seen), 3)


class CredentialRedactionContractTests(ScanEngineSandbox):
    """README:291 / SKILL.md Gates: credential values are never persisted or
    printed; scans keep only paths and redacted shapes. Asserted across every
    JSON exit and the persisted registry."""

    def setUp(self) -> None:
        super().setUp()
        write(self.home / ".zcode" / "secrets" / "token", "secret-value\n")
        write(
            self.home / ".codex" / "config.toml",
            '[mcp_servers.foo]\nAuthorization = "Bearer abcdefghijklmnop"\n',
        )

    def _assert_no_credential_values(self, text: str) -> None:
        self.assertNotIn("abcdefghijklmnop", text)
        self.assertNotIn("secret-value", text)

    def test_scan_json_never_prints_or_persists_credential_values(self) -> None:
        code, out, err = self.run_cli(self.scan_argv())
        self.assertEqual(code, 0, err)
        self.assertNotIn("Traceback", out + err)
        self._assert_no_credential_values(out)
        data = json.loads(out)
        redacted = [
            shape
            for item in data["secrets"]["inline_bearers"]
            for shape in item["redacted"]
        ]
        self.assertIn("abcd...mnop", redacted)
        for shape in redacted:
            self.assertRegex(shape, REDACTED_SHAPE)
        persisted = (self.state / "registry.json").read_text(encoding="utf-8")
        self._assert_no_credential_values(persisted)
        self.assertIn("abcd...mnop", persisted)

    def test_doctor_json_never_prints_credential_values(self) -> None:
        code, out, err = self.run_cli(self.doctor_argv())
        self.assertEqual(code, 2, out + err)
        self.assertNotIn("Traceback", out + err)
        self._assert_no_credential_values(out)
        result = json.loads(out)
        inline = [f for f in result["findings"] if f["rule"] == "secret-inline"]
        self.assertTrue(inline)
        self.assertIn("abcd...mnop", inline[0]["evidence"]["redacted"])
        for shape in inline[0]["evidence"]["redacted"]:
            self.assertRegex(shape, REDACTED_SHAPE)

    def test_export_json_never_persists_credential_values(self) -> None:
        out_path = self.tmp / "export" / "context-health.json"
        argv = [
            "export", "--format", "json", "--out", str(out_path),
            "--scope", "machine", "--root", str(self.ws), "--state-dir", str(self.state),
        ]
        code, out, err = self.run_cli(argv)
        self.assertEqual(code, 0, err)
        self._assert_no_credential_values(out)
        artifact = out_path.read_text(encoding="utf-8")
        self._assert_no_credential_values(artifact)
        self.assertIn("abcd...mnop", artifact)


class CredentialRegistryWarningTests(ScanEngineSandbox):
    """A broken registry row may carry a pasted secret value; its warning text
    keeps line/column info only, so no exit ever echoes the row."""

    RAW_ROW_TOKEN = "sk-abc123def456gh78"

    def setUp(self) -> None:
        super().setUp()
        write(
            self.home / ".agents" / "credentials" / "registry.md",
            "| ID | scope | site | account | kind | locations |\n"
            f"| broken-row {self.RAW_ROW_TOKEN} | only-two-cells |\n",
        )

    def test_parse_warnings_carry_line_and_columns_only(self) -> None:
        code, out, err = self.run_cli(self.scan_argv())
        self.assertEqual(code, 0, err)
        self.assertNotIn(self.RAW_ROW_TOKEN, out)
        data = json.loads(out)
        self.assertEqual(
            data["secrets"]["registry"]["parse_warnings"],
            [
                "line 2: expected at least 6 columns "
                "(ID|scope|site|account|kind|locations), got 2"
            ],
        )
        persisted = (self.state / "registry.json").read_text(encoding="utf-8")
        self.assertNotIn(self.RAW_ROW_TOKEN, persisted)

    def test_export_json_and_credentials_stdout_carry_no_row_text(self) -> None:
        out_path = self.tmp / "export" / "context-health.json"
        code, _, err = self.run_cli([
            "export", "--format", "json", "--out", str(out_path),
            "--scope", "machine", "--root", str(self.ws), "--state-dir", str(self.state),
        ])
        self.assertEqual(code, 0, err)
        self.assertNotIn(self.RAW_ROW_TOKEN, out_path.read_text(encoding="utf-8"))
        code, out, err = self.run_cli([
            "credentials", "--scope", "machine", "--root", str(self.ws),
            "--state-dir", str(self.state),
        ])
        self.assertEqual(code, 0, err)
        self.assertNotIn(self.RAW_ROW_TOKEN, out)
        self.assertIn("expected at least 6 columns", out)


class RegistryBaselineDriftTests(ScanEngineSandbox):
    def make_project(self, name: str) -> Path:
        project = self.ws / name
        write(project / "AGENTS.md", f"# {name}\n")
        subprocess.run(["git", "init", "-q", str(project)], check=True)
        return project

    def test_corrupt_baseline_is_a_visible_finding(self) -> None:
        (self.state / "registry.json").write_text("{broken", encoding="utf-8")
        code, out, err = self.run_cli(self.doctor_argv("--no-write"))
        self.assertNotEqual(code, 1, err)
        self.assertNotIn("Traceback", out + err)
        result = json.loads(out)
        baseline = [
            f
            for f in result["findings"]
            if f["rule"] == "registry-drift" and "registry baseline corrupt" in f["message"]
        ]
        self.assertEqual(len(baseline), 1)
        self.assertEqual(baseline[0]["severity"], "medium")
        self.assertEqual(result["stats"]["registry_drift_stale_machine"], 0)

    def test_disk_change_with_no_write_still_reports_stale_machine(self) -> None:
        self.make_project("alpha")
        code, out, err = self.run_cli(self.scan_argv())
        self.assertEqual(code, 0, err)
        self.make_project("beta")
        code, out, err = self.run_cli(self.doctor_argv("--no-write"))
        result = json.loads(out)
        stale = [
            f
            for f in result["findings"]
            if f["rule"] == "registry-drift"
            and f["title"] == "Machine registry is out of date with disk"
        ]
        self.assertEqual(len(stale), 1)
        self.assertEqual(stale[0]["severity"], "low")
        self.assertEqual(result["stats"]["registry_drift_stale_machine"], 1)
        self.assertTrue(any("beta" in item for item in stale[0]["evidence"]["appeared"]))

    def test_previous_registry_param_compares_against_the_capture(self) -> None:
        self.make_project("alpha")
        self.make_project("beta")
        config = ScanConfig(
            home=self.home, hub=None, roots=[self.ws], state_dir=self.state,
            plugin_root=ROOT, max_depth=3, now="2026-11-18T00:00:00+08:00",
        )
        with mock.patch.dict(os.environ, {"HOME": str(self.home)}):
            registry = scan(config)
            result = run_policy(
                registry, config,
                previous_registry={"projects": [{"path": str(self.ws / "alpha")}]},
            )
        stale = [
            f for f in result["findings"]
            if f["title"] == "Machine registry is out of date with disk"
        ]
        self.assertEqual(result["stats"]["registry_drift_stale_machine"], 1)
        self.assertEqual(len(stale), 1)
        fresh_config = ScanConfig(
            home=self.home, hub=None, roots=[self.ws], state_dir=self.tmp / "fresh-state",
            plugin_root=ROOT, max_depth=3, now="2026-11-18T00:00:00+08:00",
        )
        with mock.patch.dict(os.environ, {"HOME": str(self.home)}):
            fresh = run_policy(registry, fresh_config)
        self.assertEqual(fresh["stats"]["registry_drift_stale_machine"], 0)


class IsIndexedLinkFormTests(ScanEngineSandbox):
    def test_llms_txt_link_list_index_form(self) -> None:
        self.assertTrue(
            is_indexed("start-here.md", "- [start here](general/start-here.md): how this hub is organized")
        )
        self.assertTrue(is_indexed("start-here.md", "- [start here](start-here.md): top level"))
        self.assertTrue(is_indexed("data.md", "see [the doc](sub/data.md)"))

    def test_link_form_boundaries(self) -> None:
        self.assertFalse(is_indexed("a.md", "see `data.md` for details"))
        self.assertFalse(is_indexed("a.md", "- [other](data-a.md)"))
        self.assertFalse(is_indexed("a.md", "- [other](a.mdx)"))
        self.assertFalse(is_indexed("a.md", "plain mention of a.md in prose"))

    def test_legacy_four_forms_still_count(self) -> None:
        self.assertTrue(is_indexed("a.md", "| `a.md` | note |"))
        self.assertTrue(is_indexed("start-here.md", "| `general/start-here.md` | how |"))
        self.assertTrue(is_indexed("a.md", "see `a` stem note"))
        self.assertTrue(is_indexed("a.md", "| a | note |"))


class LlmsTxtIndexIntegrationTests(ScanEngineSandbox):
    def setUp(self) -> None:
        super().setUp()
        self.hub = self.tmp / "hub"
        init_hub(self.hub, self.state, yes=True, dry_run=False)

    def test_llms_txt_shaped_knowledge_index_scores_full_coverage(self) -> None:
        write(
            self.hub / "knowledge" / "README.md",
            "# Knowledge Index\n\n"
            "> One curated link per file.\n\n"
            "- [Start Here](general/start-here.md): How this hub is organized\n",
        )
        code, out, err = self.run_cli([
            "doctor", "--json", "--scope", "hub", "--hub", str(self.hub),
            "--state-dir", str(self.state),
        ])
        self.assertNotEqual(code, 1, err)
        result = json.loads(out)
        rules = {f["rule"] for f in result["findings"]}
        self.assertNotIn("orphan-knowledge", rules)
        self.assertEqual(result["stats"]["knowledge_total"], 1)
        self.assertEqual(result["stats"]["knowledge_indexed"], 1)

        code, out, err = self.run_cli([
            "hub", "validate", "--path", str(self.hub), "--state-dir", str(self.state),
        ])
        self.assertEqual(code, 0, out + err)

        code, out, err = self.run_cli([
            "score", "--json", "--scope", "hub", "--hub", str(self.hub),
            "--state-dir", str(self.state),
        ])
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["scores"]["icr"], 100.0)


class PluginManifestTests(ScanEngineSandbox):
    def make_plugin_root(self) -> Path:
        plugins = self.tmp / "plugins"
        for rel in (".codex-plugin/plugin.json", ".zcode-plugin/plugin.json", "package.json"):
            write(plugins / rel, json.dumps({"name": "guster", "version": "0.9.4"}))
        return plugins

    def config(self, plugin_root: Path) -> ScanConfig:
        return ScanConfig(
            home=self.home, hub=None, roots=[self.ws], state_dir=self.state,
            plugin_root=plugin_root, max_depth=3, now="2026-11-18T00:00:00+08:00",
        )

    def test_all_manifests_present_and_agreeing_is_green(self) -> None:
        plugins = self.make_plugin_root()
        with mock.patch.dict(os.environ, {"HOME": str(self.home)}):
            registry = scan(self.config(plugins))
            result = run_policy(registry, self.config(plugins))
        drift = [f for f in result["findings"] if f["rule"] == "host-manifest-drift"]
        self.assertEqual(drift, [])

    def test_missing_manifest_is_a_high_finding(self) -> None:
        plugins = self.make_plugin_root()
        missing_path = plugins / ".codex-plugin" / "plugin.json"
        missing_path.unlink()
        with mock.patch.dict(os.environ, {"HOME": str(self.home)}):
            registry = scan(self.config(plugins))
            result = run_policy(registry, self.config(plugins))
        missing = [
            f for f in result["findings"]
            if f["rule"] == "host-manifest-drift" and "plugin manifest missing" in f["message"]
        ]
        self.assertEqual(len(missing), 1)
        self.assertEqual(missing[0]["severity"], "high")
        self.assertEqual(missing[0]["message"], f"plugin manifest missing: {missing_path}")
        disagree = [
            f for f in result["findings"]
            if f["rule"] == "host-manifest-drift"
            and f["title"] == "Plugin manifests disagree on version"
        ]
        self.assertEqual(len(disagree), 1)
        self.assertIsNone(disagree[0]["evidence"]["versions"]["codex"])

    def test_a_damaged_manifest_is_a_high_finding_naming_the_file(self) -> None:
        damages = (
            ("bad json", "{broken", "Expecting property name"),
            ("not an object", "[1, 2, 3]", "not a JSON object"),
            ("no version", "{}", "declares no version"),
            ("empty version", '{"name": "guster", "version": "  "}\n', "declares no version"),
            ("non-string version", '{"name": "guster", "version": ["0.9.4"]}\n', "declares no version"),
            ("not utf-8", b"\xff\xfe{\x00", "can't decode"),
        )
        for label, payload, reason in damages:
            with self.subTest(damage=label):
                plugins = self.make_plugin_root()
                damaged = plugins / ".codex-plugin" / "plugin.json"
                if isinstance(payload, bytes):
                    damaged.write_bytes(payload)
                else:
                    write(damaged, payload)
                with mock.patch.dict(os.environ, {"HOME": str(self.home)}):
                    registry = scan(self.config(plugins))
                    result = run_policy(registry, self.config(plugins))
                own = [
                    f
                    for f in result["findings"]
                    if f["rule"] == "host-manifest-drift" and f["path"] == str(damaged)
                ]
                self.assertEqual(len(own), 1, result["findings"])
                self.assertEqual(own[0]["severity"], "high")
                self.assertEqual(own[0]["title"], "Plugin manifest is unusable")
                self.assertIn(str(damaged), own[0]["message"])
                self.assertIn(reason, own[0]["message"])
                self.assertEqual(own[0]["evidence"]["key"], "codex")
                self.assertIn(reason, own[0]["evidence"]["reason"])
                disagree = [
                    f for f in result["findings"]
                    if f["title"] == "Plugin manifests disagree on version"
                ]
                self.assertEqual(len(disagree), 1)
                self.assertIsNone(disagree[0]["evidence"]["versions"]["codex"])
                self.assertEqual(
                    list(disagree[0]["evidence"]["versions"]), ["codex", "zcode", "package"]
                )

    def test_three_damaged_manifests_stay_red_without_a_version_to_disagree_with(self) -> None:
        plugins = self.make_plugin_root()
        for rel, payload in (
            (".codex-plugin/plugin.json", "{broken"),
            (".zcode-plugin/plugin.json", "[]"),
            ("package.json", "{}"),
        ):
            write(plugins / rel, payload)
        with mock.patch.dict(os.environ, {"HOME": str(self.home)}):
            registry = scan(self.config(plugins))
            result = run_policy(registry, self.config(plugins))
        drift = [f for f in result["findings"] if f["rule"] == "host-manifest-drift"]
        codex, zcode = plugins / ".codex-plugin/plugin.json", plugins / ".zcode-plugin/plugin.json"
        self.assertEqual(
            sorted((f["path"], f["evidence"]["reason"]) for f in drift),
            [
                (str(codex), "Expecting property name enclosed in double quotes: line 1 column 2 (char 1)"),
                (str(zcode), "not a JSON object"),
                (str(plugins / "package.json"), "declares no version"),
            ],
        )
        self.assertEqual({f["severity"] for f in drift}, {"high"})


class HubRootEntryPointerTests(ScanEngineSandbox):
    """The hub's own AGENTS.md and README.md are entry documents: their pointers
    are checked like the knowledge index's, in hub scope and machine scope."""

    def setUp(self) -> None:
        super().setUp()
        self.hub = self.tmp / "hub"
        init_hub(self.hub, self.state, yes=True, dry_run=False)

    def doctor(self, scope: str):
        argv = ["doctor", "--json", "--scope", scope, "--state-dir", str(self.state)]
        if scope == "hub":
            argv += ["--hub", str(self.hub)]
        else:
            argv += ["--root", str(self.ws), "--hub", str(self.hub)]
        return self.run_cli(argv)

    def assert_broken_entry(self, name: str, pointer: str) -> None:
        expected = str((self.hub / name).resolve())
        for scope in ("hub", "machine"):
            with self.subTest(scope=scope):
                code, out, err = self.doctor(scope)
                self.assertEqual(code, 2, err)
                result = json.loads(out)
                broken = [f for f in result["findings"] if f["rule"] == "broken-pointer"]
                self.assertEqual([f["path"] for f in broken], [expected])
                self.assertEqual(broken[0]["severity"], "high")
                self.assertEqual(broken[0]["evidence"], {"pointers": [pointer]})
                self.assertEqual(result["stats"]["broken_pointers"], 1)

    def test_a_fresh_scaffold_reports_no_entry_pointer(self) -> None:
        for scope in ("hub", "machine"):
            with self.subTest(scope=scope):
                code, out, err = self.doctor(scope)
                self.assertEqual(code, 0, err)
                self.assertEqual(json.loads(out)["findings"], [])

    def test_a_broken_pointer_in_the_hub_agents_md_is_reported(self) -> None:
        write(self.hub / "AGENTS.md", "# Hub\n\n- Missing: [`knowledge/nowhere.md`](knowledge/nowhere.md)\n")
        self.assert_broken_entry("AGENTS.md", "knowledge/nowhere.md")

    def test_a_broken_pointer_in_the_hub_readme_is_reported(self) -> None:
        write(self.hub / "README.md", "# Guster Hub\n\nSee [tools](tools/nope.md).\n")
        self.assert_broken_entry("README.md", "tools/nope.md")

    def test_a_naked_path_in_the_hub_agents_md_is_reported(self) -> None:
        write(self.hub / "AGENTS.md", "# Hub\n\nSee knowledge/general/nowhere.md for details.\n")
        code, out, err = self.doctor("hub")
        self.assertEqual(code, 0, err)  # naked-pointer is medium: reported, not red
        result = json.loads(out)
        self.assertEqual(
            [(f["rule"], f["path"]) for f in result["findings"]],
            [("naked-pointer", str((self.hub / "AGENTS.md").resolve()))],
        )
        self.assertEqual(result["findings"][0]["evidence"], {"paths": ["knowledge/general/nowhere.md"]})

    def test_the_hub_entries_are_registered_as_instruction_artifacts(self) -> None:
        code, out, err = self.run_cli(
            ["scan", "--json", "--scope", "hub", "--hub", str(self.hub), "--state-dir", str(self.state)]
        )
        self.assertEqual(code, 0, err)
        entries = {
            item["rel"]: item["kind"]
            for item in json.loads(out)["artifacts"]
            if item["rel"] in {"AGENTS.md", "README.md"}
        }
        self.assertEqual(entries, {"AGENTS.md": "instruction", "README.md": "instruction"})


class ExternalHubSectionScopeTests(ScanEngineSandbox):
    """A hub section declared outside the hub directory is still hub scope:
    `--scope hub` must keep the artifacts it scans there and the findings
    about them, instead of dropping everything and reporting a clean hub."""

    def setUp(self) -> None:
        super().setUp()
        self.hub = self.tmp / "hub"
        init_hub(self.hub, self.state, yes=True, dry_run=False)
        self.notes = self.home / "ext-notes"
        self.project_states = self.home / "ext-projects"
        write(self.notes / "README.md", "# Knowledge Index\n\nSee [`./missing.md`](./missing.md).\n")
        write(self.notes / "general" / "note.md", "# Note\n")
        write(self.notes / "general" / "other.md", "# Other\n")
        write(self.project_states / "p.md", "# Project P\n\n**最后更新**: 2020-01-01\n")
        manifest = self.hub / "hub.yaml"
        manifest.write_text(
            manifest.read_text(encoding="utf-8")
            .replace("  knowledge: knowledge", f"  knowledge: {self.notes}")
            .replace("  projects: projects", f"  projects: {self.project_states}"),
            encoding="utf-8",
        )

    def hub_argv(self, command):
        return [command, "--json", "--scope", "hub", "--hub", str(self.hub), "--state-dir", str(self.state)]

    def test_hub_scope_keeps_external_knowledge_artifacts_and_findings(self) -> None:
        code, out, err = self.run_cli(self.hub_argv("scan"))
        self.assertEqual(code, 0, err)
        artifact_paths = {item["path"] for item in json.loads(out)["artifacts"]}
        for name in ("README.md", "general/note.md", "general/other.md"):
            self.assertIn(str((self.notes / name).resolve()), artifact_paths)

        code, out, err = self.run_cli(self.hub_argv("doctor"))
        self.assertEqual(code, 2, err)
        result = json.loads(out)
        rules = {item["rule"] for item in result["findings"]}
        self.assertIn("orphan-knowledge", rules)
        self.assertIn("broken-pointer", rules)
        self.assertEqual(result["stats"]["knowledge_total"], 2)
        for item in result["findings"]:
            if item["rule"] in {"orphan-knowledge", "broken-pointer"}:
                self.assertTrue(item["path"].startswith(str(self.notes.resolve())), item["path"])

    def test_hub_scope_reports_stale_state_under_an_external_projects_root(self) -> None:
        code, out, err = self.run_cli(self.hub_argv("doctor"))
        self.assertEqual(code, 2, err)
        result = json.loads(out)
        stale = [
            item
            for item in result["findings"]
            if item["rule"] == "stale-state" and "older than" in item["title"]
        ]
        self.assertEqual([item["path"] for item in stale], [str((self.project_states / "p.md").resolve())])
        self.assertEqual(result["stats"]["state_docs_total"], 2)


class FrontMatterCredentialTests(ScanEngineSandbox):
    """A scanned document's front-matter is persisted in registry.json and
    leaves with every JSON exit. Keys named like credentials are dropped at the
    source; ordinary metadata still travels."""

    VALUES = {
        "api_key": "LIVE-APIKEY-7f3a9c",
        "db_password": "LIVE-DBPASS-51b0e2",
        "client_secret": "LIVE-CLIENTSECRET-9d4d",
        "password": "LIVE-PASSWORD-c83a17",
    }

    def setUp(self) -> None:
        super().setUp()
        wiki = self.home / ".agents" / "wiki"
        write(wiki / "README.md", "# Wiki\n\n| note |\n|---|\n| `note.md` |\n")
        write(
            wiki / "note.md",
            "---\ntype: howto\nupdated: 2026-11-01\nowner: alice\ntags: ops\n"
            + "".join(f"{key}: {value}\n" for key, value in self.VALUES.items())
            + "---\n\n# Note\n",
        )

    def test_credential_named_keys_never_reach_any_exit(self) -> None:
        code, scan_out, err = self.run_cli(self.scan_argv())
        self.assertEqual(code, 0, err)
        artifact = next(
            item for item in json.loads(scan_out)["artifacts"] if item["path"].endswith("note.md")
        )
        self.assertEqual(
            artifact["frontmatter"],
            {"type": "howto", "updated": "2026-11-01", "owner": "alice", "tags": "ops"},
        )
        self.assertEqual(artifact["verified_at"], "2026-11-01")
        self.assertEqual(artifact["title"], "Note")

        out_path = self.tmp / "export" / "context-health.json"
        code, _, err = self.run_cli([
            "export", "--format", "json", "--out", str(out_path),
            "--scope", "machine", "--root", str(self.ws), "--state-dir", str(self.state),
        ])
        self.assertEqual(code, 0, err)
        exits = {
            "scan --json": scan_out,
            "registry.json": (self.state / "registry.json").read_text(encoding="utf-8"),
            "export --format json": out_path.read_text(encoding="utf-8"),
        }
        for name, text in exits.items():
            with self.subTest(exit=name):
                for value in self.VALUES.values():
                    self.assertNotIn(value, text)
                self.assertIn("alice", text)

    def test_credential_key_names_ignore_case_and_separators(self) -> None:
        from guster.util import is_credential_key

        for name in (
            "password", "DB_PASSWORD", "db-password", "user password", "passwd", "PWD", "user.pwd",
            "token", "ACCESS_TOKEN", "auth-token", "refreshToken",
            "secret", "client_secret", "SECRET_KEY", "api_key", "API-KEY", "apikey",
            "access_key", "private-key", "authorization", "Authorization", "credential",
            "CREDENTIALS", "bearer",
        ):
            with self.subTest(name=name):
                self.assertTrue(is_credential_key(name))
        for name in (
            "owner", "tags", "type", "updated", "verified_at", "status", "topic", "id",
            "see_also", "name", "description", "keyboard", "as_of", "superseded_by",
        ):
            with self.subTest(name=name):
                self.assertFalse(is_credential_key(name), name)


if __name__ == "__main__":
    unittest.main()
