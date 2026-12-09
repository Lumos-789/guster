"""Register/v1 format and three-way drift checks (CTX-10)."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set

from .discover import ScanConfig
from .policy_common import (
    REGISTER_KIND,
    REGISTER_SCHEMA,
    REGISTER_STATUSES,
    REGISTRY_REMOTE_FORM,
    finding,
    partition_targets_by_waiver,
    resolved_str,
)
from .util import (
    DATE_ONLY_RE,
    count_unread_row_items,
    has_flow_style_rows,
    has_top_level_row_keys,
    load_json_strict,
    parse_register_rows,
    parse_yaml_head,
    read_text,
)


def resolve_registry_row_path(raw: str, hub_root: Path, home: Path) -> Optional[Path]:
    value = raw.strip().rstrip("/")
    if not value:
        return None
    if value.startswith("~"):
        return home / value[2:]
    candidate = Path(value)
    if candidate.is_absolute():
        return candidate
    return (hub_root / candidate).resolve()


def check_registry_drift(
    registry: Dict[str, Any],
    config: ScanConfig,
    hub_layout: Dict[str, Path],
    stats: Dict[str, Any],
    previous_registry: Optional[Dict[str, Any]],
    previous_error: Optional[str] = None,
    waivers: Sequence[Dict[str, str]] = (),
    waived_out: Optional[List[Dict[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    home = config.home
    hub = config.hub
    projects = registry.get("projects", [])
    if hub is not None and not os.path.isfile(hub / "hub.yaml") and not os.path.isfile(hub / "AGENTS.md"):
        findings.append(
            finding(
                "hub-manifest-missing",
                "high",
                "Attached hub is not recognizable as a hub",
                str(hub),
                f"{hub} has neither hub.yaml nor AGENTS.md, so no hub contract applies to it.",
                "Point config/--hub at a real hub (`guster hub init`), or drop the hub setting.",
                {"hub": str(hub)},
            )
        )
    machine_paths: Set[str] = set()
    machine_projects: Set[str] = set()
    for project in projects:
        try:
            key = str(Path(project["path"]).resolve())
        except OSError:
            continue
        machine_paths.add(key)
        if not project.get("container"):
            machine_projects.add(key)
    human_paths: Set[str] = set()
    dead_rows: List[str] = []
    unscanned_rows: List[str] = []
    register_path: Optional[Path] = None
    register_rows: List[Dict[str, str]] = []
    register_text = ""
    register_display = ""
    if hub is not None:
        register_path = hub / "register" / "projects.yaml"
        register_display = resolved_str(str(register_path))
        if not os.path.isfile(register_path) and hub_layout.get("projects") is not None:
            findings.append(
                finding(
                    "registry-drift",
                    "medium",
                    "Hub has no register/projects.yaml",
                    register_display,
                    "The hub declares a projects section but carries no register table, so the "
                    "CTX-10 three-way diff cannot run (0.9.4 replaced projects/_registry.md).",
                    "Create register/projects.yaml (register/v1 header + one row per project); "
                    "see CHANGELOG 0.9.4 for the migration.",
                    {"hub": resolved_str(str(hub))},
                )
            )
        if os.path.isfile(register_path):
            register_text = read_text(register_path, limit=1_000_000)
            register_rows = parse_register_rows(register_text)
            hub_root = hub.expanduser().resolve()
            for row in register_rows:
                raw = row.get("path") or ""
                if not raw:
                    continue
                if REGISTRY_REMOTE_FORM.match(raw):
                    stats["registry_rows_remote"] += 1
                    continue
                resolved = resolve_registry_row_path(raw, hub_root, home)
                if resolved is None:
                    continue
                try:
                    key = str(resolved.resolve())
                except OSError:
                    continue
                human_paths.add(key)
                if not os.path.exists(resolved):
                    dead_rows.append(raw)
                elif getattr(config, "scope", "machine") == "machine" and key not in machine_paths:
                    unscanned_rows.append(raw)
    stats["registry_rows"] = len(register_rows)
    stats["registry_drift_dead_rows"] = len(dead_rows)
    stats["registry_drift_unscanned_rows"] = len(unscanned_rows)
    if register_path is not None and os.path.isfile(register_path):
        format_issues: List[str] = []
        header = parse_yaml_head(register_text)
        if header.get("schema") != REGISTER_SCHEMA:
            format_issues.append(f"schema is {header.get('schema')!r}, expected '{REGISTER_SCHEMA}'")
        if header.get("kind") != REGISTER_KIND:
            format_issues.append(f"kind is {header.get('kind')!r}, expected '{REGISTER_KIND}'")
        if not register_rows and has_top_level_row_keys(register_text):
            format_issues.append(
                "no project rows parsed — expected top-level `- id:` list items under `projects:`"
            )
        unread_rows = count_unread_row_items(register_text) if not register_rows else 0
        if unread_rows:
            format_issues.append(
                f"{unread_rows} list item(s) were not read as project rows — expected "
                "`- id:` list items indented 0-2 spaces under `projects:`"
            )
        if has_flow_style_rows(register_text):
            format_issues.append(
                "flow-style rows (`- {id: ...}`) are not read; write one `- id:` list item per row"
            )
        seen_ids: Dict[str, int] = {}
        for row in register_rows:
            row_id = row.get("id") or ""
            if not row_id:
                format_issues.append("a row has no id")
            else:
                seen_ids[row_id] = seen_ids.get(row_id, 0) + 1
            if not row.get("path"):
                format_issues.append(f"row {row_id or '(no id)'} has no spec.path")
            as_of = row.get("as_of") or ""
            if as_of and not DATE_ONLY_RE.match(as_of):
                format_issues.append(f"row {row_id or '(no id)'} as_of is not YYYY-MM-DD: {as_of!r}")
            row_status = row.get("status") or ""
            if row_status and row_status not in REGISTER_STATUSES:
                format_issues.append(
                    f"row {row_id or '(no id)'} status {row_status!r} not in vocabulary "
                    f"{sorted(REGISTER_STATUSES)}"
                )
        for row_id, count in seen_ids.items():
            if count > 1:
                format_issues.append(f"id {row_id!r} appears {count} times")
        stats["registry_format_bad"] = len(format_issues)
        if format_issues:
            findings.append(
                finding(
                    "registry-format",
                    "medium",
                    "Register table violates the register/v1 contract",
                    register_display,
                    "; ".join(format_issues[:10]),
                    "Fix the header (schema/kind) and each row (unique id, spec.path, YYYY-MM-DD as_of).",
                    {"count": len(format_issues), "issues": format_issues[:20]},
                )
            )
        if dead_rows:
            findings.append(
                finding(
                    "registry-drift",
                    "medium",
                    "Register rows point at paths that do not exist",
                    register_display,
                    f"{len(dead_rows)} row(s) in the register name a path that is not on disk.",
                    "Fix the row path, or delete the row; a register row must resolve to the project directory.",
                    {"count": len(dead_rows), "rows": dead_rows[:10]},
                )
            )
        if unscanned_rows:
            findings.append(
                finding(
                    "registry-drift",
                    "medium",
                    "Register rows are outside the machine scan",
                    register_display,
                    f"{len(unscanned_rows)} registered path(s) exist but the scan never records them; "
                    "the machine table cannot see what the register claims.",
                    "Add the containing directory to the configured roots (`guster init --root <dir>`), or fix the row path.",
                    {"count": len(unscanned_rows), "rows": unscanned_rows[:10]},
                )
            )
        unregistered = sorted(machine_projects - human_paths)
        stats["registry_drift_unregistered"] = len(unregistered)
        if unregistered:
            active_unreg, waived_unreg = partition_targets_by_waiver(
                "registry-drift", unregistered, waivers, hub
            )
            if waived_unreg and waived_out is not None:
                for path_str, reason in waived_unreg:
                    entry = finding(
                        "registry-drift",
                        "low",
                        "Scanned projects are not registered in the hub",
                        path_str,
                        "1 scanned project(s) have no row in the register.",
                        "Add a register/projects.yaml row per project, or waive deliberately unregistered ones in hub.yaml.",
                        {"count": 1, "examples": [path_str]},
                    )
                    entry["waiver_reason"] = reason
                    waived_out.append(entry)
            if active_unreg:
                findings.append(
                    finding(
                        "registry-drift",
                        "low",
                        "Scanned projects are not registered in the hub",
                        active_unreg[0],
                        f"{len(active_unreg)} scanned project(s) have no row in the register.",
                        "Add a register/projects.yaml row per project, or waive deliberately unregistered ones in hub.yaml.",
                        {"count": len(active_unreg), "examples": active_unreg[:10]},
                    )
                )
    if hub is not None and os.path.isdir(hub / "register"):
        try:
            register_siblings = sorted((hub / "register").iterdir())
        except OSError:
            register_siblings = []
        for extra in register_siblings:
            if not os.path.isfile(extra) or extra.suffix.lower() not in {".yaml", ".yml"}:
                continue
            if register_path is not None and extra == register_path:
                continue
            head = parse_yaml_head(read_text(extra, limit=10_000))
            if head.get("schema") == REGISTER_SCHEMA and head.get("kind") != REGISTER_KIND:
                findings.append(
                    finding(
                        "registry-format",
                        "info",
                        "Register table declares a kind v1 does not validate",
                        resolved_str(str(extra)),
                        f"declares register/v1 kind={head.get('kind')!r} — "
                        "v1 validates kind: projects only.",
                        "This table is accepted as register data but never validated; keep the "
                        "projects table in register/projects.yaml.",
                        {"kind": head.get("kind")},
                    )
                )
    if previous_error is not None:
        persisted_registry, baseline_error = None, previous_error
    elif previous_registry is None:
        persisted_registry, baseline_error = load_json_strict(config.state_dir / "registry.json")
    else:
        persisted_registry, baseline_error = previous_registry, None
    if baseline_error is not None:
        findings.append(
            finding(
                "registry-drift",
                "medium",
                "Machine registry baseline is corrupt",
                str(config.state_dir / "registry.json"),
                "registry baseline corrupt; drift check skipped",
                "Fix or delete registry.json so the machine↔disk drift check has a readable baseline.",
                {"error": baseline_error},
            )
        )
    elif isinstance(persisted_registry, dict) and isinstance(persisted_registry.get("projects"), list):
        persisted_paths: Set[str] = set()
        for project in persisted_registry["projects"]:
            if not isinstance(project, dict) or not project.get("path"):
                continue
            try:
                persisted_paths.add(str(Path(project["path"]).resolve()))
            except OSError:
                continue
        if persisted_paths != machine_paths:
            vanished = sorted(persisted_paths - machine_paths)
            appeared = sorted(machine_paths - persisted_paths)
            stats["registry_drift_stale_machine"] = len(vanished) + len(appeared)
            findings.append(
                finding(
                    "registry-drift",
                    "low",
                    "Machine registry is out of date with disk",
                    str(config.state_dir / "registry.json"),
                    f"{len(vanished)} project(s) listed in registry.json no longer scan; "
                    f"{len(appeared)} on disk are missing from it.",
                    "Re-run `guster scan`/`guster doctor` without --no-write to refresh the machine table.",
                    {"vanished": vanished[:10], "appeared": appeared[:10]},
                )
            )
    return findings
