"""CLI state persistence, scan config assembly, and shared formatting helpers."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .config import (
    cli_roots,
    default_roots,
    default_state_dir,
    load_config,
    parse_hub,
    parse_max_depth,
    parse_roots,
    parse_zones,
)
from .discover import ScanConfig, scan
from .metrics import compute_metrics
from .policy import run_policy
from .probe import declared_entry
from .util import load_json_strict, now_iso, save_json, state_lock


def state_dir_from(args: argparse.Namespace) -> Path:
    if args.state_dir:
        return Path(args.state_dir).expanduser()
    return default_state_dir(Path.home())


def build_config(args: argparse.Namespace) -> ScanConfig:
    home = Path.home()
    base_state = Path(args.state_dir).expanduser() if args.state_dir else default_state_dir(home)
    config_path = base_state / "config.json"
    unconfigured = not os.path.isfile(config_path)
    local = load_config(config_path)

    hub: Optional[Path] = None
    arg_hub = getattr(args, "hub", None)
    if arg_hub:
        hub = Path(arg_hub).expanduser()
        if not hub.is_absolute():
            hub = hub.resolve()
        info = declared_entry(hub, "hub")
        if info is None:
            raise ValueError(f"hub directory does not exist: {hub.resolve()}")
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError(f"hub is not a directory: {hub.resolve()}")
    elif "hub" in local:
        hub = parse_hub(local["hub"], config_path, require_dir=True)

    explicit_roots = cli_roots(getattr(args, "root", None))
    scope = getattr(args, "scope", "auto") or "auto"
    if scope == "auto":
        scope = "machine" if not explicit_roots else ("project" if len(explicit_roots) == 1 else "group")
    if scope in {"project", "group"} and not explicit_roots:
        raise ValueError("--scope project|group needs at least one --root")
    if scope == "hub" and hub is None:
        raise ValueError("--scope hub needs --hub or an attached hub")
    auto_roots = False
    if scope == "hub":
        roots: List[Path] = []
    elif explicit_roots:
        roots = explicit_roots
    elif "roots" in local:
        roots = parse_roots(local.get("roots"), config_path)
    else:
        roots = default_roots(home)
        if not roots:
            raise ValueError(
                "no workspace roots configured and none of "
                "~/Projects, ~/code, ~/dev, ~/src exists — "
                "run `guster init --root <path>` to configure Guster"
            )
        auto_roots = True

    state_dir = base_state
    if not args.state_dir and (scope != "machine" or explicit_roots):
        key = "|".join([scope] + sorted(str(root.resolve()) for root in roots) + [str(hub or "")])
        state_dir = base_state / "scoped" / hashlib.sha1(key.encode()).hexdigest()[:10]

    plugin_root = Path(__file__).resolve().parents[2]
    zones = parse_zones(local.get("zones", []), config_path)

    return ScanConfig(
        home=home,
        hub=hub,
        roots=roots,
        state_dir=state_dir,
        plugin_root=plugin_root,
        max_depth=parse_max_depth(local.get("scan_max_depth", 5), config_path),
        scope=scope,
        zones=zones,
        unconfigured=unconfigured,
        auto_roots=auto_roots,
    )


def ensure_state(config: ScanConfig) -> None:
    config.state_dir.mkdir(parents=True, exist_ok=True)
    (config.state_dir / "plans").mkdir(parents=True, exist_ok=True)
    (config.state_dir / "backups").mkdir(parents=True, exist_ok=True)


def load_previous_registry(config: ScanConfig) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    data, error = load_json_strict(config.state_dir / "registry.json")
    if error is not None:
        return None, error
    return (data if isinstance(data, dict) else None), None


def do_scan(
    config: ScanConfig, write: bool = True
) -> Tuple[Dict[str, Any], Optional[Dict[str, Any]], Optional[str]]:
    if not write:
        previous, baseline_error = load_previous_registry(config)
        return scan(config), previous, baseline_error
    ensure_state(config)
    with state_lock(config.state_dir):
        previous, baseline_error = load_previous_registry(config)
        registry = scan(config)
        save_json(config.state_dir / "registry.json", registry)
    return registry, previous, baseline_error


def registry_shape_error(data: Dict[str, Any]) -> Optional[str]:
    for key, kind in (("plugin", dict), ("summary", dict), ("workspaces", list), ("zones", list)):
        if key in data and not isinstance(data[key], kind):
            return f"'{key}' is not a {kind.__name__}"
    if any(not isinstance(item, str) for item in data.get("workspaces", [])):
        return "'workspaces' must hold strings"
    if any(not isinstance(item, dict) for item in data.get("zones", [])):
        return "'zones' must hold objects"
    if data.get("version") != 1:
        return f"unsupported registry version {data.get('version')!r}"
    return None


def load_registry(config: ScanConfig) -> Optional[Dict[str, Any]]:
    path = config.state_dir / "registry.json"
    data, error = load_json_strict(path)
    if error is not None:
        print(f"[guster] warning: {path} is corrupt ({error}); rescanning", file=sys.stderr)
        return None
    if data is None:
        return None
    if not isinstance(data, dict):
        print(f"[guster] warning: {path} is not a JSON object; rescanning", file=sys.stderr)
        return None
    shape_error = registry_shape_error(data)
    if shape_error is not None:
        print(
            f"[guster] warning: {path} has an unexpected shape ({shape_error}); rescanning",
            file=sys.stderr,
        )
        return None
    return data


def evaluate(
    registry: Dict[str, Any],
    config: ScanConfig,
    previous_registry: Optional[Dict[str, Any]] = None,
    previous_error: Optional[str] = None,
) -> Dict[str, Any]:
    policy_result = run_policy(
        registry,
        config,
        previous_registry=previous_registry,
        previous_registry_error=previous_error,
    )
    metric_result = compute_metrics(registry, policy_result)
    return {"policy": policy_result, "metrics": metric_result}


def append_metric(config: ScanConfig, metric_result: Dict[str, Any]) -> None:
    ensure_state(config)
    with state_lock(config.state_dir):
        path = config.state_dir / "metrics.jsonl"
        line = {
            "at": metric_result.get("generated_at", now_iso()),
            "scope": metric_result.get("scope"),
            "chi": metric_result.get("chi"),
            "dims": metric_result.get("dims"),
            "unscored_dims": metric_result.get("unscored_dims"),
            "metrics": metric_result.get("metrics", {}),
            "scores": metric_result.get("scores", {}),
        }
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(line, ensure_ascii=False) + "\n")


def _read_metric_lines(path: Path) -> List[str]:
    if not os.path.isfile(path):
        return []
    try:
        raw = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        print(f"[guster] warning: cannot read {path} ({exc}); trend unavailable", file=sys.stderr)
        return []
    return [line for line in raw.splitlines() if line.strip()]


def last_metric(config: ScanConfig) -> Optional[Dict[str, Any]]:
    path = config.state_dir / "metrics.jsonl"
    lines = _read_metric_lines(path)
    if not lines:
        return None
    try:
        item = json.loads(lines[-1])
    except ValueError as exc:
        print(f"[guster] warning: {path} last line is corrupt ({exc}); no cached metric shown", file=sys.stderr)
        return None
    if not isinstance(item, dict):
        print(f"[guster] warning: {path} last line is not a JSON object; no cached metric shown", file=sys.stderr)
        return None
    item.setdefault("generated_at", item.get("at"))
    return item


def trend_snapshots(config: ScanConfig) -> List[Dict[str, Any]]:
    path = config.state_dir / "metrics.jsonl"
    snapshots: List[Dict[str, Any]] = []
    for line in _read_metric_lines(path)[-10:]:
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if isinstance(item, dict):
            snapshots.append(item)
    return snapshots


def print_trend(snapshots: Sequence[Dict[str, Any]]) -> None:
    if not snapshots:
        return
    print("")
    print("Recent trend:")
    for item in snapshots:
        chi = item.get("chi")
        print(f"  {item.get('at')}  CHI {'n/a' if chi is None else chi}")


def write_findings(config: ScanConfig, policy_result: Dict[str, Any]) -> None:
    ensure_state(config)
    with state_lock(config.state_dir):
        save_json(config.state_dir / "findings.json", policy_result)


def doctor_exit_code(findings: Sequence[Dict[str, Any]]) -> int:
    severities = {item["severity"] for item in findings}
    if "critical" in severities:
        return 3
    if "high" in severities:
        return 2
    return 0


def result_mode(result: Dict[str, Any]) -> str:
    if result.get("dry_run"):
        return "DRY RUN"
    return "APPLIED" if result.get("ok") else "FAILED"


def print_counts(result: Dict[str, Any]) -> None:
    applied, skipped = result.get("applied", 0), result.get("skipped", 0)
    if result.get("dry_run"):
        print(f"  would apply: {applied}")
        print(f"  manual (skipped): {skipped}")
    else:
        print(f"  applied: {applied}")
        print(f"  skipped: {skipped}")


def print_scan_summary(registry: Dict[str, Any], config: ScanConfig) -> None:
    summary = registry.get("summary", {})
    print("Guster scan")
    print(f"  workspaces: {', '.join(registry.get('workspaces', []))}")
    print(f"  hub:        {registry.get('hub') or '(none)'}")
    if config.scope == "hub":
        print(
            f"  registered: {summary.get('registry_entries', 0)} "
            f"(scanned roots: {summary.get('projects', 0)})"
        )
    else:
        print(f"  projects:   {summary.get('projects', 0)}")
    print(f"  .agents:    {summary.get('agents_dirs', 0)} (indexed {summary.get('agents_with_index', 0)})")
    skills_note = "" if config.scope == "hub" else " (user-level roots only)"
    print(f"  skills:     {summary.get('skills', 0)} unique / {summary.get('skill_copies', 0)} copies{skills_note}")
    print(f"  knowledge:  {summary.get('knowledge', 0)}")
    print(f"  state:      {summary.get('state', 0)}")
    print(f"  evidence:   {summary.get('evidence', 0)}")
    print(f"  credentials:{summary.get('secret_files', 0)} files; {summary.get('inline_bearers', 0)} inline")
    print(f"  registry:   {config.state_dir / 'registry.json'}")


def metrics_reference_line(config: ScanConfig) -> str:
    if config.plugin_root is None:
        return "Definitions & targets: see the guster skill reference (metrics.md)"
    reference = config.plugin_root / "skills" / "guster" / "reference" / "metrics.md"
    if os.path.isfile(reference):
        return f"Definitions & targets: {reference}"
    return "Definitions & targets: see the guster skill reference (metrics.md)"
