from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import stat
import subprocess
import tempfile
import time
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Set, Tuple

from .probe import list_dir, probe_exists, probe_is_dir, probe_listed, record_walk_error, stat_entry

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX hosts
    fcntl = None  # type: ignore[assignment]


EXCLUDE_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "build",
    "dist",
    "out",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".next",
    ".nuxt",
    ".venv",
    "venv",
    "target",
    ".idea",
    ".vscode",
}

TEXT_SUFFIXES = {
    ".md",
    ".markdown",
    ".txt",
    ".json",
    ".yaml",
    ".yml",
    ".toml",
    ".ini",
    ".cfg",
    ".conf",
    ".sh",
    ".bash",
    ".zsh",
    ".py",
    ".js",
    ".mjs",
    ".ts",
    ".tsx",
    ".jsx",
    ".go",
    ".java",
    ".kt",
    ".rs",
    ".rb",
    ".php",
    ".sql",
}

POINTER_SUFFIXES = {
    ".md",
    ".json",
    ".yaml",
    ".yml",
    ".toml",
    ".sh",
    ".bash",
    ".zsh",
    ".py",
    ".js",
    ".mjs",
    ".ts",
    ".tsx",
    ".jsx",
    ".go",
    ".java",
    ".kt",
    ".rs",
    ".sql",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".svg",
    ".mp4",
    ".mov",
    ".jsonl",
    ".csv",
}


def now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def today_iso() -> str:
    return datetime.now().astimezone().date().isoformat()


def read_text(path: Path, limit: Optional[int] = None) -> str:
    if limit is None:
        try:
            return path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ""
    try:
        # `handle.read(limit)` bounds memory by the limit, not by the file; decoding and newlines match read_text.
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            return handle.read(limit)
    except OSError:
        return ""


def _replace_atomically(path: Path, text: str, mode: Optional[int]) -> None:
    """Atomic replace: a concurrent reader sees the old or the new file, never a mix.
    A None mode keeps an existing file's permission bits and gives a new file the
    umask default; mkstemp alone would hand back a 0600 file either way."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if mode is None:
        try:
            mode = stat.S_IMODE(os.stat(path).st_mode)
        except OSError:
            umask = os.umask(0)
            os.umask(umask)
            mode = 0o666 & ~umask
    fd, tmp_name = tempfile.mkstemp(
        dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp"
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.chmod(tmp_name, mode)
        os.replace(tmp_name, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp_name)
        raise


def write_text(path: Path, text: str) -> None:
    """Workspace and report writes: an existing file keeps its mode (a rewritten
    script stays executable), a new one gets the umask default."""
    _replace_atomically(path, text, None)


def write_private(path: Path, text: str) -> None:
    """Guster state writes: the state dir inventories the machine, so 0600 always."""
    _replace_atomically(path, text, 0o600)


@contextmanager
def state_lock(state_dir: Path) -> Iterator[None]:
    """Exclusive lock over one state dir so concurrent CLI runs cannot interleave
    scan/policy writes. flock is POSIX-only; elsewhere the lock degrades to a no-op
    while write_text itself stays atomic."""
    state_dir.mkdir(parents=True, exist_ok=True)
    handle = (state_dir / ".lock").open("w")
    try:
        if fcntl is not None:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        yield
    finally:
        handle.close()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


def sha256_file(path: Path) -> str:
    try:
        return sha256_bytes(path.read_bytes())
    except OSError:
        return ""


def is_under(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except (OSError, ValueError):
        return False


def relative(path: Path, base: Path) -> str:
    try:
        return str(path.resolve().relative_to(base.resolve()))
    except (OSError, ValueError):
        return str(path)


def slugify(value: str) -> str:
    value = value.strip().lower()
    value = re.sub(r"[^a-z0-9._-]+", "-", value)
    value = re.sub(r"-{2,}", "-", value).strip("-")
    return value or "item"


def unique_suffix(length: int = 3) -> str:
    """Random hex tail; same-second plan ids and backups must not overwrite."""
    return os.urandom(length).hex()


def human_bytes(value: int) -> str:
    if value < 1024:
        return f"{value} B"
    if value < 1024 * 1024:
        return f"{value / 1024:.1f} KB"
    return f"{value / (1024 * 1024):.1f} MB"


def json_dumps(data: Any, pretty: bool = True) -> str:
    return json.dumps(data, ensure_ascii=False, indent=2 if pretty else None, sort_keys=False)


def load_json_strict(path: Path) -> Tuple[Any, Optional[str]]:
    """Value and error apart: absent is (None, None), corrupt is (None, reason).

    Missing and corrupt are different conditions; a caller that can rescan must
    warn about corruption instead of silently treating it as absent."""
    try:
        raw = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None, None
    except OSError as exc:
        return None, str(exc)
    try:
        return json.loads(raw), None
    except ValueError as exc:
        return None, str(exc)


def is_indexed(name: str, index_text: str) -> bool:
    """An index row naming the file: backtick-wrapped (bare or as a `dir/name`
    tail), a backtick-wrapped stem, a markdown table cell holding the stem, or
    a markdown link whose target is the file (bare or a `dir/name` relative
    path — the llms.txt-shaped `- [title](general/start-here.md)` index form).

    A bare substring does not count: `a.md` inside `data.md` is not an index row."""
    if f"`{name}`" in index_text or f"/{name}`" in index_text:
        return True
    stem = Path(name).stem
    if f"`{stem}`" in index_text:
        return True
    if re.search(rf"\((?:[^)]*?/)?{re.escape(name)}\)", index_text):
        return True
    return re.search(rf"^\|\s*{re.escape(stem)}\s*\|", index_text, re.MULTILINE) is not None


def save_json(path: Path, data: Any) -> None:
    write_private(path, json_dumps(data) + "\n")


CREDENTIAL_KEY_WORDS = (
    "password",
    "passwd",
    "pwd",
    "token",
    "secret",
    "apikey",
    "accesskey",
    "privatekey",
    "authorization",
    "credential",
    "bearer",
)


def is_credential_key(name: str) -> bool:
    """A front-matter key whose name announces a credential value, in the key
    vocabulary of the inline-bearer patterns; case and separators are ignored."""
    normalized = re.sub(r"[^a-z0-9]", "", name.lower())
    return any(word in normalized for word in CREDENTIAL_KEY_WORDS)


def parse_frontmatter(text: str) -> Tuple[Dict[str, str], str]:
    """Parse the small YAML frontmatter subset used by agent files.

    Supports scalar keys, quoted values and literal/folded blocks. It deliberately
    avoids a PyYAML dependency so the plugin runs on a stock Python install.
    """
    if not text.startswith("---"):
        return {}, text
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return {}, text
    end: Optional[int] = None
    for index in range(1, len(lines)):
        if lines[index].strip() == "---":
            end = index
            break
    if end is None:
        return {}, text

    data: Dict[str, str] = {}
    index = 1
    while index < end:
        line = lines[index]
        if not line.strip() or line.lstrip().startswith("#"):
            index += 1
            continue
        if line.startswith((" ", "\t")) or ":" not in line:
            index += 1
            continue
        key, raw = line.split(":", 1)
        key = key.strip()
        value = raw.strip()
        if value in ("|", ">"):
            block: List[str] = []
            index += 1
            while index < end:
                candidate = lines[index]
                if candidate.startswith("  "):
                    block.append(candidate[2:])
                elif not candidate.strip():
                    block.append("")
                else:
                    break
                index += 1
            data[key] = ("\n" if value == "|" else " ").join(block).strip()
            continue
        data[key] = unquote(value)
        index += 1
    return data, "\n".join(lines[end + 1 :])


def unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
        return value[1:-1]
    return value


def _scalar(raw: str) -> str:
    raw = raw.strip()
    if raw[:1] in ('"', "'"):
        raw = unquote(raw)
    return unquote(raw.split(" #", 1)[0].strip())


_TOP_KEY = re.compile(r"^([A-Za-z_][A-Za-z0-9_-]*):(?:[ \t]+(.*))?$")
_INLINE_LIST = re.compile(r"^\[(.*)\]$")


def parse_yaml_head(text: str) -> Dict[str, Any]:
    """Parse the metadata face of a knowledge/v1 file without PyYAML.

    Only column-0 `key: value` lines are read: scalar keys get their unquoted
    string, a `key: [a, b]` inline list becomes a list of unquoted strings,
    and block keys (`history:`, `body:`, `key: |`...) are recorded as None so
    callers can tell "present but opaque" from "absent". List items and
    anything indented are skipped. This covers the frontmatter-like header of
    knowledge/v1 documents; the prose body is never parsed."""
    data: Dict[str, Any] = {}
    for line in text.lstrip("\ufeff").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if line[:1] in (" ", "\t") or stripped.startswith("- "):
            continue
        match = _TOP_KEY.match(line)
        if match is None:
            continue
        key = match.group(1)
        raw = (match.group(2) or "").strip()
        inline = _INLINE_LIST.match(raw)
        if inline:
            items = [unquote(item) for item in inline.group(1).split(",") if item.strip()]
            data[key] = items
        elif raw in ("", "|", ">"):
            # First block key ends the metadata face; prose below never
            # overwrites header values with same-name column-0 lines.
            data[key] = None
            if key in ("body", "history"):
                break
        else:
            data[key] = _scalar(raw)
    return data


_ROW_KEY = re.compile(r"^([A-Za-z_][A-Za-z0-9_-]*):(?:[ \t]+(.*))?$")
_ROW_ITEM = re.compile(r"^-\s+(.*)$")


def parse_register_rows(text: str) -> List[Dict[str, str]]:
    """Parse the project rows of a register/v1 table (register/projects.yaml).

    Returns one dict per top-level `- id: ...` entry with the flat keys the
    drift reconciliation needs: id, status, as_of, name and the spec.path
    nested one level down. Header keys (schema/kind/updated) and any other
    nesting are ignored. A row owns the keys at its own key indent; anything
    deeper belongs to a nested block (a block list, a sub-mapping) and never
    reaches the row, whichever key it sits under. Dependency-free by design,
    like parse_yaml_head."""
    rows: List[Dict[str, str]] = []
    current: Optional[Dict[str, str]] = None
    row_indent = 0
    key_indent = 0
    spec_indent = 0
    in_spec = False
    for line in text.lstrip("\ufeff").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        item = _ROW_ITEM.match(stripped)
        if item is not None:
            if current is not None and indent > row_indent:
                # a list item inside one of the row's blocks
                continue
            current = None
            payload = item.group(1)
            match = _ROW_KEY.match(payload)
            if match is not None and match.group(1) == "id" and indent <= 2:
                current = {"id": _scalar(match.group(2) or "")}
                rows.append(current)
                row_indent, key_indent, spec_indent, in_spec = indent, 0, 0, False
            continue
        if current is None:
            continue
        if indent <= row_indent:
            # back at the rows' own level: the row is over
            current = None
            continue
        if not key_indent:
            key_indent = indent
        if indent > key_indent and not in_spec:
            continue
        match = _ROW_KEY.match(stripped)
        if match is None:
            continue
        key = match.group(1)
        raw = (match.group(2) or "").strip()
        if indent == key_indent:
            in_spec, spec_indent = False, 0
        if in_spec:
            if not spec_indent:
                spec_indent = indent
            if key == "path" and raw and indent == spec_indent:
                current["path"] = _scalar(raw)
        elif key == "spec" and raw == "":
            in_spec = True
        elif key == "spec" and raw.startswith("{"):
            inline = re.search(r"[{,]\s*path\s*:\s*([^,}]+)", raw)
            if inline:
                current["path"] = _scalar(inline.group(1))
        elif raw and key in ("status", "as_of", "name"):
            current[key] = _scalar(raw)
    return rows


_FLOW_ROW_LINE = re.compile(r"^[ \t]*-[ \t]*\{[^\n]*?\bid[ \t]*:", re.MULTILINE)


def has_flow_style_rows(text: str) -> bool:
    """`- {id: ...}` rows: valid YAML that the line-oriented reader never sees."""
    return _FLOW_ROW_LINE.search(text) is not None


_TOP_ROW_KEY_LINE = re.compile(r"^(?:id|name):(?:\s|$)", re.MULTILINE)


def has_top_level_row_keys(text: str) -> bool:
    """Column-0 `id:`/`name:` mapping keys — the flat-map mistake behind a
    register table that parsed zero `- id:` rows."""
    return _TOP_ROW_KEY_LINE.search(text) is not None


_ROW_SHAPED_ITEM = re.compile(
    r"^( *)-[ \t]+([\"']?)([A-Za-z_][A-Za-z0-9_-]*)\2[ \t]*:(?=[ \t]|$)", re.MULTILINE
)


def count_unread_row_items(text: str) -> int:
    """`- key: ...` list items that parse_register_rows never turns into rows:
    indented past two spaces, or opening with a key other than an unquoted `id`."""
    return sum(
        1
        for match in _ROW_SHAPED_ITEM.finditer(text)
        if len(match.group(1)) > 2 or match.group(2) or match.group(3) != "id"
    )


def first_heading(text: str, fallback: str = "") -> str:
    for line in text.splitlines():
        if line.startswith("# "):
            return line[2:].strip()
    return fallback


def iter_files(
    root: Path,
    suffixes: Optional[Set[str]] = None,
    max_depth: Optional[int] = None,
    skip_dirs: Optional[Set[str]] = None,
    errors: Optional[List[str]] = None,
    prune: Optional[Callable[[Path], bool]] = None,
) -> Iterator[Path]:
    if not probe_exists(root, errors):
        return
    skip = EXCLUDE_DIRS if skip_dirs is None else skip_dirs
    root = root.resolve()
    for current, dirs, files in os.walk(root, onerror=lambda exc: record_walk_error(errors, exc, root)):
        current_path = Path(current)
        depth = len(current_path.relative_to(root).parts)
        if max_depth is not None and depth >= max_depth:
            dirs[:] = []
        dirs[:] = sorted(d for d in dirs if d not in skip and not (prune and prune(current_path / d)))
        for name in sorted(files):
            path = current_path / name
            if suffixes is not None and path.suffix.lower() not in suffixes:
                continue
            if not probe_listed(path, errors):
                continue
            yield path


def is_git_root(path: Path) -> bool:
    # os.path.exists: Path.exists() raises inside an unreadable directory on Python 3.9.
    return os.path.exists(path / ".git")


def find_git_roots(
    roots: Sequence[Path], max_depth: int = 5, errors: Optional[List[str]] = None
) -> List[Path]:
    found: List[Path] = []
    seen: Set[str] = set()

    def visit(path: Path, depth: int) -> None:
        try:
            resolved = str(path.resolve())
        except OSError:
            return
        if resolved in seen:
            return
        seen.add(resolved)
        if not probe_is_dir(path, errors):
            return
        if is_git_root(path):
            found.append(path)
            return
        if depth >= max_depth:
            return
        for entry in list_dir(path, errors):
            if entry.name in EXCLUDE_DIRS or entry.name.startswith("."):
                continue
            if probe_is_dir(entry, errors):
                visit(entry, depth + 1)

    for root in roots:
        visit(root, 0)
    return sorted(found, key=lambda item: str(item))


GIT_NOT_FOUND = "git is not installed or not on PATH"


def _run_git(root: Path, args: Sequence[str], timeout: int) -> Tuple[Optional[bytes], Optional[str], str]:
    """(stdout, reason, stderr): git answered gives (stdout, None, stderr); a
    query that could not run or exited non-zero gives (None, why, stderr)."""
    try:
        result = subprocess.run(
            ["git", "-C", str(root), *args],
            check=False,
            capture_output=True,
            timeout=timeout,
        )
    except FileNotFoundError:
        return None, GIT_NOT_FOUND, ""
    except subprocess.TimeoutExpired:
        return None, f"timed out after {timeout} seconds", ""
    except OSError as exc:
        return None, f"could not be started: {exc}", ""
    stderr = result.stderr.decode("utf-8", errors="replace")
    if result.returncode != 0:
        detail = stderr.strip().splitlines()[0].strip() if stderr.strip() else ""
        return None, f"exited with status {result.returncode}" + (f": {detail[:200]}" if detail else ""), stderr
    return result.stdout, None, stderr


def has_git_dir(root: Path) -> bool:
    """`.git` under `root`. One that cannot be looked for raises: whether this is
    a repository is then unknown, which is not "nothing is tracked"."""
    return stat_entry(root / ".git") is not None


def git_tracked(root: Path) -> Tuple[Optional[Set[str]], Optional[str]]:
    """Tracked paths plus why git could not give them; a None set means git
    could not answer, never a silent empty set."""
    try:
        repository = has_git_dir(root)
    except OSError as exc:
        return None, f"cannot tell whether it is a git repository: {exc.strerror}"
    if not repository:
        return set(), None
    output, error, _ = _run_git(root, ["ls-files", "-z"], timeout=10)
    if output is None:
        return None, error
    tracked: Set[str] = set()
    for raw in output.split(b"\x00"):
        if not raw:
            continue
        tracked.add(raw.decode("utf-8", errors="replace"))
    return tracked, None


def git_last_commit_dates(root: Path) -> Tuple[Optional[Dict[str, str]], Optional[str]]:
    """Map repo-relative paths to the newest commit date, plus why git could not
    give them; a None map means git failed, an empty one that there was nothing to read."""
    try:
        repository = has_git_dir(root)
    except OSError as exc:
        return None, f"cannot tell whether it is a git repository: {exc.strerror}"
    if not repository:
        return {}, None
    output, error, stderr = _run_git(
        root, ["log", "--format=%x00%cI", "--name-only"], timeout=30
    )
    if error is not None:
        if "does not have any commits yet" in stderr:
            # A freshly `git init`-ed repo has no history to read: no dates,
            # not a git failure.
            return {}, None
        return None, error
    dates: Dict[str, str] = {}
    current = ""
    for line in output.decode("utf-8", errors="replace").splitlines():
        if line.startswith("\x00"):
            current = line[1:].strip()
            continue
        rel = line.strip()
        if not rel or not current:
            continue
        dates.setdefault(rel, current)
    return dates, None


NOTE_DATE_KEYS = ("updated", "date", "lastmod", "created")
_NOTE_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}(?:[T ][\d:]+)?")
DATE_ONLY_RE = re.compile(r"^\d{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])$")


def parse_note_header(text: str) -> Optional[Dict[str, Any]]:
    """Parse a knowledge note's YAML front-matter (CTX-09).

    Follows the Obsidian properties convention — the interchange format the
    open-source markdown knowledge bases (Foam, Quartz, Logseq) all accept.
    Hand-rolled for the simple subset (scalar keys, one list per key, ``#``
    comments, literal/folded block scalars) because the CLI runs on stock
    Python without third-party deps.

    Returns None when the text has no front-matter or declares no ``type`` —
    the structured header is opt-in, and that gate wins over malformedness,
    so legacy prose notes that merely open with dashes never report. A dict
    with ``_malformed`` reports a header that opted in but cannot be parsed.
    """
    lines = text.splitlines()
    if not text.startswith("---") or not lines or lines[0].strip() != "---":
        return None
    keys: Dict[str, Any] = {}
    list_key: Optional[str] = None
    malformed: Optional[Dict[str, Any]] = None
    end: Optional[int] = None
    limit = min(len(lines), 80)
    index = 1
    while index < limit:
        line = lines[index]
        if line.strip() == "---":
            end = index
            break
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            index += 1
            continue
        if stripped.startswith("- ") and list_key is not None:
            value = stripped[2:].split("#", 1)[0].strip()
            if value:
                keys[list_key].append(value)
            index += 1
            continue
        match = re.match(r"^([A-Za-z0-9_-]+):\s*(.*)$", stripped)
        if not match:
            if malformed is None:
                malformed = {"line": index + 1, "text": stripped[:60]}
            index += 1
            continue
        key = match.group(1)
        value = match.group(2).split("#", 1)[0].strip()
        if value in ("|", ">"):
            block: List[str] = []
            index += 1
            while index < limit:
                candidate = lines[index]
                if candidate.startswith("  "):
                    block.append(candidate[2:])
                elif not candidate.strip():
                    block.append("")
                else:
                    break
                index += 1
            keys[key] = ("\n" if value == "|" else " ").join(block).strip()
            list_key = None
            continue
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        if value:
            keys[key] = value
            list_key = None
        else:
            keys[key] = []
            list_key = key
        index += 1
    note_type = keys.get("type")
    if isinstance(note_type, list):
        note_type = note_type[0] if note_type else ""
    if not note_type or not str(note_type).strip().strip("[]"):
        return None
    if malformed is not None:
        return {"_malformed": True, **malformed}
    if end is None:
        return {"_malformed": True, "line": len(lines), "text": "front-matter not closed"}
    return keys


def note_header_date(header: Dict[str, Any]) -> Optional[str]:
    """First machine-readable date value among the convention's date keys."""
    for key in NOTE_DATE_KEYS:
        value = header.get(key)
        if isinstance(value, str) and _NOTE_DATE_RE.match(value.strip()):
            return value.strip()
    return None


def extract_pointers(text: str) -> List[str]:
    # A leading front-matter block is metadata, not prose (CTX-09: the body,
    # never the header, joins the pointer scan).
    text = _strip_frontmatter(text)
    text = re.sub(r"```.*?```", "", text, flags=re.DOTALL)
    pointers: List[str] = []

    def add(candidate: str) -> None:
        # `[`path`](path)` matches both the link and the inline-code pass; count
        # each target once per file so pointer health is not double-weighted.
        if _looks_like_pointer(candidate) and candidate not in pointers:
            pointers.append(candidate)

    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", text):
        add(match.group(1).strip())
    for match in re.finditer(r"`([^`\n]+)`", text):
        candidate = match.group(1).strip()
        if candidate.startswith("~/") and _is_remote_command(_line_at(text, match.start())):
            continue
        add(candidate)
    return pointers


def _line_at(text: str, offset: int) -> str:
    start = text.rfind("\n", 0, offset) + 1
    end = text.find("\n", offset)
    return text[start : end if end != -1 else len(text)]


def _is_remote_command(line: str) -> bool:
    # `ssh host` + `~/...` in the same line names the remote home, not a local path.
    if re.search(r"\bssh\s+(?:-[\w-]+\s+)*[A-Za-z0-9._-]+", line):
        return True
    return re.search(r"\b(?:scp|rsync)\b[^\n]*?[A-Za-z0-9._-]+:~/", line) is not None


def _looks_like_pointer(candidate: str) -> bool:
    if not candidate or _is_placeholder(candidate):
        return False
    if any(char.isspace() for char in candidate):
        return False
    if candidate.startswith(("http://", "https://", "mailto:", "tel:", "#", "...")):
        return False
    suffix = Path(candidate).suffix.lower()
    if candidate.startswith("~/"):
        return True
    if candidate.startswith(("./", "../")):
        return True
    if candidate.startswith("/"):
        known_roots = (
            "/Users/",
            "/home/",
            "/tmp/",
            "/Applications/",
            "/System/",
            "/opt/",
            "/usr/",
            "/var/",
            "/etc/",
            "/private/",
            "/Volumes/",
        )
        return candidate.startswith(known_roots)
    if candidate.endswith("/"):
        # A relative directory pointer (`knowledge/general/`) has no suffix and
        # is still a link worth checking.
        return True
    return "/" in candidate and suffix in POINTER_SUFFIXES


def _is_placeholder(pointer: str) -> bool:
    if any(token in pointer for token in ("<", ">", "*", "{", "}", "$", "|")):
        return True
    # Template-shaped paths in docs: draft-NNN.md, report-YYYY-MM-DD.md, 0X-xxx.md.
    return re.search(r"(?:N{2,}|Y{4}|X{3,}|x{3,}|0[xX][-_/])", pointer) is not None


def _strip_pointer(pointer: str) -> str:
    pointer = pointer.strip()
    if pointer.startswith("<") and ">" in pointer:
        pointer = pointer[1 : pointer.index(">")]
    pointer = pointer.split(" ", 1)[0]
    if pointer.startswith("file://"):
        pointer = pointer[7:]
    pointer = re.sub(r":\d+(?::\d+)?$", "", pointer)
    return pointer


# Path-shaped token in prose: optional ~/ ./ ../ / prefix, then at least one
# path segment. The lookbehind keeps the match from starting inside a word, a
# URL or an email; CJK characters do not block, so `见docs/x.md` still matches.
NAKED_POINTER_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_.:/`~@-])(?:~/|\.{1,2}/|/)?(?:[A-Za-z0-9_.-]+/)+[A-Za-z0-9_.-]+"
)


def _strip_frontmatter(text: str) -> str:
    """Body after a leading YAML front-matter block; header metadata is not prose."""
    if not text.startswith("---"):
        return text
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return text
    for index in range(1, len(lines)):
        if lines[index].strip() == "---":
            return "\n".join(lines[index + 1 :])
    return text


def extract_naked_pointers(text: str) -> List[str]:
    """File-shaped paths left in prose after links, code spans and code blocks are removed.

    Only suffix-bearing paths count: directory references in prose (a bare
    `~/some/repo`) name a place far more often than they point at a read, and
    flagging them would drown the signal. A leading front-matter block is
    metadata, not prose — a path-valued key (CTX-09 `superseded_by`) is never
    a naked pointer.
    """
    text = _strip_frontmatter(text)
    residual = re.sub(r"```.*?```", "", text, flags=re.DOTALL)
    residual = re.sub(r"\[[^\]]*\]\([^)]+\)", "", residual)
    residual = re.sub(r"`[^`\n]+`", "", residual)
    found: List[str] = []
    for match in NAKED_POINTER_TOKEN_RE.finditer(residual):
        token = match.group(0).rstrip(".,;:!?\"')")
        if not token or token in found:
            continue
        if _is_placeholder(token):
            continue
        if token.startswith(("http://", "https://", "mailto:", "tel:", "#")):
            continue
        if token.startswith(("/tmp/", "/private/tmp/", "/var/folders/")):
            continue
        if Path(token).suffix.lower() not in POINTER_SUFFIXES:
            continue
        found.append(token)
    return found


def find_repo_root(start: Path) -> Optional[Path]:
    """Nearest enclosing git work tree; `.claude/` and `.agents/` docs address the repo root."""
    cursor = start
    for _ in range(8):
        if is_git_root(cursor):
            return cursor
        if cursor.parent == cursor:
            return None
        cursor = cursor.parent
    return None


def resolve_pointer(
    pointer: str,
    base_file: Path,
    hub: Optional[Path] = None,
    home: Optional[Path] = None,
    config_roots: Optional[Sequence[Path]] = None,
) -> Optional[Path]:
    if not pointer or _is_placeholder(pointer):
        return None
    cleaned = _strip_pointer(pointer)
    lowered = cleaned.lower()
    if lowered.startswith(("http://", "https://", "mailto:", "tel:", "#")):
        return None
    if not cleaned:
        return None
    expanded = Path(os.path.expanduser(cleaned))
    if expanded.is_absolute():
        if str(expanded).startswith(("/tmp/", "/private/tmp/", "/var/folders/")):
            # Runtime scratch paths are never expected to exist at rest.
            return None
        return expanded
    if cleaned.startswith(("./", "../")):
        return (base_file.parent / expanded).resolve()
    anchor = cleaned.split("/", 1)[0]
    anchors: List[Path] = [base_file.parent]
    repo_root = find_repo_root(base_file.parent)
    if repo_root is not None and repo_root != base_file.parent:
        anchors.append(repo_root)
    if hub is not None:
        anchors.append(hub)
    if home is not None:
        anchors.append(home)
    if config_roots:
        # Anchors follow the user's declared roots, never hardcoded layouts.
        anchors.extend(config_roots)
    # os.path.exists: Path.exists() raises inside an unreadable directory on Python 3.9.
    if not any(os.path.exists(root / anchor) for root in anchors):
        # A bare relative path only counts as a pointer when its first segment
        # exists in one of the known roots. Otherwise it is prose about another repo.
        return None
    candidates: List[Path] = [(root / expanded).resolve() for root in anchors]
    for candidate in candidates:
        if os.path.exists(candidate):
            return candidate
    return candidates[0]


def age_days(path: Path) -> Optional[float]:
    """Age in days; None when stat fails — unknown age, never a fake zero."""
    try:
        return max(0.0, (time.time() - path.stat().st_mtime) / 86400.0)
    except OSError:
        return None


def parse_date(value: str) -> Optional[datetime]:
    value = (value or "").strip()
    if not value:
        return None
    for fmt in ("%Y-%m-%d", "%Y/%m/%d", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(value, fmt)
        except ValueError:
            continue
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None
