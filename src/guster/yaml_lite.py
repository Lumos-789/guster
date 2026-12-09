"""Dependency-free YAML subset helpers shared by manifests, front-matter,
knowledge/v1 headers and register/v1 tables."""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple


_TOP_KEY = re.compile(r"^([A-Za-z_][A-Za-z0-9_-]*):(?:[ \t]+(.*))?$")
_INLINE_LIST = re.compile(r"^\[(.*)\]$")
_ROW_KEY = re.compile(r"^([A-Za-z_][A-Za-z0-9_-]*):(?:[ \t]+(.*))?$")
_ROW_ITEM = re.compile(r"^-\s+(.*)$")
_FLOW_ROW_LINE = re.compile(r"^[ \t]*-[ \t]*\{[^\n]*?\bid[ \t]*:", re.MULTILINE)
_TOP_ROW_KEY_LINE = re.compile(r"^(?:id|name):(?:\s|$)", re.MULTILINE)
_ROW_SHAPED_ITEM = re.compile(
    r"^( *)-[ \t]+([\"']?)([A-Za-z_][A-Za-z0-9_-]*)\2[ \t]*:(?=[ \t]|$)", re.MULTILINE
)

NOTE_DATE_KEYS = ("updated", "date", "lastmod", "created")
_NOTE_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}(?:[T ][\d:]+)?")
DATE_ONLY_RE = re.compile(r"^\d{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])$")


def unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
        return value[1:-1]
    return value


def strip_inline_comment(raw: str) -> str:
    """Drop an unquoted YAML inline comment (` #...` or `\t#...`), preserving `#`
    inside single/double quotes and keeping `a#b` without preceding whitespace."""
    text = raw.strip()
    if not text:
        return ""
    quote: Optional[str] = None
    for idx, ch in enumerate(text):
        if quote is not None:
            if ch == quote and (quote == "'" or idx == 0 or text[idx - 1] != "\\"):
                quote = None
            continue
        if ch in ('"', "'"):
            quote = ch
        elif ch == "#" and (idx == 0 or text[idx - 1] in (" ", "\t")):
            return text[:idx].rstrip()
    return text


def scalar(raw: str) -> str:
    return unquote(strip_inline_comment(raw))


def frontmatter_bounds(lines: List[str], limit: Optional[int] = None) -> Optional[int]:
    """Return closing `---` line index for a leading YAML front-matter block, or None."""
    if not lines or lines[0].strip() != "---":
        return None
    stop = len(lines) if limit is None else min(len(lines), limit)
    for index in range(1, stop):
        if lines[index].strip() == "---":
            return index
    return None


def strip_frontmatter(text: str) -> str:
    """Body after a leading YAML front-matter block; header metadata is not prose."""
    if not text.startswith("---"):
        return text
    lines = text.splitlines()
    end = frontmatter_bounds(lines)
    if end is None:
        return text
    return "\n".join(lines[end + 1 :])


def parse_frontmatter(text: str) -> Tuple[Dict[str, str], str]:
    """Parse the small YAML frontmatter subset used by agent files.

    Supports scalar keys, quoted values and literal/folded blocks.
    """
    if not text.startswith("---"):
        return {}, text
    lines = text.splitlines()
    end = frontmatter_bounds(lines)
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


def parse_note_header(text: str) -> Optional[Dict[str, Any]]:
    """Parse a knowledge note's YAML front-matter (CTX-09, Obsidian properties)."""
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
            value = scalar(stripped[2:])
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
        cleaned = strip_inline_comment(match.group(2))
        if cleaned in ("|", ">"):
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
            keys[key] = ("\n" if cleaned == "|" else " ").join(block).strip()
            list_key = None
            continue
        value = unquote(cleaned)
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
    for key in NOTE_DATE_KEYS:
        value = header.get(key)
        if isinstance(value, str) and _NOTE_DATE_RE.match(value.strip()):
            return value.strip()
    return None


def parse_yaml_head(text: str) -> Dict[str, Any]:
    """Parse the metadata face of a knowledge/v1 file without PyYAML.

    Strips unquoted inline comments before checking inline-list `[...]` syntax
    so `see_also: []  # comment` (as shipped in the skeleton) parses as a list.
    """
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
        raw = strip_inline_comment(match.group(2) or "")
        inline = _INLINE_LIST.match(raw)
        if inline:
            items = [unquote(item) for item in inline.group(1).split(",") if item.strip()]
            data[key] = items
        elif raw in ("", "|", ">"):
            data[key] = None
            if key in ("body", "history"):
                break
        else:
            data[key] = unquote(raw)
    return data


def parse_register_rows(text: str) -> List[Dict[str, str]]:
    """Parse the project rows of a register/v1 table (register/projects.yaml)."""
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
                continue
            current = None
            payload = item.group(1)
            match = _ROW_KEY.match(payload)
            if match is not None and match.group(1) == "id" and indent <= 2:
                current = {"id": scalar(match.group(2) or "")}
                rows.append(current)
                row_indent, key_indent, spec_indent, in_spec = indent, 0, 0, False
            continue
        if current is None:
            continue
        if indent <= row_indent:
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
        raw = strip_inline_comment(match.group(2) or "")
        if indent == key_indent:
            in_spec, spec_indent = False, 0
        if in_spec:
            if not spec_indent:
                spec_indent = indent
            if key == "path" and raw and indent == spec_indent:
                current["path"] = unquote(raw)
        elif key == "spec" and raw == "":
            in_spec = True
        elif key == "spec" and raw.startswith("{"):
            inline = re.search(r"[{,]\s*path\s*:\s*([^,}]+)", raw)
            if inline:
                current["path"] = scalar(inline.group(1))
        elif raw and key in ("status", "as_of", "name"):
            current[key] = unquote(raw)
    return rows


def has_flow_style_rows(text: str) -> bool:
    return _FLOW_ROW_LINE.search(text) is not None


def has_top_level_row_keys(text: str) -> bool:
    return _TOP_ROW_KEY_LINE.search(text) is not None


def count_unread_row_items(text: str) -> int:
    return sum(
        1
        for match in _ROW_SHAPED_ITEM.finditer(text)
        if len(match.group(1)) > 2 or match.group(2) or match.group(3) != "id"
    )
