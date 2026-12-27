"""Windows RegEdit v5.00 (.reg) and Wine Registry v2 (.reg) parser, serializer & diff engine."""
from __future__ import annotations

import os
import re
import struct
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from .regf import (
    REG_BINARY,
    REG_DWORD,
    REG_EXPAND_SZ,
    REG_MULTI_SZ,
    REG_NONE,
    REG_QWORD,
    REG_SZ,
    REG_TYPES,
    decode_value_data,
    encode_value_data,
)


@dataclass
class RegEntry:
    reg_type: int
    raw: bytes
    deleted: bool = False

    @property
    def type_name(self) -> str:
        return REG_TYPES.get(self.reg_type, f"REG_0x{self.reg_type:X}")

    @property
    def value(self) -> Any:
        return None if self.deleted else decode_value_data(self.reg_type, self.raw)

    def to_json(self) -> dict[str, Any]:
        return {
            "type_id": self.reg_type,
            "raw_hex": self.raw.hex(),
            "deleted": self.deleted,
        }

    @classmethod
    def from_json(cls, d: dict[str, Any]) -> "RegEntry":
        return cls(
            reg_type=int(d["type_id"]),
            raw=bytes.fromhex(d.get("raw_hex", "")),
            deleted=bool(d.get("deleted", False)),
        )


@dataclass
class RegPatch:
    """Structured diff between two registry trees."""
    set_values: dict[str, dict[str, RegEntry]] = field(default_factory=dict)
    deleted_keys: list[str] = field(default_factory=list)
    deleted_values: dict[str, list[str]] = field(default_factory=dict)

    @property
    def empty(self) -> bool:
        return not self.set_values and not self.deleted_keys and not self.deleted_values

    def stats(self) -> dict[str, int]:
        return {
            "keys_modified": len(self.set_values),
            "values_set": sum(len(v) for v in self.set_values.values()),
            "keys_deleted": len(self.deleted_keys),
            "values_deleted": sum(len(v) for v in self.deleted_values.values()),
        }


def _unescape_reg_str(s: str) -> str:
    out: list[str] = []
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if ch == "\\" and i + 1 < n:
            nxt = s[i + 1]
            if nxt == "\\":
                out.append("\\")
                i += 2
            elif nxt == '"':
                out.append('"')
                i += 2
            elif nxt == "n":
                out.append("\n")
                i += 2
            elif nxt == "r":
                out.append("\r")
                i += 2
            elif nxt == "t":
                out.append("\t")
                i += 2
            elif nxt == "0":
                out.append("\x00")
                i += 2
            elif nxt == "x" and i + 5 < n:
                # Wine occasionally writes \xXXXX for non-ASCII BMP chars
                hx = s[i + 2 : i + 6]
                try:
                    out.append(chr(int(hx, 16)))
                    i += 6
                    continue
                except ValueError:
                    pass
                out.append(nxt)
                i += 2
            else:
                out.append(nxt)
                i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _escape_win_str(s: str) -> str:
    return s.replace("\\", "\\\\").replace('"', '\\"')


def _escape_wine_str(s: str) -> str:
    out: list[str] = []
    for ch in s:
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif ch == "\x00":
            out.append("\\0")
        else:
            out.append(ch)
    return "".join(out)


def _join_continuations(text: str) -> list[str]:
    lines: list[str] = []
    buf = ""
    for raw_line in text.splitlines():
        line = raw_line.rstrip("\r\n")
        if buf:
            line = buf + line.lstrip(" \t")
            buf = ""
        # Line continuation only when ending with unescaped trailing backslash in hex: lines
        if line.endswith("\\") and (":hex" in line or "=hex" in line or ",\\" in line):
            buf = line[:-1]
            continue
        lines.append(line)
    if buf:
        lines.append(buf)
    return lines


def _parse_value_lhs_rhs(line: str) -> Optional[tuple[str, str]]:
    if line.startswith("@="):
        return "", line[2:].strip()
    if not line.startswith('"'):
        return None
    i = 1
    n = len(line)
    chars: list[str] = []
    while i < n:
        ch = line[i]
        if ch == "\\" and i + 1 < n:
            chars.append(line[i : i + 2])
            i += 2
        elif ch == '"':
            i += 1
            break
        else:
            chars.append(ch)
            i += 1
    if i >= n or line[i] != "=":
        return None
    name = _unescape_reg_str("".join(chars))
    return name, line[i + 1 :].strip()


def _parse_rhs(rhs: str, wine_mode: bool = False) -> Optional[RegEntry]:
    if rhs == "-":
        return RegEntry(REG_NONE, b"", deleted=True)
    if rhs.startswith('"') and rhs.endswith('"') and len(rhs) >= 2:
        val = _unescape_reg_str(rhs[1:-1])
        return RegEntry(REG_SZ, encode_value_data(REG_SZ, val))
    if wine_mode and rhs.startswith('str(2):"'):
        val = _unescape_reg_str(rhs[8:-1])
        return RegEntry(REG_EXPAND_SZ, encode_value_data(REG_EXPAND_SZ, val))
    if wine_mode and rhs.startswith('str(7):"'):
        val = _unescape_reg_str(rhs[8:-1])
        parts = val.split("\x00")
        while parts and parts[-1] == "":
            parts.pop()
        return RegEntry(REG_MULTI_SZ, encode_value_data(REG_MULTI_SZ, parts))
    if rhs.startswith("dword:"):
        try:
            v = int(rhs[6:].strip(), 16)
        except ValueError:
            v = 0
        return RegEntry(REG_DWORD, struct.pack("<I", v & 0xFFFFFFFF))
    if rhs.startswith("hex:"):
        body = rhs[4:].replace(",", "").replace(" ", "").strip()
        return RegEntry(REG_BINARY, bytes.fromhex(body) if body else b"")
    m = re.match(r"^hex\(([0-9a-fA-F]+)\):(.*)$", rhs)
    if m:
        tid = int(m.group(1), 16)
        body = m.group(2).replace(",", "").replace(" ", "").strip()
        return RegEntry(tid, bytes.fromhex(body) if body else b"")
    return None


def decode_reg_text(raw: bytes) -> str:
    if raw.startswith(b"\xff\xfe"):
        return raw[2:].decode("utf-16le", errors="replace")
    if raw.startswith(b"\xfe\xff"):
        return raw[2:].decode("utf-16be", errors="replace")
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw[3:].decode("utf-8", errors="replace")
    # Heuristic for UTF-16LE without BOM
    if len(raw) >= 4 and raw[1] == 0 and raw[3] == 0:
        return raw.decode("utf-16le", errors="replace")
    return raw.decode("utf-8", errors="replace")


def parse_win_reg(text_or_bytes: str | bytes) -> tuple[dict[str, dict[str, RegEntry]], list[str]]:
    """Parse Windows Registry Editor v5.00 text/bytes -> (tree, deleted_keys)."""
    text = decode_reg_text(text_or_bytes) if isinstance(text_or_bytes, (bytes, bytearray)) else text_or_bytes
    tree: dict[str, dict[str, RegEntry]] = {}
    deleted_keys: list[str] = []
    cur_key: Optional[str] = None

    for line in _join_continuations(text):
        s = line.strip()
        if not s or s.startswith(";") or s.startswith("Windows Registry Editor") or s.startswith("REGEDIT"):
            continue
        if s.startswith("[") and s.endswith("]"):
            inner = s[1:-1].strip()
            if inner.startswith("-"):
                deleted_keys.append(inner[1:])
                cur_key = None
            else:
                cur_key = inner
                tree.setdefault(cur_key, {})
            continue
        if cur_key is None:
            continue
        parsed = _parse_value_lhs_rhs(s)
        if not parsed:
            continue
        name, rhs = parsed
        ent = _parse_rhs(rhs, wine_mode=False)
        if ent is not None:
            tree[cur_key][name] = ent
    return tree, deleted_keys


def parse_wine_reg(text_or_bytes: str | bytes, root_prefix: str = "") -> dict[str, dict[str, RegEntry]]:
    """Parse Wine user.reg / system.reg (WINE REGISTRY Version 2) into normalized tree.

    `root_prefix`: e.g. 'HKEY_CURRENT_USER' for user.reg or 'HKEY_LOCAL_MACHINE' for system.reg.
    """
    text = decode_reg_text(text_or_bytes) if isinstance(text_or_bytes, (bytes, bytearray)) else text_or_bytes
    tree: dict[str, dict[str, RegEntry]] = {}
    cur_key: Optional[str] = None
    key_re = re.compile(r"^\[(.+)\](?:\s+\d+)?$")

    for line in _join_continuations(text):
        s = line.strip()
        if not s or s.startswith(";") or s.startswith("#") or s.startswith("WINE REGISTRY"):
            continue
        km = key_re.match(s)
        if km:
            raw_path = km.group(1).replace("\\\\", "\\")
            cur_key = f"{root_prefix}\\{raw_path}" if root_prefix else raw_path
            tree.setdefault(cur_key, {})
            continue
        if cur_key is None:
            continue
        parsed = _parse_value_lhs_rhs(s)
        if not parsed:
            continue
        name, rhs = parsed
        ent = _parse_rhs(rhs, wine_mode=True)
        if ent is not None and not ent.deleted:
            tree[cur_key][name] = ent
    return tree


def _format_hex_bytes(data: bytes, prefix: str, wrap: int = 76) -> str:
    if not data:
        return prefix
    tokens = [f"{b:02x}" for b in data]
    lines: list[str] = []
    cur = prefix
    for idx, tok in enumerate(tokens):
        sep = "," if idx > 0 else ""
        if idx > 0 and len(cur) + 1 + len(tok) + 1 > wrap:
            lines.append(cur + ",\\")
            cur = "  " + tok
        else:
            cur += sep + tok
    lines.append(cur)
    return "\n".join(lines)


def _format_win_value(name: str, ent: RegEntry) -> str:
    lhs = "@" if name == "" else f'"{_escape_win_str(name)}"'
    if ent.deleted:
        return f"{lhs}=-"
    if ent.reg_type == REG_SZ:
        return f'{lhs}="{_escape_win_str(str(ent.value))}"'
    if ent.reg_type == REG_DWORD and len(ent.raw) >= 4:
        v = struct.unpack_from("<I", ent.raw, 0)[0]
        return f"{lhs}=dword:{v:08x}"
    if ent.reg_type == REG_BINARY:
        return _format_hex_bytes(ent.raw, f"{lhs}=hex:")
    return _format_hex_bytes(ent.raw, f"{lhs}=hex({ent.reg_type:x}):")


def format_win_reg(
    tree: dict[str, dict[str, RegEntry]],
    deleted_keys: Optional[list[str]] = None,
    deleted_values: Optional[dict[str, list[str]]] = None,
) -> str:
    """Serialize keys/values/deletions into Windows Registry Editor Version 5.00 text."""
    lines = ["Windows Registry Editor Version 5.00", ""]
    for dk in deleted_keys or []:
        lines.append(f"[-{dk}]")
        lines.append("")

    all_keys = list(dict.fromkeys(list(tree.keys()) + list((deleted_values or {}).keys())))
    for k in sorted(all_keys, key=str.lower):
        vals = tree.get(k, {})
        dvals = (deleted_values or {}).get(k, [])
        lines.append(f"[{k}]")
        for vn in sorted(vals.keys(), key=str.lower):
            lines.append(_format_win_value(vn, vals[vn]))
        for vn in sorted(dvals, key=str.lower):
            lhs = "@" if vn == "" else f'"{_escape_win_str(vn)}"'
            lines.append(f"{lhs}=-")
        lines.append("")
    return "\r\n".join(lines)


def _format_wine_value(name: str, ent: RegEntry) -> str:
    lhs = "@" if name == "" else f'"{_escape_wine_str(name)}"'
    if ent.reg_type == REG_SZ:
        return f'{lhs}="{_escape_wine_str(str(ent.value))}"'
    if ent.reg_type == REG_EXPAND_SZ:
        return f'{lhs}=str(2):"{_escape_wine_str(str(ent.value))}"'
    if ent.reg_type == REG_MULTI_SZ:
        items = ent.value if isinstance(ent.value, list) else []
        joined = "\\0".join(_escape_wine_str(x) for x in items) + ("\\0" if items else "")
        return f'{lhs}=str(7):"{joined}"'
    if ent.reg_type == REG_DWORD and len(ent.raw) >= 4:
        v = struct.unpack_from("<I", ent.raw, 0)[0]
        return f"{lhs}=dword:{v:08x}"
    if ent.reg_type == REG_BINARY:
        return _format_hex_bytes(ent.raw, f"{lhs}=hex:")
    return _format_hex_bytes(ent.raw, f"{lhs}=hex({ent.reg_type:x}):")


def format_wine_reg_patch(tree: dict[str, dict[str, RegEntry]], strip_root: str) -> str:
    """Format a Wine REGISTRY Version 2 snippet for keys under `strip_root`."""
    now_ts = int(time.time())
    prefix_lo = strip_root.lower().rstrip("\\") + "\\"
    lines = ["WINE REGISTRY Version 2", ";; Synced by NT-Seamless (lsw reg)", ""]
    for k in sorted(tree.keys(), key=str.lower):
        if k.lower().startswith(prefix_lo):
            rel = k[len(prefix_lo) :]
        else:
            rel = k
        if not rel:
            continue
        wine_key = rel.replace("\\", "\\\\")
        lines.append(f"[{wine_key}] {now_ts}")
        for vn in sorted(tree[k].keys(), key=str.lower):
            ent = tree[k][vn]
            if not ent.deleted:
                lines.append(_format_wine_value(vn, ent))
        lines.append("")
    return "\n".join(lines)


def merge_into_wine_reg_file(
    wine_reg_path: Path,
    root_prefix: str,
    incoming: dict[str, dict[str, RegEntry]],
) -> int:
    """Safely merge incoming Windows keys into a Wine user.reg / system.reg file.

    Preserves all existing Wine internal keys & headers; updates or appends matching
    sections cleanly with atomic rename. Returns count of merged keys.
    """
    existing: dict[str, dict[str, RegEntry]] = {}
    header_lines: list[str] = ["WINE REGISTRY Version 2", ";; All keys relative to \\\\User\\\\S-1-5-21-0-0-0-1000" if "CURRENT_USER" in root_prefix else ";; All keys relative to \\\\Machine", "", "#arch=win64", ""]
    if wine_reg_path.is_file():
        raw_text = wine_reg_path.read_text(encoding="utf-8", errors="replace")
        existing = parse_wine_reg(raw_text, root_prefix=root_prefix)
        # Preserve original Wine header lines before first '[' section
        hdr: list[str] = []
        for ln in raw_text.splitlines():
            if ln.lstrip().startswith("["):
                break
            hdr.append(ln)
        if hdr:
            header_lines = hdr

    # Case-insensitive index of existing keys
    idx_ci = {k.lower(): k for k in existing}
    merged_keys = 0
    prefix_lo = root_prefix.lower().rstrip("\\") + "\\"
    for k, vals in incoming.items():
        if not k.lower().startswith(prefix_lo):
            continue
        target_k = idx_ci.get(k.lower(), k)
        dst_vals = existing.setdefault(target_k, {})
        idx_ci[k.lower()] = target_k
        val_ci = {vn.lower(): vn for vn in dst_vals}
        for vn, ent in vals.items():
            if ent.deleted:
                old_vn = val_ci.get(vn.lower())
                if old_vn is not None:
                    dst_vals.pop(old_vn, None)
            else:
                old_vn = val_ci.get(vn.lower())
                if old_vn is not None and old_vn != vn:
                    dst_vals.pop(old_vn, None)
                dst_vals[vn] = ent
                val_ci[vn.lower()] = vn
        merged_keys += 1

    now_ts = int(time.time())
    out_lines = list(header_lines)
    if out_lines and out_lines[-1] != "":
        out_lines.append("")
    for k in sorted(existing.keys(), key=str.lower):
        rel = k[len(prefix_lo) :] if k.lower().startswith(prefix_lo) else k
        if not rel:
            continue
        wine_key = rel.replace("\\", "\\\\")
        out_lines.append(f"[{wine_key}] {now_ts}")
        for vn in sorted(existing[k].keys(), key=str.lower):
            out_lines.append(_format_wine_value(vn, existing[k][vn]))
        out_lines.append("")

    wine_reg_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = wine_reg_path.with_suffix(wine_reg_path.suffix + f".tmp.{os.getpid()}")
    tmp.write_text("\n".join(out_lines), encoding="utf-8")
    os.replace(tmp, wine_reg_path)
    return merged_keys


def diff_trees(
    before: dict[str, dict[str, RegEntry]],
    after: dict[str, dict[str, RegEntry]],
) -> RegPatch:
    """Compute a case-insensitive diff from `before` -> `after`."""
    patch = RegPatch()
    b_ci = {k.lower(): (k, v) for k, v in before.items()}
    a_ci = {k.lower(): (k, v) for k, v in after.items()}

    for klo, (bk, _) in b_ci.items():
        if klo not in a_ci:
            patch.deleted_keys.append(bk)

    for klo, (ak, avals) in a_ci.items():
        if klo not in b_ci:
            patch.set_values[ak] = dict(avals)
            continue
        _, bvals = b_ci[klo]
        bv_ci = {vn.lower(): (vn, ent) for vn, ent in bvals.items()}
        av_ci = {vn.lower(): (vn, ent) for vn, ent in avals.items()}
        for vn_lo, (bvn, _) in bv_ci.items():
            if vn_lo not in av_ci:
                patch.deleted_values.setdefault(ak, []).append(bvn)
        for vn_lo, (avn, aent) in av_ci.items():
            if vn_lo not in bv_ci:
                patch.set_values.setdefault(ak, {})[avn] = aent
            else:
                _, bent = bv_ci[vn_lo]
                if bent.reg_type != aent.reg_type or bent.raw != aent.raw:
                    patch.set_values.setdefault(ak, {})[avn] = aent

    patch.deleted_keys.sort(key=str.lower)
    return patch
