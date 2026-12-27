"""Pure-Python zero-dependency Windows NT Binary Registry Hive (regf) reader.

Supports Windows NT/10/11 registry hive files (SOFTWARE, SYSTEM, NTUSER.DAT, etc.):
  - regf header & hbin cell addressing
  - nk (key) cells with ASCII/UTF-16LE names and FILETIME timestamps
  - lf, lh, li, ri (recursive index root) subkey lists
  - vk (value) cells with inline resident data, external data, and db (big-data) cells
  - Full decoding for REG_NONE, REG_SZ, REG_EXPAND_SZ, REG_BINARY, REG_DWORD,
    REG_DWORD_BIG_ENDIAN, REG_LINK, REG_MULTI_SZ, REG_QWORD.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator, Optional

HBIN_START = 0x1000
INVALID_OFFSET = 0xFFFFFFFF

REG_NONE = 0
REG_SZ = 1
REG_EXPAND_SZ = 2
REG_BINARY = 3
REG_DWORD = 4
REG_DWORD_BIG_ENDIAN = 5
REG_LINK = 6
REG_MULTI_SZ = 7
REG_RESOURCE_LIST = 8
REG_FULL_RESOURCE_DESCRIPTOR = 9
REG_RESOURCE_REQUIREMENTS_LIST = 10
REG_QWORD = 11

REG_TYPES: dict[int, str] = {
    REG_NONE: "REG_NONE",
    REG_SZ: "REG_SZ",
    REG_EXPAND_SZ: "REG_EXPAND_SZ",
    REG_BINARY: "REG_BINARY",
    REG_DWORD: "REG_DWORD",
    REG_DWORD_BIG_ENDIAN: "REG_DWORD_BIG_ENDIAN",
    REG_LINK: "REG_LINK",
    REG_MULTI_SZ: "REG_MULTI_SZ",
    REG_RESOURCE_LIST: "REG_RESOURCE_LIST",
    REG_FULL_RESOURCE_DESCRIPTOR: "REG_FULL_RESOURCE_DESCRIPTOR",
    REG_RESOURCE_REQUIREMENTS_LIST: "REG_RESOURCE_REQUIREMENTS_LIST",
    REG_QWORD: "REG_QWORD",
}
REG_TYPE_BY_NAME: dict[str, int] = {v: k for k, v in REG_TYPES.items()}


class RegfError(RuntimeError):
    pass


def _decode_utf16le_z(raw: bytes) -> str:
    if not raw:
        return ""
    # Trim trailing NUL code units (and odd trailing byte if malformed)
    n = len(raw) - (len(raw) % 2)
    s = raw[:n].decode("utf-16le", errors="replace")
    nul = s.find("\x00")
    return s[:nul] if nul >= 0 else s


def decode_value_data(reg_type: int, raw: bytes) -> Any:
    if reg_type in (REG_SZ, REG_EXPAND_SZ, REG_LINK):
        return _decode_utf16le_z(raw)
    if reg_type == REG_DWORD:
        return struct.unpack_from("<I", raw, 0)[0] if len(raw) >= 4 else 0
    if reg_type == REG_DWORD_BIG_ENDIAN:
        return struct.unpack_from(">I", raw, 0)[0] if len(raw) >= 4 else 0
    if reg_type == REG_QWORD:
        return struct.unpack_from("<Q", raw, 0)[0] if len(raw) >= 8 else 0
    if reg_type == REG_MULTI_SZ:
        n = len(raw) - (len(raw) % 2)
        text = raw[:n].decode("utf-16le", errors="replace")
        # REG_MULTI_SZ ends with double-NUL
        parts = text.split("\x00")
        while parts and parts[-1] == "":
            parts.pop()
        return parts
    return raw


def encode_value_data(reg_type: int, value: Any) -> bytes:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if reg_type in (REG_SZ, REG_EXPAND_SZ, REG_LINK):
        return (str(value) + "\x00").encode("utf-16le")
    if reg_type == REG_DWORD:
        return struct.pack("<I", int(value) & 0xFFFFFFFF)
    if reg_type == REG_DWORD_BIG_ENDIAN:
        return struct.pack(">I", int(value) & 0xFFFFFFFF)
    if reg_type == REG_QWORD:
        return struct.pack("<Q", int(value) & 0xFFFFFFFFFFFFFFFF)
    if reg_type == REG_MULTI_SZ:
        items = list(value) if isinstance(value, (list, tuple)) else [str(value)]
        return ("\x00".join(str(x) for x in items) + "\x00\x00").encode("utf-16le")
    if isinstance(value, str):
        return bytes.fromhex(value)
    return b""


@dataclass(frozen=True)
class RegValue:
    name: str  # "" means (Default)
    reg_type: int
    raw: bytes
    value: Any

    @property
    def type_name(self) -> str:
        return REG_TYPES.get(self.reg_type, f"REG_0x{self.reg_type:X}")

    def to_dict(self) -> dict[str, Any]:
        val = self.value
        if isinstance(val, (bytes, bytearray)):
            val = val.hex()
        return {
            "name": self.name,
            "type": self.type_name,
            "type_id": self.reg_type,
            "value": val,
        }


class RegKey:
    __slots__ = (
        "_hive",
        "offset",
        "name",
        "timestamp",
        "subkey_count",
        "subkey_list_offset",
        "value_count",
        "value_list_offset",
    )

    def __init__(
        self,
        hive: "RegHive",
        offset: int,
        name: str,
        timestamp: int,
        subkey_count: int,
        subkey_list_offset: int,
        value_count: int,
        value_list_offset: int,
    ):
        self._hive = hive
        self.offset = offset
        self.name = name
        self.timestamp = timestamp
        self.subkey_count = subkey_count
        self.subkey_list_offset = subkey_list_offset
        self.value_count = value_count
        self.value_list_offset = value_list_offset

    def subkeys(self) -> list["RegKey"]:
        if self.subkey_count == 0 or self.subkey_list_offset == INVALID_OFFSET:
            return []
        offsets = self._hive._read_subkey_list(self.subkey_list_offset)
        out: list[RegKey] = []
        for off in offsets:
            try:
                out.append(self._hive._parse_nk(off))
            except RegfError:
                continue
        return out

    def subkey_names(self) -> list[str]:
        return [k.name for k in self.subkeys()]

    def subkey(self, name: str) -> Optional["RegKey"]:
        target = name.lower()
        for k in self.subkeys():
            if k.name.lower() == target:
                return k
        return None

    def open(self, subpath: str) -> Optional["RegKey"]:
        cur: Optional[RegKey] = self
        for part in subpath.replace("/", "\\").split("\\"):
            if not part:
                continue
            if cur is None:
                return None
            cur = cur.subkey(part)
        return cur

    def values(self) -> list[RegValue]:
        if self.value_count == 0 or self.value_list_offset == INVALID_OFFSET:
            return []
        cell = self._hive._cell(self.value_list_offset)
        max_entries = min(self.value_count, len(cell) // 4)
        out: list[RegValue] = []
        for i in range(max_entries):
            vk_off = struct.unpack_from("<I", cell, i * 4)[0]
            if vk_off == INVALID_OFFSET:
                continue
            try:
                out.append(self._hive._parse_vk(vk_off))
            except RegfError:
                continue
        return out

    def value(self, name: str) -> Optional[RegValue]:
        target = name.lower()
        for v in self.values():
            if v.name.lower() == target:
                return v
        return None

    def walk(self, prefix: str = "", max_depth: Optional[int] = None) -> Iterator[tuple[str, "RegKey"]]:
        yield prefix, self
        if max_depth is not None and max_depth <= 0:
            return
        next_depth = None if max_depth is None else max_depth - 1
        for sk in self.subkeys():
            sub_path = f"{prefix}\\{sk.name}" if prefix else sk.name
            yield from sk.walk(sub_path, max_depth=next_depth)


class RegHive:
    def __init__(self, data: bytes):
        if len(data) < HBIN_START + 32:
            raise RegfError("Hive file too small")
        if data[:4] != b"regf":
            raise RegfError(f"Not a Windows regf hive (magic={data[:4]!r})")
        self._data = data
        self._mv = memoryview(data)
        self.seq1, self.seq2 = struct.unpack_from("<II", data, 0x04)
        self.timestamp = struct.unpack_from("<Q", data, 0x0C)[0]
        self.major, self.minor = struct.unpack_from("<II", data, 0x14)
        self.root_offset = struct.unpack_from("<I", data, 0x24)[0]
        self.hbins_size = struct.unpack_from("<I", data, 0x28)[0]
        self.hive_name = _decode_utf16le_z(data[0x30:0x70])
        self._root = self._parse_nk(self.root_offset)

    @classmethod
    def from_file(cls, path: str | Path) -> "RegHive":
        return cls(Path(path).read_bytes())

    @classmethod
    def from_bytes(cls, data: bytes) -> "RegHive":
        return cls(data)

    @property
    def root(self) -> RegKey:
        return self._root

    def open(self, path: str = "") -> Optional[RegKey]:
        if not path or not path.strip("\\/"):
            return self._root
        return self._root.open(path)

    def _cell(self, rel_offset: int) -> memoryview:
        if rel_offset == INVALID_OFFSET:
            raise RegfError("Invalid cell offset 0xFFFFFFFF")
        pos = HBIN_START + rel_offset
        if pos < HBIN_START or pos + 4 > len(self._data):
            raise RegfError(f"Cell offset out of bounds: 0x{rel_offset:x}")
        raw_sz = struct.unpack_from("<i", self._data, pos)[0]
        size = -raw_sz if raw_sz < 0 else raw_sz
        if size < 4 or pos + size > len(self._data):
            raise RegfError(f"Corrupt cell size {raw_sz} at 0x{rel_offset:x}")
        return self._mv[pos + 4 : pos + size]

    def _parse_nk(self, rel_offset: int) -> RegKey:
        c = self._cell(rel_offset)
        if len(c) < 0x4C or bytes(c[:2]) != b"nk":
            raise RegfError(f"Expected nk cell at 0x{rel_offset:x}")
        flags = struct.unpack_from("<H", c, 0x02)[0]
        ts = struct.unpack_from("<Q", c, 0x04)[0]
        sub_cnt = struct.unpack_from("<I", c, 0x14)[0]
        sub_off = struct.unpack_from("<I", c, 0x1C)[0]
        val_cnt = struct.unpack_from("<I", c, 0x24)[0]
        val_off = struct.unpack_from("<I", c, 0x28)[0]
        name_len = struct.unpack_from("<H", c, 0x48)[0]
        name_bytes = bytes(c[0x4C : 0x4C + name_len])
        if flags & 0x0020:  # KEY_COMP_NAME (ASCII / Windows-1252)
            name = name_bytes.decode("cp1252", errors="replace")
        else:
            name = name_bytes.decode("utf-16le", errors="replace")
        return RegKey(self, rel_offset, name, ts, sub_cnt, sub_off, val_cnt, val_off)

    def _read_subkey_list(self, rel_offset: int, _depth: int = 0) -> list[int]:
        if _depth > 8:
            return []
        c = self._cell(rel_offset)
        if len(c) < 4:
            return []
        sig = bytes(c[:2])
        count = struct.unpack_from("<H", c, 2)[0]
        out: list[int] = []
        if sig in (b"lf", b"lh"):
            max_n = min(count, (len(c) - 4) // 8)
            for i in range(max_n):
                off = struct.unpack_from("<I", c, 4 + i * 8)[0]
                if off != INVALID_OFFSET:
                    out.append(off)
        elif sig == b"li":
            max_n = min(count, (len(c) - 4) // 4)
            for i in range(max_n):
                off = struct.unpack_from("<I", c, 4 + i * 4)[0]
                if off != INVALID_OFFSET:
                    out.append(off)
        elif sig == b"ri":
            max_n = min(count, (len(c) - 4) // 4)
            for i in range(max_n):
                sub_off = struct.unpack_from("<I", c, 4 + i * 4)[0]
                if sub_off != INVALID_OFFSET:
                    out.extend(self._read_subkey_list(sub_off, _depth + 1))
        return out

    def _read_big_data(self, db_cell: memoryview, total_len: int) -> bytes:
        seg_count = struct.unpack_from("<H", db_cell, 2)[0]
        list_off = struct.unpack_from("<I", db_cell, 4)[0]
        seg_list = self._cell(list_off)
        max_segs = min(seg_count, len(seg_list) // 4)
        chunks = bytearray()
        for i in range(max_segs):
            if len(chunks) >= total_len:
                break
            seg_off = struct.unpack_from("<I", seg_list, i * 4)[0]
            if seg_off == INVALID_OFFSET:
                break
            seg = self._cell(seg_off)
            # Windows NT big-data cells store up to 16344 (0x3FD8) bytes per segment
            need = min(16344, len(seg), total_len - len(chunks))
            chunks.extend(seg[:need])
        return bytes(chunks[:total_len])

    def _parse_vk(self, rel_offset: int) -> RegValue:
        c = self._cell(rel_offset)
        if len(c) < 0x14 or bytes(c[:2]) != b"vk":
            raise RegfError(f"Expected vk cell at 0x{rel_offset:x}")
        name_len = struct.unpack_from("<H", c, 0x02)[0]
        data_len_raw = struct.unpack_from("<I", c, 0x04)[0]
        data_off = struct.unpack_from("<I", c, 0x08)[0]
        reg_type = struct.unpack_from("<I", c, 0x0C)[0]
        flags = struct.unpack_from("<H", c, 0x10)[0]

        if name_len == 0:
            name = ""
        else:
            nb = bytes(c[0x14 : 0x14 + name_len])
            name = nb.decode("cp1252", errors="replace") if (flags & 0x0001) else nb.decode("utf-16le", errors="replace")

        resident = bool(data_len_raw & 0x80000000)
        data_len = data_len_raw & 0x7FFFFFFF
        if data_len == 0:
            raw = b""
        elif resident:
            raw = struct.pack("<I", data_off)[: min(data_len, 4)]
        elif data_off == INVALID_OFFSET:
            raw = b""
        else:
            dcell = self._cell(data_off)
            if data_len > 16344 and len(dcell) >= 8 and bytes(dcell[:2]) == b"db":
                raw = self._read_big_data(dcell, data_len)
            else:
                raw = bytes(dcell[: min(data_len, len(dcell))])

        return RegValue(name=name, reg_type=reg_type, raw=raw, value=decode_value_data(reg_type, raw))
