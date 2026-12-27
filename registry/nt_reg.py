#!/usr/bin/env python3
"""NT-Seamless Windows Registry Engine & `lsw reg` CLI.

Supports BOTH online (running RealNT VM via QGA) and offline (mounted NTFS dir OR
direct read-only `.qcow2` NTFS extraction via `nt_swap.ntfs`) registry access, plus
bidirectional zero-conversion `RealNT <-> Wine` application registry synchronization.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Optional

from .regf import (
    REG_DWORD,
    REG_EXPAND_SZ,
    REG_MULTI_SZ,
    REG_QWORD,
    REG_SZ,
    REG_TYPE_BY_NAME,
    REG_TYPES,
    RegHive,
    RegKey,
    RegfError,
    encode_value_data,
)
from .regfile import (
    RegEntry,
    RegPatch,
    diff_trees,
    format_win_reg,
    merge_into_wine_reg_file,
    parse_win_reg,
    parse_wine_reg,
)

VIRSH = ["virsh", "-c", "qemu:///system"]

ROOT_ALIASES = {
    "HKLM": "HKEY_LOCAL_MACHINE",
    "HKEY_LOCAL_MACHINE": "HKEY_LOCAL_MACHINE",
    "HKCU": "HKEY_CURRENT_USER",
    "HKEY_CURRENT_USER": "HKEY_CURRENT_USER",
    "HKU": "HKEY_USERS",
    "HKEY_USERS": "HKEY_USERS",
    "HKCR": "HKEY_CLASSES_ROOT",
    "HKEY_CLASSES_ROOT": "HKEY_CLASSES_ROOT",
}

# Subtrees excluded during automatic RealNT <-> Wine app registry sync to avoid
# polluting Wine with Windows OS internals or polluting RealNT with Wine driver keys.
SYNC_DENY_PREFIXES = (
    "hkey_current_user\\software\\wine",
    "hkey_current_user\\software\\classes",
    "hkey_current_user\\software\\microsoft\\windows\\currentversion\\explorer\\sessioninfo",
    "hkey_current_user\\software\\microsoft\\windows\\currentversion\\explorer\\streams",
    "hkey_current_user\\software\\microsoft\\windows\\currentversion\\explorer\\bagmru",
    "hkey_current_user\\software\\microsoft\\windows\\currentversion\\explorer\\userassist",
    "hkey_current_user\\software\\microsoft\\windows\\currentversion\\cloudstore",
    "hkey_current_user\\software\\microsoft\\windows\\shell",
    "hkey_current_user\\software\\microsoft\\windows nt\\currentversion\\winlogon",
    "hkey_current_user\\software\\microsoft\\input",
    "hkey_current_user\\software\\policies",
    "hkey_local_machine\\software\\wine",
    "hkey_local_machine\\software\\classes",
    "hkey_local_machine\\software\\policies",
    "hkey_local_machine\\software\\microsoft\\windows\\currentversion\\component based servicing",
    "hkey_local_machine\\software\\microsoft\\windows\\currentversion\\installer",
    "hkey_local_machine\\software\\microsoft\\windows\\currentversion\\sidebyside",
    "hkey_local_machine\\software\\microsoft\\windows\\currentversion\\windowsupdate",
    "hkey_local_machine\\software\\microsoft\\windows nt\\currentversion\\schedule",
    "hkey_local_machine\\software\\microsoft\\windows nt\\currentversion\\profilelist",
    "hkey_local_machine\\software\\microsoft\\systemcertificates",
    "hkey_local_machine\\software\\microsoft\\cryptography",
    "hkey_local_machine\\software\\microsoft\\winstore",
    "hkey_local_machine\\software\\microsoft\\windows defender",
    "hkey_local_machine\\software\\wow6432node\\classes",
    "hkey_local_machine\\software\\wow6432node\\wine",
    "hkey_local_machine\\software\\wow6432node\\microsoft\\windows\\currentversion\\installer",
    "hkey_local_machine\\software\\wow6432node\\microsoft\\cryptography",
)

# Default safe app-focused roots synced between RealNT and Wine
DEFAULT_SYNC_ROOTS = (
    "HKEY_CURRENT_USER\\Software",
    "HKEY_LOCAL_MACHINE\\SOFTWARE",
)

# Well-known Windows OS vendors under SOFTWARE skipped by default when syncing whole Software
# (individual subkeys like Microsoft\Office or custom --subkey override this).
DEFAULT_OS_SKIP_TOP = {
    "microsoft",
    "classes",
    "clients",
    "policies",
    "registeredapplications",
    "wine",
    "intel",
    "nvidia corporation",
    "amd",
    "realtek",
    "vmware, inc.",
    "red hat",
    "virtio-win",
    "openssh",
    "partners",
    "odbc",
}


class RegError(RuntimeError):
    pass


def normalize_key_path(key_path: str) -> tuple[str, str]:
    """Return (canonical_root, subkey_path_with_backslashes)."""
    s = key_path.strip().replace("/", "\\").strip("\\")
    if not s:
        raise RegError("Empty registry key path")
    parts = s.split("\\", 1)
    root = ROOT_ALIASES.get(parts[0].upper())
    if not root:
        raise RegError(f"Unsupported registry root: {parts[0]} (use HKLM, HKCU, HKU, HKCR)")
    sub = parts[1] if len(parts) > 1 else ""
    return root, sub


def _is_denied_sync_key(full_key: str, explicit_subkeys: Optional[list[str]] = None) -> bool:
    lo = full_key.lower().rstrip("\\")
    for p in SYNC_DENY_PREFIXES:
        if lo == p or lo.startswith(p + "\\"):
            return True
    if explicit_subkeys:
        return False
    # For default broad Software sync, skip noisy Windows OS/driver top-level vendor folders
    for base in ("hkey_current_user\\software\\", "hkey_local_machine\\software\\", "hkey_local_machine\\software\\wow6432node\\"):
        if lo.startswith(base):
            rest = lo[len(base) :]
            top = rest.split("\\", 1)[0]
            if top in DEFAULT_OS_SKIP_TOP:
                return True
    return False


# ---- Hive file discovery (mounted NTFS dir OR direct read-only qcow2) ----
def _find_case_insensitive(base: Path, rel_parts: list[str]) -> Optional[Path]:
    cur = base
    for part in rel_parts:
        if not cur.is_dir():
            return None
        direct = cur / part
        if direct.exists():
            cur = direct
            continue
        target = part.lower()
        found = None
        try:
            for entry in cur.iterdir():
                if entry.name.lower() == target:
                    found = entry
                    break
        except OSError:
            return None
        if found is None:
            return None
        cur = found
    return cur if cur.is_file() else None


def _detect_user_in_dir(mount_dir: Path, preferred: Optional[str] = None) -> str:
    if preferred:
        return preferred
    users_dir = _find_case_insensitive_dir(mount_dir, ["Users"])
    if not users_dir:
        return "dev"
    skip = {"public", "default", "default user", "all users", "defaultapppool"}
    cands = []
    for e in sorted(users_dir.iterdir(), key=lambda p: p.name.lower()):
        if e.is_dir() and e.name.lower() not in skip:
            if _find_case_insensitive(e, ["NTUSER.DAT"]):
                cands.append(e.name)
    if "dev" in [c.lower() for c in cands]:
        for c in cands:
            if c.lower() == "dev":
                return c
    return cands[0] if cands else "dev"


def _find_case_insensitive_dir(base: Path, rel_parts: list[str]) -> Optional[Path]:
    cur = base
    for part in rel_parts:
        if not cur.is_dir():
            return None
        direct = cur / part
        if direct.is_dir():
            cur = direct
            continue
        target = part.lower()
        found = None
        for entry in cur.iterdir():
            if entry.is_dir() and entry.name.lower() == target:
                found = entry
                break
        if found is None:
            return None
        cur = found
    return cur


class OfflineHiveSource:
    """Opens Windows registry hive bytes from either a mounted C:\\ directory, a direct
    `.dat` hive file, or a `.qcow2` disk image (read-only via `nt_swap.ntfs.Fs`).
    """

    def __init__(self, target: str | Path, user: Optional[str] = None):
        self.target = Path(target)
        self.user = user
        self._fs: Any = None
        self._img: Any = None
        self._hive_cache: dict[str, RegHive] = {}

    def __enter__(self) -> "OfflineHiveSource":
        return self

    def __exit__(self, *_a: Any) -> None:
        self.close()

    def close(self) -> None:
        if self._img is not None:
            try:
                self._img.close()
            except Exception:
                pass
            self._img = None
            self._fs = None

    def _ensure_qcow_fs(self) -> Any:
        if self._fs is not None:
            return self._fs
        for cand in (
            os.environ.get("NT_SWAP_DIR"),
            str(Path(__file__).resolve().parent.parent / "swap"),
            str(Path(__file__).resolve().parent.parent.parent / "nt-fs" / "swap"),
        ):
            if cand and Path(cand).is_dir() and cand not in sys.path:
                sys.path.insert(0, cand)
        try:
            from nt_swap.ntfs import Fs, Img  # type: ignore
        except ImportError as exc:
            raise RegError(
                "Direct .qcow2 hive reads require nt_swap from PenguinTruck/nt-fs "
                "(set NT_SWAP_DIR=/path/to/nt-fs/swap or pass a mounted C:\\ directory / .dat hive file)"
            ) from exc

        self._img = Img(str(self.target))
        self._fs = Fs(self._img)
        return self._fs

    def _read_qcow_file(self, rel_path: str) -> bytes:
        self._ensure_qcow_fs()
        from nt_swap import compare  # type: ignore

        fs = self._ensure_qcow_fs()
        rec_id = fs.path(rel_path)
        if rec_id is None:
            raise RegError(f"Hive file not found inside image: {rel_path}")
        return compare.content(fs, rec_id)

    def _detect_qcow_user(self) -> str:
        if self.user:
            return self.user
        fs = self._ensure_qcow_fs()
        uid = fs.path("Users")
        if uid is None:
            return "dev"
        skip = {"public", "default", "default user", "all users"}
        cands = []
        for nm, cid in fs.kids.get(uid, {}).items():
            if nm.lower() in skip or not fs.rec[cid]["dir"]:
                continue
            if fs.path(f"Users/{nm}/NTUSER.DAT") is not None:
                cands.append(nm)
        for c in cands:
            if c.lower() == "dev":
                return c
        return sorted(cands, key=str.lower)[0] if cands else "dev"

    def resolve_hive_and_subpath(self, key_path: str) -> tuple[RegHive, str, str]:
        """Return (RegHive, internal_subpath, canonical_full_key)."""
        root, sub = normalize_key_path(key_path)
        canonical = f"{root}\\{sub}" if sub else root

        # Direct single-hive file mode (e.g. passing NTUSER.DAT or SOFTWARE directly)
        if self.target.is_file() and self.target.suffix.lower() != ".qcow2":
            if "_direct" not in self._hive_cache:
                self._hive_cache["_direct"] = RegHive.from_file(self.target)
            # If user passed HKLM\SOFTWARE\Foo against a SOFTWARE hive directly, strip SOFTWARE prefix
            hive_sub = sub
            if root == "HKEY_LOCAL_MACHINE" and sub.lower().startswith("software"):
                hive_sub = sub[8:].lstrip("\\")
            elif root == "HKEY_LOCAL_MACHINE" and sub.lower().startswith("system"):
                hive_sub = sub[6:].lstrip("\\")
            return self._hive_cache["_direct"], hive_sub, canonical

        hive_id: str
        hive_sub: str
        rel_parts: list[str]

        if root == "HKEY_CURRENT_USER":
            uname = _detect_user_in_dir(self.target, self.user) if self.target.is_dir() else self._detect_qcow_user()
            hive_id = f"ntuser:{uname.lower()}"
            rel_parts = ["Users", uname, "NTUSER.DAT"]
            hive_sub = sub
        elif root == "HKEY_LOCAL_MACHINE":
            head, _, tail = sub.partition("\\")
            hlo = head.lower()
            if hlo == "software":
                hive_id = "software"
                rel_parts = ["Windows", "System32", "config", "SOFTWARE"]
                hive_sub = tail
            elif hlo == "system":
                hive_id = "system"
                rel_parts = ["Windows", "System32", "config", "SYSTEM"]
                hive_sub = tail
            elif hlo == "sam":
                hive_id = "sam"
                rel_parts = ["Windows", "System32", "config", "SAM"]
                hive_sub = tail
            elif hlo == "security":
                hive_id = "security"
                rel_parts = ["Windows", "System32", "config", "SECURITY"]
                hive_sub = tail
            else:
                raise RegError(f"Offline HKLM hive not supported for '{sub}' (supported: SOFTWARE, SYSTEM, SAM, SECURITY)")
        elif root == "HKEY_USERS":
            head, _, tail = sub.partition("\\")
            if head.lower() == ".default":
                hive_id = "default"
                rel_parts = ["Windows", "System32", "config", "DEFAULT"]
                hive_sub = tail
            else:
                raise RegError(f"Offline HKU only supports .DEFAULT (got {head})")
        elif root == "HKEY_CLASSES_ROOT":
            hive_id = "software"
            rel_parts = ["Windows", "System32", "config", "SOFTWARE"]
            hive_sub = f"Classes\\{sub}" if sub else "Classes"
        else:
            raise RegError(f"Unsupported offline root: {root}")

        if hive_id not in self._hive_cache:
            if self.target.is_dir():
                p = _find_case_insensitive(self.target, rel_parts)
                if p is None:
                    raise RegError(f"Hive file not found under {self.target}: {'/'.join(rel_parts)}")
                self._hive_cache[hive_id] = RegHive.from_file(p)
            elif self.target.is_file() and self.target.suffix.lower() == ".qcow2":
                raw = self._read_qcow_file("/".join(rel_parts))
                self._hive_cache[hive_id] = RegHive.from_bytes(raw)
            else:
                raise RegError(f"Invalid offline target: {self.target}")

        return self._hive_cache[hive_id], hive_sub, canonical


# ---- Online QGA helpers ----
def _qga_raw(vm: str, payload: dict[str, Any], timeout: float = 15.0) -> Any:
    r = subprocess.run(
        VIRSH + ["qemu-agent-command", vm, json.dumps(payload)],
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if r.returncode != 0:
        raise RegError((r.stderr or r.stdout or f"virsh exit {r.returncode}").strip())
    return json.loads(r.stdout).get("return")


def _qga_run_exe(vm: str, path: str, args: list[str], timeout: float = 30.0) -> tuple[int, str, str]:
    ret = _qga_raw(
        vm,
        {"execute": "guest-exec", "arguments": {"path": path, "arg": args, "capture-output": True}},
        timeout=10.0,
    )
    pid = ret["pid"]
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout:
        st = _qga_raw(vm, {"execute": "guest-exec-status", "arguments": {"pid": pid}}, timeout=10.0)
        if st.get("exited"):
            out = base64.b64decode(st.get("out-data", "")).decode("utf-8", "replace")
            err = base64.b64decode(st.get("err-data", "")).decode("utf-8", "replace")
            return int(st.get("exitcode", 0)), out, err
        time.sleep(0.15)
    raise RegError(f"QGA command timed out on {vm}")


def _qga_ps(vm: str, script: str, timeout: float = 30.0) -> tuple[int, str, str]:
    enc = base64.b64encode(script.encode("utf-16le")).decode("ascii")
    return _qga_run_exe(
        vm,
        "powershell.exe",
        ["-NoProfile", "-ExecutionPolicy", "Bypass", "-EncodedCommand", enc],
        timeout=timeout,
    )


def _qga_write_file(vm: str, guest_path: str, data: bytes) -> None:
    h = _qga_raw(vm, {"execute": "guest-file-open", "arguments": {"path": guest_path, "mode": "wb"}})
    try:
        for off in range(0, len(data), 48 * 1024):
            _qga_raw(
                vm,
                {
                    "execute": "guest-file-write",
                    "arguments": {"handle": h, "buf-b64": base64.b64encode(data[off : off + 48 * 1024]).decode("ascii")},
                },
            )
    finally:
        _qga_raw(vm, {"execute": "guest-file-close", "arguments": {"handle": h}})


def _qga_read_file(vm: str, guest_path: str) -> bytes:
    h = _qga_raw(vm, {"execute": "guest-file-open", "arguments": {"path": guest_path, "mode": "rb"}})
    chunks = bytearray()
    try:
        while True:
            ret = _qga_raw(vm, {"execute": "guest-file-read", "arguments": {"handle": h, "count": 65536}})
            b64 = ret.get("buf-b64", "")
            if b64:
                chunks.extend(base64.b64decode(b64))
            if ret.get("eof") or not b64:
                break
    finally:
        _qga_raw(vm, {"execute": "guest-file-close", "arguments": {"handle": h}})
    return bytes(chunks)


def _ps_provider_path(key_path: str) -> str:
    root, sub = normalize_key_path(key_path)
    short = {
        "HKEY_LOCAL_MACHINE": "HKLM:",
        "HKEY_CURRENT_USER": "HKCU:",
        "HKEY_USERS": "Registry::HKEY_USERS",
        "HKEY_CLASSES_ROOT": "Registry::HKEY_CLASSES_ROOT",
    }[root]
    return f"{short}\\{sub}" if sub else f"{short}\\"


def _resolve_online_hkcu_sid(vm: str) -> Optional[str]:
    """QGA runs as SYSTEM, so HKCU in QGA is SYSTEM's profile!
    Resolve the logged-in interactive user's SID under HKEY_USERS so HKCU reads/writes
    hit the real desktop user (`dev`), not SYSTEM.
    """
    ps = r"""
$sid = $null
try {
    $u = (Get-CimInstance Win32_ComputerSystem).UserName
    if ($u) {
        $nt = New-Object System.Security.Principal.NTAccount($u)
        $sid = $nt.Translate([System.Security.Principal.SecurityIdentifier]).Value
    }
} catch {}
if (-not $sid) {
    $sid = Get-ChildItem Registry::HKEY_USERS | Where-Object { $_.PSChildName -match '^S-1-5-21-\d+-\d+-\d+-\d+$' } | Select-Object -First 1 -ExpandProperty PSChildName
}
if ($sid) { Write-Output $sid }
"""
    rc, out, _ = _qga_ps(vm, ps, timeout=15.0)
    if rc == 0 and out.strip():
        return out.strip().splitlines()[-1].strip()
    return None


def _rewrite_online_key(vm: str, key_path: str) -> str:
    root, sub = normalize_key_path(key_path)
    if root == "HKEY_CURRENT_USER":
        sid = _resolve_online_hkcu_sid(vm)
        if sid:
            return f"HKEY_USERS\\{sid}\\{sub}" if sub else f"HKEY_USERS\\{sid}"
    return f"{root}\\{sub}" if sub else root


# ---- Public API ----
def query_registry(
    target: str | Path,
    key_path: str,
    *,
    online_vm: Optional[str] = None,
    value_name: Optional[str] = None,
    depth: int = 1,
    user: Optional[str] = None,
) -> dict[str, Any]:
    """Query subkeys & values of `key_path` from either an online VM or offline dir/qcow2/hive."""
    root, sub = normalize_key_path(key_path)
    canonical = f"{root}\\{sub}" if sub else root

    if online_vm:
        real_key = _rewrite_online_key(online_vm, canonical)
        ps_key = "Registry::" + real_key
        ps = f"""
$k = Get-Item -LiteralPath '{ps_key.replace("'", "''")}' -ErrorAction Stop
$subs = @(Get-ChildItem -LiteralPath '{ps_key.replace("'", "''")}' -ErrorAction SilentlyContinue | ForEach-Object {{ $_.PSChildName }})
$vals = @()
foreach ($n in $k.GetValueNames()) {{
    $kind = $k.GetValueKind($n).ToString()
    $raw = $k.GetValue($n, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    if ($raw -is [byte[]]) {{ $raw = ($raw | ForEach-Object {{ $_.ToString('x2') }}) -join '' }}
    $vals += [PSCustomObject]@{{ name = $n; type = $kind; value = $raw }}
}}
[PSCustomObject]@{{ key = '{canonical.replace("'", "''")}'; subkeys = $subs; values = $vals }} | ConvertTo-Json -Depth 4 -Compress
"""
        rc, out, err = _qga_ps(online_vm, ps, timeout=20.0)
        if rc != 0:
            raise RegError(err.strip() or out.strip() or f"Key not found: {canonical}")
        data = json.loads(out.strip())
        # Normalize .NET RegistryValueKind names to Win32 REG_* names
        kind_map = {
            "String": "REG_SZ",
            "ExpandString": "REG_EXPAND_SZ",
            "Binary": "REG_BINARY",
            "DWord": "REG_DWORD",
            "MultiString": "REG_MULTI_SZ",
            "QWord": "REG_QWORD",
            "None": "REG_NONE",
        }
        vals = data.get("values") or []
        if isinstance(vals, dict):
            vals = [vals]
        norm_vals = []
        for v in vals:
            tname = kind_map.get(v.get("type", ""), v.get("type", "REG_NONE"))
            item = {"name": v.get("name", ""), "type": tname, "type_id": REG_TYPE_BY_NAME.get(tname, 0), "value": v.get("value")}
            if value_name is None or item["name"].lower() == value_name.lower():
                norm_vals.append(item)
        subs = data.get("subkeys") or []
        if isinstance(subs, str):
            subs = [subs]
        return {"ok": True, "mode": "online", "vm": online_vm, "key": canonical, "subkeys": sorted(subs, key=str.lower), "values": norm_vals}

    with OfflineHiveSource(target, user=user) as src:
        hive, hive_sub, canonical = src.resolve_hive_and_subpath(key_path)
        rk = hive.open(hive_sub)
        if rk is None:
            raise RegError(f"Key not found: {canonical}")

        def _dump(k: RegKey, cur_path: str, rem: int) -> dict[str, Any]:
            vals = [v.to_dict() for v in k.values() if value_name is None or v.name.lower() == value_name.lower()]
            subs = sorted(k.subkey_names(), key=str.lower)
            node: dict[str, Any] = {"key": cur_path, "subkeys": subs, "values": vals}
            if rem > 1:
                node["children"] = [
                    _dump(sk, f"{cur_path}\\{sk.name}", rem - 1) for sk in sorted(k.subkeys(), key=lambda x: x.name.lower())
                ]
            return node

        res = _dump(rk, canonical, max(1, depth))
        res["ok"] = True
        res["mode"] = "offline"
        res["target"] = str(target)
        return res


def set_registry_online(vm: str, key_path: str, name: str, reg_type: str, data: str) -> dict[str, Any]:
    real_key = _rewrite_online_key(vm, key_path)
    t = reg_type.upper()
    if not t.startswith("REG_"):
        t = "REG_" + t
    if t not in REG_TYPE_BY_NAME:
        raise RegError(f"Unsupported registry type: {reg_type}")
    args = ["add", real_key, "/t", t, "/d", data, "/f"]
    if name in ("", "@", "(Default)"):
        args.append("/ve")
    else:
        args.extend(["/v", name])
    rc, out, err = _qga_run_exe(vm, "reg.exe", args)
    if rc != 0:
        raise RegError(err.strip() or out.strip() or f"reg add failed (rc={rc})")
    return {"ok": True, "vm": vm, "key": key_path, "name": name, "type": t, "data": data}


def delete_registry_online(vm: str, key_path: str, value_name: Optional[str] = None) -> dict[str, Any]:
    real_key = _rewrite_online_key(vm, key_path)
    args = ["delete", real_key, "/f"]
    if value_name is not None:
        if value_name in ("", "@", "(Default)"):
            args.append("/ve")
        else:
            args.extend(["/v", value_name])
    rc, out, err = _qga_run_exe(vm, "reg.exe", args)
    if rc != 0:
        raise RegError(err.strip() or out.strip() or f"reg delete failed (rc={rc})")
    return {"ok": True, "vm": vm, "key": key_path, "value": value_name}


def _collect_hive_tree(
    key: RegKey,
    full_prefix: str,
    *,
    max_depth: Optional[int] = None,
    filter_sync: bool = False,
    explicit_subkeys: Optional[list[str]] = None,
) -> dict[str, dict[str, RegEntry]]:
    tree: dict[str, dict[str, RegEntry]] = {}
    for rel, rk in key.walk("", max_depth=max_depth):
        fk = f"{full_prefix}\\{rel}" if rel else full_prefix
        if filter_sync and _is_denied_sync_key(fk, explicit_subkeys=explicit_subkeys):
            continue
        vals: dict[str, RegEntry] = {}
        for v in rk.values():
            vals[v.name] = RegEntry(v.reg_type, v.raw)
        if vals or not filter_sync:
            tree[fk] = vals
    return tree


def export_registry(
    target: str | Path,
    key_path: str,
    out_path: Optional[str | Path] = None,
    *,
    online_vm: Optional[str] = None,
    user: Optional[str] = None,
    max_depth: Optional[int] = None,
) -> str:
    """Export a registry subtree to Windows RegEdit v5.00 text (and write to out_path if given)."""
    root, sub = normalize_key_path(key_path)
    canonical = f"{root}\\{sub}" if sub else root

    if online_vm:
        real_key = _rewrite_online_key(online_vm, canonical)
        guest_tmp = f"C:\\Windows\\Temp\\lsw-reg-exp-{os.getpid()}.reg"
        rc, out, err = _qga_run_exe(online_vm, "reg.exe", ["export", real_key, guest_tmp, "/y"], timeout=45.0)
        if rc != 0:
            raise RegError(err.strip() or out.strip() or f"reg export failed (rc={rc})")
        raw = _qga_read_file(online_vm, guest_tmp)
        _qga_run_exe(online_vm, "cmd.exe", ["/c", "del", "/f", "/q", guest_tmp], timeout=10.0)
        tree, _ = parse_win_reg(raw)
        # Rewrite HKEY_USERS\<SID> back to HKEY_CURRENT_USER if needed
        if root == "HKEY_CURRENT_USER" and real_key.startswith("HKEY_USERS\\"):
            sid_prefix = "HKEY_USERS\\" + real_key.split("\\")[1]
            remapped: dict[str, dict[str, RegEntry]] = {}
            for k, v in tree.items():
                if k.lower().startswith(sid_prefix.lower()):
                    remapped["HKEY_CURRENT_USER" + k[len(sid_prefix) :]] = v
                else:
                    remapped[k] = v
            tree = remapped
        text = format_win_reg(tree)
    else:
        with OfflineHiveSource(target, user=user) as src:
            hive, hive_sub, canonical = src.resolve_hive_and_subpath(key_path)
            rk = hive.open(hive_sub)
            if rk is None:
                raise RegError(f"Key not found: {canonical}")
            tree = _collect_hive_tree(rk, canonical, max_depth=max_depth)
            text = format_win_reg(tree)

    if out_path is not None:
        Path(out_path).write_bytes(b"\xff\xfe" + text.encode("utf-16le"))
    return text


def import_registry_online(vm: str, reg_path_or_text: str | Path, is_text: bool = False) -> dict[str, Any]:
    """Import a `.reg` file (or raw text) into a running RealNT VM via QGA `reg.exe import`."""
    raw_text = str(reg_path_or_text) if is_text else Path(reg_path_or_text).read_bytes()
    tree, del_keys = parse_win_reg(raw_text)
    sid = _resolve_online_hkcu_sid(vm)

    def _remap(k: str) -> str:
        if sid and k.upper().startswith("HKEY_CURRENT_USER\\"):
            return f"HKEY_USERS\\{sid}\\" + k[len("HKEY_CURRENT_USER\\") :]
        if sid and k.upper() == "HKEY_CURRENT_USER":
            return f"HKEY_USERS\\{sid}"
        return k

    remapped_tree = {_remap(k): v for k, v in tree.items()}
    remapped_del = [_remap(k) for k in del_keys]
    out_text = format_win_reg(remapped_tree, deleted_keys=remapped_del)
    payload = b"\xff\xfe" + out_text.encode("utf-16le")

    guest_tmp = f"C:\\Windows\\Temp\\lsw-reg-imp-{os.getpid()}.reg"
    _qga_write_file(vm, guest_tmp, payload)
    try:
        rc, out, err = _qga_run_exe(vm, "reg.exe", ["import", guest_tmp], timeout=45.0)
        if rc != 0:
            raise RegError(err.strip() or out.strip() or f"reg import failed (rc={rc})")
    finally:
        _qga_run_exe(vm, "cmd.exe", ["/c", "del", "/f", "/q", guest_tmp], timeout=10.0)
    return {"ok": True, "vm": vm, "keys_imported": len(remapped_tree), "keys_deleted": len(remapped_del)}


# ---- Zero-Conversion RealNT <-> Wine Bidirectional Registry Sync ----
def _sync_dir_for(bottle_img: str | Path) -> Path:
    return Path(os.path.realpath(str(bottle_img)) + ".nt-reg-sync")


def _baseline_path_for(wineprefix: Path) -> Path:
    return wineprefix / ".nt-reg-baseline.json"


def _save_baseline(wineprefix: Path, hkcu: dict[str, dict[str, RegEntry]], hklm: dict[str, dict[str, RegEntry]], subkeys: Optional[list[str]]) -> None:
    payload = {
        "version": 1,
        "updated_at": int(time.time()),
        "subkeys": subkeys or list(DEFAULT_SYNC_ROOTS),
        "hkcu": {k: {vn: e.to_json() for vn, e in vals.items()} for k, vals in hkcu.items()},
        "hklm": {k: {vn: e.to_json() for vn, e in vals.items()} for k, vals in hklm.items()},
    }
    p = _baseline_path_for(wineprefix)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=1), encoding="utf-8")
    os.replace(tmp, p)


def _load_baseline(wineprefix: Path) -> tuple[dict[str, dict[str, RegEntry]], dict[str, dict[str, RegEntry]], list[str]]:
    p = _baseline_path_for(wineprefix)
    if not p.is_file():
        return {}, {}, list(DEFAULT_SYNC_ROOTS)
    d = json.loads(p.read_text(encoding="utf-8"))
    hkcu = {k: {vn: RegEntry.from_json(e) for vn, e in vals.items()} for k, vals in d.get("hkcu", {}).items()}
    hklm = {k: {vn: RegEntry.from_json(e) for vn, e in vals.items()} for k, vals in d.get("hklm", {}).items()}
    return hkcu, hklm, d.get("subkeys") or list(DEFAULT_SYNC_ROOTS)


def _filter_wine_tree_for_sync(
    tree: dict[str, dict[str, RegEntry]],
    subkeys: list[str],
    explicit: bool,
) -> dict[str, dict[str, RegEntry]]:
    roots_lo = [normalize_key_path(sk)[0].lower() + ("\\" + normalize_key_path(sk)[1].lower() if normalize_key_path(sk)[1] else "") for sk in subkeys]
    out: dict[str, dict[str, RegEntry]] = {}
    for k, vals in tree.items():
        klo = k.lower()
        if not any(klo == r or klo.startswith(r + "\\") for r in roots_lo):
            continue
        if _is_denied_sync_key(k, explicit_subkeys=subkeys if explicit else None):
            continue
        out[k] = dict(vals)
    return out


def sync_to_wine(
    source: str | Path,
    wineprefix: str | Path,
    *,
    user: Optional[str] = None,
    subkeys: Optional[list[str]] = None,
) -> dict[str, Any]:
    """Export application registry subtrees from a RealNT Bottle (mounted C: or .qcow2)
    directly into a Wine prefix's `user.reg` & `system.reg`, and snapshot baseline for reverse diff.
    """
    wp = Path(wineprefix)
    wp.mkdir(parents=True, exist_ok=True)
    roots = subkeys if subkeys else list(DEFAULT_SYNC_ROOTS)
    explicit = bool(subkeys)

    hkcu_in: dict[str, dict[str, RegEntry]] = {}
    hklm_in: dict[str, dict[str, RegEntry]] = {}

    with OfflineHiveSource(source, user=user) as src:
        for rk_path in roots:
            try:
                hive, hsub, canonical = src.resolve_hive_and_subpath(rk_path)
                rk = hive.open(hsub)
            except (RegError, RegfError):
                continue
            if rk is None:
                continue
            tree = _collect_hive_tree(rk, canonical, filter_sync=True, explicit_subkeys=subkeys if explicit else None)
            if canonical.upper().startswith("HKEY_CURRENT_USER"):
                hkcu_in.update(tree)
            elif canonical.upper().startswith("HKEY_LOCAL_MACHINE"):
                hklm_in.update(tree)

    user_merged = merge_into_wine_reg_file(wp / "user.reg", "HKEY_CURRENT_USER", hkcu_in) if hkcu_in else 0
    sys_merged = merge_into_wine_reg_file(wp / "system.reg", "HKEY_LOCAL_MACHINE", hklm_in) if hklm_in else 0

    # Snapshot the post-merge Wine app trees as the baseline for reverse sync!
    base_hkcu = _filter_wine_tree_for_sync(
        parse_wine_reg((wp / "user.reg").read_text(encoding="utf-8", errors="replace"), "HKEY_CURRENT_USER")
        if (wp / "user.reg").is_file()
        else {},
        roots,
        explicit,
    )
    base_hklm = _filter_wine_tree_for_sync(
        parse_wine_reg((wp / "system.reg").read_text(encoding="utf-8", errors="replace"), "HKEY_LOCAL_MACHINE")
        if (wp / "system.reg").is_file()
        else {},
        roots,
        explicit,
    )
    _save_baseline(wp, base_hkcu, base_hklm, subkeys)

    return {
        "ok": True,
        "wineprefix": str(wp),
        "hkcu_keys_synced": user_merged,
        "hklm_keys_synced": sys_merged,
        "baseline_hkcu_keys": len(base_hkcu),
        "baseline_hklm_keys": len(base_hklm),
    }


def sync_from_wine(
    bottle_img: str | Path,
    wineprefix: str | Path,
    *,
    online_vm: Optional[str] = None,
    apply_now: bool = False,
) -> dict[str, Any]:
    """Diff Wine prefix `user.reg`/`system.reg` against the last sync baseline and stage
    a Windows `.reg` patch in `<bottle>.nt-reg-sync/pending.reg` (or apply immediately if VM is live).
    """
    wp = Path(wineprefix)
    base_hkcu, base_hklm, roots = _load_baseline(wp)
    explicit = set(roots) != set(DEFAULT_SYNC_ROOTS)

    cur_hkcu = _filter_wine_tree_for_sync(
        parse_wine_reg((wp / "user.reg").read_text(encoding="utf-8", errors="replace"), "HKEY_CURRENT_USER")
        if (wp / "user.reg").is_file()
        else {},
        roots,
        explicit,
    )
    cur_hklm = _filter_wine_tree_for_sync(
        parse_wine_reg((wp / "system.reg").read_text(encoding="utf-8", errors="replace"), "HKEY_LOCAL_MACHINE")
        if (wp / "system.reg").is_file()
        else {},
        roots,
        explicit,
    )

    p_cu = diff_trees(base_hkcu, cur_hkcu)
    p_lm = diff_trees(base_hklm, cur_hklm)
    combined = RegPatch(
        set_values={**p_cu.set_values, **p_lm.set_values},
        deleted_keys=p_cu.deleted_keys + p_lm.deleted_keys,
        deleted_values={**p_cu.deleted_values, **p_lm.deleted_values},
    )

    if combined.empty:
        return {"ok": True, "changed": False, "stats": combined.stats()}

    reg_text = format_win_reg(
        combined.set_values,
        deleted_keys=combined.deleted_keys,
        deleted_values=combined.deleted_values,
    )
    sdir = _sync_dir_for(bottle_img)
    sdir.mkdir(parents=True, exist_ok=True)
    pending_reg = sdir / "pending.reg"
    pending_meta = sdir / "pending.json"

    # If a previous unapplied pending.reg exists, merge them so no Wine session diff is lost
    if pending_reg.is_file():
        old_tree, old_dels = parse_win_reg(pending_reg.read_bytes())
        merged_tree = {**old_tree, **combined.set_values}
        merged_dels = list(dict.fromkeys(old_dels + combined.deleted_keys))
        reg_text = format_win_reg(merged_tree, deleted_keys=merged_dels, deleted_values=combined.deleted_values)

    pending_reg.write_bytes(b"\xff\xfe" + reg_text.encode("utf-16le"))
    meta = {
        "created_at": int(time.time()),
        "wineprefix": str(wp),
        "stats": combined.stats(),
        "keys": sorted(combined.set_values.keys(), key=str.lower),
        "deleted_keys": combined.deleted_keys,
    }
    pending_meta.write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")

    # Advance baseline to current Wine state so we don't re-stage the same diff twice
    _save_baseline(wp, cur_hkcu, cur_hklm, roots if explicit else None)

    res: dict[str, Any] = {
        "ok": True,
        "changed": True,
        "staged": str(pending_reg),
        "stats": combined.stats(),
        "applied": False,
    }
    if apply_now and online_vm:
        apply_res = apply_pending_sync(bottle_img, online_vm)
        res["applied"] = True
        res["apply_result"] = apply_res
    return res


def get_pending_sync(bottle_img: str | Path) -> dict[str, Any]:
    sdir = _sync_dir_for(bottle_img)
    preg = sdir / "pending.reg"
    pmeta = sdir / "pending.json"
    if not preg.is_file():
        return {"ok": True, "has_pending": False, "stats": {}, "keys": []}
    meta = json.loads(pmeta.read_text(encoding="utf-8")) if pmeta.is_file() else {}
    return {
        "ok": True,
        "has_pending": True,
        "path": str(preg),
        "created_at": meta.get("created_at"),
        "stats": meta.get("stats", {}),
        "keys": meta.get("keys", []),
        "deleted_keys": meta.get("deleted_keys", []),
    }


def apply_pending_sync(bottle_img: str | Path, vm: str) -> dict[str, Any]:
    sdir = _sync_dir_for(bottle_img)
    preg = sdir / "pending.reg"
    pmeta = sdir / "pending.json"
    if not preg.is_file():
        return {"ok": True, "applied": False, "message": "No pending registry sync"}
    res = import_registry_online(vm, preg)
    arch = sdir / "applied"
    arch.mkdir(parents=True, exist_ok=True)
    ts = int(time.time())
    os.replace(preg, arch / f"{ts}.reg")
    if pmeta.is_file():
        os.replace(pmeta, arch / f"{ts}.json")
    return {"ok": True, "applied": True, **res}


def clear_pending_sync(bottle_img: str | Path) -> dict[str, Any]:
    sdir = _sync_dir_for(bottle_img)
    removed = False
    for name in ("pending.reg", "pending.json"):
        p = sdir / name
        if p.is_file():
            p.unlink()
            removed = True
    return {"ok": True, "cleared": removed}


# ---- CLI (`lsw reg ...`) ----
def _print_result(obj: dict[str, Any], as_json: bool, text_fn: Any) -> None:
    if as_json:
        print(json.dumps(obj, ensure_ascii=False, indent=2))
    else:
        text_fn(obj)


def main(argv: Optional[list[str]] = None) -> int:
    p = argparse.ArgumentParser(prog="lsw reg", description="Windows Registry inspector & RealNT <-> Wine sync")
    sub = p.add_subparsers(dest="cmd", required=True)

    def _add_common(c: argparse.ArgumentParser) -> None:
        c.add_argument("--json", action="store_true", help="JSON output")

    c_q = sub.add_parser("query", help="Query a registry key (offline qcow2/mount/hive or online --vm)")
    c_q.add_argument("target", nargs="?", default="", help="Bottle .qcow2, mounted C:\\ dir, or hive file (omit with --vm)")
    c_q.add_argument("key", help="Registry key path (e.g. HKCU\\Software or HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion)")
    c_q.add_argument("--vm", help="Query live running VM via QGA")
    c_q.add_argument("--value", help="Filter to a single value name")
    c_q.add_argument("--depth", type=int, default=1, help="Recursion depth (offline)")
    c_q.add_argument("--user", help="Windows username for HKCU offline lookup")
    _add_common(c_q)

    c_s = sub.add_parser("set", help="Set a registry value in a running VM via QGA")
    c_s.add_argument("--vm", required=True)
    c_s.add_argument("key")
    c_s.add_argument("name")
    c_s.add_argument("type", help="REG_SZ, REG_DWORD, REG_QWORD, REG_EXPAND_SZ, REG_BINARY, REG_MULTI_SZ")
    c_s.add_argument("data")
    _add_common(c_s)

    c_d = sub.add_parser("delete", help="Delete a key or value in a running VM via QGA")
    c_d.add_argument("--vm", required=True)
    c_d.add_argument("key")
    c_d.add_argument("--value", help="Value name to delete (omit to delete entire key)")
    _add_common(c_d)

    c_e = sub.add_parser("export", help="Export a subtree to a Windows .reg file")
    c_e.add_argument("target", nargs="?", default="", help="Bottle .qcow2, mounted dir, or hive file")
    c_e.add_argument("key")
    c_e.add_argument("out", nargs="?", help="Output .reg file (stdout if omitted)")
    c_e.add_argument("--vm")
    c_e.add_argument("--user")
    c_e.add_argument("--depth", type=int)
    _add_common(c_e)

    c_i = sub.add_parser("import", help="Import a Windows .reg file into a running VM")
    c_i.add_argument("--vm", required=True)
    c_i.add_argument("file")
    _add_common(c_i)

    c_tw = sub.add_parser("sync-to-wine", help="Export RealNT app registry keys into a Wine prefix")
    c_tw.add_argument("source", help="Bottle .qcow2 or mounted C:\\ directory")
    c_tw.add_argument("wineprefix", help="Target WINEPREFIX directory")
    c_tw.add_argument("--user")
    c_tw.add_argument("--subkey", action="append", help="Specific key subtree(s) to sync")
    _add_common(c_tw)

    c_fw = sub.add_parser("sync-from-wine", help="Diff Wine prefix registry changes and stage for RealNT")
    c_fw.add_argument("bottle", help="Bottle .qcow2 path")
    c_fw.add_argument("wineprefix", help="Source WINEPREFIX directory")
    c_fw.add_argument("--vm", help="Running VM name (with --apply)")
    c_fw.add_argument("--apply", action="store_true", help="Apply immediately to --vm")
    _add_common(c_fw)

    c_p = sub.add_parser("pending", help="Inspect, apply, or clear staged Wine->RealNT registry sync")
    c_p.add_argument("bottle", help="Bottle .qcow2 path")
    c_p.add_argument("--apply", action="store_true")
    c_p.add_argument("--vm", help="Running VM name (required for --apply)")
    c_p.add_argument("--clear", action="store_true")
    _add_common(c_p)

    args = p.parse_args(argv)
    try:
        if args.cmd == "query":
            if not args.vm and not args.target:
                raise RegError("Specify either TARGET (qcow2/mount/hive) or --vm VM")
            res = query_registry(args.target, args.key, online_vm=args.vm, value_name=args.value, depth=args.depth, user=args.user)

            def _fmt_q(d: dict[str, Any]) -> None:
                print(f"[{d['key']}] ({d['mode']})")
                for v in d["values"]:
                    nm = "(Default)" if v["name"] == "" else v["name"]
                    print(f"  {nm:<28} {v['type']:<16} {v['value']}")
                if d["subkeys"]:
                    print(f"Subkeys ({len(d['subkeys'])}):")
                    for sk in d["subkeys"]:
                        print(f"  \\{sk}")

            _print_result(res, args.json, _fmt_q)
            return 0

        if args.cmd == "set":
            res = set_registry_online(args.vm, args.key, args.name, args.type, args.data)
            _print_result(res, args.json, lambda d: print(f"set {d['key']}\\{d['name']} ({d['type']}) = {d['data']}"))
            return 0

        if args.cmd == "delete":
            res = delete_registry_online(args.vm, args.key, args.value)
            _print_result(res, args.json, lambda d: print(f"deleted {d['key']}" + (f"\\{d['value']}" if d["value"] is not None else "")))
            return 0

        if args.cmd == "export":
            text = export_registry(args.target, args.key, args.out, online_vm=args.vm, user=args.user, max_depth=args.depth)
            if args.out:
                _print_result({"ok": True, "out": args.out, "bytes": len(text)}, args.json, lambda d: print(f"exported -> {d['out']}"))
            elif args.json:
                print(json.dumps({"ok": True, "reg": text}, ensure_ascii=False))
            else:
                print(text)
            return 0

        if args.cmd == "import":
            res = import_registry_online(args.vm, args.file)
            _print_result(res, args.json, lambda d: print(f"imported {d['keys_imported']} keys into {d['vm']}"))
            return 0

        if args.cmd == "sync-to-wine":
            res = sync_to_wine(args.source, args.wineprefix, user=args.user, subkeys=args.subkey)
            _print_result(
                res,
                args.json,
                lambda d: print(f"synced RealNT -> Wine ({d['wineprefix']}): HKCU={d['hkcu_keys_synced']} keys, HKLM={d['hklm_keys_synced']} keys"),
            )
            return 0

        if args.cmd == "sync-from-wine":
            res = sync_from_wine(args.bottle, args.wineprefix, online_vm=args.vm, apply_now=args.apply)
            _print_result(
                res,
                args.json,
                lambda d: print(f"Wine -> RealNT: {'staged ' + d.get('staged', '') if d['changed'] else 'no changes'} ({d['stats']})"),
            )
            return 0

        if args.cmd == "pending":
            if args.clear:
                res = clear_pending_sync(args.bottle)
            elif args.apply:
                if not args.vm:
                    raise RegError("--apply requires --vm VM")
                res = apply_pending_sync(args.bottle, args.vm)
            else:
                res = get_pending_sync(args.bottle)
            _print_result(res, args.json, lambda d: print(json.dumps(d, ensure_ascii=False, indent=2)))
            return 0

    except (RegError, RegfError, FileNotFoundError, PermissionError) as e:
        if getattr(args, "json", False):
            print(json.dumps({"ok": False, "error": str(e)}, ensure_ascii=False))
        else:
            print(f"lsw reg: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
