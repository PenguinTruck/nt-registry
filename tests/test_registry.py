#!/usr/bin/env python3
"""Comprehensive tests for storage/registry (regf reader, .reg/Wine codec, offline qcow2 & online QGA)."""
from __future__ import annotations

import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from registry.regf import (  # noqa: E402
    HBIN_START,
    INVALID_OFFSET,
    REG_BINARY,
    REG_DWORD,
    REG_EXPAND_SZ,
    REG_MULTI_SZ,
    REG_QWORD,
    REG_SZ,
    RegHive,
    encode_value_data,
)
from registry.regfile import (  # noqa: E402
    RegEntry,
    diff_trees,
    format_win_reg,
    merge_into_wine_reg_file,
    parse_win_reg,
    parse_wine_reg,
)
from registry.nt_reg import (  # noqa: E402
    clear_pending_sync,
    get_pending_sync,
    query_registry,
    sync_from_wine,
    sync_to_wine,
)

NT_REG_CLI = [sys.executable, "-m", "registry.nt_reg"]
BASE_QCOW2 = Path(os.environ.get("NT_BASE_QCOW2", "")) if os.environ.get("NT_BASE_QCOW2") else Path("/nonexistent-optional-base.qcow2")


def _build_synthetic_hive() -> bytes:
    """Build a valid Windows NT regf hive in memory containing nk, lh, li, ri, vk (inline + external + db big-data)."""
    hbin = bytearray(b"hbin" + struct.pack("<II", 0, 0x8000) + b"\x00" * 16)

    def alloc(payload: bytes) -> int:
        # 8-byte aligned cell with negative int32 size header
        raw_len = 4 + len(payload)
        pad = (8 - (raw_len % 8)) % 8
        total = raw_len + pad
        off = len(hbin)
        hbin.extend(struct.pack("<i", -total))
        hbin.extend(payload)
        hbin.extend(b"\x00" * pad)
        return off

    def make_vk(name: str, rtype: int, data: bytes) -> int:
        nb = name.encode("cp1252")
        if len(data) <= 4:
            dlen = len(data) | 0x80000000
            doff = int.from_bytes(data.ljust(4, b"\x00"), "little")
        elif len(data) > 16344:
            # Build Windows NT db big-data cell split into 16344-byte segments
            s1 = alloc(data[:16344])
            s2 = alloc(data[16344:])
            slist = alloc(struct.pack("<II", s1, s2))
            doff = alloc(b"db" + struct.pack("<HI", 2, slist))
            dlen = len(data)
        else:
            doff = alloc(data)
            dlen = len(data)
        flags = 0x0001 if name else 0
        body = b"vk" + struct.pack("<HIIIHH", len(nb), dlen, doff, rtype, flags, 0) + nb
        return alloc(body)

    def make_nk(name: str, subkeys: list[int], values: list[int], list_sig: bytes = b"lh") -> int:
        nb = name.encode("cp1252")
        sub_off = INVALID_OFFSET
        if subkeys:
            if list_sig == b"lh":
                ent = b"".join(struct.pack("<II", o, 0) for o in subkeys)
                sub_off = alloc(b"lh" + struct.pack("<H", len(subkeys)) + ent)
            elif list_sig == b"li":
                ent = b"".join(struct.pack("<I", o) for o in subkeys)
                sub_off = alloc(b"li" + struct.pack("<H", len(subkeys)) + ent)
            elif list_sig == b"ri":
                leaf = alloc(b"lf" + struct.pack("<H", len(subkeys)) + b"".join(struct.pack("<II", o, 0) for o in subkeys))
                sub_off = alloc(b"ri" + struct.pack("<HI", 1, leaf))
        val_off = INVALID_OFFSET
        if values:
            val_off = alloc(b"".join(struct.pack("<I", o) for o in values))
        nk = bytearray(0x4C)
        nk[0:2] = b"nk"
        struct.pack_into("<H", nk, 0x02, 0x0020)  # ASCII name
        struct.pack_into("<I", nk, 0x14, len(subkeys))
        struct.pack_into("<I", nk, 0x1C, sub_off)
        struct.pack_into("<I", nk, 0x24, len(values))
        struct.pack_into("<I", nk, 0x28, val_off)
        struct.pack_into("<H", nk, 0x48, len(nb))
        nk.extend(nb)
        return alloc(bytes(nk))

    big_blob = bytes((i * 37) & 0xFF for i in range(18000))
    v_def = make_vk("", REG_SZ, encode_value_data(REG_SZ, "預設值"))
    v_str = make_vk("Greeting", REG_SZ, encode_value_data(REG_SZ, "繁體中文測試"))
    v_exp = make_vk("Path", REG_EXPAND_SZ, encode_value_data(REG_EXPAND_SZ, r"%SystemRoot%\System32"))
    v_dw = make_vk("Enabled", REG_DWORD, encode_value_data(REG_DWORD, 0x1234ABCD))
    v_qw = make_vk("BigNum", REG_QWORD, encode_value_data(REG_QWORD, 0x1122334455667788))
    v_msz = make_vk("Tags", REG_MULTI_SZ, encode_value_data(REG_MULTI_SZ, ["alpha", "beta", "中文"]))
    v_big = make_vk("BigBlob", REG_BINARY, big_blob)

    app_nk = make_nk("MyApp", [], [v_def, v_str, v_exp, v_dw, v_qw, v_msz, v_big])
    sw_nk = make_nk("Software", [app_nk], [], list_sig=b"ri")
    root_nk = make_nk("ROOT", [sw_nk], [], list_sig=b"lh")

    # Pad hbin to 0x8000
    hbin.extend(b"\x00" * (0x8000 - len(hbin)))
    hdr = bytearray(HBIN_START)
    hdr[0:4] = b"regf"
    struct.pack_into("<IIII", hdr, 0x14, 1, 5, 0, 1)
    struct.pack_into("<II", hdr, 0x24, root_nk, len(hbin))
    return bytes(hdr + hbin)


def test_synthetic_regf_all_types():
    hive = RegHive.from_bytes(_build_synthetic_hive())
    k = hive.open(r"software\myapp")  # case-insensitive lookup through lh + ri + lf
    assert k is not None
    assert k.value("").value == "預設值"
    assert k.value("greeting").value == "繁體中文測試"
    assert k.value("Path").value == r"%SystemRoot%\System32"
    assert k.value("Enabled").value == 0x1234ABCD
    assert k.value("BigNum").value == 0x1122334455667788
    assert k.value("Tags").value == ["alpha", "beta", "中文"]
    big = k.value("BigBlob")
    assert big is not None and len(big.raw) == 18000 and big.raw[17999] == ((17999 * 37) & 0xFF)
    print("[PASS] test_synthetic_regf_all_types")


def test_regfile_win_and_wine_roundtrip():
    tree = {
        r"HKEY_CURRENT_USER\Software\CoolGame": {
            "": RegEntry(REG_SZ, encode_value_data(REG_SZ, "C:\\Games\\Cool")),
            "Lang": RegEntry(REG_SZ, encode_value_data(REG_SZ, "繁體中文")),
            "Width": RegEntry(REG_DWORD, encode_value_data(REG_DWORD, 1920)),
            "Flags": RegEntry(REG_QWORD, encode_value_data(REG_QWORD, 0x1020304050607080)),
            "Env": RegEntry(REG_EXPAND_SZ, encode_value_data(REG_EXPAND_SZ, r"%APPDATA%\Cool")),
            "List": RegEntry(REG_MULTI_SZ, encode_value_data(REG_MULTI_SZ, ["one", "two"])),
            "Blob": RegEntry(REG_BINARY, bytes(range(40))),
        }
    }
    win_txt = format_win_reg(tree)
    parsed, dels = parse_win_reg(b"\xff\xfe" + win_txt.encode("utf-16le"))
    assert not dels
    k = parsed[r"HKEY_CURRENT_USER\Software\CoolGame"]
    assert k[""].value == "C:\\Games\\Cool"
    assert k["Lang"].value == "繁體中文"
    assert k["Width"].value == 1920
    assert k["Flags"].value == 0x1020304050607080
    assert k["Env"].value == r"%APPDATA%\Cool"
    assert k["List"].value == ["one", "two"]
    assert k["Blob"].raw == bytes(range(40))

    with tempfile.TemporaryDirectory(prefix="nt-reg-test-") as td:
        ureg = Path(td) / "user.reg"
        # Seed existing Wine internal key that MUST be preserved!
        ureg.write_text(
            'WINE REGISTRY Version 2\n;; All keys relative to \\\\User\\\\S-1-5-21-0-0-0-1000\n\n#arch=win64\n\n'
            '[Software\\\\Wine\\\\Drivers] 1700000000\n"Audio"="pulse"\n',
            encoding="utf-8",
        )
        merged = merge_into_wine_reg_file(ureg, "HKEY_CURRENT_USER", tree)
        assert merged == 1
        after = parse_wine_reg(ureg.read_text(encoding="utf-8"), "HKEY_CURRENT_USER")
        assert after[r"HKEY_CURRENT_USER\Software\Wine\Drivers"]["Audio"].value == "pulse"
        cg = after[r"HKEY_CURRENT_USER\Software\CoolGame"]
        assert cg["Width"].value == 1920
        assert cg["Env"].value == r"%APPDATA%\Cool"
        assert cg["List"].value == ["one", "two"]
        assert cg["Blob"].raw == bytes(range(40))
    print("[PASS] test_regfile_win_and_wine_roundtrip")


def test_bidirectional_wine_sync_pipeline():
    with tempfile.TemporaryDirectory(prefix="nt-reg-sync-") as td:
        td_p = Path(td)
        # Create fake mounted C:\ containing our synthetic NTUSER.DAT
        c_dir = td_p / "C"
        (c_dir / "Users" / "dev").mkdir(parents=True)
        (c_dir / "Users" / "dev" / "NTUSER.DAT").write_bytes(_build_synthetic_hive())
        wp = td_p / "wineprefix"
        bottle_fake = td_p / "demo.qcow2"
        bottle_fake.write_bytes(b"")

        # 1. RealNT -> Wine sync
        r1 = sync_to_wine(c_dir, wp, user="dev")
        assert r1["ok"] and r1["hkcu_keys_synced"] >= 1
        u_tree = parse_wine_reg((wp / "user.reg").read_text(encoding="utf-8"), "HKEY_CURRENT_USER")
        assert u_tree[r"HKEY_CURRENT_USER\Software\MyApp"]["Enabled"].value == 0x1234ABCD

        # 2. No-op reverse sync should report changed=False
        r2 = sync_from_wine(bottle_fake, wp)
        assert r2["ok"] and not r2["changed"]

        # 3. Simulate a Wine app modifying an existing key + adding a new app key + touching Wine internals
        with (wp / "user.reg").open("a", encoding="utf-8") as f:
            f.write('\n[Software\\\\Wine\\\\Direct3D] 1700000001\n"renderer"="vulkan"\n')
            f.write('\n[Software\\\\NewWineApp] 1700000001\n"Score"=dword:0000002a\n"Player"="Alice"\n')
        r3 = sync_from_wine(bottle_fake, wp)
        assert r3["ok"] and r3["changed"]
        pend = get_pending_sync(bottle_fake)
        assert pend["has_pending"]
        assert r"HKEY_CURRENT_USER\Software\NewWineApp" in pend["keys"]
        # Wine internal key MUST NOT leak into RealNT patch!
        assert not any("\\wine" in k.lower() for k in pend["keys"])
        # Staged pending.reg must parse cleanly as Windows v5.00
        ptree, _ = parse_win_reg(Path(pend["path"]).read_bytes())
        assert ptree[r"HKEY_CURRENT_USER\Software\NewWineApp"]["Score"].value == 42
        assert ptree[r"HKEY_CURRENT_USER\Software\NewWineApp"]["Player"].value == "Alice"
        clear_pending_sync(bottle_fake)
        assert not get_pending_sync(bottle_fake)["has_pending"]
    print("[PASS] test_bidirectional_wine_sync_pipeline")


def test_real_win11_base_qcow2_hive():
    if not BASE_QCOW2.is_file():
        print("[SKIP] test_real_win11_base_qcow2_hive (base image not found)")
        return
    res = query_registry(BASE_QCOW2, r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion")
    assert res["ok"] and res["mode"] == "offline"
    vals = {v["name"]: v["value"] for v in res["values"]}
    assert "Windows" in str(vals.get("ProductName", "")), f"Unexpected ProductName: {vals.get('ProductName')}"
    assert int(str(vals.get("CurrentBuild", "0"))) >= 22000, f"Unexpected build: {vals.get('CurrentBuild')}"
    print(f"[PASS] test_real_win11_base_qcow2_hive (ProductName={vals.get('ProductName')}, Build={vals.get('CurrentBuild')})")


def test_cli_lsw_reg_and_live_vm():
    if BASE_QCOW2.is_file():
        r = subprocess.run(
            NT_REG_CLI + ["query", str(BASE_QCOW2), r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion", "--value", "ProductName", "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        d = json.loads(r.stdout)
        assert d["ok"] and len(d["values"]) == 1 and "Windows" in d["values"][0]["value"]
        print("[PASS] test_cli_lsw_reg_offline")

    # Optional read-only online check when NT_TEST_VM is explicitly provided
    vm_name = os.environ.get("NT_TEST_VM", "").strip()
    if vm_name:
        r = subprocess.run(
            NT_REG_CLI + ["query", "--vm", vm_name, r"HKCU\Software", "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        d = json.loads(r.stdout)
        assert d["ok"] and d["mode"] == "online" and len(d["subkeys"]) > 0
        print(f"[PASS] test_cli_lsw_reg_online_live (nt-dev1 HKCU\\Software has {len(d['subkeys'])} subkeys)")


def main() -> int:
    test_synthetic_regf_all_types()
    test_regfile_win_and_wine_roundtrip()
    test_bidirectional_wine_sync_pipeline()
    test_real_win11_base_qcow2_hive()
    test_cli_lsw_reg_and_live_vm()
    print("\nALL REGISTRY TESTS PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
