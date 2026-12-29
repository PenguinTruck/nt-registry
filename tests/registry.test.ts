import { describe, expect, test } from "bun:test";
import { appendFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import {
  HBIN_START,
  INVALID_OFFSET,
  REG_BINARY,
  REG_DWORD,
  REG_EXPAND_SZ,
  REG_MULTI_SZ,
  REG_QWORD,
  REG_SZ,
  RegHive,
  encodeValueData,
} from "../src/regf.ts";
import {
  RegEntry,
  formatWinReg,
  mergeIntoWineRegFile,
  parseWineReg,
  parseWinReg,
} from "../src/regfile.ts";
import {
  clearPendingSync,
  getPendingSync,
  queryRegistry,
  syncFromWine,
  syncToWine,
} from "../src/nt_reg.ts";

const ROOT = resolve(import.meta.dir, "..");
const NT_REG_CLI = join(ROOT, "nt-reg");
const BASE_QCOW2 = process.env.NT_BASE_QCOW2 || "";

function buildSyntheticHive(): Buffer {
  const parts: Buffer[] = [];
  let hbinLen = 0x20;
  const hbinHdr = Buffer.alloc(0x20);
  hbinHdr.write("hbin", 0, "ascii");
  hbinHdr.writeUInt32LE(0, 4);
  hbinHdr.writeUInt32LE(0x8000, 8);
  parts.push(hbinHdr);

  const alloc = (payload: Buffer): number => {
    const rawLen = 4 + payload.length;
    const pad = (8 - (rawLen % 8)) % 8;
    const total = rawLen + pad;
    const off = hbinLen;
    const cell = Buffer.alloc(total);
    cell.writeInt32LE(-total, 0);
    payload.copy(cell, 4);
    parts.push(cell);
    hbinLen += total;
    return off;
  };

  const makeVk = (name: string, rtype: number, data: Buffer): number => {
    const nb = Buffer.from(name, "latin1");
    let dlen: number;
    let doff: number;
    if (data.length <= 4) {
      dlen = (data.length | 0x80000000) >>> 0;
      const tmp = Buffer.alloc(4);
      data.copy(tmp, 0);
      doff = tmp.readUInt32LE(0);
    } else if (data.length > 16344) {
      const s1 = alloc(data.subarray(0, 16344));
      const s2 = alloc(data.subarray(16344));
      const slBuf = Buffer.alloc(8);
      slBuf.writeUInt32LE(s1, 0);
      slBuf.writeUInt32LE(s2, 4);
      const slist = alloc(slBuf);
      const db = Buffer.alloc(8);
      db.write("db", 0, "ascii");
      db.writeUInt16LE(2, 2);
      db.writeUInt32LE(slist, 4);
      doff = alloc(db);
      dlen = data.length;
    } else {
      doff = alloc(data);
      dlen = data.length;
    }
    const flags = name ? 0x0001 : 0;
    const body = Buffer.alloc(0x14 + nb.length);
    body.write("vk", 0, "ascii");
    body.writeUInt16LE(nb.length, 0x02);
    body.writeUInt32LE(dlen, 0x04);
    body.writeUInt32LE(doff, 0x08);
    body.writeUInt32LE(rtype, 0x0c);
    body.writeUInt16LE(flags, 0x10);
    body.writeUInt16LE(0, 0x12);
    nb.copy(body, 0x14);
    return alloc(body);
  };

  const makeNk = (name: string, subkeys: number[], values: number[], listSig: "lh" | "li" | "ri" = "lh"): number => {
    const nb = Buffer.from(name, "latin1");
    let subOff = INVALID_OFFSET;
    if (subkeys.length > 0) {
      if (listSig === "lh") {
        const b = Buffer.alloc(4 + subkeys.length * 8);
        b.write("lh", 0, "ascii");
        b.writeUInt16LE(subkeys.length, 2);
        subkeys.forEach((o, i) => b.writeUInt32LE(o, 4 + i * 8));
        subOff = alloc(b);
      } else if (listSig === "li") {
        const b = Buffer.alloc(4 + subkeys.length * 4);
        b.write("li", 0, "ascii");
        b.writeUInt16LE(subkeys.length, 2);
        subkeys.forEach((o, i) => b.writeUInt32LE(o, 4 + i * 4));
        subOff = alloc(b);
      } else {
        const lf = Buffer.alloc(4 + subkeys.length * 8);
        lf.write("lf", 0, "ascii");
        lf.writeUInt16LE(subkeys.length, 2);
        subkeys.forEach((o, i) => lf.writeUInt32LE(o, 4 + i * 8));
        const leaf = alloc(lf);
        const ri = Buffer.alloc(8);
        ri.write("ri", 0, "ascii");
        ri.writeUInt16LE(1, 2);
        ri.writeUInt32LE(leaf, 4);
        subOff = alloc(ri);
      }
    }
    let valOff = INVALID_OFFSET;
    if (values.length > 0) {
      const vb = Buffer.alloc(values.length * 4);
      values.forEach((o, i) => vb.writeUInt32LE(o, i * 4));
      valOff = alloc(vb);
    }
    const nk = Buffer.alloc(0x4c + nb.length);
    nk.write("nk", 0, "ascii");
    nk.writeUInt16LE(0x0020, 0x02);
    nk.writeUInt32LE(subkeys.length, 0x14);
    nk.writeUInt32LE(subOff, 0x1c);
    nk.writeUInt32LE(values.length, 0x24);
    nk.writeUInt32LE(valOff, 0x28);
    nk.writeUInt16LE(nb.length, 0x48);
    nb.copy(nk, 0x4c);
    return alloc(nk);
  };

  const bigBlob = Buffer.alloc(18000);
  for (let i = 0; i < 18000; i++) bigBlob[i] = (i * 37) & 0xff;

  const vDef = makeVk("", REG_SZ, encodeValueData(REG_SZ, "預設值"));
  const vStr = makeVk("Greeting", REG_SZ, encodeValueData(REG_SZ, "繁體中文測試"));
  const vExp = makeVk("Path", REG_EXPAND_SZ, encodeValueData(REG_EXPAND_SZ, "%SystemRoot%\\System32"));
  const vDw = makeVk("Enabled", REG_DWORD, encodeValueData(REG_DWORD, 0x1234abcd));
  const vQw = makeVk("BigNum", REG_QWORD, encodeValueData(REG_QWORD, 0x1122334455667788n));
  const vMsz = makeVk("Tags", REG_MULTI_SZ, encodeValueData(REG_MULTI_SZ, ["alpha", "beta", "中文"]));
  const vBig = makeVk("BigBlob", REG_BINARY, bigBlob);

  const appNk = makeNk("MyApp", [], [vDef, vStr, vExp, vDw, vQw, vMsz, vBig]);
  const swNk = makeNk("Software", [appNk], [], "ri");
  const rootNk = makeNk("ROOT", [swNk], [], "lh");

  if (hbinLen < 0x8000) {
    parts.push(Buffer.alloc(0x8000 - hbinLen));
    hbinLen = 0x8000;
  }
  const hdr = Buffer.alloc(HBIN_START);
  hdr.write("regf", 0, "ascii");
  hdr.writeUInt32LE(1, 0x14);
  hdr.writeUInt32LE(5, 0x18);
  hdr.writeUInt32LE(0, 0x1c);
  hdr.writeUInt32LE(1, 0x20);
  hdr.writeUInt32LE(rootNk, 0x24);
  hdr.writeUInt32LE(hbinLen, 0x28);
  return Buffer.concat([hdr, ...parts]);
}

describe("nt-registry", () => {
  test("synthetic regf all types including db big-data", () => {
    const hive = RegHive.fromBytes(buildSyntheticHive());
    const k = hive.open("software\\myapp");
    expect(k).not.toBeNull();
    expect(k!.value("")?.value).toBe("預設值");
    expect(k!.value("greeting")?.value).toBe("繁體中文測試");
    expect(k!.value("Path")?.value).toBe("%SystemRoot%\\System32");
    expect(k!.value("Enabled")?.value).toBe(0x1234abcd);
    expect(k!.value("BigNum")?.value).toBe(0x1122334455667788n);
    expect(k!.value("Tags")?.value).toEqual(["alpha", "beta", "中文"]);
    const big = k!.value("BigBlob");
    expect(big).not.toBeNull();
    expect(big!.raw.length).toBe(18000);
    expect(big!.raw[17999]).toBe((17999 * 37) & 0xff);
  });

  test("regfile win and wine roundtrip", () => {
    const blob = Buffer.from(Array.from({ length: 40 }, (_, i) => i));
    const tree = {
      "HKEY_CURRENT_USER\\Software\\CoolGame": {
        "": new RegEntry(REG_SZ, encodeValueData(REG_SZ, "C:\\Games\\Cool")),
        Lang: new RegEntry(REG_SZ, encodeValueData(REG_SZ, "繁體中文")),
        Width: new RegEntry(REG_DWORD, encodeValueData(REG_DWORD, 1920)),
        Flags: new RegEntry(REG_QWORD, encodeValueData(REG_QWORD, 0x1020304050607080n)),
        Env: new RegEntry(REG_EXPAND_SZ, encodeValueData(REG_EXPAND_SZ, "%APPDATA%\\Cool")),
        List: new RegEntry(REG_MULTI_SZ, encodeValueData(REG_MULTI_SZ, ["one", "two"])),
        Blob: new RegEntry(REG_BINARY, blob),
      },
    };
    const winTxt = formatWinReg(tree);
    const [parsed, dels] = parseWinReg(Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(winTxt, "utf16le")]));
    expect(dels).toEqual([]);
    const k = parsed["HKEY_CURRENT_USER\\Software\\CoolGame"];
    expect(k[""].value).toBe("C:\\Games\\Cool");
    expect(k.Lang.value).toBe("繁體中文");
    expect(k.Width.value).toBe(1920);
    expect(k.Flags.value).toBe(0x1020304050607080n);
    expect(k.Env.value).toBe("%APPDATA%\\Cool");
    expect(k.List.value).toEqual(["one", "two"]);
    expect(k.Blob.raw.equals(blob)).toBe(true);

    const td = mkdtempSync(join(tmpdir(), "nt-reg-test-"));
    try {
      const ureg = join(td, "user.reg");
      writeFileSync(
        ureg,
        'WINE REGISTRY Version 2\n;; All keys relative to \\\\User\\\\S-1-5-21-0-0-0-1000\n\n#arch=win64\n\n' +
          '[Software\\\\Wine\\\\Drivers] 1700000000\n"Audio"="pulse"\n',
        "utf8",
      );
      const merged = mergeIntoWineRegFile(ureg, "HKEY_CURRENT_USER", tree);
      expect(merged).toBe(1);
      const after = parseWineReg(readFileSync(ureg, "utf8"), "HKEY_CURRENT_USER");
      expect(after["HKEY_CURRENT_USER\\Software\\Wine\\Drivers"].Audio.value).toBe("pulse");
      const cg = after["HKEY_CURRENT_USER\\Software\\CoolGame"];
      expect(cg.Width.value).toBe(1920);
      expect(cg.Env.value).toBe("%APPDATA%\\Cool");
      expect(cg.List.value).toEqual(["one", "two"]);
      expect(cg.Blob.raw.equals(blob)).toBe(true);
    } finally {
      rmSync(td, { recursive: true, force: true });
    }
  });

  test("bidirectional wine sync pipeline", () => {
    const td = mkdtempSync(join(tmpdir(), "nt-reg-sync-"));
    try {
      const cDir = join(td, "C");
      mkdirSync(join(cDir, "Users", "dev"), { recursive: true });
      writeFileSync(join(cDir, "Users", "dev", "NTUSER.DAT"), buildSyntheticHive());
      const wp = join(td, "wineprefix");
      const bottleFake = join(td, "demo.qcow2");
      writeFileSync(bottleFake, Buffer.alloc(0));

      const r1 = syncToWine(cDir, wp, { user: "dev" });
      expect(r1.ok).toBe(true);
      expect(r1.hkcu_keys_synced).toBeGreaterThanOrEqual(1);
      const uTree = parseWineReg(readFileSync(join(wp, "user.reg"), "utf8"), "HKEY_CURRENT_USER");
      expect(uTree["HKEY_CURRENT_USER\\Software\\MyApp"].Enabled.value).toBe(0x1234abcd);

      const r2 = syncFromWine(bottleFake, wp);
      expect(r2.ok).toBe(true);
      expect(r2.changed).toBe(false);

      appendFileSync(
        join(wp, "user.reg"),
        '\n[Software\\\\Wine\\\\Direct3D] 1700000001\n"renderer"="vulkan"\n' +
          '\n[Software\\\\Wow6432Node\\\\Wine\\\\Fonts\\\\External Fonts] 1700000001\n"@Foo"="Z:\\\\foo.ttf"\n' +
          '\n[Software\\\\Wow6432Node\\\\MyApp32] 1700000001\n"Ok"=dword:00000001\n' +
          '\n[Software\\\\NewWineApp] 1700000001\n"Score"=dword:0000002a\n"Player"="Alice"\n',
      );
      const r3 = syncFromWine(bottleFake, wp);
      expect(r3.ok).toBe(true);
      expect(r3.changed).toBe(true);

      const pend = getPendingSync(bottleFake);
      expect(pend.has_pending).toBe(true);
      expect(pend.keys).toContain("HKEY_CURRENT_USER\\Software\\NewWineApp");
      expect(pend.keys).toContain("HKEY_CURRENT_USER\\Software\\Wow6432Node\\MyApp32");
      expect(pend.keys.some((k) => k.toLowerCase().includes("\\wine"))).toBe(false);

      const [ptree] = parseWinReg(readFileSync(pend.path!));
      expect(ptree["HKEY_CURRENT_USER\\Software\\NewWineApp"].Score.value).toBe(42);
      expect(ptree["HKEY_CURRENT_USER\\Software\\NewWineApp"].Player.value).toBe("Alice");

      clearPendingSync(bottleFake);
      expect(getPendingSync(bottleFake).has_pending).toBe(false);
    } finally {
      rmSync(td, { recursive: true, force: true });
    }
  });

  test("real win11 base qcow2 hive (optional)", () => {
    if (!BASE_QCOW2 || !existsSync(BASE_QCOW2)) return;
    const res = queryRegistry(BASE_QCOW2, "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion");
    expect(res.ok).toBe(true);
    expect(res.mode).toBe("offline");
    const vals = Object.fromEntries(res.values.map((v) => [v.name, v.value]));
    expect(String(vals.ProductName ?? "")).toContain("Windows");
    expect(Number(vals.CurrentBuild ?? 0)).toBeGreaterThanOrEqual(22000);
  });

  test("cli query offline/online (optional)", () => {
    if (BASE_QCOW2 && existsSync(BASE_QCOW2)) {
      const r = Bun.spawnSync([
        NT_REG_CLI,
        "query",
        BASE_QCOW2,
        "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
        "--value",
        "ProductName",
        "--json",
      ]);
      expect(r.exitCode).toBe(0);
      const d = JSON.parse(r.stdout.toString());
      expect(d.ok).toBe(true);
      expect(String(d.values[0].value)).toContain("Windows");
    }
    const vm = (process.env.NT_TEST_VM || "").trim();
    if (vm) {
      const r = Bun.spawnSync([NT_REG_CLI, "query", "--vm", vm, "HKCU\\Software", "--json"]);
      expect(r.exitCode).toBe(0);
      const d = JSON.parse(r.stdout.toString());
      expect(d.ok).toBe(true);
      expect(d.mode).toBe("online");
      expect(d.subkeys.length).toBeGreaterThan(0);
    }
  });
});
