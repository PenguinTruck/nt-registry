import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import {
  REG_BINARY,
  REG_DWORD,
  REG_EXPAND_SZ,
  REG_MULTI_SZ,
  REG_NONE,
  REG_SZ,
  REG_TYPES,
  decodeValueData,
  encodeValueData,
} from "./regf.ts";

export type RegTree = Record<string, Record<string, RegEntry>>;

export class RegEntry {
  readonly regType: number;
  readonly raw: Buffer;
  readonly deleted: boolean;

  constructor(regType: number, raw: Buffer, deleted = false) {
    this.regType = regType;
    this.raw = raw;
    this.deleted = deleted;
  }

  get typeName(): string {
    return REG_TYPES[this.regType] ?? `REG_0x${this.regType.toString(16).toUpperCase()}`;
  }

  get value(): string | number | bigint | string[] | Buffer | null {
    return this.deleted ? null : decodeValueData(this.regType, this.raw);
  }

  toJSON(): { type_id: number; raw_hex: string; deleted: boolean } {
    return {
      type_id: this.regType,
      raw_hex: this.raw.toString("hex"),
      deleted: this.deleted,
    };
  }

  static fromJSON(d: { type_id: number; raw_hex?: string; deleted?: boolean }): RegEntry {
    return new RegEntry(
      Number(d.type_id),
      Buffer.from(d.raw_hex ?? "", "hex"),
      Boolean(d.deleted),
    );
  }
}

export interface RegPatchStats {
  keys_modified: number;
  values_set: number;
  keys_deleted: number;
  values_deleted: number;
}

export class RegPatch {
  setValues: RegTree;
  deletedKeys: string[];
  deletedValues: Record<string, string[]>;

  constructor(
    setValues: RegTree = {},
    deletedKeys: string[] = [],
    deletedValues: Record<string, string[]> = {},
  ) {
    this.setValues = setValues;
    this.deletedKeys = deletedKeys;
    this.deletedValues = deletedValues;
  }

  get empty(): boolean {
    return (
      Object.keys(this.setValues).length === 0 &&
      this.deletedKeys.length === 0 &&
      Object.keys(this.deletedValues).length === 0
    );
  }

  stats(): RegPatchStats {
    return {
      keys_modified: Object.keys(this.setValues).length,
      values_set: Object.values(this.setValues).reduce((s, v) => s + Object.keys(v).length, 0),
      keys_deleted: this.deletedKeys.length,
      values_deleted: Object.values(this.deletedValues).reduce((s, v) => s + v.length, 0),
    };
  }
}

function ciCompare(a: string, b: string): number {
  const al = a.toLowerCase();
  const bl = b.toLowerCase();
  return al < bl ? -1 : al > bl ? 1 : 0;
}

function unescapeRegStr(s: string): string {
  const out: string[] = [];
  let i = 0;
  while (i < s.length) {
    const ch = s[i];
    if (ch === "\\" && i + 1 < s.length) {
      const nxt = s[i + 1];
      if (nxt === "\\") { out.push("\\"); i += 2; }
      else if (nxt === '"') { out.push('"'); i += 2; }
      else if (nxt === "n") { out.push("\n"); i += 2; }
      else if (nxt === "r") { out.push("\r"); i += 2; }
      else if (nxt === "t") { out.push("\t"); i += 2; }
      else if (nxt === "0") { out.push("\x00"); i += 2; }
      else if (nxt === "x" && i + 5 < s.length) {
        const hx = s.slice(i + 2, i + 6);
        if (/^[0-9a-fA-F]{4}$/.test(hx)) {
          out.push(String.fromCharCode(parseInt(hx, 16)));
          i += 6;
          continue;
        }
        out.push(nxt);
        i += 2;
      } else {
        out.push(nxt);
        i += 2;
      }
    } else {
      out.push(ch);
      i++;
    }
  }
  return out.join("");
}

function escapeWinStr(s: string): string {
  return s.replaceAll("\\", "\\\\").replaceAll('"', '\\"');
}

function escapeWineStr(s: string): string {
  let out = "";
  for (const ch of s) {
    if (ch === "\\") out += "\\\\";
    else if (ch === '"') out += '\\"';
    else if (ch === "\n") out += "\\n";
    else if (ch === "\r") out += "\\r";
    else if (ch === "\t") out += "\\t";
    else if (ch === "\x00") out += "\\0";
    else out += ch;
  }
  return out;
}

function joinContinuations(text: string): string[] {
  const lines: string[] = [];
  let buf = "";
  for (const rawLine of text.split(/\r\n|\r|\n/)) {
    let line = rawLine;
    if (buf) {
      line = buf + line.replace(/^[ \t]+/, "");
      buf = "";
    }
    if (line.endsWith("\\") && (line.includes(":hex") || line.includes("=hex") || line.includes(",\\"))) {
      buf = line.slice(0, -1);
      continue;
    }
    lines.push(line);
  }
  if (buf) lines.push(buf);
  return lines;
}

function parseValueLhsRhs(line: string): [string, string] | null {
  if (line.startsWith("@=")) return ["", line.slice(2).trim()];
  if (!line.startsWith('"')) return null;
  let i = 1;
  const chars: string[] = [];
  while (i < line.length) {
    const ch = line[i];
    if (ch === "\\" && i + 1 < line.length) {
      chars.push(line.slice(i, i + 2));
      i += 2;
    } else if (ch === '"') {
      i++;
      break;
    } else {
      chars.push(ch);
      i++;
    }
  }
  if (i >= line.length || line[i] !== "=") return null;
  return [unescapeRegStr(chars.join("")), line.slice(i + 1).trim()];
}

function parseRhs(rhs: string, wineMode = false): RegEntry | null {
  if (rhs === "-") return new RegEntry(REG_NONE, Buffer.alloc(0), true);
  if (rhs.startsWith('"') && rhs.endsWith('"') && rhs.length >= 2) {
    const val = unescapeRegStr(rhs.slice(1, -1));
    return new RegEntry(REG_SZ, encodeValueData(REG_SZ, val));
  }
  if (wineMode && rhs.startsWith('str(2):"')) {
    const val = unescapeRegStr(rhs.slice(8, -1));
    return new RegEntry(REG_EXPAND_SZ, encodeValueData(REG_EXPAND_SZ, val));
  }
  if (wineMode && rhs.startsWith('str(7):"')) {
    const val = unescapeRegStr(rhs.slice(8, -1));
    const parts = val.split("\x00");
    while (parts.length > 0 && parts[parts.length - 1] === "") parts.pop();
    return new RegEntry(REG_MULTI_SZ, encodeValueData(REG_MULTI_SZ, parts));
  }
  if (rhs.startsWith("dword:")) {
    const v = parseInt(rhs.slice(6).trim(), 16);
    const b = Buffer.alloc(4);
    b.writeUInt32LE(Number.isFinite(v) ? (v >>> 0) : 0, 0);
    return new RegEntry(REG_DWORD, b);
  }
  if (rhs.startsWith("hex:")) {
    const body = rhs.slice(4).replaceAll(",", "").replaceAll(" ", "").trim();
    return new RegEntry(REG_BINARY, body ? Buffer.from(body, "hex") : Buffer.alloc(0));
  }
  const m = /^hex\(([0-9a-fA-F]+)\):(.*)$/.exec(rhs);
  if (m) {
    const tid = parseInt(m[1], 16);
    const body = m[2].replaceAll(",", "").replaceAll(" ", "").trim();
    return new RegEntry(tid, body ? Buffer.from(body, "hex") : Buffer.alloc(0));
  }
  return null;
}

const utf16leDec = new TextDecoder("utf-16le");
const utf16beDec = new TextDecoder("utf-16be");
const utf8Dec = new TextDecoder("utf-8");

export function decodeRegText(raw: Uint8Array | Buffer): string {
  const b = Buffer.isBuffer(raw) ? raw : Buffer.from(raw);
  if (b.length >= 2 && b[0] === 0xff && b[1] === 0xfe) {
    return utf16leDec.decode(b.subarray(2));
  }
  if (b.length >= 2 && b[0] === 0xfe && b[1] === 0xff) {
    return utf16beDec.decode(b.subarray(2));
  }
  if (b.length >= 3 && b[0] === 0xef && b[1] === 0xbb && b[2] === 0xbf) {
    return utf8Dec.decode(b.subarray(3));
  }
  if (b.length >= 4 && b[1] === 0 && b[3] === 0) {
    return utf16leDec.decode(b);
  }
  return utf8Dec.decode(b);
}

export function parseWinReg(textOrBytes: string | Uint8Array | Buffer): [RegTree, string[]] {
  const text = typeof textOrBytes === "string" ? textOrBytes : decodeRegText(textOrBytes);
  const tree: RegTree = {};
  const deletedKeys: string[] = [];
  let curKey: string | null = null;

  for (const line of joinContinuations(text)) {
    const s = line.trim();
    if (!s || s.startsWith(";") || s.startsWith("Windows Registry Editor") || s.startsWith("REGEDIT")) {
      continue;
    }
    if (s.startsWith("[") && s.endsWith("]")) {
      const inner = s.slice(1, -1).trim();
      if (inner.startsWith("-")) {
        deletedKeys.push(inner.slice(1));
        curKey = null;
      } else {
        curKey = inner;
        if (!(curKey in tree)) tree[curKey] = {};
      }
      continue;
    }
    if (curKey === null) continue;
    const parsed = parseValueLhsRhs(s);
    if (!parsed) continue;
    const [name, rhs] = parsed;
    const ent = parseRhs(rhs, false);
    if (ent) tree[curKey][name] = ent;
  }
  return [tree, deletedKeys];
}

export function parseWineReg(textOrBytes: string | Uint8Array | Buffer, rootPrefix = ""): RegTree {
  const text = typeof textOrBytes === "string" ? textOrBytes : decodeRegText(textOrBytes);
  const tree: RegTree = {};
  let curKey: string | null = null;
  const keyRe = /^\[(.+)\](?:\s+\d+)?$/;

  for (const line of joinContinuations(text)) {
    const s = line.trim();
    if (!s || s.startsWith(";") || s.startsWith("#") || s.startsWith("WINE REGISTRY")) {
      continue;
    }
    const km = keyRe.exec(s);
    if (km) {
      const rawPath = km[1].replaceAll("\\\\", "\\");
      curKey = rootPrefix ? `${rootPrefix}\\${rawPath}` : rawPath;
      if (!(curKey in tree)) tree[curKey] = {};
      continue;
    }
    if (curKey === null) continue;
    const parsed = parseValueLhsRhs(s);
    if (!parsed) continue;
    const [name, rhs] = parsed;
    const ent = parseRhs(rhs, true);
    if (ent && !ent.deleted) tree[curKey][name] = ent;
  }
  return tree;
}

function formatHexBytes(data: Buffer, prefix: string, wrap = 76): string {
  if (data.length === 0) return prefix;
  const lines: string[] = [];
  let cur = prefix;
  for (let i = 0; i < data.length; i++) {
    const tok = data[i].toString(16).padStart(2, "0");
    const sep = i > 0 ? "," : "";
    if (i > 0 && cur.length + 1 + tok.length + 1 > wrap) {
      lines.push(cur + ",\\");
      cur = "  " + tok;
    } else {
      cur += sep + tok;
    }
  }
  lines.push(cur);
  return lines.join("\n");
}

function formatWinValue(name: string, ent: RegEntry): string {
  const lhs = name === "" ? "@" : `"${escapeWinStr(name)}"`;
  if (ent.deleted) return `${lhs}=-`;
  if (ent.regType === REG_SZ) return `${lhs}="${escapeWinStr(String(ent.value))}"`;
  if (ent.regType === REG_DWORD && ent.raw.length >= 4) {
    const v = ent.raw.readUInt32LE(0);
    return `${lhs}=dword:${v.toString(16).padStart(8, "0")}`;
  }
  if (ent.regType === REG_BINARY) return formatHexBytes(ent.raw, `${lhs}=hex:`);
  return formatHexBytes(ent.raw, `${lhs}=hex(${ent.regType.toString(16)}):`);
}

export function formatWinReg(
  tree: RegTree,
  deletedKeys?: string[],
  deletedValues?: Record<string, string[]>,
): string {
  const lines: string[] = ["Windows Registry Editor Version 5.00", ""];
  for (const dk of deletedKeys ?? []) {
    lines.push(`[-${dk}]`);
    lines.push("");
  }

  const allKeys = Array.from(new Set([...Object.keys(tree), ...Object.keys(deletedValues ?? {})]));
  allKeys.sort(ciCompare);
  for (const k of allKeys) {
    const vals = tree[k] ?? {};
    const dvals = deletedValues?.[k] ?? [];
    lines.push(`[${k}]`);
    for (const vn of Object.keys(vals).sort(ciCompare)) {
      lines.push(formatWinValue(vn, vals[vn]));
    }
    for (const vn of [...dvals].sort(ciCompare)) {
      const lhs = vn === "" ? "@" : `"${escapeWinStr(vn)}"`;
      lines.push(`${lhs}=-`);
    }
    lines.push("");
  }
  return lines.join("\r\n");
}

function formatWineValue(name: string, ent: RegEntry): string {
  const lhs = name === "" ? "@" : `"${escapeWineStr(name)}"`;
  if (ent.regType === REG_SZ) return `${lhs}="${escapeWineStr(String(ent.value))}"`;
  if (ent.regType === REG_EXPAND_SZ) return `${lhs}=str(2):"${escapeWineStr(String(ent.value))}"`;
  if (ent.regType === REG_MULTI_SZ) {
    const items = Array.isArray(ent.value) ? ent.value : [];
    const joined = items.map(escapeWineStr).join("\\0") + (items.length ? "\\0" : "");
    return `${lhs}=str(7):"${joined}"`;
  }
  if (ent.regType === REG_DWORD && ent.raw.length >= 4) {
    const v = ent.raw.readUInt32LE(0);
    return `${lhs}=dword:${v.toString(16).padStart(8, "0")}`;
  }
  if (ent.regType === REG_BINARY) return formatHexBytes(ent.raw, `${lhs}=hex:`);
  return formatHexBytes(ent.raw, `${lhs}=hex(${ent.regType.toString(16)}):`);
}

export function formatWineRegPatch(tree: RegTree, stripRoot: string): string {
  const nowTs = Math.floor(Date.now() / 1000);
  const prefixLo = stripRoot.toLowerCase().replace(/\\+$/, "") + "\\";
  const lines = ["WINE REGISTRY Version 2", ";; Synced by NT-Seamless (lsw reg)", ""];
  for (const k of Object.keys(tree).sort(ciCompare)) {
    const rel = k.toLowerCase().startsWith(prefixLo) ? k.slice(prefixLo.length) : k;
    if (!rel) continue;
    const wineKey = rel.replaceAll("\\", "\\\\");
    lines.push(`[${wineKey}] ${nowTs}`);
    for (const vn of Object.keys(tree[k]).sort(ciCompare)) {
      const ent = tree[k][vn];
      if (!ent.deleted) lines.push(formatWineValue(vn, ent));
    }
    lines.push("");
  }
  return lines.join("\n");
}

export function mergeIntoWineRegFile(
  wineRegPath: string,
  rootPrefix: string,
  incoming: RegTree,
): number {
  let existing: RegTree = {};
  let headerLines: string[] = [
    "WINE REGISTRY Version 2",
    rootPrefix.includes("CURRENT_USER")
      ? ";; All keys relative to \\\\User\\\\S-1-5-21-0-0-0-1000"
      : ";; All keys relative to \\\\Machine",
    "",
    "#arch=win64",
    "",
  ];
  if (existsSync(wineRegPath)) {
    const rawText = readFileSync(wineRegPath, "utf8");
    existing = parseWineReg(rawText, rootPrefix);
    const hdr: string[] = [];
    for (const ln of rawText.split(/\r?\n/)) {
      if (ln.trimStart().startsWith("[")) break;
      hdr.push(ln);
    }
    if (hdr.length > 0) headerLines = hdr;
  }

  const idxCi = new Map<string, string>();
  for (const k of Object.keys(existing)) idxCi.set(k.toLowerCase(), k);
  let mergedKeys = 0;
  const prefixLo = rootPrefix.toLowerCase().replace(/\\+$/, "") + "\\";

  for (const [k, vals] of Object.entries(incoming)) {
    if (!k.toLowerCase().startsWith(prefixLo)) continue;
    const targetK = idxCi.get(k.toLowerCase()) ?? k;
    if (!(targetK in existing)) existing[targetK] = {};
    const dstVals = existing[targetK];
    idxCi.set(k.toLowerCase(), targetK);

    const valCi = new Map<string, string>();
    for (const vn of Object.keys(dstVals)) valCi.set(vn.toLowerCase(), vn);
    for (const [vn, ent] of Object.entries(vals)) {
      if (ent.deleted) {
        const oldVn = valCi.get(vn.toLowerCase());
        if (oldVn !== undefined) delete dstVals[oldVn];
      } else {
        const oldVn = valCi.get(vn.toLowerCase());
        if (oldVn !== undefined && oldVn !== vn) delete dstVals[oldVn];
        dstVals[vn] = ent;
        valCi.set(vn.toLowerCase(), vn);
      }
    }
    mergedKeys++;
  }

  const nowTs = Math.floor(Date.now() / 1000);
  const outLines = [...headerLines];
  if (outLines.length > 0 && outLines[outLines.length - 1] !== "") outLines.push("");
  for (const k of Object.keys(existing).sort(ciCompare)) {
    const rel = k.toLowerCase().startsWith(prefixLo) ? k.slice(prefixLo.length) : k;
    if (!rel) continue;
    const wineKey = rel.replaceAll("\\", "\\\\");
    outLines.push(`[${wineKey}] ${nowTs}`);
    for (const vn of Object.keys(existing[k]).sort(ciCompare)) {
      outLines.push(formatWineValue(vn, existing[k][vn]));
    }
    outLines.push("");
  }

  mkdirSync(dirname(wineRegPath), { recursive: true });
  const tmp = `${wineRegPath}.tmp.${process.pid}`;
  writeFileSync(tmp, outLines.join("\n"), "utf8");
  renameSync(tmp, wineRegPath);
  return mergedKeys;
}

export function diffTrees(before: RegTree, after: RegTree): RegPatch {
  const patch = new RegPatch();
  const bCi = new Map<string, [string, Record<string, RegEntry>]>();
  const aCi = new Map<string, [string, Record<string, RegEntry>]>();
  for (const [k, v] of Object.entries(before)) bCi.set(k.toLowerCase(), [k, v]);
  for (const [k, v] of Object.entries(after)) aCi.set(k.toLowerCase(), [k, v]);

  for (const [klo, [bk]] of bCi.entries()) {
    if (!aCi.has(klo)) patch.deletedKeys.push(bk);
  }

  for (const [klo, [ak, avals]] of aCi.entries()) {
    const bEntry = bCi.get(klo);
    if (!bEntry) {
      patch.setValues[ak] = { ...avals };
      continue;
    }
    const [, bvals] = bEntry;
    const bvCi = new Map<string, [string, RegEntry]>();
    const avCi = new Map<string, [string, RegEntry]>();
    for (const [vn, ent] of Object.entries(bvals)) bvCi.set(vn.toLowerCase(), [vn, ent]);
    for (const [vn, ent] of Object.entries(avals)) avCi.set(vn.toLowerCase(), [vn, ent]);

    for (const [vnLo, [bvn]] of bvCi.entries()) {
      if (!avCi.has(vnLo)) {
        if (!patch.deletedValues[ak]) patch.deletedValues[ak] = [];
        patch.deletedValues[ak].push(bvn);
      }
    }
    for (const [vnLo, [avn, aent]] of avCi.entries()) {
      const bv = bvCi.get(vnLo);
      if (!bv || bv[1].regType !== aent.regType || !bv[1].raw.equals(aent.raw)) {
        if (!patch.setValues[ak]) patch.setValues[ak] = {};
        patch.setValues[ak][avn] = aent;
      }
    }
  }

  patch.deletedKeys.sort(ciCompare);
  return patch;
}
