import { readFileSync } from "node:fs";

export const HBIN_START = 0x1000;
export const INVALID_OFFSET = 0xffffffff;

export const REG_NONE = 0;
export const REG_SZ = 1;
export const REG_EXPAND_SZ = 2;
export const REG_BINARY = 3;
export const REG_DWORD = 4;
export const REG_DWORD_BIG_ENDIAN = 5;
export const REG_LINK = 6;
export const REG_MULTI_SZ = 7;
export const REG_RESOURCE_LIST = 8;
export const REG_FULL_RESOURCE_DESCRIPTOR = 9;
export const REG_RESOURCE_REQUIREMENTS_LIST = 10;
export const REG_QWORD = 11;

export const REG_TYPES: Record<number, string> = {
  [REG_NONE]: "REG_NONE",
  [REG_SZ]: "REG_SZ",
  [REG_EXPAND_SZ]: "REG_EXPAND_SZ",
  [REG_BINARY]: "REG_BINARY",
  [REG_DWORD]: "REG_DWORD",
  [REG_DWORD_BIG_ENDIAN]: "REG_DWORD_BIG_ENDIAN",
  [REG_LINK]: "REG_LINK",
  [REG_MULTI_SZ]: "REG_MULTI_SZ",
  [REG_RESOURCE_LIST]: "REG_RESOURCE_LIST",
  [REG_FULL_RESOURCE_DESCRIPTOR]: "REG_FULL_RESOURCE_DESCRIPTOR",
  [REG_RESOURCE_REQUIREMENTS_LIST]: "REG_RESOURCE_REQUIREMENTS_LIST",
  [REG_QWORD]: "REG_QWORD",
};

export const REG_TYPE_BY_NAME: Record<string, number> = Object.fromEntries(
  Object.entries(REG_TYPES).map(([k, v]) => [v, Number(k)]),
);

const utf16leDecoder = new TextDecoder("utf-16le");
const cp1252Decoder = new TextDecoder("windows-1252");

export class RegfError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "RegfError";
  }
}

export function decodeUtf16leZ(raw: Uint8Array): string {
  if (raw.byteLength === 0) return "";
  const n = raw.byteLength - (raw.byteLength % 2);
  const s = utf16leDecoder.decode(raw.subarray(0, n));
  const nul = s.indexOf("\x00");
  return nul >= 0 ? s.slice(0, nul) : s;
}

export function decodeValueData(regType: number, raw: Uint8Array): string | number | bigint | string[] | Buffer {
  const buf = Buffer.isBuffer(raw) ? raw : Buffer.from(raw.buffer, raw.byteOffset, raw.byteLength);
  if (regType === REG_SZ || regType === REG_EXPAND_SZ || regType === REG_LINK) {
    return decodeUtf16leZ(buf);
  }
  if (regType === REG_DWORD) {
    return buf.length >= 4 ? buf.readUInt32LE(0) : 0;
  }
  if (regType === REG_DWORD_BIG_ENDIAN) {
    return buf.length >= 4 ? buf.readUInt32BE(0) : 0;
  }
  if (regType === REG_QWORD) {
    return buf.length >= 8 ? buf.readBigUInt64LE(0) : 0n;
  }
  if (regType === REG_MULTI_SZ) {
    const n = buf.length - (buf.length % 2);
    const text = utf16leDecoder.decode(buf.subarray(0, n));
    const parts = text.split("\x00");
    while (parts.length > 0 && parts[parts.length - 1] === "") {
      parts.pop();
    }
    return parts;
  }
  return Buffer.from(buf);
}

export function encodeValueData(regType: number, value: unknown): Buffer {
  if (value instanceof Uint8Array || Buffer.isBuffer(value)) {
    return Buffer.from(value);
  }
  if (regType === REG_SZ || regType === REG_EXPAND_SZ || regType === REG_LINK) {
    return Buffer.from(String(value) + "\x00", "utf16le");
  }
  if (regType === REG_DWORD) {
    const b = Buffer.alloc(4);
    b.writeUInt32LE((Number(value) >>> 0), 0);
    return b;
  }
  if (regType === REG_DWORD_BIG_ENDIAN) {
    const b = Buffer.alloc(4);
    b.writeUInt32BE((Number(value) >>> 0), 0);
    return b;
  }
  if (regType === REG_QWORD) {
    const b = Buffer.alloc(8);
    const bv = typeof value === "bigint" ? value : BigInt(value as number | string);
    b.writeBigUInt64LE(BigInt.asUintN(64, bv), 0);
    return b;
  }
  if (regType === REG_MULTI_SZ) {
    const items = Array.isArray(value) ? value.map(String) : [String(value)];
    return Buffer.from(items.join("\x00") + "\x00\x00", "utf16le");
  }
  if (typeof value === "string") {
    return Buffer.from(value.replace(/\s+/g, ""), "hex");
  }
  return Buffer.alloc(0);
}

export interface RegValueDict {
  name: string;
  type: string;
  type_id: number;
  value: string | number | string[] | null;
}

export class RegValue {
  readonly name: string;
  readonly regType: number;
  readonly raw: Buffer;
  readonly value: string | number | bigint | string[] | Buffer;

  constructor(name: string, regType: number, raw: Buffer, value?: string | number | bigint | string[] | Buffer) {
    this.name = name;
    this.regType = regType;
    this.raw = raw;
    this.value = value !== undefined ? value : decodeValueData(regType, raw);
  }

  get typeName(): string {
    return REG_TYPES[this.regType] ?? `REG_0x${this.regType.toString(16).toUpperCase()}`;
  }

  toDict(): RegValueDict {
    let val: string | number | string[] | null;
    if (Buffer.isBuffer(this.value) || this.value instanceof Uint8Array) {
      val = Buffer.from(this.value).toString("hex");
    } else if (typeof this.value === "bigint") {
      val = this.value <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(this.value) : this.value.toString();
    } else {
      val = this.value;
    }
    return {
      name: this.name,
      type: this.typeName,
      type_id: this.regType,
      value: val,
    };
  }
}

export class RegKey {
  private readonly hive: RegHive;
  readonly offset: number;
  readonly name: string;
  readonly timestamp: bigint;
  readonly subkeyCount: number;
  readonly subkeyListOffset: number;
  readonly valueCount: number;
  readonly valueListOffset: number;

  constructor(
    hive: RegHive,
    offset: number,
    name: string,
    timestamp: bigint,
    subkeyCount: number,
    subkeyListOffset: number,
    valueCount: number,
    valueListOffset: number,
  ) {
    this.hive = hive;
    this.offset = offset;
    this.name = name;
    this.timestamp = timestamp;
    this.subkeyCount = subkeyCount;
    this.subkeyListOffset = subkeyListOffset;
    this.valueCount = valueCount;
    this.valueListOffset = valueListOffset;
  }

  subkeys(): RegKey[] {
    if (this.subkeyCount === 0 || this.subkeyListOffset === INVALID_OFFSET) return [];
    const offsets = this.hive.readSubkeyList(this.subkeyListOffset);
    const out: RegKey[] = [];
    for (const off of offsets) {
      try {
        out.push(this.hive.parseNk(off));
      } catch (err) {
        if (!(err instanceof RegfError)) throw err;
      }
    }
    return out;
  }

  subkeyNames(): string[] {
    return this.subkeys().map((k) => k.name);
  }

  subkey(name: string): RegKey | null {
    const target = name.toLowerCase();
    for (const k of this.subkeys()) {
      if (k.name.toLowerCase() === target) return k;
    }
    return null;
  }

  open(subpath: string): RegKey | null {
    let cur: RegKey | null = this;
    for (const part of subpath.replaceAll("/", "\\").split("\\")) {
      if (!part) continue;
      if (!cur) return null;
      cur = cur.subkey(part);
    }
    return cur;
  }

  values(): RegValue[] {
    if (this.valueCount === 0 || this.valueListOffset === INVALID_OFFSET) return [];
    const cell = this.hive.cell(this.valueListOffset);
    const maxEntries = Math.min(this.valueCount, Math.floor(cell.length / 4));
    const out: RegValue[] = [];
    for (let i = 0; i < maxEntries; i++) {
      const vkOff = cell.readUInt32LE(i * 4);
      if (vkOff === INVALID_OFFSET) continue;
      try {
        out.push(this.hive.parseVk(vkOff));
      } catch (err) {
        if (!(err instanceof RegfError)) throw err;
      }
    }
    return out;
  }

  value(name: string): RegValue | null {
    const target = name.toLowerCase();
    for (const v of this.values()) {
      if (v.name.toLowerCase() === target) return v;
    }
    return null;
  }

  *walk(prefix = "", maxDepth: number | null = null): Generator<[string, RegKey]> {
    yield [prefix, this];
    if (maxDepth !== null && maxDepth <= 0) return;
    const nextDepth = maxDepth === null ? null : maxDepth - 1;
    for (const sk of this.subkeys()) {
      const subPath = prefix ? `${prefix}\\${sk.name}` : sk.name;
      yield* sk.walk(subPath, nextDepth);
    }
  }
}

export class RegHive {
  private readonly data: Buffer;
  readonly seq1: number;
  readonly seq2: number;
  readonly timestamp: bigint;
  readonly major: number;
  readonly minor: number;
  readonly rootOffset: number;
  readonly hbinsSize: number;
  readonly hiveName: string;
  readonly root: RegKey;

  constructor(input: Uint8Array | Buffer) {
    const data = Buffer.isBuffer(input) ? input : Buffer.from(input);
    if (data.length < HBIN_START + 32) {
      throw new RegfError("Hive file too small");
    }
    if (data.subarray(0, 4).toString("ascii") !== "regf") {
      throw new RegfError(`Not a Windows regf hive (magic=${data.subarray(0, 4).toString("latin1")})`);
    }
    this.data = data;
    this.seq1 = data.readUInt32LE(0x04);
    this.seq2 = data.readUInt32LE(0x08);
    this.timestamp = data.readBigUInt64LE(0x0c);
    this.major = data.readUInt32LE(0x14);
    this.minor = data.readUInt32LE(0x18);
    this.rootOffset = data.readUInt32LE(0x24);
    this.hbinsSize = data.readUInt32LE(0x28);
    this.hiveName = decodeUtf16leZ(data.subarray(0x30, 0x70));
    this.root = this.parseNk(this.rootOffset);
  }

  static fromFile(path: string): RegHive {
    return new RegHive(readFileSync(path));
  }

  static fromBytes(data: Uint8Array | Buffer): RegHive {
    return new RegHive(data);
  }

  open(path = ""): RegKey | null {
    if (!path || !path.replace(/^[\\/]+|[\\/]+$/g, "")) {
      return this.root;
    }
    return this.root.open(path);
  }

  cell(relOffset: number): Buffer {
    if (relOffset === INVALID_OFFSET) {
      throw new RegfError("Invalid cell offset 0xFFFFFFFF");
    }
    const pos = HBIN_START + relOffset;
    if (pos < HBIN_START || pos + 4 > this.data.length) {
      throw new RegfError(`Cell offset out of bounds: 0x${relOffset.toString(16)}`);
    }
    const rawSz = this.data.readInt32LE(pos);
    const size = rawSz < 0 ? -rawSz : rawSz;
    if (size < 4 || pos + size > this.data.length) {
      throw new RegfError(`Corrupt cell size ${rawSz} at 0x${relOffset.toString(16)}`);
    }
    return this.data.subarray(pos + 4, pos + size);
  }

  parseNk(relOffset: number): RegKey {
    const c = this.cell(relOffset);
    if (c.length < 0x4c || c.subarray(0, 2).toString("ascii") !== "nk") {
      throw new RegfError(`Expected nk cell at 0x${relOffset.toString(16)}`);
    }
    const flags = c.readUInt16LE(0x02);
    const ts = c.readBigUInt64LE(0x04);
    const subCnt = c.readUInt32LE(0x14);
    const subOff = c.readUInt32LE(0x1c);
    const valCnt = c.readUInt32LE(0x24);
    const valOff = c.readUInt32LE(0x28);
    const nameLen = c.readUInt16LE(0x48);
    const nameBytes = c.subarray(0x4c, 0x4c + nameLen);
    const name = flags & 0x0020 ? cp1252Decoder.decode(nameBytes) : utf16leDecoder.decode(nameBytes);
    return new RegKey(this, relOffset, name, ts, subCnt, subOff, valCnt, valOff);
  }

  readSubkeyList(relOffset: number, depth = 0): number[] {
    if (depth > 8) return [];
    const c = this.cell(relOffset);
    if (c.length < 4) return [];
    const sig = c.subarray(0, 2).toString("ascii");
    const count = c.readUInt16LE(2);
    const out: number[] = [];
    if (sig === "lf" || sig === "lh") {
      const maxN = Math.min(count, Math.floor((c.length - 4) / 8));
      for (let i = 0; i < maxN; i++) {
        const off = c.readUInt32LE(4 + i * 8);
        if (off !== INVALID_OFFSET) out.push(off);
      }
    } else if (sig === "li") {
      const maxN = Math.min(count, Math.floor((c.length - 4) / 4));
      for (let i = 0; i < maxN; i++) {
        const off = c.readUInt32LE(4 + i * 4);
        if (off !== INVALID_OFFSET) out.push(off);
      }
    } else if (sig === "ri") {
      const maxN = Math.min(count, Math.floor((c.length - 4) / 4));
      for (let i = 0; i < maxN; i++) {
        const subOff = c.readUInt32LE(4 + i * 4);
        if (subOff !== INVALID_OFFSET) {
          out.push(...this.readSubkeyList(subOff, depth + 1));
        }
      }
    }
    return out;
  }

  private readBigData(dbCell: Buffer, totalLen: number): Buffer {
    const segCount = dbCell.readUInt16LE(2);
    const listOff = dbCell.readUInt32LE(4);
    const segList = this.cell(listOff);
    const maxSegs = Math.min(segCount, Math.floor(segList.length / 4));
    const chunks: Buffer[] = [];
    let got = 0;
    for (let i = 0; i < maxSegs && got < totalLen; i++) {
      const segOff = segList.readUInt32LE(i * 4);
      if (segOff === INVALID_OFFSET) break;
      const seg = this.cell(segOff);
      const need = Math.min(16344, seg.length, totalLen - got);
      chunks.push(seg.subarray(0, need));
      got += need;
    }
    return Buffer.concat(chunks, got).subarray(0, totalLen);
  }

  parseVk(relOffset: number): RegValue {
    const c = this.cell(relOffset);
    if (c.length < 0x14 || c.subarray(0, 2).toString("ascii") !== "vk") {
      throw new RegfError(`Expected vk cell at 0x${relOffset.toString(16)}`);
    }
    const nameLen = c.readUInt16LE(0x02);
    const dataLenRaw = c.readUInt32LE(0x04);
    const dataOff = c.readUInt32LE(0x08);
    const regType = c.readUInt32LE(0x0c);
    const flags = c.readUInt16LE(0x10);

    let name = "";
    if (nameLen > 0) {
      const nb = c.subarray(0x14, 0x14 + nameLen);
      name = flags & 0x0001 ? cp1252Decoder.decode(nb) : utf16leDecoder.decode(nb);
    }

    const resident = (dataLenRaw & 0x80000000) !== 0;
    const dataLen = dataLenRaw & 0x7fffffff;
    let raw: Buffer;
    if (dataLen === 0) {
      raw = Buffer.alloc(0);
    } else if (resident) {
      const tmp = Buffer.alloc(4);
      tmp.writeUInt32LE(dataOff, 0);
      raw = tmp.subarray(0, Math.min(dataLen, 4));
    } else if (dataOff === INVALID_OFFSET) {
      raw = Buffer.alloc(0);
    } else {
      const dcell = this.cell(dataOff);
      if (dataLen > 16344 && dcell.length >= 8 && dcell.subarray(0, 2).toString("ascii") === "db") {
        raw = this.readBigData(dcell, dataLen);
      } else {
        raw = Buffer.from(dcell.subarray(0, Math.min(dataLen, dcell.length)));
      }
    }

    return new RegValue(name, regType, raw);
  }
}
