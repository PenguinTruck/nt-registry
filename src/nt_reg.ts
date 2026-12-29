import {
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { dirname, extname, join, resolve } from "node:path";
import {
  REG_TYPE_BY_NAME,
  RegfError,
  RegHive,
  RegKey,
  type RegValueDict,
} from "./regf.ts";
import {
  diffTrees,
  formatWinReg,
  mergeIntoWineRegFile,
  parseWineReg,
  parseWinReg,
  RegEntry,
  RegPatch,
  type RegPatchStats,
  type RegTree,
} from "./regfile.ts";

const VIRSH = ["virsh", "-c", "qemu:///system"];

const ROOT_ALIASES: Record<string, string> = {
  HKLM: "HKEY_LOCAL_MACHINE",
  HKEY_LOCAL_MACHINE: "HKEY_LOCAL_MACHINE",
  HKCU: "HKEY_CURRENT_USER",
  HKEY_CURRENT_USER: "HKEY_CURRENT_USER",
  HKU: "HKEY_USERS",
  HKEY_USERS: "HKEY_USERS",
  HKCR: "HKEY_CLASSES_ROOT",
  HKEY_CLASSES_ROOT: "HKEY_CLASSES_ROOT",
};

export const SYNC_DENY_PREFIXES = [
  "hkey_current_user\\software\\wine",
  "hkey_current_user\\software\\classes",
  "hkey_current_user\\software\\wow6432node\\wine",
  "hkey_current_user\\software\\wow6432node\\classes",
  "hkey_current_user\\software\\wow6432node\\policies",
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
];

export const DEFAULT_SYNC_ROOTS = [
  "HKEY_CURRENT_USER\\Software",
  "HKEY_LOCAL_MACHINE\\SOFTWARE",
];

const DEFAULT_OS_SKIP_TOP = new Set([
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
]);

export class RegError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "RegError";
  }
}

function ciCompare(a: string, b: string): number {
  const al = a.toLowerCase();
  const bl = b.toLowerCase();
  return al < bl ? -1 : al > bl ? 1 : 0;
}

export function normalizeKeyPath(keyPath: string): [string, string] {
  const s = keyPath.trim().replaceAll("/", "\\").replace(/^\\+|\\+$/g, "");
  if (!s) throw new RegError("Empty registry key path");
  const idx = s.indexOf("\\");
  const head = idx >= 0 ? s.slice(0, idx) : s;
  const sub = idx >= 0 ? s.slice(idx + 1) : "";
  const root = ROOT_ALIASES[head.toUpperCase()];
  if (!root) {
    throw new RegError(`Unsupported registry root: ${head} (use HKLM, HKCU, HKU, HKCR)`);
  }
  return [root, sub];
}

function isDeniedSyncKey(fullKey: string, explicitSubkeys?: string[] | null): boolean {
  const lo = fullKey.toLowerCase().replace(/\\+$/, "");
  for (const p of SYNC_DENY_PREFIXES) {
    if (lo === p || lo.startsWith(p + "\\")) return true;
  }
  if (explicitSubkeys && explicitSubkeys.length > 0) return false;
  for (const base of [
    "hkey_current_user\\software\\",
    "hkey_current_user\\software\\wow6432node\\",
    "hkey_local_machine\\software\\",
    "hkey_local_machine\\software\\wow6432node\\",
  ]) {
    if (lo.startsWith(base)) {
      const rest = lo.slice(base.length);
      const top = rest.split("\\", 1)[0];
      if (DEFAULT_OS_SKIP_TOP.has(top)) return true;
    }
  }
  return false;
}

function findCaseInsensitive(base: string, relParts: string[], wantDir = false): string | null {
  let cur = base;
  for (const part of relParts) {
    if (!existsSync(cur) || !statSync(cur).isDirectory()) return null;
    const direct = join(cur, part);
    if (existsSync(direct) && (!wantDir || statSync(direct).isDirectory())) {
      cur = direct;
      continue;
    }
    const target = part.toLowerCase();
    let found: string | null = null;
    try {
      for (const entry of readdirSync(cur, { withFileTypes: true })) {
        if (entry.name.toLowerCase() === target && (!wantDir || entry.isDirectory())) {
          found = join(cur, entry.name);
          break;
        }
      }
    } catch {
      return null;
    }
    if (!found) return null;
    cur = found;
  }
  if (wantDir) return existsSync(cur) && statSync(cur).isDirectory() ? cur : null;
  return existsSync(cur) && statSync(cur).isFile() ? cur : null;
}

function detectUserInDir(mountDir: string, preferred?: string | null): string {
  if (preferred) return preferred;
  const usersDir = findCaseInsensitive(mountDir, ["Users"], true);
  if (!usersDir) return "dev";
  const skip = new Set(["public", "default", "default user", "all users", "defaultapppool"]);
  const cands: string[] = [];
  for (const entry of readdirSync(usersDir, { withFileTypes: true }).sort((a, b) => ciCompare(a.name, b.name))) {
    if (entry.isDirectory() && !skip.has(entry.name.toLowerCase())) {
      if (findCaseInsensitive(join(usersDir, entry.name), ["NTUSER.DAT"], false)) {
        cands.push(entry.name);
      }
    }
  }
  const dev = cands.find((c) => c.toLowerCase() === "dev");
  return dev ?? cands[0] ?? "dev";
}

function findSwapDir(): string | null {
  const here = dirname(new URL(import.meta.url).pathname);
  const cands = [
    process.env.NT_SWAP_DIR || "",
    resolve(here, "../../swap"),
    resolve(here, "../../nt-fs/swap"),
    resolve(here, "../../../nt-fs/swap"),
    resolve(here, "../../../../nt-seamless/storage/swap"),
    resolve(here, "../../../nt-seamless/storage/swap"),
  ];
  for (const c of cands) {
    if (c && existsSync(join(c, "nt_swap", "ntfs.py")) && existsSync(join(c, "nt_swap", "libdecomp.so"))) {
      return c;
    }
  }
  for (const c of cands) {
    if (c && existsSync(join(c, "nt_swap", "ntfs.py"))) return c;
  }
  return null;
}

function qcowReadHelper(qcowPath: string, relPath: string | null, mode: "read" | "user"): Buffer | string {
  const swapDir = findSwapDir();
  if (!swapDir) {
    throw new RegError("Offline .qcow2 registry reading requires nt-fs/swap (nt_swap.ntfs); mount C: or set NT_SWAP_DIR");
  }
  const py = `
import sys, base64
sys.path.insert(0, sys.argv[1])
from nt_swap.ntfs import Fs, Img
from nt_swap import compare
img = Img(sys.argv[2])
try:
    fs = Fs(img)
    if sys.argv[3] == "user":
        uid = fs.path("Users")
        if uid is None:
            print("dev")
        else:
            skip = {"public", "default", "default user", "all users"}
            cands = [nm for nm, cid in fs.kids.get(uid, {}).items() if nm.lower() not in skip and fs.rec[cid]["dir"] and fs.path(f"Users/{nm}/NTUSER.DAT") is not None]
            dev = [c for c in cands if c.lower() == "dev"]
            print(dev[0] if dev else (sorted(cands, key=str.lower)[0] if cands else "dev"))
    else:
        rid = fs.path(sys.argv[4])
        if rid is None:
            sys.exit(2)
        sys.stdout.buffer.write(compare.content(fs, rid))
finally:
    img.close()
`;
  const args = ["python3", "-c", py, swapDir, qcowPath, mode];
  if (relPath !== null) args.push(relPath);
  const r = Bun.spawnSync(args, { stdout: "pipe", stderr: "pipe" });
  if (r.exitCode !== 0) {
    if (mode === "read" && r.exitCode === 2) {
      throw new RegError(`Hive file not found inside image: ${relPath}`);
    }
    throw new RegError(r.stderr.toString().trim() || `qcow2 hive helper exited ${r.exitCode}`);
  }
  return mode === "user" ? r.stdout.toString().trim() : Buffer.from(r.stdout);
}

export class OfflineHiveSource {
  readonly target: string;
  readonly user?: string | null;
  private hiveCache = new Map<string, RegHive>();

  constructor(target: string, user?: string | null) {
    this.target = target;
    this.user = user;
  }

  close(): void {
    this.hiveCache.clear();
  }

  resolveHiveAndSubpath(keyPath: string): [RegHive, string, string] {
    const [root, sub] = normalizeKeyPath(keyPath);
    const canonical = sub ? `${root}\\${sub}` : root;
    const isFile = existsSync(this.target) && statSync(this.target).isFile();
    const isDir = existsSync(this.target) && statSync(this.target).isDirectory();
    const isQcow = isFile && extname(this.target).toLowerCase() === ".qcow2";

    if (isFile && !isQcow) {
      if (!this.hiveCache.has("_direct")) {
        this.hiveCache.set("_direct", RegHive.fromFile(this.target));
      }
      let hiveSub = sub;
      if (root === "HKEY_LOCAL_MACHINE" && sub.toLowerCase().startsWith("software")) {
        hiveSub = sub.slice(8).replace(/^\\+/, "");
      } else if (root === "HKEY_LOCAL_MACHINE" && sub.toLowerCase().startsWith("system")) {
        hiveSub = sub.slice(6).replace(/^\\+/, "");
      }
      return [this.hiveCache.get("_direct")!, hiveSub, canonical];
    }

    let hiveId: string;
    let hiveSub: string;
    let relParts: string[];

    if (root === "HKEY_CURRENT_USER") {
      const uname = this.user
        ? this.user
        : isDir
          ? detectUserInDir(this.target, this.user)
          : String(qcowReadHelper(this.target, null, "user"));
      hiveId = `ntuser:${uname.toLowerCase()}`;
      relParts = ["Users", uname, "NTUSER.DAT"];
      hiveSub = sub;
    } else if (root === "HKEY_LOCAL_MACHINE") {
      const idx = sub.indexOf("\\");
      const head = idx >= 0 ? sub.slice(0, idx) : sub;
      const tail = idx >= 0 ? sub.slice(idx + 1) : "";
      const hlo = head.toLowerCase();
      if (hlo === "software" || hlo === "system" || hlo === "sam" || hlo === "security") {
        hiveId = hlo;
        relParts = ["Windows", "System32", "config", hlo.toUpperCase()];
        hiveSub = tail;
      } else {
        throw new RegError(
          `Offline HKLM hive not supported for '${sub}' (supported: SOFTWARE, SYSTEM, SAM, SECURITY)`,
        );
      }
    } else if (root === "HKEY_USERS") {
      const idx = sub.indexOf("\\");
      const head = idx >= 0 ? sub.slice(0, idx) : sub;
      const tail = idx >= 0 ? sub.slice(idx + 1) : "";
      if (head.toLowerCase() === ".default") {
        hiveId = "default";
        relParts = ["Windows", "System32", "config", "DEFAULT"];
        hiveSub = tail;
      } else {
        throw new RegError(`Offline HKU only supports .DEFAULT (got ${head})`);
      }
    } else if (root === "HKEY_CLASSES_ROOT") {
      hiveId = "software";
      relParts = ["Windows", "System32", "config", "SOFTWARE"];
      hiveSub = sub ? `Classes\\${sub}` : "Classes";
    } else {
      throw new RegError(`Unsupported offline root: ${root}`);
    }

    if (!this.hiveCache.has(hiveId)) {
      if (isDir) {
        const p = findCaseInsensitive(this.target, relParts, false);
        if (!p) {
          throw new RegError(`Hive file not found under ${this.target}: ${relParts.join("/")}`);
        }
        this.hiveCache.set(hiveId, RegHive.fromFile(p));
      } else if (isQcow) {
        const raw = qcowReadHelper(this.target, relParts.join("/"), "read") as Buffer;
        this.hiveCache.set(hiveId, RegHive.fromBytes(raw));
      } else {
        throw new RegError(`Invalid offline target: ${this.target}`);
      }
    }

    return [this.hiveCache.get(hiveId)!, hiveSub, canonical];
  }
}

// ---- Online QGA helpers ----
function qgaRaw(vm: string, payload: Record<string, unknown>, timeoutMs = 15000): unknown {
  const r = Bun.spawnSync(
    [...VIRSH, "qemu-agent-command", vm, JSON.stringify(payload)],
    { stdout: "pipe", stderr: "pipe", timeout: timeoutMs },
  );
  if (r.exitCode !== 0) {
    const msg = r.stderr.toString().trim() || r.stdout.toString().trim() || `virsh exit ${r.exitCode}`;
    throw new RegError(msg);
  }
  return JSON.parse(r.stdout.toString()).return;
}

function qgaRunExe(vm: string, path: string, args: string[], timeoutMs = 30000): [number, string, string] {
  const ret = qgaRaw(
    vm,
    { execute: "guest-exec", arguments: { path, arg: args, "capture-output": true } },
    10000,
  ) as { pid: number };
  const pid = ret.pid;
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const st = qgaRaw(vm, { execute: "guest-exec-status", arguments: { pid } }, 10000) as {
      exited?: boolean;
      exitcode?: number;
      "out-data"?: string;
      "err-data"?: string;
    };
    if (st.exited) {
      const out = Buffer.from(st["out-data"] ?? "", "base64").toString("utf8");
      const err = Buffer.from(st["err-data"] ?? "", "base64").toString("utf8");
      return [st.exitcode ?? 0, out, err];
    }
    Bun.sleepSync(150);
  }
  throw new RegError(`QGA command timed out on ${vm}`);
}

function qgaPs(vm: string, script: string, timeoutMs = 30000): [number, string, string] {
  const enc = Buffer.from(script, "utf16le").toString("base64");
  return qgaRunExe(
    vm,
    "powershell.exe",
    ["-NoProfile", "-ExecutionPolicy", "Bypass", "-EncodedCommand", enc],
    timeoutMs,
  );
}

function qgaWriteFile(vm: string, guestPath: string, data: Buffer): void {
  const h = qgaRaw(vm, { execute: "guest-file-open", arguments: { path: guestPath, mode: "wb" } }) as number;
  try {
    const chunk = 48 * 1024;
    for (let off = 0; off < data.length; off += chunk) {
      qgaRaw(vm, {
        execute: "guest-file-write",
        arguments: { handle: h, "buf-b64": data.subarray(off, off + chunk).toString("base64") },
      });
    }
  } finally {
    qgaRaw(vm, { execute: "guest-file-close", arguments: { handle: h } });
  }
}

function qgaReadFile(vm: string, guestPath: string): Buffer {
  const h = qgaRaw(vm, { execute: "guest-file-open", arguments: { path: guestPath, mode: "rb" } }) as number;
  const chunks: Buffer[] = [];
  try {
    while (true) {
      const ret = qgaRaw(vm, { execute: "guest-file-read", arguments: { handle: h, count: 65536 } }) as {
        "buf-b64"?: string;
        eof?: boolean;
      };
      if (ret["buf-b64"]) chunks.push(Buffer.from(ret["buf-b64"], "base64"));
      if (ret.eof || !ret["buf-b64"]) break;
    }
  } finally {
    qgaRaw(vm, { execute: "guest-file-close", arguments: { handle: h } });
  }
  return Buffer.concat(chunks);
}

function resolveOnlineHkcuSid(vm: string): string | null {
  const ps = `
$sid = $null
try {
    $u = (Get-CimInstance Win32_ComputerSystem).UserName
    if ($u) {
        $nt = New-Object System.Security.Principal.NTAccount($u)
        $sid = $nt.Translate([System.Security.Principal.SecurityIdentifier]).Value
    }
} catch {}
if (-not $sid) {
    $sid = Get-ChildItem Registry::HKEY_USERS | Where-Object { $_.PSChildName -match '^S-1-5-21-\\d+-\\d+-\\d+-\\d+$' } | Select-Object -First 1 -ExpandProperty PSChildName
}
if ($sid) { Write-Output $sid }
`;
  const [rc, out] = qgaPs(vm, ps, 15000);
  if (rc === 0 && out.trim()) {
    const lines = out.trim().split(/\r?\n/);
    return lines[lines.length - 1].trim();
  }
  return null;
}

function rewriteOnlineKey(vm: string, keyPath: string): string {
  const [root, sub] = normalizeKeyPath(keyPath);
  if (root === "HKEY_CURRENT_USER") {
    const sid = resolveOnlineHkcuSid(vm);
    if (sid) return sub ? `HKEY_USERS\\${sid}\\${sub}` : `HKEY_USERS\\${sid}`;
  }
  return sub ? `${root}\\${sub}` : root;
}

// ---- Public API ----
export interface QueryResult {
  ok: true;
  mode: "online" | "offline";
  vm?: string;
  target?: string;
  key: string;
  subkeys: string[];
  values: RegValueDict[];
  children?: Array<{ key: string; subkeys: string[]; values: RegValueDict[]; children?: unknown[] }>;
}

export function queryRegistry(
  target: string,
  keyPath: string,
  opts: {
    onlineVm?: string | null;
    valueName?: string | null;
    depth?: number;
    user?: string | null;
  } = {},
): QueryResult {
  const [root, sub] = normalizeKeyPath(keyPath);
  const canonical = sub ? `${root}\\${sub}` : root;

  if (opts.onlineVm) {
    const realKey = rewriteOnlineKey(opts.onlineVm, canonical);
    const psKey = ("Registry::" + realKey).replaceAll("'", "''");
    const canonEsc = canonical.replaceAll("'", "''");
    const ps = `
$k = Get-Item -LiteralPath '${psKey}' -ErrorAction Stop
$subs = @(Get-ChildItem -LiteralPath '${psKey}' -ErrorAction SilentlyContinue | ForEach-Object { $_.PSChildName })
$vals = @()
foreach ($n in $k.GetValueNames()) {
    $kind = $k.GetValueKind($n).ToString()
    $raw = $k.GetValue($n, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    if ($raw -is [byte[]]) { $raw = ($raw | ForEach-Object { $_.ToString('x2') }) -join '' }
    $vals += [PSCustomObject]@{ name = $n; type = $kind; value = $raw }
}
[PSCustomObject]@{ key = '${canonEsc}'; subkeys = $subs; values = $vals } | ConvertTo-Json -Depth 4 -Compress
`;
    const [rc, out, err] = qgaPs(opts.onlineVm, ps, 20000);
    if (rc !== 0) {
      throw new RegError(err.trim() || out.trim() || `Key not found: ${canonical}`);
    }
    const data = JSON.parse(out.trim()) as {
      key: string;
      subkeys?: string[] | string;
      values?: Array<{ name?: string; type?: string; value?: unknown }> | { name?: string; type?: string; value?: unknown };
    };
    const kindMap: Record<string, string> = {
      String: "REG_SZ",
      ExpandString: "REG_EXPAND_SZ",
      Binary: "REG_BINARY",
      DWord: "REG_DWORD",
      MultiString: "REG_MULTI_SZ",
      QWord: "REG_QWORD",
      None: "REG_NONE",
    };
    const rawVals = !data.values ? [] : Array.isArray(data.values) ? data.values : [data.values];
    const normVals: RegValueDict[] = [];
    for (const v of rawVals) {
      const tname = kindMap[v.type ?? ""] ?? (v.type || "REG_NONE");
      const item: RegValueDict = {
        name: v.name ?? "",
        type: tname,
        type_id: REG_TYPE_BY_NAME[tname] ?? 0,
        value: (v.value ?? null) as RegValueDict["value"],
      };
      if (opts.valueName == null || item.name.toLowerCase() === opts.valueName.toLowerCase()) {
        normVals.push(item);
      }
    }
    const rawSubs = !data.subkeys ? [] : Array.isArray(data.subkeys) ? data.subkeys : [data.subkeys];
    return {
      ok: true,
      mode: "online",
      vm: opts.onlineVm,
      key: canonical,
      subkeys: [...rawSubs].sort(ciCompare),
      values: normVals,
    };
  }

  const src = new OfflineHiveSource(target, opts.user);
  try {
    const [hive, hiveSub, canon] = src.resolveHiveAndSubpath(keyPath);
    const rk = hive.open(hiveSub);
    if (!rk) throw new RegError(`Key not found: ${canon}`);

    const dump = (k: RegKey, curPath: string, rem: number) => {
      const vals = k
        .values()
        .filter((v) => opts.valueName == null || v.name.toLowerCase() === opts.valueName.toLowerCase())
        .map((v) => v.toDict());
      const subs = k.subkeyNames().sort(ciCompare);
      const node: { key: string; subkeys: string[]; values: RegValueDict[]; children?: unknown[] } = {
        key: curPath,
        subkeys: subs,
        values: vals,
      };
      if (rem > 1) {
        node.children = k
          .subkeys()
          .sort((a, b) => ciCompare(a.name, b.name))
          .map((sk) => dump(sk, `${curPath}\\${sk.name}`, rem - 1));
      }
      return node;
    };

    const res = dump(rk, canon, Math.max(1, opts.depth ?? 1));
    return {
      ok: true,
      mode: "offline",
      target,
      ...res,
    };
  } finally {
    src.close();
  }
}

export function setRegistryOnline(vm: string, keyPath: string, name: string, regType: string, data: string) {
  const realKey = rewriteOnlineKey(vm, keyPath);
  let t = regType.toUpperCase();
  if (!t.startsWith("REG_")) t = "REG_" + t;
  if (!(t in REG_TYPE_BY_NAME)) throw new RegError(`Unsupported registry type: ${regType}`);
  const args = ["add", realKey, "/t", t, "/d", data, "/f"];
  if (name === "" || name === "@" || name === "(Default)") {
    args.push("/ve");
  } else {
    args.push("/v", name);
  }
  const [rc, out, err] = qgaRunExe(vm, "reg.exe", args);
  if (rc !== 0) throw new RegError(err.trim() || out.trim() || `reg add failed (rc=${rc})`);
  return { ok: true, vm, key: keyPath, name, type: t, data };
}

export function deleteRegistryOnline(vm: string, keyPath: string, valueName?: string | null) {
  const realKey = rewriteOnlineKey(vm, keyPath);
  const args = ["delete", realKey, "/f"];
  if (valueName != null) {
    if (valueName === "" || valueName === "@" || valueName === "(Default)") {
      args.push("/ve");
    } else {
      args.push("/v", valueName);
    }
  }
  const [rc, out, err] = qgaRunExe(vm, "reg.exe", args);
  if (rc !== 0) throw new RegError(err.trim() || out.trim() || `reg delete failed (rc=${rc})`);
  return { ok: true, vm, key: keyPath, value: valueName ?? null };
}

function collectHiveTree(
  key: RegKey,
  fullPrefix: string,
  opts: { maxDepth?: number | null; filterSync?: boolean; explicitSubkeys?: string[] | null } = {},
): RegTree {
  const tree: RegTree = {};
  for (const [rel, rk] of key.walk("", opts.maxDepth ?? null)) {
    const fk = rel ? `${fullPrefix}\\${rel}` : fullPrefix;
    if (opts.filterSync && isDeniedSyncKey(fk, opts.explicitSubkeys)) continue;
    const vals: Record<string, RegEntry> = {};
    for (const v of rk.values()) vals[v.name] = new RegEntry(v.regType, v.raw);
    if (Object.keys(vals).length > 0 || !opts.filterSync) {
      tree[fk] = vals;
    }
  }
  return tree;
}

export function exportRegistry(
  target: string,
  keyPath: string,
  outPath?: string | null,
  opts: { onlineVm?: string | null; user?: string | null; maxDepth?: number | null } = {},
): string {
  const [root, sub] = normalizeKeyPath(keyPath);
  const canonical = sub ? `${root}\\${sub}` : root;
  let text: string;

  if (opts.onlineVm) {
    const realKey = rewriteOnlineKey(opts.onlineVm, canonical);
    const guestTmp = `C:\\Windows\\Temp\\lsw-reg-exp-${process.pid}.reg`;
    const [rc, out, err] = qgaRunExe(opts.onlineVm, "reg.exe", ["export", realKey, guestTmp, "/y"], 45000);
    if (rc !== 0) throw new RegError(err.trim() || out.trim() || `reg export failed (rc=${rc})`);
    const raw = qgaReadFile(opts.onlineVm, guestTmp);
    qgaRunExe(opts.onlineVm, "cmd.exe", ["/c", "del", "/f", "/q", guestTmp], 10000);
    let [tree] = parseWinReg(raw);
    if (root === "HKEY_CURRENT_USER" && realKey.startsWith("HKEY_USERS\\")) {
      const sidPrefix = "HKEY_USERS\\" + realKey.split("\\")[1];
      const remapped: RegTree = {};
      for (const [k, v] of Object.entries(tree)) {
        if (k.toLowerCase().startsWith(sidPrefix.toLowerCase())) {
          remapped["HKEY_CURRENT_USER" + k.slice(sidPrefix.length)] = v;
        } else {
          remapped[k] = v;
        }
      }
      tree = remapped;
    }
    text = formatWinReg(tree);
  } else {
    const src = new OfflineHiveSource(target, opts.user);
    try {
      const [hive, hiveSub, canon] = src.resolveHiveAndSubpath(keyPath);
      const rk = hive.open(hiveSub);
      if (!rk) throw new RegError(`Key not found: ${canon}`);
      const tree = collectHiveTree(rk, canon, { maxDepth: opts.maxDepth ?? null });
      text = formatWinReg(tree);
    } finally {
      src.close();
    }
  }

  if (outPath) {
    writeFileSync(outPath, Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(text, "utf16le")]));
  }
  return text;
}

export function importRegistryOnline(vm: string, regPathOrText: string, isText = false) {
  const rawInput = isText ? regPathOrText : readFileSync(regPathOrText);
  const [tree, delKeys] = parseWinReg(rawInput);
  const sid = resolveOnlineHkcuSid(vm);

  const remap = (k: string): string => {
    if (sid && k.toUpperCase().startsWith("HKEY_CURRENT_USER\\")) {
      return `HKEY_USERS\\${sid}\\` + k.slice("HKEY_CURRENT_USER\\".length);
    }
    if (sid && k.toUpperCase() === "HKEY_CURRENT_USER") {
      return `HKEY_USERS\\${sid}`;
    }
    return k;
  };

  const remappedTree: RegTree = {};
  for (const [k, v] of Object.entries(tree)) remappedTree[remap(k)] = v;
  const remappedDel = delKeys.map(remap);
  const outText = formatWinReg(remappedTree, remappedDel);
  const payload = Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(outText, "utf16le")]);

  const guestTmp = `C:\\Windows\\Temp\\lsw-reg-imp-${process.pid}.reg`;
  qgaWriteFile(vm, guestTmp, payload);
  try {
    const [rc, out, err] = qgaRunExe(vm, "reg.exe", ["import", guestTmp], 45000);
    if (rc !== 0) throw new RegError(err.trim() || out.trim() || `reg import failed (rc=${rc})`);
  } finally {
    qgaRunExe(vm, "cmd.exe", ["/c", "del", "/f", "/q", guestTmp], 10000);
  }
  return {
    ok: true,
    vm,
    keys_imported: Object.keys(remappedTree).length,
    keys_deleted: remappedDel.length,
  };
}

// ---- Zero-Conversion RealNT <-> Wine Bidirectional Registry Sync ----
function syncDirFor(bottleImg: string): string {
  const real = existsSync(bottleImg) ? realpathSync(bottleImg) : resolve(bottleImg);
  return `${real}.nt-reg-sync`;
}

function baselinePathFor(wineprefix: string): string {
  return join(wineprefix, ".nt-reg-baseline.json");
}

function saveBaseline(wineprefix: string, hkcu: RegTree, hklm: RegTree, subkeys?: string[] | null): void {
  const serialize = (t: RegTree) =>
    Object.fromEntries(
      Object.entries(t).map(([k, vals]) => [
        k,
        Object.fromEntries(Object.entries(vals).map(([vn, e]) => [vn, e.toJSON()])),
      ]),
    );
  const payload = {
    version: 1,
    updated_at: Math.floor(Date.now() / 1000),
    subkeys: subkeys && subkeys.length ? subkeys : [...DEFAULT_SYNC_ROOTS],
    hkcu: serialize(hkcu),
    hklm: serialize(hklm),
  };
  const p = baselinePathFor(wineprefix);
  mkdirSync(dirname(p), { recursive: true });
  const tmp = `${p}.tmp`;
  writeFileSync(tmp, JSON.stringify(payload, null, 1), "utf8");
  renameSync(tmp, p);
}

function loadBaseline(wineprefix: string): [RegTree, RegTree, string[]] {
  const p = baselinePathFor(wineprefix);
  if (!existsSync(p)) return [{}, {}, [...DEFAULT_SYNC_ROOTS]];
  const d = JSON.parse(readFileSync(p, "utf8")) as {
    hkcu?: Record<string, Record<string, { type_id: number; raw_hex?: string; deleted?: boolean }>>;
    hklm?: Record<string, Record<string, { type_id: number; raw_hex?: string; deleted?: boolean }>>;
    subkeys?: string[];
  };
  const deser = (raw?: Record<string, Record<string, { type_id: number; raw_hex?: string; deleted?: boolean }>>): RegTree =>
    Object.fromEntries(
      Object.entries(raw ?? {}).map(([k, vals]) => [
        k,
        Object.fromEntries(Object.entries(vals).map(([vn, e]) => [vn, RegEntry.fromJSON(e)])),
      ]),
    );
  return [
    deser(d.hkcu),
    deser(d.hklm),
    d.subkeys && d.subkeys.length ? d.subkeys : [...DEFAULT_SYNC_ROOTS],
  ];
}

function filterWineTreeForSync(tree: RegTree, subkeys: string[], explicit: boolean): RegTree {
  const rootsLo = subkeys.map((sk) => {
    const [r, s] = normalizeKeyPath(sk);
    return r.toLowerCase() + (s ? "\\" + s.toLowerCase() : "");
  });
  const out: RegTree = {};
  for (const [k, vals] of Object.entries(tree)) {
    const klo = k.toLowerCase();
    if (!rootsLo.some((r) => klo === r || klo.startsWith(r + "\\"))) continue;
    if (isDeniedSyncKey(k, explicit ? subkeys : null)) continue;
    out[k] = { ...vals };
  }
  return out;
}

export function syncToWine(
  source: string,
  wineprefix: string,
  opts: { user?: string | null; subkeys?: string[] | null } = {},
) {
  mkdirSync(wineprefix, { recursive: true });
  const roots = opts.subkeys && opts.subkeys.length ? opts.subkeys : [...DEFAULT_SYNC_ROOTS];
  const explicit = Boolean(opts.subkeys && opts.subkeys.length);

  const hkcuIn: RegTree = {};
  const hklmIn: RegTree = {};

  const src = new OfflineHiveSource(source, opts.user);
  try {
    for (const rkPath of roots) {
      let rk: RegKey | null = null;
      let canonical = "";
      try {
        const [hive, hsub, c] = src.resolveHiveAndSubpath(rkPath);
        canonical = c;
        rk = hive.open(hsub);
      } catch (err) {
        if (err instanceof RegError || err instanceof RegfError) continue;
        throw err;
      }
      if (!rk) continue;
      const tree = collectHiveTree(rk, canonical, {
        filterSync: true,
        explicitSubkeys: explicit ? roots : null,
      });
      if (canonical.toUpperCase().startsWith("HKEY_CURRENT_USER")) {
        Object.assign(hkcuIn, tree);
      } else if (canonical.toUpperCase().startsWith("HKEY_LOCAL_MACHINE")) {
        Object.assign(hklmIn, tree);
      }
    }
  } finally {
    src.close();
  }

  const userReg = join(wineprefix, "user.reg");
  const sysReg = join(wineprefix, "system.reg");
  const userMerged = Object.keys(hkcuIn).length ? mergeIntoWineRegFile(userReg, "HKEY_CURRENT_USER", hkcuIn) : 0;
  const sysMerged = Object.keys(hklmIn).length ? mergeIntoWineRegFile(sysReg, "HKEY_LOCAL_MACHINE", hklmIn) : 0;

  const baseHkcu = filterWineTreeForSync(
    existsSync(userReg) ? parseWineReg(readFileSync(userReg, "utf8"), "HKEY_CURRENT_USER") : {},
    roots,
    explicit,
  );
  const baseHklm = filterWineTreeForSync(
    existsSync(sysReg) ? parseWineReg(readFileSync(sysReg, "utf8"), "HKEY_LOCAL_MACHINE") : {},
    roots,
    explicit,
  );
  saveBaseline(wineprefix, baseHkcu, baseHklm, explicit ? roots : null);

  return {
    ok: true,
    wineprefix,
    hkcu_keys_synced: userMerged,
    hklm_keys_synced: sysMerged,
    baseline_hkcu_keys: Object.keys(baseHkcu).length,
    baseline_hklm_keys: Object.keys(baseHklm).length,
  };
}

export function syncFromWine(
  bottleImg: string,
  wineprefix: string,
  opts: { onlineVm?: string | null; applyNow?: boolean } = {},
) {
  const [baseHkcu, baseHklm, roots] = loadBaseline(wineprefix);
  const explicit =
    roots.length !== DEFAULT_SYNC_ROOTS.length ||
    roots.some((r) => !DEFAULT_SYNC_ROOTS.includes(r));

  const userReg = join(wineprefix, "user.reg");
  const sysReg = join(wineprefix, "system.reg");
  const curHkcu = filterWineTreeForSync(
    existsSync(userReg) ? parseWineReg(readFileSync(userReg, "utf8"), "HKEY_CURRENT_USER") : {},
    roots,
    explicit,
  );
  const curHklm = filterWineTreeForSync(
    existsSync(sysReg) ? parseWineReg(readFileSync(sysReg, "utf8"), "HKEY_LOCAL_MACHINE") : {},
    roots,
    explicit,
  );

  const pCu = diffTrees(baseHkcu, curHkcu);
  const pLm = diffTrees(baseHklm, curHklm);
  const combined = new RegPatch(
    { ...pCu.setValues, ...pLm.setValues },
    [...pCu.deletedKeys, ...pLm.deletedKeys],
    { ...pCu.deletedValues, ...pLm.deletedValues },
  );

  if (combined.empty) {
    return { ok: true, changed: false, stats: combined.stats() };
  }

  let regText = formatWinReg(combined.setValues, combined.deletedKeys, combined.deletedValues);
  const sdir = syncDirFor(bottleImg);
  mkdirSync(sdir, { recursive: true });
  const pendingReg = join(sdir, "pending.reg");
  const pendingMeta = join(sdir, "pending.json");

  if (existsSync(pendingReg)) {
    const [oldTree, oldDels] = parseWinReg(readFileSync(pendingReg));
    const mergedTree = { ...oldTree, ...combined.setValues };
    const mergedDels = Array.from(new Set([...oldDels, ...combined.deletedKeys]));
    regText = formatWinReg(mergedTree, mergedDels, combined.deletedValues);
  }

  writeFileSync(pendingReg, Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(regText, "utf16le")]));
  const meta = {
    created_at: Math.floor(Date.now() / 1000),
    wineprefix,
    stats: combined.stats(),
    keys: Object.keys(combined.setValues).sort(ciCompare),
    deleted_keys: combined.deletedKeys,
  };
  writeFileSync(pendingMeta, JSON.stringify(meta, null, 2), "utf8");
  saveBaseline(wineprefix, curHkcu, curHklm, explicit ? roots : null);

  const res: Record<string, unknown> = {
    ok: true,
    changed: true,
    staged: pendingReg,
    stats: combined.stats(),
    applied: false,
  };
  if (opts.applyNow && opts.onlineVm) {
    res.apply_result = applyPendingSync(bottleImg, opts.onlineVm);
    res.applied = true;
  }
  return res;
}

export interface PendingSyncInfo {
  ok: true;
  has_pending: boolean;
  path?: string;
  created_at?: number;
  stats: Partial<RegPatchStats>;
  keys: string[];
  deleted_keys?: string[];
}

export function getPendingSync(bottleImg: string): PendingSyncInfo {
  const sdir = syncDirFor(bottleImg);
  const preg = join(sdir, "pending.reg");
  const pmeta = join(sdir, "pending.json");
  if (!existsSync(preg)) {
    return { ok: true, has_pending: false, stats: {}, keys: [] };
  }
  const meta = existsSync(pmeta)
    ? (JSON.parse(readFileSync(pmeta, "utf8")) as {
        created_at?: number;
        stats?: Partial<RegPatchStats>;
        keys?: string[];
        deleted_keys?: string[];
      })
    : {};
  return {
    ok: true,
    has_pending: true,
    path: preg,
    created_at: meta.created_at,
    stats: meta.stats ?? {},
    keys: meta.keys ?? [],
    deleted_keys: meta.deleted_keys ?? [],
  };
}

export function applyPendingSync(bottleImg: string, vm: string) {
  const sdir = syncDirFor(bottleImg);
  const preg = join(sdir, "pending.reg");
  const pmeta = join(sdir, "pending.json");
  if (!existsSync(preg)) {
    return { ok: true, applied: false, message: "No pending registry sync" };
  }
  const res = importRegistryOnline(vm, preg);
  const arch = join(sdir, "applied");
  mkdirSync(arch, { recursive: true });
  const ts = Math.floor(Date.now() / 1000);
  renameSync(preg, join(arch, `${ts}.reg`));
  if (existsSync(pmeta)) renameSync(pmeta, join(arch, `${ts}.json`));
  return { ...res, ok: true, applied: true };
}

export function clearPendingSync(bottleImg: string) {
  const sdir = syncDirFor(bottleImg);
  let removed = false;
  for (const name of ["pending.reg", "pending.json"]) {
    const p = join(sdir, name);
    if (existsSync(p)) {
      unlinkSync(p);
      removed = true;
    }
  }
  return { ok: true, cleared: removed };
}
