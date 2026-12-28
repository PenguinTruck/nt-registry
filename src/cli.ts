#!/usr/bin/env bun
import { RegfError } from "./regf.ts";
import {
  applyPendingSync,
  clearPendingSync,
  deleteRegistryOnline,
  exportRegistry,
  getPendingSync,
  importRegistryOnline,
  queryRegistry,
  RegError,
  setRegistryOnline,
  syncFromWine,
  syncToWine,
} from "./nt_reg.ts";

function printResult(obj: unknown, asJson: boolean, textFn: () => void): void {
  if (asJson) console.log(JSON.stringify(obj, null, 2));
  else textFn();
}

function usage(): string {
  return [
    "usage: nt-reg <command> [args] [--json]",
    "",
    "commands:",
    "  query [TARGET] KEY [--vm VM] [--value NAME] [--depth N] [--user USER]",
    "  set --vm VM KEY NAME TYPE DATA",
    "  delete --vm VM KEY [--value NAME]",
    "  export [TARGET] KEY [OUT] [--vm VM] [--user USER] [--depth N]",
    "  import --vm VM FILE",
    "  sync-to-wine SOURCE WINEPREFIX [--user USER] [--subkey KEY]...",
    "  sync-from-wine BOTTLE WINEPREFIX [--vm VM] [--apply]",
    "  pending BOTTLE [--apply --vm VM | --clear]",
  ].join("\n");
}

export function main(argv: string[] = process.argv.slice(2)): number {
  let asJson = false;
  const args: string[] = [];
  for (const a of argv) {
    if (a === "--json") asJson = true;
    else if (a === "-h" || a === "--help") {
      console.log(usage());
      return 0;
    } else args.push(a);
  }
  if (args.length === 0) {
    console.error(usage());
    return 2;
  }

  const cmd = args[0];
  const rest = args.slice(1);
  try {
    if (cmd === "query") {
      let vm: string | null = null;
      let valueName: string | null = null;
      let depth = 1;
      let user: string | null = null;
      const pos: string[] = [];
      for (let i = 0; i < rest.length; i++) {
        const a = rest[i];
        if (a === "--vm") vm = rest[++i];
        else if (a === "--value") valueName = rest[++i];
        else if (a === "--depth") depth = Number(rest[++i]);
        else if (a === "--user") user = rest[++i];
        else pos.push(a);
      }
      let target = "";
      let key = "";
      if (pos.length === 1) key = pos[0];
      else if (pos.length >= 2) { target = pos[0]; key = pos[1]; }
      if (!vm && !target) throw new RegError("Specify either TARGET (qcow2/mount/hive) or --vm VM");
      if (!key) throw new RegError("Missing registry KEY");
      const res = queryRegistry(target, key, { onlineVm: vm, valueName, depth, user });
      printResult(res, asJson, () => {
        console.log(`[${res.key}] (${res.mode})`);
        for (const v of res.values) {
          const nm = v.name === "" ? "(Default)" : v.name;
          console.log(`  ${nm.padEnd(28)} ${v.type.padEnd(16)} ${String(v.value)}`);
        }
        if (res.subkeys.length > 0) {
          console.log(`Subkeys (${res.subkeys.length}):`);
          for (const sk of res.subkeys) console.log(`  \\${sk}`);
        }
      });
      return 0;
    }

    if (cmd === "set") {
      let vm = "";
      const pos: string[] = [];
      for (let i = 0; i < rest.length; i++) {
        if (rest[i] === "--vm") vm = rest[++i];
        else pos.push(rest[i]);
      }
      if (!vm || pos.length < 4) throw new RegError("set requires --vm VM KEY NAME TYPE DATA");
      const res = setRegistryOnline(vm, pos[0], pos[1], pos[2], pos[3]);
      printResult(res, asJson, () => console.log(`set ${res.key}\\${res.name} (${res.type}) = ${res.data}`));
      return 0;
    }

    if (cmd === "delete") {
      let vm = "";
      let valueName: string | null = null;
      const pos: string[] = [];
      for (let i = 0; i < rest.length; i++) {
        if (rest[i] === "--vm") vm = rest[++i];
        else if (rest[i] === "--value") valueName = rest[++i];
        else pos.push(rest[i]);
      }
      if (!vm || pos.length < 1) throw new RegError("delete requires --vm VM KEY [--value NAME]");
      const res = deleteRegistryOnline(vm, pos[0], valueName);
      printResult(res, asJson, () =>
        console.log(`deleted ${res.key}${res.value !== null ? "\\" + res.value : ""}`),
      );
      return 0;
    }

    if (cmd === "export") {
      let vm: string | null = null;
      let user: string | null = null;
      let depth: number | null = null;
      const pos: string[] = [];
      for (let i = 0; i < rest.length; i++) {
        if (rest[i] === "--vm") vm = rest[++i];
        else if (rest[i] === "--user") user = rest[++i];
        else if (rest[i] === "--depth") depth = Number(rest[++i]);
        else pos.push(rest[i]);
      }
      let target = "";
      let key = "";
      let out: string | null = null;
      if (vm) {
        key = pos[0] ?? "";
        out = pos[1] ?? null;
      } else {
        target = pos[0] ?? "";
        key = pos[1] ?? "";
        out = pos[2] ?? null;
      }
      if (!key) throw new RegError("export requires KEY");
      const text = exportRegistry(target, key, out, { onlineVm: vm, user, maxDepth: depth });
      if (out) {
        printResult({ ok: true, out, bytes: text.length }, asJson, () => console.log(`exported -> ${out}`));
      } else if (asJson) {
        console.log(JSON.stringify({ ok: true, reg: text }));
      } else {
        console.log(text);
      }
      return 0;
    }

    if (cmd === "import") {
      let vm = "";
      const pos: string[] = [];
      for (let i = 0; i < rest.length; i++) {
        if (rest[i] === "--vm") vm = rest[++i];
        else pos.push(rest[i]);
      }
      if (!vm || pos.length < 1) throw new RegError("import requires --vm VM FILE");
      const res = importRegistryOnline(vm, pos[0]);
      printResult(res, asJson, () => console.log(`imported ${res.keys_imported} keys into ${res.vm}`));
      return 0;
    }

    if (cmd === "sync-to-wine") {
      let user: string | null = null;
      const subkeys: string[] = [];
      const pos: string[] = [];
      for (let i = 0; i < rest.length; i++) {
        if (rest[i] === "--user") user = rest[++i];
        else if (rest[i] === "--subkey") subkeys.push(rest[++i]);
        else pos.push(rest[i]);
      }
      if (pos.length < 2) throw new RegError("sync-to-wine requires SOURCE WINEPREFIX");
      const res = syncToWine(pos[0], pos[1], { user, subkeys: subkeys.length ? subkeys : null });
      printResult(res, asJson, () =>
        console.log(`synced RealNT -> Wine (${res.wineprefix}): HKCU=${res.hkcu_keys_synced} keys, HKLM=${res.hklm_keys_synced} keys`),
      );
      return 0;
    }

    if (cmd === "sync-from-wine") {
      let vm: string | null = null;
      let apply = false;
      const pos: string[] = [];
      for (let i = 0; i < rest.length; i++) {
        if (rest[i] === "--vm") vm = rest[++i];
        else if (rest[i] === "--apply") apply = true;
        else pos.push(rest[i]);
      }
      if (pos.length < 2) throw new RegError("sync-from-wine requires BOTTLE WINEPREFIX");
      const res = syncFromWine(pos[0], pos[1], { onlineVm: vm, applyNow: apply });
      printResult(res, asJson, () =>
        console.log(`Wine -> RealNT: ${res.changed ? "staged " + String(res.staged ?? "") : "no changes"} (${JSON.stringify(res.stats)})`),
      );
      return 0;
    }

    if (cmd === "pending") {
      let apply = false;
      let clear = false;
      let vm: string | null = null;
      const pos: string[] = [];
      for (let i = 0; i < rest.length; i++) {
        if (rest[i] === "--apply") apply = true;
        else if (rest[i] === "--clear") clear = true;
        else if (rest[i] === "--vm") vm = rest[++i];
        else pos.push(rest[i]);
      }
      if (pos.length < 1) throw new RegError("pending requires BOTTLE");
      let res: unknown;
      if (clear) res = clearPendingSync(pos[0]);
      else if (apply) {
        if (!vm) throw new RegError("--apply requires --vm VM");
        res = applyPendingSync(pos[0], vm);
      } else {
        res = getPendingSync(pos[0]);
      }
      printResult(res, asJson, () => console.log(JSON.stringify(res, null, 2)));
      return 0;
    }

    throw new RegError(`Unknown command: ${cmd}`);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (err instanceof RegError || err instanceof RegfError) {
      if (asJson) console.log(JSON.stringify({ ok: false, error: msg }));
      else console.error(`nt-reg: ${msg}`);
      return 1;
    }
    if (asJson) console.log(JSON.stringify({ ok: false, error: msg }));
    else console.error(`nt-reg: ${msg}`);
    return 1;
  }
}

if (import.meta.main) {
  process.exit(main());
}
