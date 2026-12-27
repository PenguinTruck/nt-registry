# nt-registry

Pure-Python Windows Registry (`regf`) binary hive reader, Windows RegEdit v5.00 / Wine `.reg` codec, and bidirectional RealNT ↔ Wine application registry synchronization engine for [NT-Seamless](https://github.com/PenguinTruck/nt-seamless).

## Features

- **Zero-dependency `regf` binary hive parser (`registry/regf.py`)**: Reads `nk`, `vk`, `lh`/`lf`/`li`/`ri` subkey lists, inline/external value cells, and `db` big-data blocks directly from Windows `SOFTWARE`, `SYSTEM`, `SAM`, `SECURITY`, `DEFAULT`, `NTUSER.DAT`, and `UsrClass.dat` hives.
- **Bidirectional `.reg` / Wine codec (`registry/regfile.py`)**: Parses and emits Windows `Windows Registry Editor Version 5.00` (UTF-16LE) and Wine `user.reg`/`system.reg` files, computes structural diffs, and safely merges keys.
- **Online + Offline Registry Engine (`registry/nt_reg.py`)**:
  - Offline: query/export directly from a mounted `C:\` directory, a standalone `.dat` hive file, or (with optional [PenguinTruck/nt-fs](https://github.com/PenguinTruck/nt-fs) `nt_swap`) directly from an unmounted `.qcow2` image.
  - Online: query/set/delete/import inside a running Windows VM via QEMU Guest Agent (`virsh qemu-agent-command`).
  - **RealNT ↔ Wine sync**: Exports application registry keys to a Wine prefix and stages Wine-side changes back to a Windows `.reg` patch while filtering out Windows OS internals and Wine driver subtrees (`Software\Wine`).

## Usage

```sh
# Query an offline hive or mounted C:\ directory
./nt-reg query /path/to/mounted-c "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion" --json

# Export a subtree to Windows RegEdit v5.00 format
./nt-reg export /path/to/mounted-c "HKCU\Software\MyApp" --out myapp.reg

# Query a running VM online via QGA
./nt-reg query --vm nt-dev1 "HKCU\Software" --json

# Sync RealNT app registry keys <-> Wine prefix
./nt-reg sync-to-wine /path/to/bottle /path/to/wineprefix
./nt-reg sync-from-wine /path/to/bottle /path/to/wineprefix
```

## Test

```sh
make test
```

## License

MIT — see [LICENSE](LICENSE).
