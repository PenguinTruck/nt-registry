"""NT-Seamless Windows Registry subsystem (offline regf reader, .reg/Wine codec, online QGA, bidirectional sync)."""
from .regf import RegHive, RegKey, RegValue, RegfError, REG_TYPES, REG_TYPE_BY_NAME
from .regfile import (
    RegEntry,
    RegPatch,
    parse_win_reg,
    parse_wine_reg,
    format_win_reg,
    format_wine_reg_patch,
    merge_into_wine_reg_file,
    diff_trees,
)
from .nt_reg import (
    query_registry,
    set_registry_online,
    delete_registry_online,
    export_registry,
    import_registry_online,
    sync_to_wine,
    sync_from_wine,
    apply_pending_sync,
    get_pending_sync,
)

__all__ = [
    "RegHive",
    "RegKey",
    "RegValue",
    "RegfError",
    "REG_TYPES",
    "REG_TYPE_BY_NAME",
    "RegEntry",
    "RegPatch",
    "parse_win_reg",
    "parse_wine_reg",
    "format_win_reg",
    "format_wine_reg_patch",
    "merge_into_wine_reg_file",
    "diff_trees",
    "query_registry",
    "set_registry_online",
    "delete_registry_online",
    "export_registry",
    "import_registry_online",
    "sync_to_wine",
    "sync_from_wine",
    "apply_pending_sync",
    "get_pending_sync",
]
