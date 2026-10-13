"""Static extraction contract shared by the native analysis backends.

Addresses are canonical hexadecimal strings; function names are unique keys,
with native symbols retained in original_name. Backends never execute samples.
Only the owning thread calls a backend; model workers receive immutable facts.
"""

from contextlib import AbstractContextManager
from typing import Dict, List, Optional, Protocol, runtime_checkable

from clawmark.inputs import InputSnapshot
from clawmark.backends.errors import InvalidSettings


DEFAULT_BACKEND = "ghidra"
BACKENDS = ("radare2", "ghidra", "binaryninja")


@runtime_checkable
class InputPreparationBackend(Protocol):
    """Bind inputs before identity(); retain and verify all copies across closes."""

    def prepare_input(self, snapshot: InputSnapshot) -> AbstractContextManager: ...
    def verify_inputs(self) -> None: ...


@runtime_checkable
class EvidenceBackend(Protocol):
    """Optional static facts; unsupported backends report gaps, never empty proof."""

    def get_function_evidence(
        self, address: str, *, normalized: bool = False
    ) -> Dict: ...
    def get_type_layouts(self) -> Dict: ...


@runtime_checkable
class BackendHealth(Protocol):
    def is_alive(self) -> bool: ...


@runtime_checkable
class BackendFailure(Protocol):
    """Legacy boolean-returning adapters retain the failure at its boundary."""

    def raise_last_failure(self) -> None: ...


@runtime_checkable
class BackendMetrics(Protocol):
    def get_backend_metrics(self) -> Dict: ...


@runtime_checkable
class CompatibleExportBackend(Protocol):
    """Explicitly audited exporter upgrades may reuse unchanged native facts."""

    def compatible_export_identities(self, identity: Dict) -> List[Dict]: ...


@runtime_checkable
class SymbolBackend(Protocol):
    """Backends that can consume a debug symbol file report what they applied."""

    def get_symbol_provenance(self) -> Dict: ...


@runtime_checkable
class BinaryBackend(Protocol):
    def identity(self) -> Dict: ...
    def deadline(self, seconds: int = 60) -> AbstractContextManager: ...
    def open_binary(self, file_path: str, deep: bool = False) -> bool: ...
    def get_binary_info(self, file_path: str) -> Dict: ...
    def get_functions_list(self) -> List[Dict]: ...
    def get_imports(self) -> List[Dict]: ...
    def get_exports(self) -> List[Dict]: ...
    def get_strings(self) -> List[Dict]: ...
    def get_string_flag_map(self) -> Dict[str, str]: ...
    def get_detected_types(self) -> List[str]: ...
    def get_call_graph(self, functions: List[Dict]) -> Dict[str, List[str]]: ...
    def get_data_symbols(self) -> List[Dict]: ...
    def get_sections(self) -> List[Dict]: ...
    def read_bytes_at(self, address: str, size: int) -> str: ...
    def decompile_function(
        self, function_address: str, decompiler: str = "auto"
    ) -> str: ...
    def get_function_signature(self, function_address: str) -> str: ...
    @property
    def active_decompiler(self) -> str: ...
    def close(self) -> None: ...


def select_backend(name: str, decompiler: Optional[str]) -> str:
    """Require explicit radare2 selection for radare decompiler flags."""
    if name not in BACKENDS:
        raise InvalidSettings("Backend must be radare2, ghidra, or binaryninja")
    if name != "radare2" and decompiler is not None:
        raise InvalidSettings(
            "--decompiler requires --backend radare2; Ghidra is the default backend"
        )
    return name


def high_il_present(call: Dict) -> bool:
    """Read the common evidence field, including historical Ghidra packets."""
    return bool(call.get("high_il_present", call.get("high_pcode_present", False)))
