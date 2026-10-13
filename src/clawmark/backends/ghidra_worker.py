"""Headless PyGhidra worker. Only this subprocess imports Java/Ghidra modules."""

from contextlib import ExitStack, contextmanager
import fcntl
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import traceback
from typing import Dict, Iterator, List

from clawmark.inputs import InputCorruptError, verify_input
from clawmark.backends.errors import (
    InvalidSettings,
    UnsupportedOperation,
    failure_details,
)

from clawmark.reconstruction.store import atomic_json
from clawmark.reconstruction.writer import (
    BUILTIN_TYPE_NAMES,
    _masked_c_syntax,
    dedupe_type_definitions,
)
from clawmark.backends.ghidra_evidence import (
    address_offset,
    address_text,
    c_declaration,
    function_evidence,
    type_layouts,
)
from clawmark.backends.ghidra_decompile import decompile_with_stack_recovery


def verify_request_inputs(request: Dict) -> Dict:
    """Reject corrupt copies before JVM startup/import or analysis publication."""
    record = request.get("input_verification")
    if not isinstance(record, dict) or not isinstance(record.get("binary"), dict):
        raise InputCorruptError("Ghidra open requires verified input identities")
    verify_input(Path(request["source"]), record["binary"])
    symbol_file = request.get("symbol_file")
    symbol_identity = record.get("symbol_file")
    if bool(symbol_file) != isinstance(symbol_identity, dict):
        raise InputCorruptError("Ghidra symbol path and verification identity disagree")
    if symbol_file:
        verify_input(Path(symbol_file), symbol_identity)
    return record


@contextmanager
def project_location(directory: Path) -> Iterator[Path]:
    """Expose a cache through a path accepted by Ghidra's project locator.

    Ghidra rejects hidden path components and some otherwise valid filesystem
    characters. A temporary symlink keeps project data and locks in the real
    cache, including when the cache's parent directory is itself hidden.
    """
    from ghidra.framework.model import ProjectLocator
    from java.lang import IllegalArgumentException

    try:
        ProjectLocator(str(directory), "program")
    except IllegalArgumentException:
        pass
    else:
        yield directory
        return

    # TMPDIR can have the same naming problem as the cache. Validate it with
    # Ghidra's own rules, then try the standard POSIX temporary directories.
    for parent in dict.fromkeys((tempfile.gettempdir(), "/tmp", "/var/tmp")):
        try:
            ProjectLocator(parent, "program")
        except IllegalArgumentException:
            continue
        try:
            temporary = tempfile.TemporaryDirectory(
                prefix="clawmark-ghidra-", dir=parent
            )
        except OSError:
            continue
        with temporary as root:
            location = Path(root) / "project"
            location.symlink_to(directory, target_is_directory=True)
            # Do not resolve the symlink: Ghidra must see the valid alias path.
            yield location
            return

    raise RuntimeError(
        "Cannot create a Ghidra project alias; set TMPDIR to a writable directory "
        "whose path has no hidden components or Ghidra-restricted characters"
    )


def split_type_definitions(text: str) -> List[str]:
    """Keep top-level declarations, directives, and trailing native annotations."""
    masked = _masked_c_syntax(text)
    definitions = []
    depth, start, index, line_start = 0, 0, 0, 0
    while index < len(masked):
        char = masked[index]
        if char == "#" and depth == 0 and not masked[line_start:index].strip():
            prefix = text[start:index].strip()
            if prefix:
                definitions.append(prefix)
            end = index
            while True:
                newline = masked.find("\n", end)
                if newline < 0:
                    end = len(masked)
                    break
                end = newline + 1
                if not masked[index:newline].rstrip("\r").endswith("\\"):
                    break
            definitions.append(text[index:end].strip())
            start = index = line_start = end
            continue
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
        elif char == ";" and depth == 0:
            definitions.append(text[start : index + 1].strip())
            start = index + 1
        if char == "\n":
            line_start = index + 1
        index += 1
    remainder = text[start:].strip()
    if remainder:
        definitions.append(remainder)
    return definitions


def elf_loader_args(source: str) -> Dict[str, str]:
    """Keep zero-based ELF shared objects/PIEs at their linked addresses.

    Ghidra otherwise introduces a synthetic load bias. On some C++ ELFs that
    corrupts exception-derived function boundaries and makes data look like
    code. Let Ghidra's ELF parser establish the preferred base; relocatable
    objects and images linked at a nonzero base retain native loader defaults.
    """
    with open(source, "rb") as handle:
        if handle.read(4) != b"\x7fELF":
            return {}

    from ghidra.app.util.bin import RandomAccessByteProvider
    from ghidra.app.util.bin.format.elf import ElfHeader
    from ghidra.app.util.opinion import Loader
    from java.io import File

    provider = RandomAccessByteProvider(File(source))
    try:
        header = ElfHeader(provider, None)
        if header.isSharedObject() and header.findImageBase() == 0:
            return {str(Loader.COMMAND_LINE_ARG_PREFIX) + "-imagebase": "0"}
        return {}
    finally:
        provider.close()


# Ghidra's own PDB search consults the executable's directory and a configured
# symbol server. ClawMark resolves, downloads, caches, and identity-verifies the
# file itself, so the worker pins exactly that one file.
PDB_ANALYZER = "PDB Universal"
PDB_ENABLED = PDB_ANALYZER


def apply_symbol_file(options, program, symbol_file: str) -> None:
    """Pin one already-verified PDB to this program's analysis.

    A release Ghidra registers no force-load analysis option; the supported way
    to bind a specific file is the analyzer's static setter, which the class
    documents for exactly this use. Only the analyzer's enablement is a real
    option, and it is set through the options object rather than merged into the
    configured analysis options, because the PDB analyzer registers nothing for
    non-PE programs and every ELF run would then fail the unknown-option check.

    A missing analyzer is fatal: caching an unsymbolized project under an
    identity that claims a symbol file was applied is worse than applying none.
    """
    from ghidra.app.plugin.core.analysis import PdbUniversalAnalyzer
    from java.io import File

    if not options.contains(PDB_ENABLED):
        raise RuntimeError(f"This program has no PDB analyzer option {PDB_ENABLED}")
    options.setBoolean(PDB_ENABLED, True)
    # The cache is not one of Ghidra's configured symbol stores, so a file taken
    # from it counts as untrusted. Its GUID was matched against the binary
    # before the worker received the path, which is the check that matters.
    PdbUniversalAnalyzer.setAllowUntrustedOption(program, True)
    PdbUniversalAnalyzer.setPdbFileOption(program, File(symbol_file))


def configure_symbol_file(options, program, symbol_file: str | None) -> None:
    """Prevent native PDB discovery from bypassing the selected symbol policy."""
    # The legacy analyzer can load a different PDB via native/user settings.
    # Only the universal analyzer receives our verified, force-loaded input.
    if options.contains("PDB"):
        options.setBoolean("PDB", False)
    if symbol_file is not None:
        apply_symbol_file(options, program, symbol_file)
    elif options.contains(PDB_ENABLED):
        options.setBoolean(PDB_ENABLED, False)


def elf_entry_point(source: str, program) -> str | None:
    """Read the ELF startup address, applying the actual native load bias.

    AArch64 does not label startup with the x86 ``processEntry`` convention.
    Exported functions and init/fini routines are also external entry points,
    so neither their number nor their names identify the executable entry.
    """
    from ghidra.app.util.bin import RandomAccessByteProvider
    from ghidra.app.util.bin.format.elf import ElfHeader
    from java.io import File

    provider = RandomAccessByteProvider(File(source))
    try:
        header = ElfHeader(provider, None)
        entry = int(header.e_entry()) & ((1 << 64) - 1)
        if not entry or not (header.isExecutable() or header.isSharedObject()):
            return None
        linked_base = int(header.findImageBase()) & ((1 << 64) - 1)
        loaded_entry = address_offset(program.getImageBase()) + entry - linked_base
        space = program.getAddressFactory().getDefaultAddressSpace()
        address = space.getAddress(hex(loaded_entry))
        block = program.getMemory().getBlock(address)
        if block is None or not block.isExecute():
            return None
        return address_text(address)
    finally:
        provider.close()


class GhidraSession:
    def __init__(self):
        self.resources = ExitStack()
        self.program = None
        self.decompiler = None
        self.source = None
        self.native_returns = {}

    def open(self, request: Dict) -> Dict:
        input_verification = verify_request_inputs(request)
        import pyghidra

        directory = Path(request["project_dir"]).resolve()
        directory.mkdir(parents=True, exist_ok=True)
        lock = self.resources.enter_context((directory / "writer.lock").open("a"))
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise RuntimeError(
                "This native Ghidra project already has a writer"
            ) from error

        pyghidra.start(install_dir=Path(request["install_dir"]))
        # ExitStack closes the program/project before removing the path alias.
        location = self.resources.enter_context(project_location(directory))
        project = self.resources.enter_context(
            pyghidra.open_project(str(location), "program", create=True)
        )
        import_record = directory / "input-verification.json"
        if (
            import_record.exists()
            and json.loads(import_record.read_text()) != input_verification
        ):
            raise InputCorruptError(
                "Native Ghidra project input identities do not match"
            )
        if project.getProjectData().getFile("/binary") is None:
            loader = (
                pyghidra.program_loader()
                .project(project)
                .source(request["source"])
                .name("binary")
            )
            for name, value in elf_loader_args(request["source"]).items():
                loader.addLoaderArg(name, value)
            with loader.load() as loaded:
                verify_request_inputs(request)
                # Bind the verified in-memory import before saving it. A crash
                # between these writes may leave no program, but never a saved
                # program with no input record. Analysis has its own marker.
                atomic_json(import_record, input_verification)
                loaded.save(pyghidra.task_monitor())
        elif not import_record.exists():
            raise InputCorruptError(
                "Native Ghidra project has no verified import record"
            )
        program = self.resources.enter_context(
            pyghidra.program_context(project, "/binary")
        )
        self.program = program
        self.source = request["source"]
        self.directory = directory
        marker = directory / "analysis-complete.json"
        cached_analysis = marker.exists()
        if (
            cached_analysis
            and json.loads(marker.read_text()).get("input_verification")
            != input_verification
        ):
            raise InputCorruptError(
                "Cached Ghidra analysis has different input identities"
            )
        analysis_started = time.monotonic()
        if not marker.exists():
            with pyghidra.transaction(program, "ClawMark analysis configuration"):
                options = pyghidra.analysis_properties(program)
                for key, value in request["options"].items():
                    if not options.contains(key):
                        raise InvalidSettings(f"Unknown Ghidra analysis option: {key}")
                    if type(value) is bool:
                        options.setBoolean(key, value)
                    elif type(value) is int:
                        options.setInt(key, value)
                    else:
                        options.setString(key, value)
                if request.get("symbol_file"):
                    verify_request_inputs(request)
                configure_symbol_file(options, program, request.get("symbol_file"))
            started = time.monotonic()
            seconds = request["analysis_timeout"]
            log = pyghidra.analyze(program, pyghidra.task_monitor(seconds))
            # PyGhidra also cancels its monitor on successful completion, so
            # monitor.isCancelled() alone cannot distinguish a timeout.
            if time.monotonic() - started >= seconds:
                raise TimeoutError("Native analysis reached its deadline")
            from clawmark.backends.ghidra_recovery import recover_tail_returns

            with pyghidra.transaction(program, "ClawMark native tail return recovery"):
                recovered = recover_tail_returns(
                    program, pyghidra.task_monitor(seconds)
                )
            verify_request_inputs(request)
            program.save("ClawMark static analysis", pyghidra.task_monitor())
            (directory / "analysis.log").write_text(str(log), encoding="utf-8")
            atomic_json(
                marker,
                {
                    "completed": True,
                    "analysis_seconds": time.monotonic() - started,
                    "tail_returns": recovered,
                    "input_verification": input_verification,
                },
            )
        self.native_returns = {
            item["address"]: item
            for item in json.loads(marker.read_text(encoding="utf-8")).get(
                "tail_returns", []
            )
        }

        from ghidra.app.decompiler import DecompInterface, DecompileOptions

        self.decompiler = DecompInterface()
        options = DecompileOptions()
        options.grabFromProgram(program)
        # Preserve the native convention in provenance; custom convention names
        # such as processEntry are not C type specifiers.
        options.setConventionPrint(False)
        self.decompiler.setOptions(options)
        self.decompiler.toggleCCode(True)
        self.decompiler.toggleSyntaxTree(True)
        if not self.decompiler.openProgram(program):
            raise RuntimeError(str(self.decompiler.getLastMessage()))
        result = self.metadata()
        verify_request_inputs(request)
        result["input_verification"] = input_verification
        result["native_metrics"] = {
            "native_cache_hit": cached_analysis,
            "analysis_seconds": 0.0
            if cached_analysis
            else json.loads(marker.read_text())["analysis_seconds"],
            "analysis_and_metadata_seconds": time.monotonic() - analysis_started,
        }
        return result

    def metadata(self) -> Dict:
        from ghidra.program.model.data import StringDataInstance
        from ghidra.program.model.symbol import SourceType
        from ghidra.util.task import TaskMonitor

        program = self.program
        address_space = program.getAddressFactory().getDefaultAddressSpace()
        manager = program.getFunctionManager()
        functions, native = [], {}
        used = set()
        for function in manager.getFunctions(True):
            entry = function.getEntryPoint()
            address = address_text(entry)
            original = str(function.getName())
            source = str(function.getSymbol().getSource())
            base = (
                f"fcn.{int(address, 16):08x}"
                if function.getSymbol().getSource() == SourceType.DEFAULT
                else original
            )
            name = base if base not in used else f"{base}__at_{int(address, 16):08x}"
            used.add(name)
            target = function.getThunkedFunction(True) if function.isThunk() else None
            bookmarks = [
                {"category": str(mark.getCategory()), "comment": str(mark.getComment())}
                for mark in program.getBookmarkManager().getBookmarks(entry)
            ]
            record = {
                "name": name,
                "original_name": original,
                "aliases": [
                    str(symbol.getName())
                    for symbol in program.getSymbolTable().getSymbols(entry)
                ],
                "address": address,
                "offset": int(address, 16),
                "size": int(function.getBody().getNumAddresses()),
                "ranges": [
                    {
                        "start": address_text(span.getMinAddress()),
                        "end": hex(address_offset(span.getMaxAddress()) + 1),
                    }
                    for span in function.getBody().getAddressRanges()
                ],
                "is_import": bool(target is not None and target.isExternal()),
                "is_thunk": bool(function.isThunk()),
                "thunk_target": {
                    "name": str(target.getName()),
                    "address": address_text(target.getEntryPoint()),
                    "external": bool(target.isExternal()),
                }
                if target is not None
                else None,
                "signature": str(function.getPrototypeString(True, False)),
                "provenance": {
                    "symbol_source": source,
                    "namespace": str(function.getParentNamespace()),
                    "bookmarks": bookmarks,
                    "signature_source": str(function.getSignatureSource()),
                    "calling_convention": str(function.getCallingConventionName()),
                    **(
                        {"native_return": self.native_returns[address]}
                        if address in self.native_returns
                        else {}
                    ),
                },
            }
            functions.append(record)
            native[address] = function
        by_address = {item["address"]: item["name"] for item in functions}
        calls = {}
        for item in functions:
            calls[item["name"]] = sorted(
                {
                    by_address[address_text(callee.getEntryPoint())]
                    for callee in native[item["address"]].getCalledFunctions(
                        TaskMonitor.DUMMY
                    )
                    if address_text(callee.getEntryPoint()) in by_address
                }
            )
        imports = [
            {
                "name": str(function.getName()),
                "signature": c_declaration(
                    function.getSignature(), str(function.getName())
                ),
                "library": str(function.getParentNamespace()),
                "signature_source": str(function.getSignatureSource()),
            }
            for function in manager.getExternalFunctions()
        ]
        exports = [
            {
                "name": str(symbol.getName()),
                "vaddr": address_offset(symbol.getAddress()),
            }
            for symbol in program.getSymbolTable().getAllSymbols(True)
            if symbol.isExternalEntryPoint()
        ]
        sections = [
            {
                "name": str(block.getName()),
                "vaddr": address_offset(block.getStart()),
                "size": int(block.getSize()),
                "vsize": int(block.getSize()),
                "initialized": bool(block.isInitialized()),
                "read": bool(block.isRead()),
                "write": bool(block.isWrite()),
                "execute": bool(block.isExecute()),
            }
            for block in program.getMemory().getBlocks()
            if block.getStart().getAddressSpace() == address_space
        ]
        strings, data_symbols = [], []
        for data in program.getListing().getDefinedData(True):
            # Ghidra also models ELF/PE file headers in the OTHER space. Their
            # offsets are file metadata, not program global-memory addresses.
            if data.getAddress().getAddressSpace() != address_space:
                continue
            symbol = data.getPrimarySymbol()
            name = str(symbol.getName()) if symbol else ""
            block = program.getMemory().getBlock(data.getAddress())
            address = address_offset(data.getAddress())
            if StringDataInstance.isString(data):
                instance = StringDataInstance.getStringDataInstance(data)
                value = instance.getStringValue()
                if value is not None:
                    strings.append(
                        {
                            "name": name,
                            "string": str(value),
                            "vaddr": address,
                            "length": int(data.getLength()),
                            "section": str(block.getName()) if block else "",
                        }
                    )
            elif (
                name
                and block is not None
                and block.isInitialized()
                and not block.isExecute()
            ):
                data_symbols.append(
                    {
                        "name": name,
                        "vaddr": address,
                        "size": int(data.getLength()),
                        "type": str(data.getDataType().getName()),
                    }
                )
        language = program.getLanguage()
        # Exported data and public APIs are also "external entry points" in
        # Ghidra. Enumeration order does not identify the process startup.
        entries = {
            address_text(address)
            for address in program.getSymbolTable().getExternalEntryPointIterator()
            if address.getAddressSpace() == address_space
            and program.getMemory().getBlock(address) is not None
            and program.getMemory().getBlock(address).isExecute()
        }
        startup = {
            item["address"]
            for item in functions
            if item["address"] in entries
            and item["provenance"]["calling_convention"] == "processEntry"
        }
        entry_candidates = startup or entries
        entry_point = (
            next(iter(entry_candidates)) if len(entry_candidates) == 1 else None
        )
        entry_origin = "native_entrypoint" if entry_point else None
        if self.source and "elf" in str(program.getExecutableFormat()).lower():
            entry_point = elf_entry_point(self.source, program)
            entry_origin = "elf_header" if entry_point else None
        return {
            "binary_info": {
                "architecture": str(language.getProcessor()),
                "bits": int(language.getLanguageDescription().getSize()),
                "endianness": "big" if language.isBigEndian() else "little",
                "format": str(program.getExecutableFormat()),
                "language_id": str(program.getLanguageID()),
                "compiler_spec": str(program.getCompilerSpec().getCompilerSpecID()),
                "abi": {
                    "pointer_size": int(
                        program.getDataTypeManager()
                        .getDataOrganization()
                        .getPointerSize()
                    ),
                    "long_size": int(
                        program.getDataTypeManager().getDataOrganization().getLongSize()
                    ),
                    "int_size": int(
                        program.getDataTypeManager()
                        .getDataOrganization()
                        .getIntegerSize()
                    ),
                },
                "image_base": address_text(program.getImageBase()),
                "entry_point": entry_point,
                "entry_point_origin": entry_origin,
            },
            "functions": functions,
            "imports": imports,
            "exports": exports,
            "strings": strings,
            "str_map": {},
            "data_symbols": data_symbols,
            "sections": sections,
            "call_graph": calls,
            "types": self.recovered_types(),
            "layouts": type_layouts(program),
        }

    def recovered_types(self) -> List[str]:
        from ghidra.program.model.data import DataTypeWriter
        from ghidra.util.task import TaskMonitor
        from java.io import StringWriter

        output = StringWriter()
        manager = self.program.getDataTypeManager()
        DataTypeWriter(manager, output).write(manager, TaskMonitor.DUMMY)
        text = str(output.toString())
        (self.directory / "recovered-types.h").write_text(text, encoding="utf-8")
        return dedupe_type_definitions(
            split_type_definitions(text), reserved_identifiers=BUILTIN_TYPE_NAMES
        )

    def decompile(self, address: str, seconds: int, normalized: bool = False) -> Dict:
        from ghidra.util.task import TaskMonitor

        location = (
            self.program.getAddressFactory()
            .getDefaultAddressSpace()
            .getAddress(address)
        )
        function = self.program.getFunctionManager().getFunctionAt(location)
        if function is None:
            raise ValueError(f"No function at {address}")
        if normalized:
            self.decompiler.setSimplificationStyle("normalize")
        try:
            result, recovery = decompile_with_stack_recovery(
                self.decompiler, function, seconds, TaskMonitor.DUMMY
            )
        finally:
            if normalized:
                self.decompiler.setSimplificationStyle("decompile")
        if not result.decompileCompleted():
            raise RuntimeError(str(result.getErrorMessage()))
        output = result.getDecompiledFunction()
        if output is None and not normalized:
            raise RuntimeError("Decompiler returned no C")
        code = str(output.getC()) if output is not None else ""
        evidence = function_evidence(
            self.program, function, result, normalized=normalized, source=code
        )
        if recovery:
            evidence["decompilation_recovery"] = recovery
        return {
            "code": code,
            "signature": str(output.getSignature())
            if output is not None
            else str(function.getPrototypeString(True, False)),
            "warnings": str(result.getErrorMessage()),
            "evidence": evidence,
        }

    def read_bytes(self, address: str, size: int) -> str:
        from jpype import JArray, JByte

        if not 0 < size <= 65536:
            raise ValueError("Invalid static memory read")
        location = (
            self.program.getAddressFactory()
            .getDefaultAddressSpace()
            .getAddress(address)
        )
        buffer = JArray(JByte)(size)
        count = self.program.getMemory().getBytes(location, buffer)
        if count != size:
            raise ValueError("Incomplete memory read")
        return bytes(int(value) & 255 for value in buffer).hex()

    def close(self):
        if self.decompiler is not None:
            self.decompiler.dispose()
            self.decompiler = None
        self.resources.close()
        self.program = None


def main():
    # Java/native libraries can write directly to fd 1. Reserve a protocol fd
    # before redirecting all incidental stdout to the worker's diagnostic log.
    protocol = os.fdopen(
        os.dup(sys.stdout.fileno()), "w", encoding="utf-8", buffering=1
    )
    os.dup2(sys.stderr.fileno(), sys.stdout.fileno())
    sys.stdout = sys.stderr
    session = GhidraSession()
    try:
        for line in sys.stdin:
            request = json.loads(line)
            operation = request.get("operation")
            try:
                if operation == "open":
                    result = session.open(request)
                elif operation == "decompile":
                    result = session.decompile(
                        request["address"],
                        request["seconds"],
                        request.get("normalized", False),
                    )
                elif operation == "read_bytes":
                    result = session.read_bytes(request["address"], request["size"])
                elif operation == "close":
                    session.close()
                    result = True
                else:
                    raise UnsupportedOperation("Unknown worker operation")
                response = {"id": request["id"], "result": result}
            except Exception as error:
                traceback.print_exc(file=sys.stderr)
                response = {
                    "id": request["id"],
                    "error": f"{type(error).__name__}: {error}",
                    "failure": failure_details(error),
                }
            protocol.write(json.dumps(response, ensure_ascii=False) + "\n")
            if operation == "close":
                break
    finally:
        session.close()
        protocol.close()


if __name__ == "__main__":
    main()
