"""PE startup naming needs loader metadata and corroborated native calls."""

import contextlib
import copy
import hashlib
import io
import json
import struct
import tempfile
import unittest
from pathlib import Path

from clawmark.backends.pe import pe_image_info
from clawmark.reconstruction.recovery import startup_parameter_renames, startup_roles
from clawmark.reconstruction.writer import Reconstructor, RenameMap
from tests.support import FakeBackend, codeview_pe


def pe_fixture(*, magic=0x20B, dll=False, entry=0x1000, executable=True):
    image = bytearray(codeview_pe(magic=magic))
    struct.pack_into("<H", image, 150, 0x2002 if dll else 2)
    optional = 152
    struct.pack_into("<I", image, optional + 16, entry)
    struct.pack_into(
        "<Q" if magic == 0x20B else "<I",
        image,
        optional + (24 if magic == 0x20B else 28),
        0,
    )
    struct.pack_into("<I", image, optional + 56, 0x2000)
    struct.pack_into("<H", image, optional + 68, 3)
    section = optional + (240 if magic == 0x20B else 224)
    struct.pack_into("<I", image, section + 36, 0x20000000 if executable else 0)
    return bytes(image)


def startup_body(name, address, code, targets):
    calls, tokens = [], []
    for index, (symbol, target, widths) in enumerate(targets):
        start = code.index(symbol + "(")
        site = hex(int(address, 0) + index + 1)
        calls.append(
            {
                "site": site,
                "target": target,
                "resolved_name": symbol,
                "certainty": "confirmed",
                "high_il_present": True,
                "external": target == "0x8000",
                "arguments": [{"size": width} for width in widths],
            }
        )
        tokens.append(
            {
                "site": site,
                "target": target,
                "source": symbol,
                "spans": [[start, start + len(symbol)]],
            }
        )
    info = {
        "name": name,
        "original_name": name,
        "address": address,
        "provenance": {"symbol_source": "ANALYSIS"},
    }
    return {
        "code": code,
        "address": address,
        "info": info,
        "evidence": {
            "source_sha256": hashlib.sha256(code.encode()).hexdigest(),
            "calls": calls,
            "source_calls": tokens,
        },
    }


def startup_fixture(wide=False):
    environment = (
        "__get_initial_wide_environment" if wide else "__get_initial_narrow_environment"
    )
    entry = startup_body(
        "entry",
        "0x1000",
        "void entry(void) { __scrt_common_main_seh(); }",
        [("__scrt_common_main_seh", "0x1100", [])],
    )
    crt = startup_body(
        "__scrt_common_main_seh",
        "0x1100",
        "int __scrt_common_main_seh(void) { " + environment + "(); "
        "int result = FUN_2000(argc, argv); __scrt_is_managed_app(); return result; }",
        [
            (environment, "0x8000", []),
            ("FUN_2000", "0x2000", [4, 8]),
            ("__scrt_is_managed_app", "0x8000", []),
        ],
    )
    main = startup_body(
        "fcn.2000", "0x2000", "int FUN_2000(int n, char **v) { return n; }", []
    )
    bodies = {"entry": entry, "crt": crt, "fcn.2000": main}
    return {
        "binary_info": {
            "format": "Portable Executable (PE)",
            "bits": 64,
            "entry_point": "0x1000",
            "entry_point_origin": "pe_header",
            "pe": {"subsystem": 3, "is_dll": False, "entry_rva": "0x1000"},
        },
        "functions": [body["info"] for body in bodies.values()],
        "bodies": bodies,
    }


class PeHeaderTests(unittest.TestCase):
    def test_rva_uses_actual_load_base_for_pe32_and_pe32_plus(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "image.bin"
            for magic in (0x10B, 0x20B):
                with self.subTest(magic=magic):
                    path.write_bytes(pe_fixture(magic=magic, dll=True))
                    info = pe_image_info(str(path), "0x400000")
                    self.assertEqual(info["entry_point"], "0x401000")
                    self.assertEqual(info["entry_point_origin"], "pe_header")
                    self.assertTrue(info["pe"]["is_dll"])

    def test_invalid_or_non_executable_entry_is_not_invented(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "image.bin"
            for content in (
                b"",
                b"not PE",
                pe_fixture()[:160],
                pe_fixture(entry=0),
                pe_fixture(entry=0x3000),
                pe_fixture(executable=False),
            ):
                path.write_bytes(content)
                self.assertIsNone(pe_image_info(str(path)).get("entry_point"))

    def test_pipeline_recovers_dll_entry_even_when_exports_were_ambiguous(self):
        class Backend(FakeBackend):
            def get_binary_info(self, source):
                return {
                    **super().get_binary_info(source),
                    "format": "Portable Executable (PE)",
                    "entry_point": None,
                    "image_base": "0x0",
                }

            def get_functions_list(self):
                return [
                    {
                        **super().get_functions_list()[0],
                        "name": "entry",
                        "original_name": "entry",
                    }
                ]

        with (
            tempfile.TemporaryDirectory() as directory,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            root = Path(directory)
            source, output = root / "input.bin", root / "out"
            source.write_bytes(pe_fixture(dll=True))
            backend = Backend(
                {
                    "0x1000": "int entry(void *param_1, int param_2, void *param_3) { return param_2; }"
                }
            )
            for resume in (False, True):
                owner = Reconstructor(backend, None)
                self.assertTrue(
                    owner.run(
                        str(source),
                        str(output),
                        resume=resume,
                        cache_dir=str(root / "cache"),
                        max_llm_calls=0,
                    )
                )
                manifest = json.loads((output / "MANIFEST.json").read_text())
                self.assertEqual(manifest["binary"]["entry_point"], "0x1000")
                self.assertEqual(manifest["binary"]["entry_point_origin"], "pe_header")
                self.assertEqual(manifest["functions"][0]["emitted_name"], "dll_entry")
                self.assertFalse(manifest["functions"][0]["renamed_by_ai"])
                self.assertEqual(
                    manifest["functions"][0]["native_role"]["role"], "dll_entry"
                )
                self.assertEqual(
                    manifest["functions"][0]["native_variable_renames"],
                    {
                        "param_1": "module_handle",
                        "param_2": "reason",
                        "param_3": "reserved",
                    },
                )
                self.assertEqual(manifest["functions"][0]["variable_renames"], {})
                code = (output / manifest["functions"][0]["source_file"]).read_text()
                self.assertIn(
                    "int dll_entry(void *module_handle, int reason, void *reserved)",
                    code,
                )
                self.assertIn("return reason;", code)
                from clawmark.validation.upload import validate_upload

                validate_upload(str(output), require_naming=True)


class PeStartupTests(unittest.TestCase):
    def test_optimized_main_is_the_call_whose_status_reaches_crt_return(self):
        source = (
            "int __scrt_common_main_seh(void) { __get_initial_narrow_environment(); "
            "get_argv(); get_argc(); unsigned long result = FUN_2000(); "
            "unsigned int status = (unsigned_int)result; is_managed(); "
            "__scrt_uninitialize_crt(1, 0); return status; }"
        )
        targets = [
            ("__get_initial_narrow_environment", "0x8000", []),
            ("get_argv", "0x8100", []),
            ("get_argc", "0x8200", []),
            ("FUN_2000", "0x2000", []),
            ("is_managed", "0x8300", []),
            ("__scrt_uninitialize_crt", "0x8400", [1, 1]),
        ]
        for mutation, accepted in (
            ("", True),
            ("status += 1; ", False),
            ("status = 0; ", False),
            ("use(&status); ", False),
            ("result = 0; ", True),
            ("++status; ", False),
        ):
            with self.subTest(mutation=mutation):
                extracted = startup_fixture()
                code = source.replace("return status;", mutation + "return status;")
                extracted["bodies"]["crt"] = startup_body(
                    "__scrt_common_main_seh", "0x1100", code, targets
                )
                roles = startup_roles(extracted)
                self.assertEqual("fcn.2000" in roles, accepted)
                if accepted:
                    self.assertEqual(
                        roles["fcn.2000"]["proof"], "returned_crt_exit_status"
                    )
        for code in (
            source.replace("unsigned int status", "result = 0; unsigned int status"),
            source.replace("FUN_2000();", "FUN_2000() + (1);"),
        ):
            extracted = startup_fixture()
            extracted["bodies"]["crt"] = startup_body(
                "__scrt_common_main_seh", "0x1100", code, targets
            )
            self.assertNotIn("fcn.2000", startup_roles(extracted))

    def test_startup_parameters_are_named_only_at_their_abi_positions(self):
        for role, source, expected in (
            (
                "driver_startup",
                "void f(long param_1) { use(param_1); }",
                {"param_1": "driver_object"},
            ),
            (
                "dll_entry",
                "int f(void *param_1, int param_2, void *param_3) { return param_2; }",
                {
                    "param_1": "module_handle",
                    "param_2": "reason",
                    "param_3": "reserved",
                },
            ),
            (
                "application_main",
                "void f(int param_1, long param_2) { use(param_2 + 8); }",
                {"param_1": "argc", "param_2": "argv"},
            ),
            ("driver_startup", "void f(long param_2) { use(param_2); }", {}),
            ("driver_startup", "void f(void) { int param_1; use(param_1); }", {}),
            (
                "driver_startup",
                "void f(long param_1) { long driver_object = param_1; }",
                {},
            ),
            ("pe_entry", "void f(long param_1) { use(param_1); }", {}),
        ):
            with self.subTest(role=role, source=source):
                names = startup_parameter_renames(
                    source, {"role": role, "origin": "pe_header"}
                )
                self.assertEqual(names, expected)

    def test_identical_narrow_and_wide_runtime_matches_preserve_ambiguity(self):
        extracted = startup_fixture()
        call = extracted["bodies"]["crt"]["evidence"]["calls"][0]
        call["resolved_name"] = "FID_conflict:_get_initial_narrow_environment"
        getter = startup_body(
            "environment_getter", "0x8000", "void environment_getter(void) {}", []
        )
        getter["info"]["aliases"] = [
            "_get_initial_narrow_environment",
            "_get_initial_wide_environment",
        ]
        extracted["bodies"]["getter"] = getter
        role = startup_roles(extracted)["fcn.2000"]
        self.assertEqual(role["role"], "application_main")
        self.assertEqual(role["main_variants"], ["main", "wmain"])

    def test_main_and_wmain_are_distinct_from_loader_startup(self):
        for wide, name in ((False, "main"), (True, "wmain")):
            with self.subTest(wide=wide):
                roles = startup_roles(startup_fixture(wide))
                self.assertEqual(roles["entry"]["role"], "pe_entry")
                self.assertEqual(roles["fcn.2000"]["role"], name)
                self.assertEqual(roles["fcn.2000"]["origin"], "native_crt_startup")
                names = RenameMap()
                names.add_function_rename("fcn.2000", name)
                self.assertFalse(names.should_rename_function("fcn.2000"))

    def test_main_needs_all_native_startup_evidence(self):
        for case in (
            "digest",
            "unreachable",
            "no_pcode",
            "wrong_target",
            "default_symbol",
            "argument_widths",
            "comment",
            "ambiguous",
        ):
            with self.subTest(case=case):
                extracted = startup_fixture()
                crt = extracted["bodies"]["crt"]
                if case == "digest":
                    crt["code"] += " "
                elif case == "unreachable":
                    extracted["bodies"]["entry"]["evidence"]["calls"] = []
                elif case == "no_pcode":
                    crt["evidence"]["calls"][1]["high_il_present"] = False
                elif case == "wrong_target":
                    crt["evidence"]["source_calls"][1]["target"] = "0x9999"
                elif case == "default_symbol":
                    crt["info"]["provenance"]["symbol_source"] = "DEFAULT"
                elif case == "argument_widths":
                    crt["evidence"]["calls"][1]["arguments"][0]["size"] = 8
                elif case == "comment":
                    crt["code"] = "/*" + crt["code"] + "*/"
                    crt["evidence"]["source_sha256"] = hashlib.sha256(
                        crt["code"].encode()
                    ).hexdigest()
                    for token in crt["evidence"]["source_calls"]:
                        token["spans"] = [
                            [start + 2, end + 2] for start, end in token["spans"]
                        ]
                elif case == "ambiguous":
                    call = copy.deepcopy(crt["evidence"]["calls"][1])
                    token = copy.deepcopy(crt["evidence"]["source_calls"][1])
                    call["site"] = token["site"] = "0x1190"
                    crt["evidence"]["calls"].append(call)
                    crt["evidence"]["source_calls"].append(token)
                self.assertEqual(set(startup_roles(extracted)), {"entry"})

    def test_dll_and_driver_startup_do_not_become_main(self):
        for driver, expected in ((False, "dll_entry"), (True, "driver_startup")):
            with self.subTest(driver=driver):
                extracted = startup_fixture()
                extracted["binary_info"]["pe"].update(
                    subsystem=1 if driver else 3, is_dll=True
                )
                extracted["imports"] = [{"library": "ntoskrnl.exe"}] if driver else []
                roles = startup_roles(extracted)
                self.assertEqual(set(roles), {"entry"})
                self.assertEqual(roles["entry"]["role"], expected)


if __name__ == "__main__":
    unittest.main()
