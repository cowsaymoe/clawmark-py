"""Exercise installed commands and checkout launchers from unrelated directories."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


REPOSITORY = Path(__file__).resolve().parents[1]


class EntryPointTests(unittest.TestCase):
    def run_command(self, command, directory, env=None):
        result = subprocess.run(
            command,
            cwd=directory,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        return result.stdout

    def test_reconstruction_help_through_all_launchers(self):
        launchers = (
            [sys.executable, "-m", "clawmark"],
            [sys.executable, str(REPOSITORY / "clawmark.py")],
            [str(Path(sys.executable).with_name("clawmark"))],
        )
        with tempfile.TemporaryDirectory() as directory:
            for launcher in launchers:
                with self.subTest(launcher=launcher):
                    help_text = self.run_command(
                        [*launcher, "reconstruct", "--help"], directory
                    )
                    for option in ("--backend", "--plan-only", "--max-llm-calls"):
                        self.assertIn(option, help_text)

    def test_checkout_launcher_does_not_shadow_package_imports(self):
        script = (
            "import clawmark; from clawmark.reconstruction.writer import Reconstructor; "
            "print(clawmark.__file__)"
        )
        with tempfile.TemporaryDirectory() as directory:
            for location in (REPOSITORY, directory):
                with self.subTest(location=location):
                    imported = self.run_command(
                        [sys.executable, "-c", script], location
                    ).strip()
                    self.assertEqual(Path(imported).name, "__init__.py")
                    self.assertEqual(Path(imported).parent.name, "clawmark")

    def test_utility_console_commands(self):
        with tempfile.TemporaryDirectory() as directory:
            for command in ("clawmark-db", "clawmark-quality"):
                with self.subTest(command=command):
                    self.assertIn(
                        "usage:",
                        self.run_command(
                            [str(Path(sys.executable).with_name(command)), "--help"],
                            directory,
                        ),
                    )

    def test_installed_cli_reads_configuration_from_working_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            database = root / "configured.db"
            (root / ".env").write_text(
                f"DATABASE_PATH={database}\nAI_PROVIDER=not-a-provider\n",
                encoding="utf-8",
            )
            environment = os.environ.copy()
            for key in ("DATABASE_PATH", "AI_PROVIDER", "PYTHON_DOTENV_DISABLED"):
                environment.pop(key, None)
            self.run_command(
                [sys.executable, "-m", "clawmark", "list"], root, environment
            )
            self.assertTrue(database.is_file())
            self.assertFalse((root / "binary_analysis.db").exists())
            self.assertTrue((root / "clawmark.log").is_file())

    def test_setup_help_works_before_package_or_dependencies_are_installed(self):
        with tempfile.TemporaryDirectory() as directory:
            help_text = self.run_command(
                [
                    sys.executable,
                    "-I",
                    "-S",
                    str(REPOSITORY / "scripts/setup_environment.py"),
                    "--help",
                ],
                directory,
            )
            self.assertIn("default: ghidra", help_text)


if __name__ == "__main__":
    unittest.main()
