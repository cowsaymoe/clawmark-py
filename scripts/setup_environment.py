#!/usr/bin/env python3
"""
Setup script for ClawMark - AI-Powered Binary Reverse Engineering Tool
"""

import argparse
import sys
import subprocess
import platform
from pathlib import Path

# This installer must also work before the package has been installed.
REPOSITORY = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPOSITORY / "src"))

from clawmark.backends.base import DEFAULT_BACKEND  # noqa: E402


def check_python_version() -> None:
    """Check if Python version is compatible."""
    if sys.version_info < (3, 9):
        print("❌ Python 3.9 or higher is required")
        sys.exit(1)
    print(f"✅ Python {sys.version.split()[0]} detected")


def install_radare2():
    """Install radare2 if not present."""
    try:
        subprocess.run(["r2", "-v"], capture_output=True, check=True)
        print("✅ radare2 is already installed")
        return True
    except (subprocess.CalledProcessError, FileNotFoundError):
        pass

    print("🔧 Installing radare2...")
    system = platform.system().lower()

    try:
        if system == "windows":
            print("📥 Please install radare2 manually:")
            print("   1. Download from: https://github.com/radareorg/radare2/releases")
            print("   2. Extract and add to PATH")
            print("   3. Or use chocolatey: choco install radare2")
            return False

        elif system == "darwin":  # macOS
            subprocess.run(["brew", "install", "radare2"], check=True)

        elif system == "linux":
            # Try different package managers
            try:
                subprocess.run(["apt-get", "install", "-y", "radare2"], check=True)
            except subprocess.CalledProcessError:
                try:
                    subprocess.run(["yum", "install", "-y", "radare2"], check=True)
                except subprocess.CalledProcessError:
                    try:
                        subprocess.run(
                            ["pacman", "-S", "--noconfirm", "radare2"], check=True
                        )
                    except subprocess.CalledProcessError:
                        print("❌ Could not install radare2 automatically")
                        print(
                            "   Please install radare2 manually for your distribution"
                        )
                        return False

        print("✅ radare2 installed successfully")
        return True

    except subprocess.CalledProcessError:
        print("❌ Failed to install radare2")
        return False


def install_python_dependencies():
    """Install Python dependencies."""
    print("📦 Installing Python dependencies...")

    try:
        subprocess.run(
            [sys.executable, "-m", "pip", "install", "-e", f"{REPOSITORY}[dev]"],
            check=True,
        )
        print("✅ Python dependencies installed successfully")
        return True

    except subprocess.CalledProcessError:
        print("❌ Failed to install Python dependencies")
        return False


def create_config_file():
    """Create configuration file."""
    env_file = REPOSITORY / ".env"
    example_file = REPOSITORY / ".env.example"

    if not env_file.exists() and example_file.exists():
        with open(example_file, "r") as src:
            content = src.read()

        with open(env_file, "w") as dst:
            dst.write(content)

        print("✅ Configuration file created (.env)")
        print("   💡 Edit .env to configure your settings")
    else:
        print("ℹ️  Configuration file already exists")


def verify_installation(backend: str = DEFAULT_BACKEND) -> bool:
    """Verify that everything is installed correctly."""
    print("\n🔍 Verifying installation...")

    # Check Python modules
    required_modules = [
        "r2pipe",
        "huggingface_hub",
        "sqlite3",
        "requests",
        "colorama",
        "tqdm",
        "dotenv",
    ]

    for module in required_modules:
        try:
            __import__(module)
            print(f"✅ {module} module available")
        except ImportError:
            print(f"❌ {module} module not available")
            return False

    if backend == "ghidra":
        from dotenv import load_dotenv
        from clawmark.backends.ghidra import GhidraBackend

        load_dotenv(REPOSITORY / ".env")
        try:
            adapter = GhidraBackend()
            adapter.identity()
            # Verify the native launcher/JDK in isolation without opening a binary.
            subprocess.run(
                [
                    sys.executable,
                    "-c",
                    "import sys; from pathlib import Path; import pyghidra; "
                    "pyghidra.start(install_dir=Path(sys.argv[1]))",
                    str(adapter.install_dir),
                ],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                check=True,
                timeout=60,
            )
        except (ValueError, OSError, subprocess.SubprocessError) as error:
            print(f"❌ Ghidra/PyGhidra verification failed: {error}")
            if isinstance(error, subprocess.CalledProcessError) and error.stderr:
                print(error.stderr.strip())
            print(
                "   Configure GHIDRA_INSTALL_DIR and a full JDK 21+; see docs/guides/GHIDRA.md"
            )
            return False
        print("✅ Headless Ghidra/PyGhidra is working")
        return True

    try:
        subprocess.run(["r2", "-v"], capture_output=True, check=True, timeout=10)
    except (OSError, subprocess.SubprocessError) as error:
        print(f"❌ radare2 verification failed: {error}")
        return False
    print("✅ radare2 is working")
    return True


def main() -> int:
    """Main setup function."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--backend",
        choices=("ghidra", "radare2"),
        default=DEFAULT_BACKEND,
        help=f"Backend to set up and verify (default: {DEFAULT_BACKEND})",
    )
    args = parser.parse_args()
    print("🚀 ClawMark Setup")
    print("=" * 40)

    # Check Python version
    check_python_version()

    # Ghidra and its JDK are installed separately; see docs/guides/GHIDRA.md.
    if args.backend == "radare2" and not install_radare2():
        print("\n❌ Setup failed; install radare2 and try again")
        return 1

    # Install Python dependencies
    if not install_python_dependencies():
        print("\n❌ Setup failed; check the dependency errors above")
        return 1

    # Create config file
    create_config_file()

    # Verify installation
    if not verify_installation(args.backend):
        print("\n❌ Setup incomplete; check the toolchain configuration above")
        return 1

    from clawmark.validation.target import find_clang

    clang = find_clang()
    if clang:
        subprocess.run([clang, "--version"], check=True, timeout=10)
    else:
        print("Clang is recommended for target-aware validation and AST evidence.")
        print(
            "Install clang, llvm, and lld using your system package manager, or set CLANG_PATH."
        )
        print(
            "GCC remains available for local syntax checks; unavailable AST evidence is reported."
        )

    print("\n🎉 Setup completed successfully!")
    print("\n📚 Quick start:")
    backend_flag = " --backend radare2" if args.backend == "radare2" else ""
    print(
        f"   python -m clawmark reconstruct /path/to/binary{backend_flag} "
        "--repair off --max-llm-calls 0"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
