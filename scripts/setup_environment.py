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
    """Use the same readiness and isolated runtime checks as clawmark doctor."""
    from dotenv import load_dotenv
    from clawmark.diagnostics.service import DoctorOptions, diagnose, render_report

    print("\n🔍 Verifying installation...")
    load_dotenv(REPOSITORY / ".env")
    report = diagnose(DoctorOptions(backend=backend, probe=True))
    print(render_report(report))
    return report["exit_code"] == 0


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
