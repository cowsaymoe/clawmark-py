#!/usr/bin/env python3
"""
Setup script for ClawMark - AI-Powered Binary Reverse Engineering Tool
"""

import sys
import subprocess
import platform
from pathlib import Path


def check_python_version():
    """Check if Python version is compatible."""
    if sys.version_info < (3, 8):
        print("❌ Python 3.8 or higher is required")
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
            [sys.executable, "-m", "pip", "install", "-r", "requirements.txt"],
            check=True,
        )
        print("✅ Python dependencies installed successfully")
        return True

    except subprocess.CalledProcessError:
        print("❌ Failed to install Python dependencies")
        return False


def create_config_file():
    """Create configuration file."""
    env_file = Path(".env")
    example_file = Path(".env.example")

    if not env_file.exists() and example_file.exists():
        with open(example_file, "r") as src:
            content = src.read()

        with open(env_file, "w") as dst:
            dst.write(content)

        print("✅ Configuration file created (.env)")
        print("   💡 Edit .env to configure your settings")
    else:
        print("ℹ️  Configuration file already exists")


def verify_installation():
    """Verify that everything is installed correctly."""
    print("\n🔍 Verifying installation...")

    # Check radare2
    try:
        result = subprocess.run(["r2", "-v"], capture_output=True, text=True)
        if result.returncode == 0:
            print("✅ radare2 is working")
        else:
            print("❌ radare2 verification failed")
            return False
    except FileNotFoundError:
        print("❌ radare2 not found in PATH")
        return False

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

    return True


def main():
    """Main setup function."""
    print("🚀 ClawMark Setup")
    print("=" * 40)

    # Check Python version
    check_python_version()

    # Install radare2
    r2_success = install_radare2()

    # Install Python dependencies
    py_success = install_python_dependencies()

    # Create config file
    create_config_file()

    # Verify installation
    if r2_success and py_success:
        if verify_installation():
            print("\n🎉 Setup completed successfully!")
            print("\n📚 Quick start:")
            print("   python clawmark.py analyze /path/to/binary")
            print("   python clawmark.py list")
            print("   python clawmark.py export /path/to/binary")
        else:
            print("\n⚠️  Setup completed with warnings")
            print("   Some components may not work correctly")
    else:
        print("\n❌ Setup failed")
        print("   Please check the errors above and try again")


if __name__ == "__main__":
    main()
