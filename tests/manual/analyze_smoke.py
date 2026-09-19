#!/usr/bin/env python3
"""
Manual integration smoke test; analyzes a static fixture using a real LLM.

Run explicitly with python -m tests.manual.analyze_smoke from the checkout.
This workflow can make paid model calls and is excluded from test discovery.
"""

import os
import sys
import tempfile
import subprocess


def create_test_c_program():
    """Create a simple C program with vulnerabilities for testing."""
    test_code = """
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// Vulnerable function - buffer overflow
void vulnerable_strcpy(char *input) {
    char buffer[50];
    strcpy(buffer, input);  // Vulnerability: no bounds checking
    printf("Buffer content: %s\\n", buffer);
}

// Vulnerable function - format string
void vulnerable_printf(char *user_input) {
    printf(user_input);  // Vulnerability: user-controlled format string
}

// Vulnerable function - use after free
void vulnerable_memory() {
    char *ptr = malloc(100);
    free(ptr);
    strcpy(ptr, "test");  // Vulnerability: use after free
}

// Function with integer overflow potential
void *vulnerable_malloc(size_t size, size_t count) {
    return malloc(size * count);  // Vulnerability: integer overflow
}

// Safe function for comparison
int safe_add(int a, int b) {
    return a + b;
}

// Main function
int main(int argc, char *argv[]) {
    printf("Test program for ClawMark analysis\\n");
    
    if (argc > 1) {
        vulnerable_strcpy(argv[1]);
        vulnerable_printf(argv[1]);
    }
    
    vulnerable_memory();
    
    void *ptr = vulnerable_malloc(100, 50);
    if (ptr) {
        free(ptr);
    }
    
    int result = safe_add(5, 10);
    printf("Safe calculation result: %d\\n", result);
    
    return 0;
}
"""
    return test_code


def compile_test_binary():
    """Compile the test C program."""
    try:
        # Create temporary directory
        temp_dir = tempfile.mkdtemp()
        source_file = os.path.join(temp_dir, "test_vulnerable.c")
        binary_file = os.path.join(temp_dir, "test_vulnerable.exe")

        # Write source code
        with open(source_file, "w") as f:
            f.write(create_test_c_program())

        # Try to compile with gcc
        try:
            subprocess.run(
                [
                    "gcc",
                    "-o",
                    binary_file,
                    source_file,
                    "-no-pie",
                    "-fno-stack-protector",  # Make it more vulnerable
                ],
                check=True,
                capture_output=True,
            )
            return binary_file
        except (subprocess.CalledProcessError, FileNotFoundError):
            pass

        # Try with different compiler names
        for compiler in ["cc", "clang"]:
            try:
                subprocess.run(
                    [
                        compiler,
                        "-o",
                        binary_file,
                        source_file,
                        "-no-pie",
                        "-fno-stack-protector",
                    ],
                    check=True,
                    capture_output=True,
                )
                return binary_file
            except (subprocess.CalledProcessError, FileNotFoundError):
                continue

        print("❌ No C compiler found. Please install gcc, clang, or cc")
        return None

    except Exception as e:
        print(f"❌ Failed to compile test binary: {e}")
        return None


def run_clawmark_test(binary_path):
    """Run ClawMark analysis on the test binary."""
    try:
        print("🧪 Running ClawMark analysis on test binary...")

        # Run analysis
        result = subprocess.run(
            [sys.executable, "-m", "clawmark", "analyze", binary_path],
            capture_output=False,
            text=True,
        )

        if result.returncode == 0:
            print("✅ Analysis completed successfully")

            # Export report
            print("📄 Exporting analysis report...")
            subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "clawmark",
                    "export",
                    binary_path,
                    "--output",
                    "test_analysis_report.json",
                ],
                capture_output=False,
            )

            # List binaries
            print("📋 Listing analyzed binaries...")
            subprocess.run(
                [sys.executable, "-m", "clawmark", "list"], capture_output=False
            )

        else:
            print("❌ Analysis failed")
            return False

        return True

    except Exception as e:
        print(f"❌ Test failed: {e}")
        return False


def main():
    """Main test function."""
    print("🧪 ClawMark Test Suite")
    print("=" * 40)

    # Compile test binary
    print("🔨 Compiling test binary with vulnerabilities...")
    binary_path = compile_test_binary()

    if not binary_path:
        print(
            "❌ Cannot create test binary. Please ensure you have a C compiler installed."
        )
        print("   On Ubuntu/Debian: sudo apt install gcc")
        print("   On macOS: xcode-select --install")
        print("   On Windows: Install MinGW or Visual Studio")
        sys.exit(1)

    print(f"✅ Test binary created: {binary_path}")

    # Run ClawMark test
    success = run_clawmark_test(binary_path)

    if success:
        print("\n🎉 Test completed successfully!")
        print("📊 Expected findings:")
        print("   • Buffer overflow in vulnerable_strcpy")
        print("   • Format string vulnerability in vulnerable_printf")
        print("   • Use-after-free in vulnerable_memory")
        print("   • Integer overflow in vulnerable_malloc")
        print("   • Safe function should have no vulnerabilities")

        if os.path.exists("test_analysis_report.json"):
            print("📄 Report saved: test_analysis_report.json")
    else:
        print("\n❌ Test failed")
        sys.exit(1)

    # Cleanup
    try:
        os.remove(binary_path)
        print("🧹 Cleaned up test binary")
    except OSError:
        pass


if __name__ == "__main__":
    main()
