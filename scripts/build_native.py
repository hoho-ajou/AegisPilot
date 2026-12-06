"""Build the compiled part of the guard (native/, module aegis_native, required) and put it in guard/.

  python3 scripts/build_native.py      # needs Rust's cargo; the module is built for the Python running this script

It writes native/src/tables.rs from this Python (gen_tables.py), builds native/ in release mode and copies the library
to guard/ as aegis_native.abi3.so (Linux, macOS) or aegis_native.pyd (Windows), where the guard imports it.
"""
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NATIVE = ROOT / "native"


def main() -> int:
    cargo = shutil.which("cargo")
    if cargo is None:
        print("cargo not found: install Rust (https://rustup.rs) and run this again", file=sys.stderr)
        return 1
    subprocess.run([sys.executable, str(NATIVE / "gen_tables.py")], check=True)
    env = dict(os.environ, PYO3_PYTHON=sys.executable)
    subprocess.run([cargo, "build", "--release"], cwd=NATIVE, env=env, check=True)
    out = NATIVE / "target" / "release"
    if sys.platform == "win32":
        lib, name = out / "aegis_native.dll", "aegis_native.pyd"
    elif sys.platform == "darwin":
        lib, name = out / "libaegis_native.dylib", "aegis_native.abi3.so"
    else:
        lib, name = out / "libaegis_native.so", "aegis_native.abi3.so"
    dst = ROOT / "guard" / name
    tmp = dst.with_suffix(dst.suffix + ".new")
    shutil.copyfile(lib, tmp)
    os.replace(tmp, dst)          # a running guard keeps the old file it loaded
    print(f"built {dst.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
