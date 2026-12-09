"""Check exact rebuild bytes using two clean source, Cargo and target layouts.

Usage: python3 rebuild_test.py CARGO_CACHE NEW_OUTPUT_DIRECTORY
The cache is copied, never modified. Build logs and artifacts remain in output.
"""

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys


def main():
    cache, output = map(lambda value: Path(value).resolve(), sys.argv[1:])
    output.mkdir()
    fixture = Path(__file__).resolve().parent
    expected = (fixture.parent / "plugin.wasm").read_bytes()
    results = []
    binaries = []
    for name in ("short", "a different layout/with longer paths"):
        layout = output / name
        source = layout / "source with spaces"
        home = layout / "caller/cargo cache"
        target = layout / "caller/build target"
        caller = layout / "caller/work"
        caller.mkdir(parents=True)
        shutil.copytree(fixture, source, ignore=shutil.ignore_patterns("target", "__pycache__"))
        shutil.copytree(cache / "registry", home / "registry")
        env = os.environ | {"CARGO_HOME": "../cargo cache", "CARGO_NET_OFFLINE": "true"}
        command = ["sh", str(source / "rebuild.sh"), "../build target"]
        with (layout / "build.log").open("w") as log:
            subprocess.run(command, cwd=caller, env=env, stdout=log, stderr=subprocess.STDOUT, check=True)
        binary = (target / "wasm32-unknown-unknown/release/format_fixture.wasm").read_bytes()
        binaries.append(binary)
        prefixes = [str(path) for path in (source, home, target, Path.home())]
        results.append({
            "command": command,
            "cwd": str(caller),
            "cargo_home": env["CARGO_HOME"],
            "sha256": hashlib.sha256(binary).hexdigest(),
            "size": len(binary),
            "equals_committed": binary == expected,
            "machine_prefixes": [path for path in prefixes if path.encode() in binary],
        })
    report = {"builds": results, "equal_layouts": binaries[0] == binaries[1]}
    (output / "result.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    assert report["equal_layouts"], "build bytes depend on layout"
    assert all(not result["machine_prefixes"] for result in results), "machine path embedded"
    assert all(result["equals_committed"] for result in results), "committed artifact differs"


if __name__ == "__main__":
    main()
