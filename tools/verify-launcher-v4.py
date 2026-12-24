"""Run new launcher's offline checks; no live account, network or GUI interaction."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile
p = argparse.ArgumentParser()
p.add_argument("launcher", type=Path)
args = p.parse_args()
exe = args.launcher.resolve(strict=True)
with tempfile.TemporaryDirectory(prefix="elf-v4-profile-") as profile:
    env = dict(os.environ, ELF_LAUNCHER_PROFILE_DIR=profile)
    for mode in ("--check-v4", "--check"):
        subprocess.run([str(exe), mode], check=True, timeout=60, env=env)
        print("PASS", mode)
    if list(Path(profile).iterdir()):
        raise RuntimeError("Self-check unexpectedly saved test user preferences")
print("PASS disposable profile unchanged; no account or game launched")
