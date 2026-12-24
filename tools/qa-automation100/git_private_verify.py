"""Resolve the existing checkout Git metadata (normal clone or real worktree)."""
from pathlib import Path
import os
import subprocess as sp

def private_verify_root(checkout, create=False):
    root=Path(checkout).resolve(strict=True)
    env={k:v for k,v in os.environ.items() if not k.upper().startswith("GIT_")}
    def git(*args):
        return Path(sp.check_output(["git","-C",str(root),*args],env=env,text=True,encoding="utf-8").strip()).resolve(strict=True)
    if git("rev-parse","--show-toplevel")!=root:raise RuntimeError("Not the exact independent checkout root")
    meta=git("rev-parse","--absolute-git-dir")
    common=git("rev-parse","--path-format=absolute","--git-common-dir")
    if meta!=common and meta.parent!=common/"worktrees":raise RuntimeError("Unrecognized worktree Git metadata")
    base=meta/"verify"
    if create:base.mkdir(exist_ok=True)
    if not base.is_dir() or base.resolve(strict=True)!=base:raise RuntimeError("Actual private Git verification directory missing or redirected")
    return base
