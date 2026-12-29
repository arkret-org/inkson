"""Coordinate browser builds using the actual Cargo workspace and output paths."""
from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import time

from sdk_registry import PROJECT_ROOT, SPEC_REGISTRY, build_directories, watched_files


@contextmanager
def exclusive_build(path):
    """The OS releases the lock when a build crashes. Never unlink a live lock."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a+b") as lock:
        if os.name == "nt":
            import errno
            import msvcrt
            start = time.monotonic()
            while True:
                lock.seek(0)
                try:
                    msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
                    break
                except OSError as exc:
                    if exc.errno != errno.EACCES or time.monotonic() - start > 3600:
                        raise
                    time.sleep(0.2)
        else:
            import fcntl
            fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def build_locks(target, profile, output):
    # Different output directories can still consume the same Cargo cdylib.
    # Always acquire the profile lock before the publication lock.
    directory = target / "inkson-builds"
    def key(value):
        return hashlib.sha256(os.fsencode(os.path.normcase(str(value)))).hexdigest()
    return (directory / f"wasm-{key(profile)}.lock", directory / f"{key(output)}.lock")


def inputs(metadata):
    roots = {PROJECT_ROOT}
    for package in metadata["packages"]:
        if package["source"] is None:
            directory = Path(package["manifest_path"]).resolve().parent
            if directory == PROJECT_ROOT.parent:
                continue
            if directory.is_relative_to(PROJECT_ROOT.parent):
                roots.add(PROJECT_ROOT.parent / directory.relative_to(PROJECT_ROOT.parent).parts[0])
            else:
                roots.add(directory)
    # A one-shot build can wait longer for Git under load than the dev watcher.
    snapshot = watched_files(sorted(roots), build_directories(metadata), timeout=60)
    # Do not invalidate a production build when only a benchmark report changes.
    result = {path: stamp for path, stamp in snapshot.items()
              if path.suffix in {".rs", ".css", ".js", ".html", ".list", ".svg", ".woff", ".woff2", ".png", ".ico", ".jpeg", ".jpg"}}
    for path in [SPEC_REGISTRY, PROJECT_ROOT.parent / "arkret/spec/v1/release-metadata.json",
                 *[item for item in snapshot if item.suffix in {".lock", ".toml", ".json"}]]:
        if path.exists():
            result[path] = hashlib.sha256(path.read_bytes()).digest()
    return result


def verify_inputs(before, after):
    changed = sorted(p for p in before.keys() | after.keys() if before.get(p) != after.get(p))
    if changed:
        raise RuntimeError("Build inputs changed during compilation. Retry with stable sources: "
                           + ", ".join(str(p) for p in changed[:5]))
