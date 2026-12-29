#!/usr/bin/env python3
"""Build the Glory/Sapid client web artifact from its application library."""
import argparse
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import tempfile
import tomllib
from build_guard import build_locks, exclusive_build, inputs, verify_inputs
from ui_dependencies import cargo_metadata, sapid_stylesheet, ui_provenance

ROOT = Path(__file__).resolve().parents[1]
from sdk_registry import require_registry_alignment

FRONTEND = ROOT


def build_environment():
    return os.environ.copy()


def find_bindgen(env):
    lock = tomllib.loads((ROOT / "Cargo.lock").read_text(encoding="utf-8"))
    versions = {package["version"] for package in lock["package"] if package["name"] == "wasm-bindgen"}
    if len(versions) != 1:
        raise SystemExit(f"Expected one locked wasm-bindgen version, got {sorted(versions)}")
    version = versions.pop()
    candidates = [env["WASM_BINDGEN"]] if env.get("WASM_BINDGEN") else []
    if not env.get("WASM_BINDGEN"):
        cargo_home = Path(env["CARGO_HOME"]) if env.get("CARGO_HOME") else Path.home() / ".cargo"
        executable = "wasm-bindgen.exe" if os.name == "nt" else "wasm-bindgen"
        candidates.append(str(cargo_home / "bin" / executable))
        candidates.append(shutil.which("wasm-bindgen", path=env.get("PATH")) or "wasm-bindgen")
    for candidate in candidates:
        try:
            actual = subprocess.check_output([candidate, "--version"], env=env, text=True).strip()
        except (OSError, subprocess.CalledProcessError):
            continue
        if actual == f"wasm-bindgen {version}":
            return candidate
    raise SystemExit(f"Install wasm-bindgen-cli {version} or set WASM_BINDGEN to a matching CLI")


def set_public_base(stage, prefix):
    if prefix == "/":
        return
    index = stage / "index.html"
    html = index.read_text(encoding="utf-8")
    index.write_text(re.sub(r'((?:src|href)=")/', lambda m: m[1] + prefix, html), encoding="utf-8")
    # wasm-bindgen copies local JS imports to a hashed snippet directory.
    # Scope both entry points without modifying the pinned vendor bundle.
    assets = stage / "assets"
    for shim in [assets / "livekit_shim.js", *assets.glob("pkg/snippets/*/assets/livekit_shim.js")]:
        source = shim.read_text(encoding="utf-8")
        for resource in ("livekit_vendor.js", "vendor/livekit-client.e2ee.worker.js"):
            source = source.replace(f'"/assets/{resource}"', f'"{prefix}assets/{resource}"')
        shim.write_text(source, encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release", action="store_true")
    parser.add_argument("--keep-symbols", action="store_true", help="Keep function names for browser stack traces")
    parser.add_argument("--base-path", default="/", help="Same-origin application directory, e.g. /chat/")
    parser.add_argument("--out-dir", type=Path)
    parser.add_argument("--profile")
    parser.add_argument("--features", default="web")
    parser.add_argument("--deny-unused", action="store_true",
                        help="Fail on unused imports, variables and mutability in Inkson")
    args = parser.parse_args()
    if not re.fullmatch(r"/(?:[A-Za-z0-9_-]+/)*", args.base_path):
        parser.error("base path must be a same-origin directory ending in /")
    if args.release and args.profile:
        parser.error("choose either --release or --profile")
    # Exercise the normal crypto and queue paths at the development optimization level.
    if not args.release and args.profile is None:
        args.profile = "wasm-dev"
    if "web" not in {feature.strip() for feature in args.features.split(",")} :
        parser.error("The browser bundle requires the web feature")
    env = build_environment()
    info = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--format-version", "1", "--no-deps"], cwd=ROOT, env=env))
    target = Path(info["target_directory"]).resolve()
    output = (args.out_dir or target / "web").resolve()
    profile = "release" if args.release else (args.profile if args.profile and args.profile != "dev" else "debug")
    artifact_lock, output_lock = build_locks(target, profile, output)
    with exclusive_build(artifact_lock), exclusive_build(output_lock):
        build(args, env, target, output, profile)


def build(args, env, target, output, profile):
    require_registry_alignment()
    metadata = cargo_metadata(ROOT, env)
    if Path(metadata["target_directory"]).resolve() != target:
        raise RuntimeError("Cargo target directory changed while waiting for the build lock")
    before = inputs(metadata)
    provenance = ui_provenance(metadata)
    if output == ROOT or output in ROOT.parents or output == ROOT / "src" or ROOT / "src" in output.parents or output == ROOT / "assets" or ROOT / "assets" in output.parents or output == ROOT / "web" or ROOT / "web" in output.parents:
        raise SystemExit(f"Refusing to overwrite source directory: {output}")
    print(f"Cargo target directory: {target}", flush=True)
    bindgen = find_bindgen(env)
    command = ["cargo", "rustc", "--locked", "-p", "inkson", "--lib", "--crate-type", "cdylib", "--target", "wasm32-unknown-unknown", "--features", args.features]
    if args.profile:
        command.extend(["--profile", args.profile])
    if args.release:
        command.append("--release")
    if args.deny_unused:
        command.extend(["--", "-Dunused-imports", "-Dunused-variables", "-Dunused-mut"])
    subprocess.run(command, cwd=ROOT, env=env, check=True, timeout=3600)
    target.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="inkson-web-", dir=target) as temporary:
        stage = Path(temporary)
        assets = stage / "assets"
        (stage / "ui-build-info.json").write_text(json.dumps(provenance, indent=2) + "\n", encoding="utf-8")
        shutil.copytree(FRONTEND / "web", stage, dirs_exist_ok=True)
        if not (stage / "service-worker.js").is_file():
            raise SystemExit("Missing web push service worker")
        shutil.copytree(FRONTEND / "assets", assets, dirs_exist_ok=True)
        styles = []
        for entry in (ROOT / "web/styles.list").read_text(encoding="utf-8").splitlines():
            entry = entry.strip()
            if not entry or entry.startswith("#"):
                continue
            source = (ROOT / entry).resolve()
            if not source.is_relative_to(ROOT):
                raise SystemExit(f"Stylesheet escapes the source tree: {source}")
            styles.append(source.read_text(encoding="utf-8"))
        (assets / "app.css").write_text("\n".join(styles) + "\n", encoding="utf-8")
        bindgen_command = [
            bindgen, str(target / "wasm32-unknown-unknown" / profile / "inkson.wasm"),
            "--target", "web", "--out-name", "inkson", "--out-dir", str(assets / "pkg"),
        ]
        if not args.keep_symbols and profile in {"release", "wasm-dev", "joint-e2e"}:
            bindgen_command.append("--remove-name-section")
        subprocess.run(bindgen_command, cwd=ROOT, env=env, check=True, timeout=3600)
        set_public_base(stage, args.base_path)
        sapid = sapid_stylesheet(metadata)
        shutil.copy2(sapid, assets / "sapid.css")
        if profile == "release":
            from web_compression import precompress_assets

            precompress_assets(stage)
        (stage / ".inkson-generated-web").write_text("Glory/Sapid frontend\n", encoding="utf-8")
        verify_inputs(before, inputs(metadata))
        if output.exists() and any(output.iterdir()):
            owned = output in {target / "web", ROOT / "dist"} or (output / ".inkson-generated-web").is_file()
            if not owned:
                raise SystemExit(f"Output directory is not an owned frontend build: {output}")
            # The resolved target above must be an owned build directory, never a source ancestor.
            shutil.rmtree(output)
        output.mkdir(parents=True, exist_ok=True)
        shutil.copytree(stage, output, dirs_exist_ok=True)
    print(f"Static frontend bundle: {output}")


if __name__ == "__main__":
    main()
