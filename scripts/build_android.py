"""Package the bundled Inkson Web/WASM client using Android SDK tools and JDK 17+."""
import argparse
import base64
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import tomllib
import zipfile
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "android"


def run(*args):
    if os.name == "nt" and isinstance(args[0], Path):
        tool = args[0]
        args = (tool.with_suffix(".bat" if tool.name in ("apksigner", "d8") else ".exe"), *args[1:])
    subprocess.run(args, check=True, cwd=ROOT)


def version_code(version):
    major, minor, patch = map(int, version.split("-")[0].split("."))
    if not (0 <= major <= 2099 and 0 <= minor < 1000 and 0 <= patch < 1000):
        raise ValueError("Version cannot be represented as an Android versionCode")
    return major * 1000000 + minor * 1000 + patch


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--web-dir", type=Path, required=True, help="Output from scripts/build_web.py")
    parser.add_argument("--out-dir", type=Path, default=ROOT / "release-assets")
    parser.add_argument("--release-key", action="store_true", help="Require configured signing credentials")
    args = parser.parse_args()
    web = args.web_dir.resolve()
    if not (web / ".inkson-generated-web").is_file():
        parser.error("Use the generated Inkson web bundle")
    sdk = Path(os.environ["ANDROID_HOME"])
    tools = sdk / "build-tools/36.0.0"
    if not tools.is_dir():
        tools = sdk / "build-tools/36.1.0"
    jar = sdk / "platforms/android-36/android.jar"
    version = tomllib.loads((ROOT / "Cargo.toml").read_text())["package"]["version"]
    variant = "" if args.release_key else "-preview"
    output = args.out_dir.resolve()
    output.mkdir(exist_ok=True)
    apk = output / f"inkson-{version}-android-universal{variant}.apk"
    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        key = tmp / "key.p12"
        if args.release_key:
            for setting in ("ANDROID_KEY_ALIAS", "ANDROID_KEYSTORE_BASE64", "ANDROID_KEYSTORE_PASSWORD", "ANDROID_KEY_PASSWORD"):
                if not os.environ.get(setting):
                    parser.error(f"Missing {setting}")
            alias = os.environ["ANDROID_KEY_ALIAS"]
            key.write_bytes(base64.b64decode(os.environ["ANDROID_KEYSTORE_BASE64"].strip(), validate=True))
            password = "env:ANDROID_KEYSTORE_PASSWORD"
            key_password = "env:ANDROID_KEY_PASSWORD"
        else:
            alias = "preview"
            password = key_password = "pass:android"
            run("keytool", "-genkeypair", "-keystore", key, "-alias", alias, "-keyalg", "RSA",
                "-storepass", "android", "-dname", "CN=Inkson Preview", "-validity", "365")

        res = tmp / "res/drawable-nodpi"
        res.mkdir(parents=True)
        shutil.copyfile(ROOT / "assets/arkret-logo-512.png", res / "icon.png")
        run(tools / "aapt2", "compile", "--dir", tmp / "res", "-o", tmp / "res.zip")
        raw = tmp / "raw.apk"
        manifest = SOURCE / "AndroidManifest.xml"
        if not args.release_key:
            tree = ET.parse(manifest)
            root = tree.getroot()
            namespace = "http://schemas.android.com/apk/res/android"
            ET.register_namespace("android", namespace)
            root.remove(root.find(f"uses-permission[@{{{namespace}}}name='android.permission.REQUEST_INSTALL_PACKAGES']"))
            application = root.find("application")
            application.remove(application.find(f"provider[@{{{namespace}}}name='org.arkret.inkson.UpdateProvider']"))
            manifest = tmp / "AndroidManifest.xml"
            tree.write(manifest, encoding="utf-8")
        run(tools / "aapt2", "link", "-I", jar, "--manifest", manifest,
            "--min-sdk-version", "30", "--target-sdk-version", "36", "--version-name", version,
            "--version-code", str(version_code(version)), "--rename-manifest-package",
            "org.arkret.inkson" + ("" if args.release_key else ".preview"),
            "-o", raw, tmp / "res.zip")
        classes = tmp / "classes"
        classes.mkdir()
        run("javac", "--release", "11", "-classpath", jar, "-d", classes, *sorted(SOURCE.glob("*.java")))
        run(tools / "d8", "--lib", jar, "--min-api", "30", "--output", tmp, *classes.rglob("*.class"))
        with zipfile.ZipFile(raw, "a", zipfile.ZIP_DEFLATED) as bundle:
            bundle.write(tmp / "classes.dex", "classes.dex")
            for path in web.rglob("*"):
                if path.is_file() and path.suffix != ".gz" and not path.name.startswith("."):
                    bundle.write(path, "assets/" + path.relative_to(web).as_posix())
        aligned = tmp / "aligned.apk"
        run(tools / "zipalign", "-f", "4", raw, aligned)
        run(tools / "apksigner", "sign", "--ks", key, "--ks-key-alias", alias,
            "--ks-pass", password, "--key-pass", key_password, "--v4-signing-enabled", "false",
            "--out", apk, aligned)
        run(tools / "apksigner", "verify", "--verbose", apk)
        run(tools / "zipalign", "-c", "4", apk)
        with zipfile.ZipFile(apk) as bundle:
            for name in ["classes.dex", "assets/index.html", "assets/bootstrap.js",
                         "assets/assets/pkg/inkson.js", "assets/assets/pkg/inkson_bg.wasm"]:
                if not bundle.getinfo(name).file_size:
                    raise ValueError(f"Empty APK entry: {name}")
        with apk.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        apk.with_suffix(".apk.sha256").write_text(f"{digest}  {apk.name}\n", encoding="ascii")
        print(apk)


if __name__ == "__main__":
    main()
