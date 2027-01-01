# Building and publishing Inkson installers

Run **Actions → Release → Run workflow** for a build without publication.
Pull requests that change packaging inputs also run the matrix. Download the
artifacts from the workflow run. **Packages** is a separate manual workflow
for native runtime and signing diagnostics.

| Platform | Installer | Verification |
| --- | --- | --- |
| Android 11+ with a current System WebView | Universal APK | APK signature, alignment and mobile Chromium startup from extracted assets |
| macOS Apple silicon and Intel | PKG installing inkson.app in /Applications | Ad hoc app signature, PKG payload and window startup |
| Linux amd64 and arm64 | DEB with launcher and icon | Architecture, executable, assets, installation, library resolution and removal |
| Windows x64 | Inno Setup EXE for one or all users | In-place user, machine and portable upgrade, file hashes and uninstall |

Installer and archive names follow `inkson-<ref-or-version>-<os>-<arch>`,
with `-setup` for the Windows installer and `-preview` for Android previews.
The platform labels are `android-universal`, `macos-universal`, `linux-x64`,
`linux-arm64` and `windows-x64`. Cargo commands still use Rust target triples.

The desktop builds also produce portable archives with source commits and the
lockfile hash in `build-info.json`. The PKG has no Developer ID Installer
signature or notarization. The EXE has no Authenticode signature. OS trust
warnings may apply. See [local signing checks](docs/RELEASING.md).
Linux CI targets Ubuntu 24.04 with GTK4 4.12+, WebKitGTK 6.0, D-Bus, libxdo and
a working system secret service. Install the DEB with `sudo apt install ./<file>.deb`
to resolve its dependencies.

## Desktop updates

**Settings → About → Desktop updates** checks the public GitHub latest
release at startup and then every 24 hours by default. Users can choose
six hours, daily, weekly or manual checks. Windows release builds default to
automatic downloads. Saved choices take precedence. Other builds default to
manual downloads.
The parallelism setting (1, 2, 4 or 8, default 4) applies to the next download.
Preferences live in the device's Inkson data directory in `updates.json`.
No Station credentials are sent to GitHub.

Publish a stable `v<major>.<minor>.<patch>` tag matching the Cargo package
version. The updater selects the exact installer names above, including
the leading `v` in the tag. Keep each installer under 1 GiB and upload
its corresponding `.sha256` file. The client uses the GitHub asset SHA-256
digest when present, otherwise the checksum file. These checks detect
corruption and rely on the integrity of the GitHub release.

Downloads use a temporary file in `updates/` and fall back to one stream
when the host ignores the first range. Only verified installers appear
under their final names. A later check can reuse a matching local file.

On Windows x64, **Restart and install** closes the app normally. A copy of
the running client waits for process exit, rechecks and locks the installer,
then runs Setup silently in the original directory. It reopens Inkson under
the original user even if elevation is declined. **Install verified updates
when Inkson exits** is opt-in and leaves the app closed. A failed version
requires manual retry. Windows can still request administrator approval.

Setup supports both installation scopes. The updater matches the executable
directory against the 64-bit machine and user uninstall records. Unregistered
portable copies use the same self-extracting installer without shortcuts or
uninstall registration. A protected portable directory requests elevation.
Keep the executable named `inkson.exe` and the adjacent `assets` directory.
The separate ZIP remains an initial portable distribution, never an in-app
update payload. Release CI pins Inno Setup 6.7.4 by SHA-256 and tests the
Rust installer path against all three layouts, including Program Files.

On macOS and Linux, **Open installer** verifies the PKG or DEB and hands
it to the OS installer for confirmation.

## Local builds

Use Python 3.11+, stable Rust, PowerShell 7 and
`rustup toolchain install nightly --profile minimal --component rustfmt`
for the SDK registry check. Check out arkret, arkret-rust-sdk, garth and chime
alongside inkson. Run the following from inkson on the matching desktop host.
Set TARGET to the host triple reported by `rustc -vV` and PLATFORM to
`macos`, `linux` or `windows`. Linux needs dpkg-dev and the development
libraries listed in the Release workflow. Windows needs Inno Setup 6 in its
default system location or ISCC.exe on PATH. macOS needs the Xcode command line tools.

For the universal macOS installer, install both Rust targets with
`rustup target add aarch64-apple-darwin x86_64-apple-darwin`. Run the
desktop build once per target, then package with
`--target universal-apple-darwin --desktop-platform macos --installer`.
CI builds each slice with release optimization level 2, 128 codegen units
and LTO disabled to limit memory use on the Intel runner. It checks both
Mach-O architectures and launches the app on that host.

```sh
python3 scripts/build_desktop.py --release --target "$TARGET"
python3 .ci/package-release.py --target "$TARGET" --desktop-platform "$PLATFORM" --installer
```

Outputs go to `release-assets/`. Verify downloads with
`sha256sum --check ./*.sha256` or `shasum -a 256 -c ./*.sha256` on macOS.

### Low-memory Linux verification

A local ARM64 container with 8 GB RAM ran out of memory compiling the client
even with one Cargo job. For a functional installer check, set
`CARGO_BUILD_JOBS=1` and `CARGO_PROFILE_RELEASE_OPT_LEVEL=1`, then use the
following Cargo configuration in a disposable build environment. This produces
a larger, less optimized executable. Keep the normal profile for distribution.

```toml
[profile.release.package.inkson]
opt-level = 0
codegen-units = 512
```

## Android

The APK embeds the Web/WASM client and loads it locally under
`https://appassets.androidplatform.net`. Stations must allow this origin
for cross-origin requests. Web sign-in opens in a separate WebView. Providers
must accept embedded sign-in and register
`https://appassets.androidplatform.net/auth/callback` as the redirect URI.
The app uses WebView storage. Native Keystore,
push, camera/microphone permissions and external browser sign-in callbacks
are outside this build. Test against a compatible HTTPS station before distribution.

Use JDK 17+, ANDROID_HOME, Android SDK Platform 36 and Build Tools
36.0.0 or 36.1.0. Put the JDK tools on PATH.

```sh
rustup target add wasm32-unknown-unknown
export WASM_BINDGEN="$(python3 .ci/install-wasm-bindgen.py)"
python3 scripts/build_web.py --release --out-dir target/android-web
python3 scripts/build_android.py --web-dir target/android-web
adb install release-assets/*-android-universal-preview.apk
```

### In-app updates

In the signed, directly distributed APK, **Settings → About → Android updates**
uses the desktop release check, schedule, preferences and progress UI. The
Android package name is `inkson-<version>-android-universal.apk` without
the tag's leading `v`. Publish it under the matching stable `v<version>` tag.
Automatic downloads default to off and may consume mobile data when enabled.
The transfer runs while the host Activity is alive. Closing the Activity
cancels unfinished work. Rechecking can reuse a verified cached APK.

The local WebView sends fixed commands to its own Android host. The host
downloads to private cache, verifies SHA-256, package ID, version name,
increasing version code and the same APK signing certificates. Keep the
release signing key stable. **Open installer** rechecks the file and opens
Android's per-source permission screen if necessary. After granting permission,
return and press **Open installer** again to confirm with the system installer.
The read-only content grant is limited to the verified APK. Preview packages
omit the install permission and provider. Ordinary browsers and the remote
login WebView have no update bridge.

### Signing

Preview APKs use `org.arkret.inkson.preview` and a new disposable key per
build. Uninstalling a previous preview to change keys erases its local data.
Production uses `org.arkret.inkson`. Add `--release-key` to the packaging
command and set these environment variables or GitHub Actions secrets.

* `ANDROID_KEYSTORE_BASE64` holds the single-line base64-encoded keystore.
* `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS` and `ANDROID_KEY_PASSWORD`
  select the signing key. Reuse the key for upgrades.

The manifest uses Cargo's version and computes versionCode as
`major * 1000000 + minor * 1000 + patch`. Increment the numeric version for
each Android release. A prerelease suffix alone leaves the code unchanged.

## Tag releases

A `v*` tag publishes a GitHub Release after all builds and checksum checks
succeed. Only tag pushes can use Android release credentials. Without
`ANDROID_KEYSTORE_BASE64`, the APK remains a preview workflow artifact and
only desktop files are published. Incomplete or invalid signing credentials
with a configured keystore fail the build.

Before tagging, record the Cargo version and YYYY-MM-DD release date in
`docs/release-dates.json` for Settings → About. Update the sibling commit
pins in the workflow to a tested set and commit any required Cargo.lock
changes. Tag builds use these revisions. Branch builds use sibling main.
Private dependencies require `CI_REPO_TOKEN` with read access. Only the
publishing job needs `contents: write`.
