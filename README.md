# inkson

> **Spec target**: the current Arkret v1 protocol in the sibling [arkret](../arkret) repository.

Cross-platform Arkret client built with Glory and Sapid.

See [installer builds and release instructions](RELEASING.md) for Android
(WebView), macOS, Linux and Windows.

## Build tasks

Just and CI use `cargo xtask` from the repository root. Run
`cargo xtask --help` for build, platform check, packaging and release commands.
Use `cargo xtask --dry-run check platforms ios android` to inspect targets and
features before installing them. Packaging uses PowerShell 7 on the matching
host and builds the release binary unless you supply `-BinaryPath`.
Test the standalone tool with `cargo test --locked --manifest-path xtask/Cargo.toml`.

## Pre-commit hook setup

After cloning, enable the project's pre-commit hooks:

```sh
git config core.hooksPath .githooks
```

The hook runs `cargo +nightly fmt --all -- --check` and `cargo clippy --all-targets
--no-deps -- -D warnings` on staged Rust changes (matching CI's
`--all-targets` clippy scope). If `.githooks/pre-commit` is missing on
a branch, copy it from
[`arkret-rust-sdk`](https://github.com/arkret-org/arkret-rust-sdk) and
adapt to your local toolchain.

## Realm vs Space

Current Realm / Space vocabulary:

- **Realm:** security boundary — membership, capability, E2EE, federation.
  Surfaced in the UI as **Realm** in every locale; it has no alternate product alias.
- **Space:** navigation container — board, list, section, calendar bucket
  inside a Realm. Surfaced in the UI as **Space** (zh: 空间).

The friendly UI strings live under the `friendly.realm.*` / `friendly.space.*`
i18n keys in `src/i18n/` (`en.rs` / `zh.rs`); protocol-level identifiers stay reachable via
**Show technical details** on every actor / object surface.

## User-facing protocol surfaces

See the protocol spec tree (`../arkret/spec/v1/`) for the normative source.

- **Signal routing** — typing / receipts / presence / call-signal do not
  travel through the durable `ak.self.events.command.submit.v1` path. They are
  encrypted inside `SignalEnvelope` and sent with
  `ak.self.signal.command.send.v1`.
- **Contact device verification** — opt in with the Cargo feature
  `contact-device-verification`. The base build never labels a revision as
  verified. In an accepted two-person Direct, exchange the two device records
  through an independent channel and confirm both challenges.
  To introduce a replacement, the reader pastes the previously compared
  device's public record and requests a replacement. The original device
  must have personally approved the replacement while the feature was
  enabled. It scans the replacement's public record, checks the request
  and confirms consent. Exchange the displayed codes in person, paste
  the countersignature on the original device and return the proof. Keep
  the reader's panel open through the encrypted reply. The replacement
  receives a one-hop indication on subsequent revisions only. Missing
  evidence or an expired request requires a fresh comparison.
- **Late-recovery banner** — when older messages are decrypted after
  the fact (key shared by a recovering device, audit profile late
  emission), the timeline renders an inline banner explaining the lag:
  "Older messages were just decrypted, X minutes after they arrived."
- **Realm destroyed banner** — destroyed Realms surface a permanent
  "This realm has been permanently retired" banner; composer + Send
  are disabled.

## Targets

- Web: `just web` or `python scripts/dev_glory.py --platform web --port 8080`.
- Native desktop: `just desktop` or `python scripts/dev_glory.py --platform desktop`.
- Release Web bundle: `python scripts/build_web.py --release`.
- Release desktop binary and local assets: `python scripts/build_desktop.py --release`.

For a portable Windows x64 ZIP, run `python scripts/build_desktop.py --release --target x86_64-pc-windows-msvc` and then `python .ci/package-release.py --target x86_64-pc-windows-msvc --desktop-platform windows`. Extract the ZIP from `release-assets` and open `inkson.exe` with its adjacent `assets` directory. The Windows renderer defaults to DirectX 12. Set `WGPU_BACKEND` to override it.

The developer runner repairs stale SDK registry projections through the SDK’s `tools/sync-spec.ps1`, verifies the canonical registry, and rebuilds after application or local path dependency changes. `python scripts/dev_glory.py --check` is read-only. PowerShell and the SDK generator must be available for automatic repair.


Build helpers inherit Cargo and temporary-file settings. Cargo metadata determines the target directory; Web bundles default to its web subdirectory. Glory and Sapid use the revisions pinned in Cargo.lock.

The browser host uses Glory Web and Sapid semantic controls. The desktop host uses Glory/Blitz and the same application state and stylesheet layers. It loads assets beside the executable, or from `Contents/Resources/assets` in a macOS bundle. The development runner sets an explicit repository asset directory. Native file and clipboard actions use OS services.

Mobile host-bridge stub checks remain available with `just check-mobile-stubs`; this repository does not ship a new native mobile launcher. Responsive Web pages remain part of browser validation. All hosts retain the typed API client, retry policy, error decoding, encrypted payload storage and account/session fences.

Station presets can be added to the local config file with `stations`. The login screen shows these values as selectable suggestions while still accepting a custom URL:

```json
{
  "server_url": "https://local.host",
  "stations": [
    "https://local.host",
    "https://stage.example",
    "https://prod.example"
  ],
  "account_did": "",
  "device_id": "ak:device:01964137-0000-7000-8000-000000000000",
  "session_credential": ""
}
```

The Rust crate also runs normal verification:

```powershell
cargo test --locked --features app
```

Browser workflow verification uses Playwright with mocked Arkret HTTP endpoints:

```powershell
$inksonMetadata = cargo metadata --locked --no-deps --format-version 1 | ConvertFrom-Json
cargo build --locked --profile joint-e2e --no-default-features --package inkson-wire-tool --features spec-conformance --bin inkson-wire
$env:INKSON_WIRE_BIN = Join-Path $inksonMetadata.target_directory "joint-e2e/inkson-wire.exe"
npm ci
npm run e2e
```

The language-sync regression sends its fixture secret only through an in-memory pipe to the prebuilt verifier and checks the real SDK AEAD result. It requires `INKSON_WIRE_BIN`; it does not use the generic file-backed fixture helper for secrets.


The Playwright server builds the joint-e2e profile into Cargo's reported target directory and serves its web subdirectory. Test fixture features are confined to the test build; production bundles do not enable them. INKSON_E2E_CARGO_TARGET_DIR explicitly selects a separate build directory when needed.

That validation runs on its own too, without a browser and without the WASM build:

```powershell
npm run contract
```

`tests/contract/` drives the mock's route handler directly and checks every response the embedded OpenAPI inventory names, in about half a minute. Reach for it whenever the spec moves: a stale mock field otherwise costs a full Web build to discover, and the next stale field costs another, because each rejection stops at the first. Set `INKSON_WIRE_BIN` to a prebuilt `inkson-wire` so the check does not `cargo run` once per response.

The e2e suite under `tests/e2e/` is **mock-only**: every mocked JSON response is validated against the SDK's embedded OpenAPI and schema artifacts before it reaches inkson, and the suite never speaks to a real Arkret server. Full UI ↔ real-server integration lives in the sibling [`cotest`](../cotest) joint suite (`cotest/e2e/`), which boots both `inkson` and a real `coland` process. Any test that needs a live server should be added there, not here.

The UI compile guard is included in `cargo test` and verifies the exported Glory root factory signature used by `src/main.rs`.

The release gate used by CI is available locally:

```powershell
npm ci
npm run release:check
```

## CI

### GitHub Actions

The repository includes CI for:

- `Typos`: spell checking through `crate-ci/typos`.
- `CI`: Rust format, clippy, tests, and Glory/Sapid Web build on Ubuntu.
- `Packages` (manual `workflow_dispatch`): native Linux, Windows and macOS artifacts, actual platform startup probes, advisory checks and local signing evidence. Historical renderer receipts describe their original fixed source; a framework migration requires fresh platform evidence.
- `Docker` publishes Linux amd64 and arm64 images to `ghcr.io/arkret-org/inkson`.
  The current `main` commit publishes `:main` and `:edge`. Each build also
  publishes `:sha-<full-commit>`. A published GitHub Release such as `v1.2.3`
  gets `:1.2.3`. Only the highest stable SemVer marked latest on GitHub can
  update `:latest`. Use `:edge` before the first stable release and pin a digest
  for reproducible deployments.
- `Dependabot`: weekly updates for GitHub Actions, Cargo, npm, and Docker.

CI checks out `arkret-rust-sdk`, `garth`, and `chime` next to `inkson` because `Cargo.toml` uses sibling path dependencies. The expected GitHub repository names use those three names under `${OWNER}`.

Library consumers keep the default renderer-free feature set. The `app` feature enables application code, `web` selects the browser host, and `desktop` selects the native host. Cargo fetches Glory and Sapid from the crates.io releases in `Cargo.lock`. See [desktop dependency maintenance](docs/desktop-dependency-maintenance.md) for the native renderer and its verification requirements.

### Gitea Actions

The Gitea smoke workflow lives in `.gitea/workflows/smoke.yml`. It follows the lightweight Rust-check structure used by the related synpad workflows and checks out `inkson`, `arkret-rust-sdk`, `garth`, and `chime` as sibling directories so the local path dependencies resolve. Its UI dependency check verifies the locked Glory and Sapid releases.

The smoke job installs the Linux desktop build packages and runs:

```powershell
cargo +nightly fmt -p inkson -- --check
cargo check --locked --features app --all-targets
cargo test --locked --features app
```

The expected Gitea repository names use the three dependency repository names under `${OWNER}`.

The Docker image serves the Glory/Sapid Web bundle with nginx and SPA deep-link fallback. Prepare the sibling application/SDK/spec context. Cargo fetches the locked Glory and Sapid releases from crates.io during the build. On Windows, verify that the builder stores its data on D: or a remote host before building:

Set `INKSON_STATION_URL=https://your-station.example` when running the image to preselect the deployment's Station for fresh web clients. This optional HTML metadata is validated with the client's normal URL policy; existing saved accounts and Station choices are retained. Without it, the development default remains `https://local.host`.

Release web bundles omit the Wasm debugging name section and include deterministic gzip files for Wasm, JavaScript, CSS, JSON, and SVG resources. The image negotiates gzip with browsers and sets `Vary: Accept-Encoding`; HTML uses dynamic compression so the runtime Station metadata is still injected.

```powershell
powershell -ExecutionPolicy Bypass -File scripts/prepare-docker-context.ps1
docker build -f docker-context/inkson/Dockerfile -t inkson-web docker-context
```

Local release evidence commands are documented in [`docs/RELEASING.md`](docs/RELEASING.md). The release plan is local-only: no tag creation, registry push, crates.io publish, notarization submit, ticket stapling, timestamp authority, or Sigstore transparency-log upload is part of the phase-3 workflow.

By default the UI points at `https://local.host`. Start `coland` first:

```powershell
cd ../coland
cargo run -- --bind local.host:443
```

The Connect action probes server discovery first. Authenticated sync, directory, device, and push flows run only after a real session is available.

## Product Shell

Inkson uses Glory 0.15.0 and Sapid 0.15.1 for the web and desktop shells. Sign-in
uses Station discovery and the Account Authority's authorization flow. The
authenticated shell includes Realm conversations, Kanban boards, calendars,
device management and push registration.

The client uses Garth to maintain session and queue state, the Arkret Rust SDK
for v1 wire models and MLS operations, and Chime for push requests. Durable
events follow the Authority Commit flow. The UI tracks pending submissions
until the Station confirms their outcome. Applet installation uses a signed
registration and grants, a Station preview and confirmation of the preview
digest. Cross-service acceptance scenarios live in `cotest`.

Migration validation and original/new screenshots: [Glory/Sapid migration](docs/glory-migration-validation.md).
