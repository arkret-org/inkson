# Desktop dependency maintenance

The native application uses Glory's Apace renderer and Sapid. The browser application uses Glory Web. Both consume the same application state and typed protocol clients. Cargo locks Glory `0.15.0` and Sapid `0.15.1` to their crates.io releases. `.ci/checkout-ui-dependencies.sh` verifies the resolved package versions and Sapid stylesheet.

`Cargo.lock` records the exact renderer graph, including Apace and Wingy. The SDK owns the OpenMLS and Secret Service dependencies. Renderer or D-Bus changes must preserve their package identities and original licenses.

Review the dependency release before updating it, resolve the lockfile, and run both browser and native checks. Native evidence must include the actual application binary, its assets and visible process-owned window on the affected operating system. Window startup alone does not establish visual parity or authenticated behavior. Metadata, library tests and Web builds cannot replace the platform checks.

Build helpers inherit the current environment and Cargo configuration; verify the resolved target directory with Cargo metadata. Docker builder storage must be verified separately before a local image build. Historical desktop receipts retain their original source scope and are not receipts for the Glory migration.

The native asset layout is `assets` beside the binary on Windows/Linux and `Contents/Resources/assets` in a macOS application bundle. Development uses an explicit `INKSON_ASSET_DIR`. Clipboard, image selection and notifications use OS services. The media transport and its isolated process remain bounded by their call owner.

The desktop SFU media process runs LiveKit/SFrame JavaScript in a separate Wry/tao host. On Linux it requires GTK 4.12+, WebKitGTK 6 (WebKit 2.42+), libsoup 3, and the WebKit sandbox runtime. Native notification playback uses paplay (pulseaudio-utils on Debian/Ubuntu).

Windows and macOS use the official crates.io Wry `0.58.2` and Tao `0.38.0` releases. The Linux and BSD builds use the pinned GTK4 forks in `Cargo.toml`. Tao creates the GTK4 window. Wry embeds WebKitGTK 6 in that window, supports the raw Wayland handle used by the host, and enables WebKit's media stream before loading the LiveKit page. The official releases use GTK3 and WebKitGTK 4.1 on Linux. [Wry GTK4 migration](https://github.com/tauri-apps/wry/pull/1767), [Tao GTK4 migration](https://github.com/tauri-apps/tao/pull/1258).

Inkson's desktop media maintainers own the Linux and BSD pins. For updates, compare the pinned commits with both upstream releases and follow their security advisories. Validate X11 and Wayland window startup, audio and video capture, screen sharing, and media-process shutdown against the same candidate. Evaluate the pair together because the WebKit widget and its parent window share a GTK runtime.
