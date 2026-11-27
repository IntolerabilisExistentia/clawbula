# clawbula for Android

Android `VpnService` app (Kotlin, Jetpack Compose, minSdk 24) wrapping `libclawbula.so` (`crates/jni`). Features a connect control, live peer/path/traffic status, per-app split tunneling, an inline TOML config editor, a log viewer, a copyable debug report (without keys), and a Quick Settings tile.

## Building

Requires JDK 17+, Android SDK (`ANDROID_HOME`, platform `android-36`), and NDK `27.2.12479018`. Run from the repository root:

```sh
cargo xtask android sdk        # install NDK, platform, and Rust targets (once)
cargo xtask android apk        # build libclawbula.so and debug APK
cargo xtask android install    # build and install debug APK via adb
cargo xtask android check      # run JVM unit tests and Android lint
```

Pass `--abi arm64-v8a,x86_64` to include additional ABIs. `cargo xtask android apk --release` signs with `signing-key.jks` at the repo root (alias `clawbula`, password in `SIGNING_PASSWORD`).

## Configuration

Store the full config in a single TOML file with inline PEM strings for `pki.ca`, `pki.cert`, `pki.key` and inline `psk.keys`. The editor validates every save using the same checks as `clawbula --test`.

Android-specific options (ignored on other platforms):

```toml
[android]
included_apps = ["org.mozilla.firefox"]   # or excluded_apps, not both
dns = ["10.1.0.1"]                        # full DNS resolver for VPN apps
search_domains = ["mynet.internal"]
```

Android does not support per-zone DNS natively: if `[android] dns` is set, all queries from VPN apps go to those servers, so point it at a full resolver rather than a node's `[dns]` section. If `[android] dns` is unset and `[dns]` has a `suffix` configured (Android 10+), the app intercepts DNS so the node answers the overlay zone while the underlying network resolves everything else.

## How it works

The native library derives TUN parameters from the config; `ClawbulaVpnService` builds the VPN interface (keeping local LAN ranges outside full tunnels) and passes the TUN fd to the node. Every UDP socket opened by the node is protected and bound to the currently selected validated network (preferring Wi-Fi). Network changes trigger immediate socket rebinding, lighthouse updates, and peer hole punching.

## Limitations

- Single MTU for the VPN interface; keep `routines = 1`.
