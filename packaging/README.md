# Packaging and deployment

Package definitions for Arch Linux (`arch/`), Debian (`debian/`), OpenWrt (`openwrt/`), and systemd (`systemd/`).

## Building packages

From the repository root:

```sh
cargo xtask dist                          # tarball, Arch, Debian, OpenWrt, and Android APK in dist/
cargo xtask dist linux arch deb openwrt   # skip the APK (which requires signing-key.jks and SIGNING_PASSWORD)
```

Cross-packaging requires the `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` rustup targets, `rustup component add llvm-tools`, `musl`, `clang`, and `makepkg`.

## Linux (systemd)

Each `/etc/clawbula/<name>.toml` defines an instance. Make configs and keys readable by group `clawbula` (e.g. `0640 root:clawbula`):

```sh
sudo pacman -U dist/clawbula-*.pkg.tar.zst   # or: sudo apt install ./dist/clawbula_*_amd64.deb
sudo systemctl enable --now clawbula@home    # uses /etc/clawbula/home.toml; reload sends SIGHUP
```

## OpenWrt

OpenWrt packages target `aarch64_cortex-a53`:

```sh
opkg install clawbula_*.ipk luci-proto-clawbula_*.ipk
/etc/init.d/network restart
```

After restarting `network`, configure nodes like WireGuard interfaces under **Network -> Interfaces -> Add new interface** (protocol `clawbula`) by pasting the TOML config. The interface name becomes the TUN device and the certificate networks become its addresses. **Status -> clawbula** shows active nodes. Opening the listen port and assigning a firewall zone is left to your OpenWrt firewall config.
