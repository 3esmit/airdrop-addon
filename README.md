# AirDrop add-on for RustyFiles

Send and receive one file using the built-in AirDrop picker on an iPhone and an active Apple Wireless Direct Link (AWDL) on Windows. Built for [RustyFiles](https://github.com/gelenmedya/rustyfiles). The application also opens on its own.

## Requirements

- Windows 11 x64 and a running AWDL provider. The tested radio is a dedicated MediaTek MT7925 with the [AWDL for Windows bridge](https://github.com/3esmit/awdl-windows). The stock MT7925 driver does not expose an AWDL interface.
- The add-on ZIP contains the application only. The radio driver, firmware and Wintun are distributed separately. The dedicated MT7925 driver takes the card away from ordinary Wi-Fi until the stock driver is restored. Use Ethernet or another adapter for internet access. Follow the bridge's [recovery guide](https://github.com/3esmit/awdl-windows/blob/main/docs/driver.md). No production driver-signing keys or signed production driver are provided.
- In a driver lab, any inbound firewall rules should be scoped to the actual installed `airdrop.exe` on the AWDL interface, from IPv6 link-local addresses only, for UDP 5353 and TCP 8770. Follow local firewall policy. The application never creates firewall rules or starts the bridge.

## RustyFiles preview

1. Use the `feature/airdrop-addon` build from the [RustyFiles fork](https://github.com/3esmit/rustyfiles/tree/feature/airdrop-addon).
2. Build and package from this repository, or download the ZIP and the preview manifest from the release. Use the local manifest for local package testing and the release manifest for download testing.
3. Start a separate RustyFiles profile with `RUSTYFILES_CONFIG_DIR`, `RUSTYFILES_MULTI_INSTANCE=1` and `RUSTYFILES_ADDONS_MANIFEST` pointing to the preview manifest. Install **AirDrop** in **Settings → Add-ons** and enable **Show AirDrop commands (experimental)** in **Settings → Context menu**.
4. With the bridge ready, right-click a single local file and choose **Send via AirDrop (preview)…**, or right-click empty space in a local folder and choose **Receive via AirDrop (preview)…**. Opening a menu only checks the local interface and installed add-on.
5. Unlock the iPhone and choose **Everyone for 10 Minutes**. For iPhone → Windows, select **RustyFiles** in the iPhone's Share → AirDrop picker and accept the file on Windows.

This preview handles one regular file up to 512 MiB. Receiving advertises the PC for up to 60 seconds while waiting for an offer. Device names are unverified. Only accept expected offers. The application marks received files as downloaded and gives duplicates a new name. Contacts Only, folders and batches are outside this preview. The app displays its controls in English, Portuguese and Turkish. Native dialogs use the Windows system theme.

## Wi-Fi and AirDrop in the dock

On RustyFiles' [dock integration branch](https://github.com/3esmit/rustyfiles/tree/feature/airdrop-wifi-controls), enable **Show AirDrop in dock network controls (experimental)** in **Settings → Dock and shell → Right island**. Open the dock's network controls. **Open AirDrop** is in the expanded Wi-Fi panel, or in Network if the Wi-Fi panel is unavailable. The row reports whether the AWDL link is ready and opens the installed add-on. Wi-Fi can be scanned, connected and disconnected from the same Control Centre using Windows' existing Wi-Fi controls.

For simultaneous use, keep a separate Windows-managed Wi-Fi adapter connected while the dedicated MT7925 runs the AWDL bridge. The current MT7925 bridge cannot join a router on that same card. The add-on and dock read link status independently of the connection Windows uses for internet access.

## Build and test

Run from the repository root on Windows with the MSVC build tools and Rust 1.100.0.

```powershell
cargo +1.100.0 test --locked
cargo +1.100.0 build --locked --release
powershell.exe -NoProfile -File .\tools\Package.ps1
```

The package script writes a ZIP and a hash-verified manifest into `dist`. For an isolated preview, pass the RustyFiles executable and manifest to `tools\Open-Preview.ps1`. The script opens one window with a disposable test file. Repeated calls reuse the window's profile.

```powershell
powershell.exe -NoProfile -File .\tools\Open-Preview.ps1 -RustyFilesExe C:\path\to\rustyfiles.exe
```

The protocol and Windows link checks come from [RustyFiles PR #3970](https://github.com/gelenmedya/rustyfiles/pull/3970), preserved under its MIT license. The separate AWDL radio repository records the driver and radio source credits.
