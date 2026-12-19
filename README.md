# AirDrop add-on for RustyFiles

Send and receive files and folders using the built-in AirDrop picker on an iPhone and an active Apple Wireless Direct Link (AWDL) on Windows. Built for [RustyFiles](https://github.com/gelenmedya/rustyfiles). The application also opens on its own.

## Requirements

- Windows 11 x64 and a running AWDL provider. The tested radio is a dedicated MediaTek MT7925 with the [AWDL for Windows bridge](https://github.com/3esmit/awdl-windows). The stock MT7925 driver does not expose an AWDL interface.
- The add-on ZIP contains the application only. The radio driver, firmware and Wintun are distributed separately. The dedicated MT7925 driver takes the card away from ordinary Wi-Fi until the stock driver is restored. Use Ethernet or another adapter for internet access. Follow the bridge's [recovery guide](https://github.com/3esmit/awdl-windows/blob/main/docs/driver.md). No production driver-signing keys or signed production driver are provided.
- In a driver lab, any inbound firewall rules should be scoped to the actual installed `airdrop.exe` on the AWDL interface, from IPv6 link-local addresses only, for UDP 5353 and TCP 8770. Follow local firewall policy. The application never creates firewall rules or starts the bridge.

## RustyFiles preview

1. Use the `feature/airdrop-prompted-receiving` build from the [RustyFiles fork](https://github.com/3esmit/rustyfiles/tree/feature/airdrop-prompted-receiving).
2. Build and package from this repository, or download the ZIP and the preview manifest from the release. Use the local manifest for local package testing and the release manifest for download testing.
3. Start a separate RustyFiles profile with `RUSTYFILES_CONFIG_DIR`, `RUSTYFILES_MULTI_INSTANCE=1` and `RUSTYFILES_ADDONS_MANIFEST` pointing to the preview manifest. Install **AirDrop** in **Settings → Add-ons** and enable **Show AirDrop commands (experimental)** in **Settings → Context menu**.
4. With the bridge ready, select local files or folders and choose **Send via AirDrop (preview)…**, or right-click empty space in a local folder and choose **Receive via AirDrop (preview)…**. Opening a menu checks the local interface and installed add-on.
5. Unlock the iPhone and choose **Everyone for 10 Minutes**. For iPhone → Windows, select **RustyFiles** in the iPhone's Share → AirDrop picker and accept the file on Windows.

The preview supports files and folders, with up to 64 selected roots and 512 MiB of file data per transfer. It receives both `odc` and `newc` CPIO archives. A group is saved together in a new folder. The application marks received files as downloaded and gives duplicate destinations a new name. The app displays its controls in English, Portuguese and Turkish. Native dialogs use the Windows system theme.

## Receiving and trusted devices

Open **AirDrop settings** in the add-on to choose the receive folder, see transfer history, or manage trusted fingerprints. For enrollment, export the other add-on's public fingerprint and compare it with the value shown directly on that device. The current Windows user protects both the local identity and the trust list through DPAPI.

- **Receive and ask** waits for one offer for up to 60 seconds.
- **Stay visible and ask** keeps the PC visible in the replacement shell and asks before each transfer. Choose **Stop AirDrop receiving** to turn it off. Receiving also ends when Windows locks, the link drops, or the shell exits.
- **Always accept trusted devices** auto-accepts repeated offers from a sender that proves possession of its enrolled certificate key. A missing or changed certificate requires a prompt. The visible receive session stays active until you stop it, Windows locks, the link drops, or the owning shell exits.
- **Auto-accept Everyone for 10 minutes** asks for explicit confirmation of the destination. Its countdown applies to that session. Stopping the session, locking Windows, or closing the owning shell ends admission. An already accepted transfer has a separate transfer deadline.

**Native Apple Contacts Only is unavailable.** Local fingerprint trust applies to authenticated peers. It does not authorize an Apple Account or match Apple contacts.

The dock can start and stop repeating receive sessions when RustyFiles runs as the replacement shell. Starting a session requires an active AWDL link. The trusted-device row requires add-on version 0.3 or later. **Stay visible and ask** requires version 0.4 or later.

Starting a send or opening AirDrop settings leaves the receive session active. The receiver uses the current trusted-device list for each offer, so removing a trusted device takes effect on its next offer.

## Wi-Fi and AirDrop in the dock

On RustyFiles' [AirDrop preview branch](https://github.com/3esmit/rustyfiles/tree/feature/airdrop-prompted-receiving), enable **Show AirDrop in dock network controls (experimental)** in **Settings → Dock and shell → Right island**. Open the dock's network controls. **Open AirDrop** is in the expanded Wi-Fi panel, or in Network if the Wi-Fi panel is unavailable. The row reports whether the AWDL link is ready and opens the installed add-on. The same Control Centre uses Windows' Wi-Fi controls to list networks and manage connections.

With the dedicated MT7925 driver, simultaneous use requires a second adapter for ordinary Wi-Fi. The experimental managed MT7925 driver has a separate [dock controller](https://github.com/3esmit/awdl-windows/blob/experiment/mt7925-managed-station/docs/session.md#open-the-dock-controls) for a lab trial on one card. It adds **Start AirDrop link** and **Stop AirDrop link** in the replacement shell. The controller leaves the Wi-Fi watcher running when AirDrop stops. Same-card transfers with the managed driver still need a hardware test.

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

[NekoDrop’s receiving controls](https://github.com/zheznanohana/nekodrop/blob/main/docs/USAGE.md#everyday-usage) inspired **Stay visible and ask**. RustyFiles implements the receive session in its own add-on.
