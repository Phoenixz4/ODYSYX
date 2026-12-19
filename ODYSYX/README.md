# ODYSYX

A Python 3 toolkit for authorized labs and CTF learning. It uses the standard library except for optional BLE scanning through `bleak`. WiFi and BLE results come from real OS scans; the program reports missing tools or permissions instead of inventing results.

## Run

```sh
python odysyx.py
```

On Windows, use `py odysyx.py` if `python` is not on PATH. On Linux and Termux, use `python odysyx.py`.

Install optional Bluetooth LE support:

```sh
pip install -r requirements.txt
```

## WiFi and Bluetooth permissions

- **Windows:** Enable WiFi/Bluetooth and allow app access under Windows Privacy settings. WiFi scanning uses `netsh` and the WLAN service.
- **Linux:** WiFi scanning uses NetworkManager's `nmcli`; install/enable NetworkManager and WiFi. BLE scanning uses Bleak and normally needs BlueZ, an enabled adapter, and permission to access the Bluetooth service (often membership in the `bluetooth` group or an appropriate system policy).
- **Termux / Android:** Install the Termux:API Android app, then run `pkg install termux-api`. Enable WiFi and grant Termux Location and Nearby devices permissions. BLE scanning additionally needs Bluetooth enabled and Nearby devices/Location permissions. Bleak BLE scanning is unavailable in this Termux Python environment because its Android backend needs an `android` module that Termux does not provide; use an Android BLE scanner app or run the BLE module on supported Windows/Linux hardware.

## Module examples

- **1 WiFi:** scan nearby access points, review channel and security advice, monitor a selected signal, and optionally export timestamped TXT/JSON.
- **2 Bluetooth/BLE:** scan for 5, 10, or 20 seconds, filter advertisements, export them, or use RSSI finder mode.
- **3 Local discovery:** confirm your `/24` network and discover responding hosts.
- **4 Port scan:** enter `127.0.0.1` and `1-1024` to inspect local TCP ports.
- **5 Hashes:** identify a digest, generate MD5/SHA1/SHA256/SHA512 for text, or calculate a file's SHA256.
- **6 CTF decoder:** encode/decode Base64 and hex, decode ROT13, enumerate Caesar shifts, and rank readable single-byte XOR output.
- **7 Password analyzer:** analyze your own password using hidden input; it is not saved or sent.
- **8 System info:** show OS, hostname, local IP, gateway, interfaces, and public IP when a quick request succeeds.
- **9 Brute-force lab:** test a provided local string or MD5/SHA1/SHA256 digest using a chosen character set, with a hard maximum candidate length of three. It never makes network/login attempts.

Non-local network scans require confirmation that you own the target or have permission. ODYSYX does not deauthenticate, capture WiFi handshakes, crack WiFi passwords, bypass pairing, or connect to Bluetooth devices.

## Build the Android BLE APK with GitHub Actions

`android-ble/` is a native Android BLE scanner app. It uses Android's Bluetooth LE APIs and runtime permission prompts; it does not depend on Bleak or Termux's Python runtime. It scans nearby advertisements, sorts by signal, shows service UUIDs and manufacturer data, and supports name/address filtering. It does not pair or connect.

1. Push this project to a GitHub repository.
2. Open the repository's **Actions** tab and run **Build ODYSYX BLE APK** (or push a commit that changes `android-ble/`).
3. When the workflow completes, open its run and download the `odysyx-ble-debug-apk` artifact.
4. Extract `app-debug.apk` and install it on the phone. Android will ask you to allow installation from the app used to open the APK. On first scan, allow **Nearby devices** on Android 12+, or **Location** on Android 6–11, and enable Bluetooth.

The GitHub workflow builds a debug APK; signing it for Play Store distribution is not configured. This APK is a native BLE scanner companion, not a packaged copy of the full Termux menu toolkit.
