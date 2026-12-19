#!/usr/bin/env python3
"""ODYSYX: a standard-library-first toolkit for authorized labs and CTFs."""
import base64
import binascii
import asyncio
import hashlib
import itertools
import json
import math
import os
import platform
import re
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.request
from datetime import datetime
from getpass import getpass

BANNER = r""" ██████╗  ██████╗  ██╗   ██╗ ███████╗ ██╗   ██╗ ██╗  ██╗
██╔═══██╗ ██╔══██╗ ╚██╗ ██╔╝ ██╔════╝ ╚██╗ ██╔╝ ╚██╗██╔╝
██║   ██║ ██║  ██║  ╚████╔╝  ███████╗  ╚████╔╝   ╚███╔╝
██║   ██║ ██║  ██║   ╚██╔╝   ╚════██║   ╚██╔╝    ██╔██╗
╚██████╔╝ ██████╔╝    ██║    ███████║    ██║    ██╔╝ ██╗
 ╚═════╝  ╚═════╝     ╚═╝    ╚══════╝    ╚═╝    ╚═╝  ╚═╝"""


def run_command(args, timeout=8):
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout,
                          errors="replace", check=False)


def color_supported():
    return sys.stdout.isatty() and os.environ.get("TERM", "") != "dumb" and "NO_COLOR" not in os.environ


def show_banner():
    lines = BANNER.splitlines()
    if color_supported():
        colors = [(255, 255, 255), (255, 220, 224), (255, 150, 165), (255, 90, 110), (235, 35, 55), (190, 0, 25)]
        for i, line in enumerate(lines):
            r, g, b = colors[i]
            print(f"\033[38;2;{r};{g};{b}m{line}\033[0m")
    else:
        print(BANNER)
    print("Welcome to Odysyx!")


def ask_yes_no(prompt):
    while True:
        try:
            answer = input(prompt).strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            return False
        if answer in ("y", "yes"):
            return True
        if answer in ("n", "no"):
            return False
        print("Please enter y or n.")


def local_ip():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(1)
        sock.connect(("192.0.2.1", 80))
        return sock.getsockname()[0]
    except OSError:
        try:
            return socket.gethostbyname(socket.gethostname())
        except OSError:
            return "Unavailable"
    finally:
        sock.close()


def is_termux():
    prefix = os.environ.get("PREFIX", "").lower()
    return "termux" in prefix or "com.termux" in prefix


def safe_input(prompt, default=""):
    try:
        value = input(prompt).strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return default
    return value if value else default


def parse_windows_wifi(text):
    networks, current = [], None
    for raw in text.splitlines():
        line = raw.strip()
        m = re.match(r"^SSID\s+\d+\s*:\s*(.*)$", line, re.I)
        if m:
            current = {"ssid": m.group(1).strip(), "bssid": "", "signal": None, "channel": None, "frequency": None, "security": "Unknown"}
            networks.append(current)
            continue
        if current is None:
            continue
        m = re.match(r"^BSSID\s+\d+\s*:\s*(.*)$", line, re.I)
        if m:
            current["bssid"] = m.group(1).strip()
        elif line.lower().startswith("signal") and ":" in line:
            try:
                current["signal"] = int(line.split(":", 1)[1].strip().rstrip("%"))
            except ValueError:
                current["signal"] = None
        elif line.lower().startswith("channel") and ":" in line:
            try:
                current["channel"] = int(line.split(":", 1)[1].strip())
            except ValueError:
                current["channel"] = None
        elif line.lower().startswith("authentication") and ":" in line:
            current["security"] = line.split(":", 1)[1].strip() or "Unknown"
        elif line.lower().startswith("encryption") and ":" in line:
            enc = line.split(":", 1)[1].strip()
            if enc and enc.lower() != "none" and current["security"] == "Unknown":
                current["security"] = enc
    return networks


def parse_nmcli_wifi(text):
    rows = []
    for line in text.splitlines():
        fields = split_nmcli_fields(line, 5)
        if len(fields) < 6:
            continue
        ssid, bssid, signal, channel, freq, security = fields[:6]
        try:
            signal_n = int(signal)
        except ValueError:
            signal_n = None
        try:
            channel_n = int(channel)
        except ValueError:
            channel_n = None
        try:
            freq_n = int(freq)
        except ValueError:
            freq_n = None
        rows.append({"ssid": ssid, "bssid": bssid, "signal": signal_n, "channel": channel_n,
                     "frequency": freq_n, "security": security or "Open"})
    return rows


def split_nmcli_fields(line, separators):
    fields, buf, escaped = [], "", False
    for ch in line:
        if escaped:
            buf += ch
            escaped = False
        elif ch == "\\":
            escaped = True
        elif ch == ":" and len(fields) < separators:
            fields.append(buf)
            buf = ""
        else:
            buf += ch
    fields.append(buf)
    return fields


def parse_termux_wifi(text):
    data = json.loads(text)
    if isinstance(data, dict):
        if data.get("error"):
            raise RuntimeError("Termux:API WiFi scan failed: " + str(data["error"]))
        data = data.get("results", [])
    rows = []
    for item in data if isinstance(data, list) else []:
        level = item.get("level", item.get("rssi"))
        signal = None
        if level is not None:
            try:
                n = int(level)
                signal = max(0, min(100, n if n >= 0 else 2 * (n + 100)))
            except (TypeError, ValueError):
                signal = None
        frequency = item.get("frequency", item.get("frequency_mhz"))
        channel = item.get("channel")
        if channel is None and frequency is not None:
            try:
                freq = int(frequency)
                if 2412 <= freq <= 2472:
                    channel = round((freq - 2407) / 5)
                elif freq == 2484:
                    channel = 14
                elif 5000 <= freq < 5925:
                    channel = round((freq - 5000) / 5)
                elif 5955 <= freq <= 7115:
                    channel = round((freq - 5950) / 5)
            except (TypeError, ValueError):
                channel = None
        rows.append({"ssid": item.get("ssid", ""), "bssid": item.get("bssid", ""), "signal": signal,
                     "channel": channel, "frequency": frequency,
                     "security": item.get("capabilities", item.get("security", "Unknown")) or "Open"})
    return rows


def channel_band(channel, frequency=None):
    try:
        f = int(frequency) if frequency is not None else 0
    except (TypeError, ValueError):
        f = 0
    if f >= 5925 or (channel is not None and int(channel) > 180):
        return "6 GHz"
    if f >= 4900 or (channel is not None and int(channel) > 14):
        return "5 GHz"
    if f or channel:
        return "2.4 GHz"
    return "Unknown"


def wifi_scan():
    system = platform.system().lower()
    try:
        if is_termux():
            if not shutil.which("termux-wifi-scaninfo"):
                raise RuntimeError("Termux WiFi scan command is missing. Install the Termux:API Android app, run `pkg install termux-api`, enable WiFi, then grant Termux Location and Nearby devices permission.")
            result = run_command(["termux-wifi-scaninfo"])
            if result.returncode:
                raise RuntimeError(result.stderr.strip() or "Termux:API could not scan WiFi. Enable WiFi and grant Termux Location/Nearby devices permission.")
            return parse_termux_wifi(result.stdout), "termux"
        if system == "windows":
            result = run_command(["netsh", "wlan", "show", "networks", "mode=bssid"])
            if result.returncode:
                raise RuntimeError(result.stderr.strip() or "Windows WLAN service or adapter is unavailable.")
            return parse_windows_wifi(result.stdout), "windows"
        if system == "linux":
            if shutil.which("termux-wifi-scaninfo"):
                result = run_command(["termux-wifi-scaninfo"])
                if result.returncode:
                    raise RuntimeError(result.stderr.strip() or "Termux:API could not scan WiFi.")
                return parse_termux_wifi(result.stdout), "termux"
            if not shutil.which("nmcli"):
                raise RuntimeError("nmcli is missing. Install NetworkManager (which provides nmcli), enable WiFi, and retry.")
            result = run_command(["nmcli", "-t", "-f", "SSID,BSSID,SIGNAL,CHAN,FREQ,SECURITY", "dev", "wifi", "list"])
            if result.returncode:
                raise RuntimeError(result.stderr.strip() or "NetworkManager could not scan WiFi. Check adapter and permissions.")
            return parse_nmcli_wifi(result.stdout), "linux"
        raise RuntimeError("This operating system has no supported WiFi scan backend.")
    except FileNotFoundError as exc:
        raise RuntimeError("WiFi scan command is unavailable. Install or enable the OS WiFi tools and retry.") from exc
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("WiFi scan timed out. Check that WiFi is enabled and retry.") from exc


def wifi_current(backend):
    try:
        if backend == "windows":
            result = run_command(["netsh", "wlan", "show", "interfaces"])
            if result.returncode:
                return {}
            out = {}
            keys = {"SSID": "ssid", "BSSID": "bssid", "Signal": "signal", "Channel": "channel", "Physical address": "bssid"}
            for line in result.stdout.splitlines():
                if ":" not in line:
                    continue
                k, v = [part.strip() for part in line.split(":", 1)]
                for label, key in keys.items():
                    if k.lower() == label.lower():
                        out[key] = v.rstrip("%") if key == "signal" else v
            out["ip"] = local_ip()
            out["gateway"] = gateway_ip()
            return out
        if backend == "termux":
            result = run_command(["termux-wifi-connectioninfo"])
            if result.returncode == 0:
                data = json.loads(result.stdout)
                if data.get("error"):
                    return {}
                return {"ssid": data.get("ssid", ""), "bssid": data.get("bssid", ""), "signal": data.get("rssi", ""),
                        "channel": data.get("frequency", ""), "ip": data.get("ip", ""), "gateway": data.get("gateway", "")}
            return {}
        if shutil.which("nmcli"):
            result = run_command(["nmcli", "-t", "-f", "IN-USE,SSID,BSSID,SIGNAL,CHAN,FREQ,SECURITY", "dev", "wifi"])
            active = None
            for line in result.stdout.splitlines():
                fields = split_nmcli_fields(line, 6)
                if len(fields) == 7 and fields[0] == "*":
                    active = {"ssid": fields[1], "bssid": fields[2], "signal": fields[3], "channel": fields[4]}
                    break
            if active is not None:
                details = run_command(["nmcli", "-t", "-f", "IP4.ADDRESS,IP4.GATEWAY", "dev", "show"], 4)
                detail_text = details.stdout if details.returncode == 0 else ""
                active["ip"] = next((line.split(":", 1)[1] for line in detail_text.splitlines() if line.startswith("IP4.ADDRESS")), "Unavailable")
                active["gateway"] = next((line.split(":", 1)[1] for line in detail_text.splitlines() if line.startswith("IP4.GATEWAY")), "Unavailable")
                return active
            return {}
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return {}
    return {}


def gateway_ip():
    if platform.system().lower() == "windows":
        try:
            out = run_command(["ipconfig"], 4).stdout
            m = re.search(r"Default Gateway[^:\n]*:\s*([0-9.]+)", out, re.I)
            return m.group(1) if m else "Unavailable"
        except (OSError, subprocess.TimeoutExpired):
            return "Unavailable"
    try:
        out = run_command(["ip", "route", "show", "default"], 3).stdout
        m = re.search(r"\bvia\s+(\S+)", out)
        if m:
            return m.group(1)
    except (OSError, subprocess.TimeoutExpired):
        return "Unavailable"
    return "Unavailable"


def wifi_security_advice(rows):
    warnings = []
    for row in rows:
        sec = (row.get("security") or "").upper()
        if "WEP" in sec:
            warnings.append(f"{row.get('ssid') or '(hidden)'}: WEP is obsolete; use WPA2-AES or WPA3 on your own router.")
        elif "TKIP" in sec or ("WPA" in sec and "WPA2" not in sec and "WPA3" not in sec):
            warnings.append(f"{row.get('ssid') or '(hidden)'}: legacy WPA/TKIP detected; use WPA2-AES or WPA3 on your own router.")
        elif sec in ("", "OPEN", "--") or "NONE" == sec:
            warnings.append(f"{row.get('ssid') or '(hidden)'}: open network; avoid sensitive activity and secure your own router with WPA2/WPA3.")
    return warnings


def display_wifi(rows, current):
    rows = sorted(rows, key=lambda x: x.get("signal") if x.get("signal") is not None else -1, reverse=True)
    print("\nNearby WiFi networks (signal strongest first)")
    print(f"{'SSID':28} {'BSSID':19} {'Signal':8} {'Channel':8} {'Band':9} Security")
    print("-" * 100)
    for x in rows:
        sig = f"{x['signal']}%" if x.get("signal") is not None else "?"
        print(f"{(x.get('ssid') or '(hidden)')[:27]:28} {(x.get('bssid') or '?')[:19]:19} {sig:8} {str(x.get('channel') or '?'):8} {channel_band(x.get('channel'), x.get('frequency')):9} {x.get('security') or 'Unknown'}")
    print("\nConnected WiFi")
    if current:
        print("SSID: {ssid} | BSSID: {bssid} | Signal: {signal} | Channel/frequency: {channel} | IP: {ip} | Gateway: {gateway}".format(
            ssid=current.get("ssid", "Unavailable"), bssid=current.get("bssid", "Unavailable"),
            signal=current.get("signal", "Unavailable"), channel=current.get("channel", "Unavailable"),
            ip=current.get("ip", "Unavailable"), gateway=current.get("gateway", "Unavailable")))
    else:
        print("Connection details unavailable.")
    counts = {c: 0 for c in (1, 6, 11)}
    for row in rows:
        c = row.get("channel")
        if c in counts:
            counts[c] += 1
    rec = min(counts, key=counts.get)
    print(f"2.4 GHz channel counts (1/6/11): {counts[1]}/{counts[6]}/{counts[11]}; least crowded here: channel {rec}.")
    advice = wifi_security_advice(rows)
    if advice:
        print("Security advice:")
        for line in advice[:12]:
            print(" - " + line)


def export_wifi(rows, current):
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    data = {"scanned_at": datetime.now().astimezone().isoformat(), "networks": rows, "connected": current}
    try:
        with open(f"odysyx_wifi_{stamp}.json", "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        with open(f"odysyx_wifi_{stamp}.txt", "w", encoding="utf-8") as f:
            for row in rows:
                f.write("{ssid} | {bssid} | {signal}% | ch {channel} | {band} | {security}\n".format(
                    ssid=row.get("ssid") or "(hidden)", bssid=row.get("bssid") or "?", signal=row.get("signal", "?"),
                    channel=row.get("channel", "?"), band=channel_band(row.get("channel"), row.get("frequency")), security=row.get("security", "Unknown")))
        print(f"Exported odysyx_wifi_{stamp}.txt and .json")
    except OSError as exc:
        print(f"Could not export scan: {exc}")


def wifi_module():
    try:
        rows, backend = wifi_scan()
        current = wifi_current(backend)
        if not rows:
            print("WiFi scan returned no nearby networks. Ensure WiFi is on and scanning permission is granted.")
            if backend == "termux":
                print("Install Termux:API, run: pkg install termux-api, install/open the Termux:API Android app, and grant Location/Nearby devices permission.")
            return
        display_wifi(rows, current)
        if ask_yes_no("Export results to timestamped TXT and JSON files? [y/n] "):
            export_wifi(rows, current)
        if ask_yes_no("Start live signal monitor for a scanned SSID/BSSID? [y/n] "):
            target = safe_input("Enter SSID or BSSID: ")
            candidates = [r for r in rows if target.lower() in (r.get("ssid", "").lower(), r.get("bssid", "").lower())]
            if not candidates:
                print("No exact matching scan entry.")
                return
            print("Monitoring every 2 seconds. Press Ctrl+C to stop.")
            previous = None
            try:
                while True:
                    fresh, _ = wifi_scan()
                    matches = [r for r in fresh if r.get("bssid", "").lower() == candidates[0].get("bssid", "").lower()]
                    sig = matches[0].get("signal") if matches else None
                    if sig is None:
                        print("Signal unavailable in latest scan.")
                    else:
                        bar = "#" * max(1, min(20, round(sig / 5)))
                        trend = "steady" if previous is None or sig == previous else ("stronger" if sig > previous else "weaker")
                        print(f"{sig:3}% [{bar:<20}] {trend}")
                        previous = sig
                    time.sleep(2)
            except KeyboardInterrupt:
                print("\nSignal monitor stopped.")
    except RuntimeError as exc:
        print(f"WiFi scan unavailable: {exc}")
        if "termux" in str(exc).lower():
            print("Termux needs the Termux:API app, `pkg install termux-api`, enabled WiFi, and Android Location/Nearby devices permission.")


def device_guess(name, uuids):
    text = (name + " " + " ".join(uuids)).lower()
    tests = [("heart rate device", ("180d", "heart")), ("audio", ("audio", "headset", "earbud", "speaker", "110b", "1108")),
             ("keyboard", ("keyboard", "1812")), ("mouse", ("mouse", "c2")), ("game controller", ("controller", "gamepad")),
             ("watch", ("watch", "time", "180a"))]
    for label, needles in tests:
        if any(n in text for n in needles):
            return label + " (guess)"
    return "unknown device type (guess)"


def paired_devices():
    system = platform.system().lower()
    try:
        if system == "linux" and shutil.which("bluetoothctl"):
            result = run_command(["bluetoothctl", "paired-devices"], 5)
            lines = [line.strip() for line in result.stdout.splitlines() if line.strip().startswith("Device ")]
            if lines:
                print("Paired devices:")
                print("\n".join("  " + x for x in lines))
            else:
                print("No paired devices returned by bluetoothctl.")
            return
        if system == "windows":
            print("Windows does not expose a reliable paired-device listing through this standard-library app. Use Settings > Bluetooth & devices.")
        elif system == "darwin":
            print("macOS does not provide a supported paired-device listing through this app. Use System Settings > Bluetooth.")
        else:
            print("Paired-device listing unavailable: install/use bluetoothctl on Linux, or use your OS Bluetooth settings.")
    except (OSError, subprocess.TimeoutExpired) as exc:
        print(f"Could not list paired devices: {exc}")


def bluetooth_module():
    if is_termux() or "android" in platform.platform().lower():
        print("BLE scanning is unavailable in this Termux Python environment: Bleak's Android backend requires the Android `android` module, which Termux does not provide. BLE scanning may also be restricted by Android. Enable Bluetooth and grant Nearby devices and Location permissions; use an Android BLE scanner app or run ODYSYX BLE scanning on supported Windows/Linux hardware.")
        paired_devices()
        return
    try:
        import bleak
        from bleak import BleakScanner
    except ImportError:
        print("BLE scanner dependency is missing. Install it with: python -m pip install bleak (or `pip install -r requirements.txt`).")
        print("On Linux also enable Bluetooth and grant access to the Bluetooth adapter; on Windows enable Bluetooth and allow app access in Privacy settings.")
        paired_devices()
        return
    paired_devices()
    duration_text = safe_input("Scan duration (5, 10, or 20 seconds): ", "5")
    if duration_text not in ("5", "10", "20"):
        print("Choose 5, 10, or 20 seconds.")
        return
    try:
        devices = asyncio.run(BleakScanner.discover(timeout=int(duration_text), return_adv=True))
    except KeyboardInterrupt:
        print("\nBLE scan cancelled.")
        return
    except Exception as exc:
        print(f"BLE scan failed: {exc}")
        print("Enable Bluetooth and grant permission. On Android/Termux, grant Nearby devices and Location permission; Termux may not be supported by the Android BLE stack.")
        return
    found = []
    for address, pair in devices.items():
        dev, adv = pair
        uuids = list(adv.service_uuids or [])
        entry = {"name": adv.local_name or dev.name or "Unknown", "address": address, "rssi": adv.rssi,
                 "service_uuids": uuids, "manufacturer_data": {str(k): v.hex() for k, v in (adv.manufacturer_data or {}).items()},
                 "type_guess": device_guess(adv.local_name or dev.name or "", uuids)}
        found.append(entry)
    found.sort(key=lambda d: d["rssi"] if d["rssi"] is not None else -999, reverse=True)
    if not found:
        print("No BLE advertisements received. Check Bluetooth, permissions, and proximity.")
        return
    print(f"{'Name':24} {'Address':22} {'RSSI':7} Type guess | UUIDs | Manufacturer data")
    for d in found:
        print(f"{d['name'][:23]:24} {d['address'][:21]:22} {str(d['rssi']):7} {d['type_guess']} | {', '.join(d['service_uuids']) or '-'} | {d['manufacturer_data'] or '-'}")
    filter_text = safe_input("Optional filter by name/address (Enter for all): ").lower()
    selected = [d for d in found if not filter_text or filter_text in d["name"].lower() or filter_text in d["address"].lower()]
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    try:
        with open(f"odysyx_ble_{stamp}.json", "w", encoding="utf-8") as f:
            json.dump(found, f, indent=2)
        with open(f"odysyx_ble_{stamp}.txt", "w", encoding="utf-8") as f:
            for d in found:
                f.write(f"{d['name']} | {d['address']} | RSSI {d['rssi']} | {d['type_guess']} | {d['service_uuids']}\n")
        print(f"Exported odysyx_ble_{stamp}.txt and .json")
    except OSError as exc:
        print(f"Could not export BLE results: {exc}")
    if selected and ask_yes_no("Finder mode for one listed device? [y/n] "):
        for i, d in enumerate(selected, 1):
            print(f"{i}. {d['name']} [{d['address']}]")
        try:
            idx = int(safe_input("Select device number: ")) - 1
            chosen = selected[idx]
        except (ValueError, IndexError):
            print("Invalid selection.")
            return
        print("Finder updates every 2 seconds; closer generally means a higher RSSI. Ctrl+C stops.")
        previous = None
        try:
            while True:
                latest = await_ble_scan(BleakScanner, chosen["address"])
                rssi = latest
                if rssi is None:
                    print("Device not seen in this scan.")
                else:
                    bars = max(1, min(20, round((rssi + 100) / 3)))
                    trend = "steady" if previous is None or rssi == previous else ("closer" if rssi > previous else "farther")
                    print(f"RSSI {rssi:4} dBm [{'#' * bars:<20}] {trend}")
                    previous = rssi
                time.sleep(2)
        except KeyboardInterrupt:
            print("\nFinder stopped.")


def await_ble_scan(scanner, address):
    try:
        result = asyncio.run(scanner.discover(timeout=2, return_adv=True))
        pair = result.get(address)
        return pair[1].rssi if pair else None
    except Exception:
        return None


def is_local_target(host):
    return host.strip().lower() in ("localhost", "127.0.0.1", "::1")


def host_addresses(host):
    try:
        return sorted({item[4][0] for item in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)})
    except socket.gaierror as exc:
        raise ValueError(f"Could not resolve host: {exc}") from exc


def permission_confirm(host):
    if is_local_target(host):
        return True
    return ask_yes_no(f"Confirm that you own {host} or have permission to test it? [y/n] ")


def discover_module():
    ip = local_ip()
    print(f"Detected local IPv4: {ip}")
    try:
        base = ".".join(ip.split(".")[:3]) if ip != "Unavailable" and len(ip.split(".")) == 4 else "192.168.1"
        entered = safe_input(f"Subnet base /24 [{base}]: ", base)
        parts = entered.split(".")
        if len(parts) != 3 or any(not p.isdigit() or not 0 <= int(p) <= 255 for p in parts):
            print("Enter a valid subnet base such as 192.168.1.")
            return
        if not ask_yes_no(f"Confirm this is your own network or you have permission to scan {entered}.0/24? [y/n] "):
            print("Scan cancelled.")
            return
        print("Scanning with ping and short TCP probes; hosts may be missed when firewalls block both.")
        hits, lock = [], threading.Lock()
        def probe(n):
            address = f"{entered}.{n}"
            alive = False
            try:
                if platform.system().lower() == "windows":
                    args = ["ping", "-n", "1", "-w", "350", address]
                else:
                    args = ["ping", "-c", "1", "-W", "1", address]
                result = run_command(args, 1.5)
                alive = result.returncode == 0
            except (OSError, subprocess.TimeoutExpired):
                alive = False
            if not alive:
                for port in (80, 443, 22, 445):
                    try:
                        with socket.create_connection((address, port), timeout=0.18):
                            alive = True
                            break
                    except OSError:
                        continue
            if alive:
                with lock:
                    hits.append(address)
        threads = [threading.Thread(target=probe, args=(n,), daemon=True) for n in range(1, 255)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        print("Alive hosts:")
        for address in sorted(hits, key=lambda x: int(x.rsplit(".", 1)[1])):
            print(" - " + address)
        if not hits:
            print("No hosts responded. Android may block ping; devices may also block ping and the tested TCP ports.")
    except KeyboardInterrupt:
        print("\nDiscovery interrupted.")


def parse_port_range(text):
    m = re.fullmatch(r"\s*(\d{1,5})(?:\s*[-:]\s*(\d{1,5}))?\s*", text)
    if not m:
        raise ValueError("Use a port like 80, a range like 1-1024, or 20:25.")
    start = int(m.group(1)); end = int(m.group(2) or start)
    if not (1 <= start <= 65535 and 1 <= end <= 65535 and start <= end):
        raise ValueError("Ports must be 1..65535 and the range must be ascending.")
    if end - start > 10000:
        raise ValueError("Please limit a scan to at most 10,001 ports.")
    return start, end


def scan_ports(host, start, end):
    found, lock = [], threading.Lock()
    def scan(port):
        try:
            with socket.create_connection((host, port), timeout=0.45) as sock:
                sock.settimeout(0.35)
                banner = ""
                try:
                    sock.sendall(b"\r\n")
                    banner = sock.recv(256).decode("utf-8", "replace").strip().replace("\r", " ").replace("\n", " ")
                except OSError:
                    banner = ""
                try:
                    service = socket.getservbyport(port, "tcp")
                except OSError:
                    service = "unknown"
                with lock:
                    found.append((port, service, banner[:100]))
        except OSError:
            return
    pool = []
    for port in range(start, end + 1):
        t = threading.Thread(target=scan, args=(port,), daemon=True)
        t.start(); pool.append(t)
        if len(pool) >= 128:
            for item in pool:
                item.join()
            pool.clear()
    for item in pool:
        item.join()
    return sorted(found)


def port_module():
    host = safe_input("Host [127.0.0.1]: ", "127.0.0.1")
    try:
        start, end = parse_port_range(safe_input("Port or range [1-1024]: ", "1-1024"))
        host_addresses(host)
    except ValueError as exc:
        print(exc)
        return
    if not permission_confirm(host):
        print("Scan cancelled.")
        return
    print(f"Scanning {host} ports {start}-{end} with 128 or fewer concurrent probes...")
    try:
        results = scan_ports(host, start, end)
        print(f"{'PORT':8} {'SERVICE':16} BANNER")
        print("-" * 72)
        for port, service, banner in results:
            print(f"{port:<8} {service:<16} {banner or '(no banner)'}")
        if not results:
            print("No open TCP ports found in that range.")
    except KeyboardInterrupt:
        print("\nPort scan interrupted.")


def hash_module():
    print("1. Identify hash format  2. Hash text  3. SHA256 file")
    choice = safe_input("Choose: ")
    if choice == "1":
        value = safe_input("Paste hash: ").strip()
        if not re.fullmatch(r"[0-9a-fA-F]+", value):
            print("Hash should contain only hexadecimal characters.")
            return
        matches = {32: "MD5", 40: "SHA-1", 64: "SHA-256", 128: "SHA-512"}
        print(f"Likely format by hex length: {matches.get(len(value), 'unknown')} ({len(value)} hex characters). Length alone cannot prove the algorithm.")
    elif choice == "2":
        text = safe_input("Text to hash: ")
        raw = text.encode("utf-8")
        for name in ("md5", "sha1", "sha256", "sha512"):
            print(f"{name.upper():7} {hashlib.new(name, raw).hexdigest()}")
    elif choice == "3":
        path = safe_input("File path: ")
        try:
            digest = hashlib.sha256()
            with open(path, "rb") as f:
                for chunk in iter(lambda: f.read(1024 * 1024), b""):
                    digest.update(chunk)
            print("SHA256 " + digest.hexdigest())
        except OSError as exc:
            print(f"Could not read file: {exc}")
    else:
        print("Choose 1, 2, or 3.")


def printable_score(text):
    if not text:
        return 0
    good = sum(ch.isprintable() or ch in "\r\n\t" for ch in text)
    return good / len(text)


def ctf_module():
    print("1 Base64 encode  2 Base64 decode  3 Hex encode  4 Hex decode  5 ROT13  6 Caesar brute force  7 Single-byte XOR")
    choice = safe_input("Choose: ")
    if choice in ("1", "3"):
        value = safe_input("Text: ").encode("utf-8")
        result = base64.b64encode(value).decode() if choice == "1" else value.hex()
        print(result)
    elif choice in ("2", "4"):
        value = safe_input("Encoded value: ")
        try:
            raw = base64.b64decode(value, validate=True) if choice == "2" else bytes.fromhex(value)
            print(raw.decode("utf-8", "replace"))
        except (binascii.Error, ValueError) as exc:
            print(f"Invalid input: {exc}")
    elif choice == "5":
        value = safe_input("Text: ")
        print(value.translate(str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm")))
    elif choice == "6":
        value = safe_input("Ciphertext: ")
        for shift in range(26):
            decoded = "".join(chr((ord(ch) - base - shift) % 26 + base) if ch.isalpha() and ch.isascii() else ch
                              for ch in value for base in ([ord('A')] if ch.isupper() else [ord('a')]))
            print(f"{shift:2}: {decoded}")
    elif choice == "7":
        try:
            raw = bytes.fromhex(safe_input("Ciphertext hex bytes: "))
        except ValueError as exc:
            print(f"Invalid hex: {exc}")
            return
        results = []
        for key in range(256):
            decoded_bytes = bytes(byte ^ key for byte in raw)
            score = sum(byte in (9, 10, 13) or 32 <= byte <= 126 for byte in decoded_bytes) / max(1, len(decoded_bytes))
            if score >= 0.75:
                decoded = decoded_bytes.decode("utf-8", "replace")
                results.append((score, key, decoded))
        for score, key, decoded in sorted(results, reverse=True)[:20]:
            print(f"key=0x{key:02x} readable={score:.0%}: {decoded}")
        if not results:
            print("No mostly readable output found.")
    else:
        print("Choose 1..7.")


def password_module():
    try:
        password = getpass("Enter your own password (input hidden): ")
    except (EOFError, KeyboardInterrupt):
        print("\nCancelled.")
        return
    if not password:
        print("Empty input: length 0, estimated entropy 0 bits.")
        return
    sets = sum((any(c.islower() for c in password), any(c.isupper() for c in password),
                any(c.isdigit() for c in password), any(not c.isalnum() for c in password)))
    pool = sum(n for yes, n in ((any(c.islower() for c in password), 26), (any(c.isupper() for c in password), 26),
                                (any(c.isdigit() for c in password), 10), (any(not c.isalnum() for c in password), 33)) if yes)
    entropy = len(password) * math.log2(pool) if pool else 0
    patterns = []
    low = password.lower()
    if low in ("password", "password123", "qwerty", "letmein", "admin", "123456", "12345678"):
        patterns.append("common password")
    if re.search(r"(.)\1{2,}", password):
        patterns.append("repeated characters")
    if re.search(r"0123|1234|2345|3456|abcd|qwer|asdf", low):
        patterns.append("sequence or keyboard pattern")
    if len(set(password)) <= 2 and len(password) >= 4:
        patterns.append("very low character variety")
    print(f"Length: {len(password)} characters; character types: {sets}/4; rough entropy estimate: {entropy:.1f} bits.")
    print("Patterns: " + (", ".join(patterns) if patterns else "no obvious common pattern detected"))
    suggestions = []
    if len(password) < 12: suggestions.append("Use at least 12 characters; a longer unique passphrase is better.")
    if sets < 3: suggestions.append("Mix character types or use several unrelated words.")
    if patterns: suggestions.append("Avoid common words, repeated characters, and predictable sequences.")
    if entropy < 50: suggestions.append("Use a unique password for each account and consider a password manager.")
    print("Suggestions: " + (" ".join(suggestions) if suggestions else "This looks less predictable by these simple checks; use a unique password."))
    print("The password was analyzed in memory only and is not saved or sent.")


def network_interfaces():
    system = platform.system().lower()
    try:
        if system == "windows":
            return run_command(["ipconfig", "/all"], 5).stdout[:5000]
        if shutil.which("ip"):
            return run_command(["ip", "-brief", "address"], 4).stdout[:5000]
        if shutil.which("ifconfig"):
            return run_command(["ifconfig"], 4).stdout[:5000]
    except (OSError, subprocess.TimeoutExpired):
        return "Interface details unavailable (command failed or timed out)."
    return "Interface details unavailable (ip/ifconfig not installed)."


def system_module():
    print("OS: " + platform.platform())
    print("Hostname: " + socket.gethostname())
    print("Local IP: " + local_ip())
    print("Gateway: " + gateway_ip())
    print("Network interfaces:\n" + network_interfaces())
    try:
        with urllib.request.urlopen("https://api.ipify.org", timeout=2) as response:
            public = response.read(64).decode("ascii", "replace").strip()
        print("Public IP: " + public)
    except Exception:
        print("Public IP: unavailable (request failed or timed out).")


def charset_choice():
    print("Character set: 1 digits  2 lowercase  3 lowercase+digits  4 uppercase+lowercase+digits")
    choice = safe_input("Choose [1-4]: ")
    sets = {"1": "0123456789", "2": "abcdefghijklmnopqrstuvwxyz", "3": "abcdefghijklmnopqrstuvwxyz0123456789",
            "4": "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"}
    if choice not in sets:
        print("Choose 1, 2, 3, or 4.")
        return None
    return sets[choice]


def brute_force_module():
    print("Local educational brute-force demonstration. Hard limit: target length 1-3; no network or login attempts.")
    mode = safe_input("Mode 1: test password/PIN  2: MD5/SHA1/SHA256 hash: ")
    algo = None
    if mode == "1":
        try:
            target = getpass("Test password/PIN (hidden): ")
        except (EOFError, KeyboardInterrupt):
            print("\nCancelled."); return
        if not 1 <= len(target) <= 3:
            print("Rejected: the test password must be 1 to 3 characters long.")
            return
    elif mode == "2":
        target_hash = safe_input("Paste hash: ").lower()
        mapping = {32: "md5", 40: "sha1", 64: "sha256"}
        algo = mapping.get(len(target_hash))
        if not algo or not re.fullmatch(r"[0-9a-f]+", target_hash):
            print("Enter a valid hexadecimal MD5 (32), SHA1 (40), or SHA256 (64) digest.")
            return
    else:
        print("Choose mode 1 or 2."); return
    charset = charset_choice()
    if charset is None:
        return
    length = len(target) if mode == "1" else None
    if mode == "2":
        try:
            length = int(safe_input("Candidate length (1-3): "))
        except ValueError:
            print("Length must be 1, 2, or 3."); return
        if not 1 <= length <= 3:
            print("Rejected: maximum candidate length is 3."); return
    total = len(charset) ** length
    print(f"This will try {total:,} combinations (length {length}, charset size {len(charset)}).")
    if not ask_yes_no("Start local test? [y/n] "):
        print("Cancelled."); return
    start_time = time.monotonic(); attempts = 0; found = None; last_report = start_time
    try:
        for candidate_tuple in itertools.product(charset, repeat=length):
            candidate = "".join(candidate_tuple); attempts += 1
            if mode == "1":
                matched = candidate == target
            else:
                matched = hashlib.new(algo, candidate.encode()).hexdigest() == target_hash
            if matched:
                found = candidate
                break
            now = time.monotonic()
            if now - last_report >= 0.5:
                elapsed = now - start_time
                rate = attempts / elapsed if elapsed else 0
                print(f"Progress: {attempts:,}/{total:,} ({attempts / total:.1%}), {elapsed:.1f}s, {rate:,.0f} attempts/s", end="\r", flush=True)
                last_report = now
    except KeyboardInterrupt:
        elapsed = time.monotonic() - start_time
        print(f"\nStopped: {attempts:,}/{total:,} attempts in {elapsed:.2f}s.")
        return
    elapsed = time.monotonic() - start_time
    if elapsed >= 0.5:
        print()
    if found is not None:
        print(f"Found: {found!r} | attempts: {attempts:,}/{total:,} | time: {elapsed:.4f}s")
    else:
        print(f"Not found in {total:,} combinations | attempts: {attempts:,} | time: {elapsed:.4f}s")
    print("Combinations with this same charset:")
    for n in (4, 6, 8):
        print(f"  {n} characters: {len(charset) ** n:,}")


def main_menu():
    options = {"1": ("WiFi scanner and analyzer", wifi_module), "2": ("Bluetooth and BLE scanner", bluetooth_module),
               "3": ("Local network discovery", discover_module), "4": ("Port scanner with banner grabbing", port_module),
               "5": ("Hash identifier and hash generator", hash_module), "6": ("CTF decoder", ctf_module),
               "7": ("Password strength analyzer", password_module), "8": ("System and network info", system_module),
               "9": ("Brute force lab (maximum 3 characters)", brute_force_module)}
    while True:
        print("\nODYSYX main menu")
        for key, (label, _) in options.items():
            print(f"{key}. {label}")
        print("0. Exit")
        choice = safe_input("Select an option: ")
        if choice == "0":
            print("Goodbye.")
            return
        item = options.get(choice)
        if not item:
            print("Choose a number from 0 to 9.")
            continue
        try:
            item[1]()
        except KeyboardInterrupt:
            print("\nOperation cancelled.")
        except Exception as exc:
            print(f"Operation failed safely: {exc}")


def main():
    show_banner()
    if ask_yes_no("[Launch y/n]"):
        main_menu()
    else:
        print("Goodbye.")


if __name__ == "__main__":
    main()
