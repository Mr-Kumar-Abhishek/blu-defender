# Blu-Defender

**Zero-CDN, offline-first Progressive Web App (PWA) to detect, analyze, simulate, and defend against Bluetooth Classic (BR/EDR) and Bluetooth Low Energy (BLE) attacks.**

## Defense Layers

1. **Web Bluetooth GATT Auditor** (`navigator.bluetooth.requestDevice`): Flags unauthenticated writable characteristics, exposed HID-over-GATT (`0x1812`), and Nordic DFU/OTA services.
2. **BLE Advertisement Sentinel** (`navigator.bluetooth.requestLEScan` + Simulator): Detects Sour Apple / Flipper Zero (`0x004C`), Microsoft Swift Pair (`0x0006`), Google Fast Pair (`0xFE2C`), AirTag/Find My (`0x004C:0x12`), Tile (`0xFEED`), Samsung SmartTag (`0xFD5A`), and advertising floods.
3. **Offline HCI Forensics (`btsnoop_hci.log`)**: Pure-JS binary parser detecting **KNOB** (`CVE-2019-9506`), **Unauthenticated HID Keystroke Injection** (`CVE-2023-45866`, `PSM 0x0011`/`0x0013`), **HCI/LMP floods** (`BrakTooth`/`SweynTooth`), and unencrypted connections.
4. **All-Attacks Threat Matrix**: Searchable offline catalog of 17 Bluetooth attack classes & CVEs.
5. **OS Hardening & Incident Reports**: Platform checklists & configs (`Linux BlueZ`, `Android`, `iOS`, `macOS`, `Windows`), 0–100 Posture Score, and JSON/Markdown report export.

## Local Run & Live Deployment

- **GitHub Pages:** `https://mr-kumar-abhishek.github.io/blu-defender/`

Serve `public/` over localhost (required for Service Worker & Web Bluetooth):

```bash
python3 -m http.server 8080 -d public
```

Run tests (Node 24+):

```bash
npm test
```

## Engineering Documentation

- [Documentation Index](./docs/README.md)
- [Software Development Lifecycle (SDLC)](./docs/sdlc.md)
- [Software Design Document (SDD)](./docs/sdd.md)
- [Agile Sprints & Backlog](./docs/agile-sprints.md)
- [COCOMO II.2000 Report](./docs/cocomo-2000-report.md)

## License

Copyright (c) 2026 Abhishek Kumar (Mr-Kumar-Abhishek). All rights reserved.
