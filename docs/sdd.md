# Software Design Document (SDD) — Blu-Defender

## 1. Purpose & System Context
Blu-Defender is a zero-CDN, offline-first Progressive Web App (PWA) designed to detect, analyze, simulate, and defend against Bluetooth Classic (BR/EDR) and Bluetooth Low Energy (BLE) attacks.

### Browser Sandbox Boundary Analysis
| Capability | Web Bluetooth Sandbox | Blu-Defender Defense Layer |
| --- | --- | --- |
| Live GATT Service/Char Inspection | Supported (`requestDevice`) | `auditGattProfile()` flags unauthenticated writable chars & HID `0x1812` |
| Live BLE Advertisement Scan | Experimental (`requestLEScan`) | `classifyAdvertisement()` & `detectAdvertisingFlood()` |
| Raw BR/EDR HCI & LMP Inspection | Blocked by browser sandbox | Offline `btsnoop_hci.log` binary parser (`parseBtsnoop`, `analyzeHciRecords`) |
| Host Radio / `main.conf` Control | Blocked by browser sandbox | Platform-specific OS Hardening Generator (`HARDENING_PROFILES`) |

## 2. Component Architecture

```mermaid
flowchart TB
    UI["public/index.html + public/app.js + public/styles.css"]
    SW["public/sw.js (Cache-First Offline Worker)"]
    TDB["public/core/threat-db.mjs"]
    BLE["public/core/ble-analyzer.mjs"]
    HCI["public/core/btsnoop-parser.mjs"]
    HARD["public/core/hardening.mjs"]

    UI --> TDB
    UI --> BLE
    UI --> HCI
    UI --> HARD
    SW -. caches .-> UI
    SW -. caches .-> TDB
    SW -. caches .-> BLE
    SW -. caches .-> HCI
    SW -. caches .-> HARD
```

## 3. Core Module Interfaces & Data Schemas

### 3.1 `threat-db.mjs`
- `ThreatEntry`: `{ id, name, category, cves[], severity, cvss, protocol, summary, indicators[], mitigations[] }`
- `searchThreats(query, { category, severity }) -> ThreatEntry[]`

### 3.2 `ble-analyzer.mjs`
- `classifyAdvertisement(adv) -> { threatId, classification, severity, confidence, reasons[], recommendedAction }`
- `detectAdvertisingFlood(events, options) -> { detected, severity, ratePerSec, uniqueSenders, totalEvents, threatId, summary }`
- `auditGattProfile(profile) -> { deviceName, riskScore, riskLevel, findings[] }`

### 3.3 `btsnoop-parser.mjs` (RFC 1761 / Android H4)
- **File Header (16 bytes):** Magic `btsnoop\0` (8B), Version `1` (4B BE), Datalink `1001`/`1002` (4B BE).
- **Record Header (24 bytes):** `origLen` (4B BE), `inclLen` (4B BE), `flags` (4B BE), `drops` (4B BE), `timestampUs` (8B BE BigInt).
- **Detection Rules (`analyzeHciRecords`):**
  1. **KNOB (`CVE-2019-9506`)**: HCI Event `0x0E` (Command Complete) for opcode `0x1408` (`Read Encryption Key Size`) with `keySize < 16`.
  2. **HID Injection (`CVE-2023-45866`)**: HCI ACL (`0x02`) L2CAP Signaling (`CID 0x0001`) Connection Request (`0x02`) to `PSM 0x0011` or `0x0013` without prior `Encryption Change` (`0x08`) on the handle.
  3. **HCI Flood (`BRAKTOOTH` / `SWEYNTOOTH`)**: Sliding-window burst `>= 20` packets within `1000ms`.
  4. **Unencrypted Active Connection (`LEGACY-MITM`)**: `Connection Complete` (`0x03`) without subsequent `Encryption Change` (`0x08`).

```mermaid
sequenceDiagram
    participant User
    participant UI as app.js
    participant Parser as btsnoop-parser.mjs
    participant Scorer as hardening.mjs
    User->>UI: Drop btsnoop_hci.log or click Sample
    UI->>Parser: parseBtsnoop(ArrayBuffer)
    Parser-->>UI: { version, datalink, records }
    UI->>Parser: analyzeHciRecords(records)
    Parser-->>UI: { totalRecords, findings }
    UI->>Scorer: calculatePostureScore(findings, checklist, platform)
    Scorer-->>UI: { score, grade }
```

### 3.4 Future Optional Extension: Local BlueZ WebSocket Bridge
For real-time host HCI streaming outside the browser sandbox, a local authenticated daemon (`ws://127.0.0.1:<port>`) can emit JSON-wrapped H4 records `{ timestampUs, hciType, payloadHex }` directly into `analyzeHciRecords()`.

## 4. Security & Privacy Architecture
- **Content Security Policy:** `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self';`
- **Zero Telemetry / Zero CDN:** No external scripts, fonts, or network beacons; all captures and logs remain in local memory.
