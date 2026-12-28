# Software Development Lifecycle (SDLC) — Blu-Defender

1. **Phase 1 — Requirements & STRIDE Threat Modeling:**
   - Cataloged 17 Bluetooth Classic (BR/EDR) and BLE attack classes across 5 threat families: Crypto/Pairing Downgrades (`KNOB`, `BIAS`, `BLURtooth`, `BLUFFS`, `Just Works`), Stack RCE/SoC Crashes (`BlueBorne`, `BleedingTooth`, `BrakTooth`, `SweynTooth`, `BlueFrag`), HID Injection (`CVE-2023-45866`, `BadBT`), BLE Spam/DoS (`Sour Apple`, `Swift Pair`, `Fast Pair`), and Trackers/Recon (`AirTag`, `Tile`, `SmartTag`, `Bluebugging`).
   - Established strict zero-CDN, 100% client-side execution requirements to eliminate third-party supply-chain risk.
2. **Phase 2 — Software Design & Architecture (SDD):**
   - Separated pure, zero-DOM defense engines (`public/core/*.mjs`) from browser UI bindings (`public/app.js`) and offline Service Worker caching (`public/sw.js`).
   - Designed an offline `btsnoop_hci.log` binary parser to cover BR/EDR & kernel-level attacks beyond the Web Bluetooth sandbox.
3. **Phase 3 — Agile Sprint Execution & TDD Implementation:**
   - Executed across Sprints 0–4 with Node 24 `node:test` unit & integration tests (`tests/blu-defender.test.mjs`) validating synthetic `btsnoop` binary captures, BLE advertisement classifiers, GATT audits, and posture scoring.
4. **Phase 4 — Security Hardening & Static Verification:**
   - Enforced strict Content Security Policy (`default-src 'self'`), zero external `http://`/`https://` resources, and safe DOM rendering (`textContent`, no `innerHTML` injection sinks).
5. **Phase 5 — CI/CD & Private Release Management:**
   - Automated Node 24 verification via GitHub Actions (`.github/workflows/ci.yml`) and GitHub Pages delivery (`.github/workflows/pages.yml`) with SSH-signed commits on `main`.
6. **Phase 6 — Maintenance, CVE Feed Updates & Incident Response:**
   - Modular `public/core/threat-db.mjs` enables rapid addition of new Bluetooth CVEs and signatures alongside JSON/Markdown incident report exports.
