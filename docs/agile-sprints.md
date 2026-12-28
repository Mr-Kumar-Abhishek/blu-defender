# Agile Sprints & Product Backlog — Blu-Defender

| Sprint | Goal | Story Points | Key Deliverables | Acceptance & Verification |
| --- | --- | ---: | --- | --- |
| **Sprint 0** | Project Setup, SDLC & Threat Model | 5 | `package.json`, `.nvmrc`, `LICENSE`, `.github/workflows/ci.yml`, `docs/sdlc.md` | Private repo initialized; Node 24 CI configured |
| **Sprint 1** | Threat Catalog & BLE Defense Engine | 13 | `public/core/threat-db.mjs`, `public/core/ble-analyzer.mjs` | 17 attack classes, Sour Apple/Swift/Fast Pair/AirTag/GATT HID unit tests green |
| **Sprint 2** | Offline HCI Forensics (`btsnoop_hci.log`) | 13 | `public/core/btsnoop-parser.mjs` | Binary parser + KNOB, CVE-2023-45866 HID injection & flood tests green |
| **Sprint 3** | OS Hardening, Posture Scorer & PWA UI | 13 | `public/core/hardening.mjs`, `public/index.html`, `public/app.js`, `public/styles.css`, `public/sw.js`, `public/manifest.webmanifest` | Cache-first offline PWA, strict CSP, zero CDNs, JSON/MD export |
| **Sprint 4** | SDD, COCOMO II.2000 & Full TDD Gate | 8 | `docs/sdd.md`, `docs/cocomo-2000-report.md`, `tests/blu-defender.test.mjs` | All Node 24 TDD assertions passing in GitHub Actions CI |
