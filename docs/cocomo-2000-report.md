# COCOMO II.2000 Effort, Schedule & Cost Report

## 1. Scope & Measured Codebase Size

This report applies the **COCOMO II.2000 Post-Architecture Model** to `Mr-Kumar-Abhishek/blu-defender` using **exact measured SLOC** (non-empty, non-comment source lines) across all application, core defense engine, PWA, and test files.

### Exact Measured SLOC (Non-Empty, Non-Comment Lines)

| File | Measured SLOC |
| --- | ---: |
| `public/core/threat-db.mjs` | 346 |
| `public/core/ble-analyzer.mjs` | 331 |
| `public/app.js` | 327 |
| `public/core/btsnoop-parser.mjs` | 210 |
| `public/styles.css` | 195 |
| `public/core/hardening.mjs` | 156 |
| `public/index.html` | 141 |
| `tests/blu-defender.test.mjs` | 139 |
| `public/sw.js` | 33 |
| **Total Measured SLOC** | **1,878 SLOC (`1.8780 KSLOC`)** |

## 2. COCOMO II.2000 Parameters

- **Model Constants:** $A = 2.94$, $B = 0.91$, $C = 3.67$, $D = 0.28$
- **Scale Factors ($\sum SF_j = 11.56$):**
  - `PREC` (Precedentedness): `2.48`
  - `FLEX` (Development Flexibility): `2.03`
  - `RESL` (Architecture / Risk Resolution): `2.83`
  - `TEAM` (Team Cohesion): `1.10`
  - `PMAT` (Process Maturity): `3.12`
- **Derived Exponents:**
  - $E = B + 0.01 \times 11.56 = 1.0256$
  - $F = D + 0.2 \times (E - B) = 0.3031$

## 3. Effort, Schedule & Compensation Estimates

Formulae:
$$\text{PM} = 2.94 \times (\text{KSLOC})^{1.0256} \times \text{EAF}, \qquad \text{TDEV} = 3.67 \times (\text{PM})^{0.3031}$$

An **Upfront Architecture, Protocol Research & Security Audit Overhead (+20%)** is included for Bluetooth Classic/BLE CVE modeling, binary `btsnoop_hci.log` validation, and zero-CDN CSP verification.

| Profile | EAF | Effort (PM) | Schedule (Months) | `$5,000/PM` (+20%) | `$8,500/PM` (+20%) | `$12,000/PM` (+20%) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Nominal Human-Only** | `1.0000` | `5.6111` | `6.19` | `$28,055.60` (**`$33,666.72`**) | `$47,694.52` (**`$57,233.42`**) | `$67,333.44` (**`$80,800.12`**) |
| **Security / Protocol-Analysis** | `1.4286` | `8.0160` | `6.90` | `$40,080.23` (**`$48,096.27`**) | `$68,136.39` (**`$81,763.66`**) | `$96,192.55` (**`$115,431.05`**) |
