# COCOMO II.2000 Effort, Schedule & Cost Report

## 1. Scope & Measured Codebase Size

This report applies the **COCOMO II.2000 Post-Architecture Model** to `Mr-Kumar-Abhishek/blu-defender` using **exact measured SLOC** (non-empty, non-comment source lines) across all application, core defense engine, PWA, and test files.

### Exact Measured SLOC (Non-Empty, Non-Comment Lines)

| File | Measured SLOC |
| --- | ---: |
| `public/app.js` | 519 |
| `public/core/ble-analyzer.mjs` | 348 |
| `public/core/threat-db.mjs` | 346 |
| `public/styles.css` | 322 |
| `public/core/btsnoop-parser.mjs` | 210 |
| `public/index.html` | 191 |
| `tests/blu-defender.test.mjs` | 164 |
| `public/core/hardening.mjs` | 156 |
| `public/sw.js` | 33 |
| **Total Measured SLOC** | **2,289 SLOC (`2.2890 KSLOC`)** |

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

An **Upfront Architecture, Protocol Research & Security Audit Overhead (+20%)** is included (`152 hrs/PM`, `85 INR = 1 USD`).

| Profile | EAF | Effort (PM) | Schedule (Months) | `$5,000/PM` (+20%) | `$8,500/PM` (+20%) | `$12,000/PM` (+20%) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Nominal Human-Only** | `1.0000` | `6.8739` | `6.58` | `$41,243.10` | `$70,113.27` | `$98,983.44` |
| **Security / Protocol-Analysis** | `1.4286` | `9.8200` | `7.33` | `$58,919.89` | `$100,163.82` | `$141,407.74` |
| **AI-Tools Calibrated** | `0.2586` | `1.7776` | `4.37` | `$10,665.47` | `$18,131.29` | `$25,597.12` |
