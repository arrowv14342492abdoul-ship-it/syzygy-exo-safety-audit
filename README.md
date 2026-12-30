# `@syzygy-pqc/exo-safety-audit`

<!-- SYZYGY_W87_BADGES_START -->
[![npm version](https://img.shields.io/npm/v/%40syzygy-pqc%2Fexo-safety-audit?color=06b6d4&label=npm)](https://www.npmjs.com/package/@syzygy-pqc/exo-safety-audit)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-10b981.svg)](./LICENSE)
[![Node.js >=22](https://img.shields.io/badge/node-%3E%3D22-3b82f6.svg)](https://nodejs.org)
[![Commercial Pro & x402](https://img.shields.io/badge/SYZYGY%20Pro%20%26%20x402-syzygy--pqc.eu-8b5cf6.svg)](https://syzygy-pqc.eu/?dealroom=commercial&pkg=exo-safety-audit&cliff=cnsa2-cra-nis2-jan1&sku=syz-pqc-radar-mtc-starter-mo)
<!-- SYZYGY_W87_BADGES_END -->

**Free Apache-2.0 Open-Physics Tactical Exosuit & Smart Helmet Human-Safety Validator CLI — 36 Deterministic Rules (`EXO-001`–`EXO-036`) for `syzygy.praetorian.safety-passport.v1`, Live FIPS 204 `ML-DSA-87` + FIPS 205 `SLH-DSA-SHAKE-256s` Verification (`@noble/post-quantum`), USAARL Knox-Box & ISO 10218-1/2:2025 / ISO 13482 Physics Cross-Checks, OASIS SARIF 2.1.0, and CycloneDX 1.6 CBOM Output.**

[![Dependencies: 1 (@noble/post-quantum)](https://img.shields.io/badge/dependencies-1%20(%40noble%2Fpost--quantum)-success.svg)](./package.json)
[![Schema v1](https://img.shields.io/badge/schema-syzygy.praetorian.safety--passport.v1-informational.svg)](#canonical-schema)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-purple.svg)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
[![CycloneDX 1.6 CBOM](https://img.shields.io/badge/CycloneDX-1.6%20CBOM-06b6d4.svg)](https://cyclonedx.org/)

Maintained as Free Apache-2.0 Open-Physics software by **Syzygy Holdings B.V. (Standalone EU Entity)** and **Syzygy Defense, Inc. (Standalone US Entity)**.

> **Strict Open-Physics & Cleanroom Boundary:** `@syzygy-pqc/exo-safety-audit` encodes **strictly open published human-safety, occupational ergonomics, wearable robotics, ballistic blunt-trauma, thermal physiology, and NIST post-quantum cryptographic standards**. It contains **zero ITAR-controlled technical data, zero classified weapon parameters, and zero internal commercial pricing or unit-cost disclosures**.

---

## Supply-Chain Footprint (`1` Audited Runtime Dependency)

- **Runtime dependencies (`1`)**: `@noble/post-quantum` (`^0.8.0`, for live FIPS 204 `ML-DSA-87` & FIPS 205 `SLH-DSA-SHAKE-256s` verification) + Node.js (`>= 22.0.0`) built-ins (`node:crypto`, `node:fs`, `node:path`).
- **Offline GitHub Action (`action.yml`)**: Ships a pre-bundled `dist/action-cli.mjs` so GitHub Actions runs 100% offline with zero unpinned runtime installs.

## Key v1.1.0 Cryptographic & Physics Upgrades

- **Live Dual-Hash & Dual-PQC Verification (`EXO-033`–`EXO-035`)**: Recomputes canonical `SHA-512` + `SHA3-512` digests with `crypto.timingSafeEqual` (rejecting forged or stale hex strings) and executes real `@noble/post-quantum` `ml_dsa87.verify()` (`4,627 B` sig) + `slh_dsa_shake_256s.verify()` (`29,792 B` sig) over the canonical dual-combiner with optional `--trusted-mldsa-pk` / `--trusted-slhdsa-pk` public-key pinning.
- **Biomechanical Torque & Wearable Robotics Stop-Time Physics (`EXO-004`, `EXO-014`)**:
  - Cross-checks $M_{\text{neck}} \ge m_{\text{head}} \cdot |d_{\text{cg}}|$ under **USAARL 95-19 / 96-04 Knox-Box** criteria (warning above the `29.8 kg·cm` C7/T1 recommended limit, failing above `38.0 kg·cm`; contextualized with `USAARL-TECH-FR-2025-30` cervical baseline norms).
  - Enforces **ISO 10218-1/2:2025 / ISO 13482** emergency stop time (`<= 150 ms`), **ISO/TS 15066** contact/pinch force (`<= 140 N`), and rotational braking physics $t_{\text{stop}} \ge (I \cdot \omega / \tau_{\text{brake}}) \cdot 1000\text{ ms}$.
- **Ballistic Standard Separation (`EXO-006`, `EXO-009`)**: Enforces helmet-applicable standards (`NIJ 0106.01`, `VPAM HVN 2009`, `ACH CO/PD 05-04`) on helmets — rejecting misapplied torso-only `NIJ 0101.07` ratings on helmet shells while applying `NIJ 0101.07 / 0123.00` (`<= 44 mm`) and `VPAM BSW 2006` (`<= 25 mm`) to torso armor.
- **OASIS SARIF 2.1.0 & CycloneDX 1.6 CBOM**: Generates both SARIF 2.1.0 (36 driver rules) and CycloneDX 1.6 CBOM (`cbom` subcommand or `verify --cbom`) with exact NIST CSOR OIDs.

---

## 10-Second Quickstart

Requires **Node.js >= 22.0.0**.

```bash
# Install via yarn or npm
yarn global add @syzygy-pqc/exo-safety-audit

# 1. Run built-in end-to-end self-test (Tiers 1/2/3 live Dual-PQC, unsafe rejection, SARIF 2.1.0, CycloneDX 1.6)
syzygy-exo-safety-audit selftest

# 2. Emit Dual-PQC signed compliant example passports for any tier
syzygy-exo-safety-audit example TIER_1_SHADOW -o shadow-passport.json
syzygy-exo-safety-audit example TIER_2_ASSAULT --jurisdiction US -o assault-us-passport.json
syzygy-exo-safety-audit example TIER_3_BREACH -o breach-passport.json

# 3. Validate a safety passport (human-readable text, JSON, SARIF, or CycloneDX 1.6 CBOM)
syzygy-exo-safety-audit verify shadow-passport.json --strict
syzygy-exo-safety-audit sarif shadow-passport.json -o report.sarif
syzygy-exo-safety-audit cbom shadow-passport.json -o passport.cdx.json

# 4. List all 36 open-physics human-safety rules
syzygy-exo-safety-audit rules --family USAARL_HELMET_CERVICAL --json
```

### CLI Exit Codes

| Exit Code | Meaning |
| :---: | :--- |
| `0` | `CERTIFIED_SAFE`, or `ADVISORY_WARNINGS` when `--strict` is **not** set |
| `1` | `REJECTED_UNSAFE_OR_NONCOMPLIANT`, `ADVISORY_WARNINGS` under `--strict`, or unreadable/invalid JSON |
| `2` | Invalid CLI usage, missing required arguments, or unknown flags/subcommands |

---

## Programmatic ESM API

```js
import {
  EXO_SAFETY_RULES,
  createExamplePassport,
  signExoSafetyPassport,
  verifyExoSafetyPassport,
  formatSarif,
  formatCycloneDxCbom,
  formatTextReport,
} from '@syzygy-pqc/exo-safety-audit';

const passport = createExamplePassport('TIER_2_ASSAULT', 'EU');
const report = verifyExoSafetyPassport(passport, {
  strict: true,
  trustedMlDsa87PublicKeyHex: passport.securityAndPqc.mlDsa87PublicKeyHex,
  trustedSlhDsa256sPublicKeyHex: passport.securityAndPqc.slhDsa256sPublicKeyHex,
});

console.log(report.verdict, report.passedCount, '/', report.totalRules); // "CERTIFIED_SAFE" 36 / 36
const sarifDoc = formatSarif(report, 'assault-passport.json');
const cbomDoc = formatCycloneDxCbom(report, passport, 'assault-passport.json');
```

---

## License & Standalone Legal Entities

Licensed under the [Apache License 2.0](./LICENSE).

Copyright 2026 **Syzygy Holdings B.V. (Standalone EU Entity)** & **Syzygy Defense, Inc. (Standalone US Entity)**.

<!-- SYZYGY_W87_PLG_START -->
---

## Commercial Pro, Enterprise Fleet & Autonomous `x402` API

This CLI is **€0 Forever (Apache-2.0)** for local and CI/CD verification. Need continuous multi-cluster automation, offline FIPS 204 ML-DSA-87 compliance certificates (`.syzygy-lic.json`), or pay-per-call AI agent verification?

| Tier | Deployment & Capabilities | Pricing | Action |
| :--- | :--- | :--- | :--- |
| **Apache-2.0 Open-Core** | Local CLI, GitHub Actions, SARIF 2.1.0 & CycloneDX 1.6 CBOM | **€0 Forever** | `yarn add @syzygy-pqc/exo-safety-audit` |
| **Pro Starter (Self-Serve Card / SEPA)** | 14-day business-email trial or instant `.syzygy-lic.json` ML-DSA-87 license (`--license`) | **From €349/mo** | [Start Pro / 14d Trial](https://syzygy-pqc.eu/?dealroom=commercial&pkg=exo-safety-audit&cliff=cnsa2-cra-nis2-jan1&sku=syz-pqc-radar-mtc-starter-mo) |
| **Enterprise Suite (`SYZ-SUPPLY-OS Robotics Safety`)** | Multi-cluster SLA, DORA Art. 28 exit escrow, PEPPOL BIS 3.0 PO / SEPA Instant (-1% rebate) | **Fixed-Firm Commercial** | [Commercial Deal-Room](https://syzygy-pqc.eu/?dealroom=commercial&pkg=exo-safety-audit&cliff=cnsa2-cra-nis2-jan1&sku=syz-pqc-radar-mtc-starter-mo) |
| **Autonomous `x402` v2 API** | Pay-per-call Base Mainnet EURC/USDC or prepaid credits (`POST /api/x402/invoke/dual-pqc-sign`) | **Micro-metered** | [`dual-pqc-sign`](https://syzygy-pqc.eu/api/x402/invoke/dual-pqc-sign) |

- **Offline License Verification:** Pass `--license ./org.syzygy-lic.json` (or `SYZYGY_LICENSE`) for offline FIPS 204 ML-DSA-87 attestation badges in CI logs.
- **Sovereign Portal & Security Contact:** [https://syzygy-pqc.eu](https://syzygy-pqc.eu/?dealroom=commercial) · `security@syzygy-pqc.eu` · Maintained by **Syzygy Holdings B.V.** (Netherlands · Standalone EU Entity).
<!-- SYZYGY_W87_PLG_END -->
