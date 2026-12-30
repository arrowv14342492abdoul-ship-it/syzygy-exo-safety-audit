# `@syzygy-pqc/exo-safety-audit`

<!-- SYZYGY_W87_BADGES_START -->
[![npm version](https://img.shields.io/npm/v/%40syzygy-pqc%2Fexo-safety-audit?color=06b6d4&label=npm)](https://www.npmjs.com/package/@syzygy-pqc/exo-safety-audit)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-10b981.svg)](./LICENSE)
[![Node.js >=22](https://img.shields.io/badge/node-%3E%3D22-3b82f6.svg)](https://nodejs.org)
[![Commercial Pro & x402](https://img.shields.io/badge/SYZYGY%20Pro%20%26%20x402-syzygy--pqc.eu-8b5cf6.svg)](https://syzygy-pqc.eu/?dealroom=commercial&pkg=exo-safety-audit&cliff=cnsa2-cra-nis2-jan1&sku=syz-pqc-radar-mtc-starter-mo)
<!-- SYZYGY_W87_BADGES_END -->

**Zero-Dependency, Free Apache-2.0 Open-Physics Tactical Exosuit & Smart Helmet Human-Safety Validator CLI — 36 Deterministic Human-Safety Rules (`EXO-001`–`EXO-036`) for `syzygy.praetorian.safety-passport.v1`, Dual-PQC v2 Attestation Verification, and OASIS SARIF 2.1.0 Reporting.**

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](./LICENSE)
[![Node.js >= 20](https://img.shields.io/badge/node-%3E%3D20.0.0-brightgreen.svg)](https://nodejs.org/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-success.svg)](./package.json)
[![Schema v1](https://img.shields.io/badge/schema-syzygy.praetorian.safety--passport.v1-informational.svg)](#canonical-schema)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-purple.svg)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)

Maintained as Free Apache-2.0 Open-Physics software by **Syzygy Holdings B.V. (Standalone EU Entity)** and **Syzygy Defense, Inc. (Standalone US Entity)**.

> **Strict Open-Physics & Cleanroom Boundary:** `@syzygy-pqc/exo-safety-audit` encodes **strictly open published human-safety, occupational ergonomics, ballistic blunt-trauma, thermal physiology, and NIST post-quantum cryptographic standards**. It contains **zero ITAR-controlled technical data, zero classified weapon parameters, and zero internal commercial pricing or unit-cost disclosures**.

---

## Why `@syzygy-pqc/exo-safety-audit`?

Powered exosuits and integrated smart helmets introduce coupled biomechanical, cervical spine, blast-overpressure, uncompensable heat-strain, battery runaway, optical clarity, and firmware memory-safety hazards. `@syzygy-pqc/exo-safety-audit` gives safety engineers, test laboratories, and CI/CD pipelines a transparent, auditable, **zero-dependency** human-safety gate:

- **Zero Runtime Dependencies (`"dependencies": {}`)**: Built strictly on Node.js (`>= 20.0.0`) standard library built-ins (`node:crypto`, `node:fs`, `node:path`). Zero transitive npm packages, zero telemetry, 100% offline.
- **36 Deterministic Human-Safety Rules (`EXO-001`..`EXO-036`)** organized into **6 open-physics audit families** (6 rules per family).
- **Tier-Scaled Physiological Envelopes**: Automatically enforces tier-calibrated bounds across `TIER_1_SHADOW`, `TIER_2_ASSAULT`, and `TIER_3_BREACH` (including `EXO-018` endurance hours and `EXO-021` personal cooling extraction watts).
- **Dual-PQC v2 & Cleanroom Governance Guard**: Validates FIPS 180-4 `SHA-512` + FIPS 202 `SHA3-512` 128-hex digests, exact FIPS 204 `ML-DSA-87` (`4,627 B`) & FIPS 205 `SLH-DSA-256s` (`29,792 B`) byte sizes, CHERI memory-safe compute, `<= 18.4 µs` hardware zeroization, strict standalone entity governance, and zero commercial-cost/hierarchy leaks (`EXO-036`).
- **Native OASIS SARIF 2.1.0 & JSON Reports**: Ready for GitHub Code Scanning, certification evidence archives, and automated safety regression gates.

---

## Architecture

```mermaid
flowchart TD
    IN["Safety Passport JSON (syzygy.praetorian.safety-passport.v1)"] --> CANON["Canonical Sorted-Key UTF-8 Serializer & Dual-Hash Digester (node:crypto)"]
    IN --> ENGINE["36-Rule Open-Physics Human-Safety Engine (EXO-001..EXO-036)"]
    CANON --> ENGINE

    ENGINE --> F1["USAARL_HELMET_CERVICAL (EXO-001..006)"]
    ENGINE --> F2["BALLISTICS_PRIMARY_BLAST_TBI (EXO-007..012)"]
    ENGINE --> F3["BIOMECHANICS_QDD_ENERGY (EXO-013..018)"]
    ENGINE --> F4["THERMAL_PHYSIOLOGY_IR_STEALTH (EXO-019..024)"]
    ENGINE --> F5["PASSIVE_RF_WAVEGUIDE_NEUROHUD (EXO-025..030)"]
    ENGINE --> F6["DUAL_PQC_ZEROIZE_GOVERNANCE (EXO-031..036)"]

    F1 & F2 & F3 & F4 & F5 & F6 --> VERDICT["Verdict: CERTIFIED_SAFE | ADVISORY_WARNINGS | REJECTED_UNSAFE_OR_NONCOMPLIANT"]
    VERDICT --> OUT_TXT["Plain-Text Human-Safety Dossier"]
    VERDICT --> OUT_JSON["Structured JSON Verification Report"]
    VERDICT --> OUT_SARIF["OASIS SARIF 2.1.0 (36 Driver Rules)"]
```

---

## 10-Second Quickstart

Requires **Node.js >= 20.0.0** (zero external dependencies).

```bash
# Install globally (or run directly with node)
npm install -g @syzygy-pqc/exo-safety-audit

# 1. Run built-in end-to-end self-test (Tiers 1/2/3 36/36, unsafe rejection, SARIF 2.1.0)
syzygy-exo-safety-audit selftest

# 2. Emit canonical compliant example passports for any tier
syzygy-exo-safety-audit example TIER_1_SHADOW -o shadow-passport.json
syzygy-exo-safety-audit example TIER_2_ASSAULT --jurisdiction US -o assault-us-passport.json
syzygy-exo-safety-audit example TIER_3_BREACH -o breach-passport.json

# 3. Validate a safety passport (human-readable text, JSON, or strict CI gate)
syzygy-exo-safety-audit verify shadow-passport.json
syzygy-exo-safety-audit verify shadow-passport.json --strict --json

# 4. Generate an OASIS SARIF 2.1.0 report
syzygy-exo-safety-audit sarif shadow-passport.json -o report.sarif

# 5. List all 36 open-physics human-safety rules
syzygy-exo-safety-audit rules
syzygy-exo-safety-audit rules --family USAARL_HELMET_CERVICAL --json
```

### CLI Exit Codes

| Exit Code | Meaning |
| :---: | :--- |
| `0` | `CERTIFIED_SAFE`, or `ADVISORY_WARNINGS` when `--strict` is **not** set |
| `1` | `REJECTED_UNSAFE_OR_NONCOMPLIANT`, `ADVISORY_WARNINGS` under `--strict`, or unreadable/invalid JSON |
| `2` | Invalid CLI usage, missing required arguments, or unknown flags/subcommands |

---

## 36-Rule Open-Physics Human-Safety Catalog

### Family 1: `USAARL_HELMET_CERVICAL` (`EXO-001`–`EXO-006`)

| Rule ID | Severity | Check | Open Published Standard Basis |
| :--- | :---: | :--- | :--- |
| `EXO-001` | `CRITICAL` | `schemaVersion === "syzygy.praetorian.safety-passport.v1"`, valid `passportId`, ISO-8601 `generatedAtUtc`, `tier`, `jurisdictionMode` | Canonical Schema / ISO 8601 |
| `EXO-002` | `CRITICAL` | `helmet.headSupportedMassKg <= 2.50` (`> 0`) | USAARL Report 2025-30 |
| `EXO-003` | `HIGH` | `helmet.cgOffsetCm >= -2.0 && <= 9.5` | USAARL Tragion CG Envelope |
| `EXO-004` | `CRITICAL` | `helmet.staticNeckMomentKgCm <= 38.0` (`>= 0`) | USAARL Knox-Box Cervical Limit |
| `EXO-005` | `CRITICAL` | `helmet.bluntImpactPeakG < 150` (`> 0`) | ACH CO/PD 05-04 |
| `EXO-006` | `HIGH` | `helmet.shellThicknessMm >= 4.0 && <= 14.0` (+ `ballisticStandard` advisory) | Composite Ballistic Shell Bounds |

### Family 2: `BALLISTICS_PRIMARY_BLAST_TBI` (`EXO-007`–`EXO-012`)

| Rule ID | Severity | Check | Open Published Standard Basis |
| :--- | :---: | :--- | :--- |
| `EXO-007` | `CRITICAL` | `helmet.blastIcpAttenuationPct >= 45.0` (`<= 100`) | Primary Blast ICP Attenuation |
| `EXO-008` | `CRITICAL` | `helmet.underWashAmplificationRatio <= 0.75` (`>= 0`) | Shock-Tube Under-Wash Limit |
| `EXO-009` | `CRITICAL` | `armor.nijBfdMm <= 44.0` (`>= 0`, + `ballisticRating` advisory) | NIJ Standard 0101.07 |
| `EXO-010` | `CRITICAL` | `armor.vpamBfdMm <= 25.0` (`>= 0`) | European VPAM Strict BFD |
| `EXO-011` | `HIGH` | `armor.multiHitShots >= 3` (integer) | NIJ 0101.07 / VPAM Multi-Hit |
| `EXO-012` | `HIGH` | `armor.stfJointV50Ms >= 750` | NATO STANAG 2920 17-gr FSP |

### Family 3: `BIOMECHANICS_QDD_ENERGY` (`EXO-013`–`EXO-018`)

| Rule ID | Severity | Check | Open Published Standard Basis |
| :--- | :---: | :--- | :--- |
| `EXO-013` | `HIGH` | `biomechanics.passiveLoadBypassPct >= 40.0` (`<= 100`) | ASTM F48 Spinal Unloading |
| `EXO-014` | `CRITICAL` | `biomechanics.qddUnpoweredBackdriveNm <= 0.45` (`>= 0`) | Fail-Safe QDD Limp-Home |
| `EXO-015` | `MEDIUM` | `biomechanics.netMetabolicReductionPct >= 20.0` (`<= 100`) | Indirect Calorimetry Benchmark |
| `EXO-016` | `HIGH` | `biomechanics.rareEarthMagnetGrams === 0` | Zero-REE Supply Sovereignty |
| `EXO-017` | `CRITICAL` | `biomechanics.batteryWhPerKg >= 350 && batteryThermalBarrierCertified === true` | UN 38.3 / IEC 62133 / MIL-PRF-32383 |
| `EXO-018` | `HIGH` | `biomechanics.cqbEnduranceHours >= 6.0` (Tier 1) / `>= 8.0` (Tier 2–3) | Tiered Endurance Safety Envelope |

### Family 4: `THERMAL_PHYSIOLOGY_IR_STEALTH` (`EXO-019`–`EXO-024`)

| Rule ID | Severity | Check | Open Published Standard Basis |
| :--- | :---: | :--- | :--- |
| `EXO-019` | `CRITICAL` | `thermalStealth.peakCoreTempC < 38.6` (`>= 35.0`) | USARIEM / Natick Heat-Strain Ceiling |
| `EXO-020` | `HIGH` | `thermalStealth.pcmBlackoutMinutes >= 30` | Latent PCM Thermal Capacitance |
| `EXO-021` | `CRITICAL` | `thermalStealth.heatExtractionWatts >= 120` (Tier 1) / `>= 240` (Tier 2–3) | USARIEM / Natick Cooling Benchmark |
| `EXO-022` | `HIGH` | `thermalStealth.vo2LwIRDeltaEmissivity <= -0.45` (`>= -1.0`) | VO2 8–14 µm Emissivity Modulation |
| `EXO-023` | `MEDIUM` | `thermalStealth.actuatorAcousticDba <= 28.0` (`>= 0`) | Occupational / CQB Acoustic Ceiling |
| `EXO-024` | `HIGH` | `thermalStealth.blackoutExternalPlumeWatts === 0` | Closed-Loop Zero-Exhaust Blackout |

### Family 5: `PASSIVE_RF_WAVEGUIDE_NEUROHUD` (`EXO-025`–`EXO-030`)

| Rule ID | Severity | Check | Open Published Standard Basis |
| :--- | :---: | :--- | :--- |
| `EXO-025` | `CRITICAL` | `sensorsAndCognition.passiveRfVisionEmissionMw === 0` | ICNIRP / Strictly Receive-Only RF |
| `EXO-026` | `HIGH` | `sensorsAndCognition.sicWaveguideTransmittancePct >= 80` (`<= 100`) | ANSI Z87.1 / MIL-PRF-32432A Clarity |
| `EXO-027` | `HIGH` | `sensorsAndCognition.exteriorEyeGlowNits === 0` | Zero Forward Optical Leakage |
| `EXO-028` | `HIGH` | `sensorsAndCognition.memsAcousticLatencyMs <= 15.0` (`>= 0`) | Real-Time 360° Acoustic Cueing |
| `EXO-029` | `MEDIUM` | `sensorsAndCognition.neuroHudAutoDeclutterThresholdPct >= 65 && <= 85` | ISO 10075 Cognitive Overload Band |
| `EXO-030` | `CRITICAL` | `autoTourniquetAlertSec <= 3.0 && quantumNavIndoorSlamCepM <= 0.60` | TCCC Rescue & Indoor SLAM CEP |

### Family 6: `DUAL_PQC_ZEROIZE_GOVERNANCE` (`EXO-031`–`EXO-036`)

| Rule ID | Severity | Check | Open Published Standard Basis |
| :--- | :---: | :--- | :--- |
| `EXO-031` | `CRITICAL` | `securityAndPqc.tamperZeroizeMicroseconds <= 18.4` (`> 0`) | FIPS 140-3 Level 4 Crowbar Zeroize |
| `EXO-032` | `CRITICAL` | `securityAndPqc.cheriMemorySafeCompute === true` | CHERI Hardware Memory Safety |
| `EXO-033` | `CRITICAL` | `/^[0-9a-f]{128}$/i` on `dualHashSha512` AND `dualHashSha3_512` | NIST FIPS 180-4 & FIPS 202 |
| `EXO-034` | `CRITICAL` | `mlDsa87SignatureBytes === 4627 && slhDsa256sSignatureBytes === 29792` | NIST FIPS 204 & FIPS 205 Cat. 5 |
| `EXO-035` | `CRITICAL` | `pqcSignatureVerified === true && zeroItarLeakDeclared === true` | PQC Verification & Open Cleanroom |
| `EXO-036` | `CRITICAL` | Standalone entity (`Syzygy Holdings B.V.` or `Syzygy Defense, Inc.`), zero legacy hierarchy strings, zero internal commercial-cost field leaks | Standalone Corporate Governance |

---

## Canonical Schema

Passports follow `syzygy.praetorian.safety-passport.v1`. Run `syzygy-exo-safety-audit example TIER_2_ASSAULT` to print a complete self-consistent document.

---

## Programmatic ESM API

```js
import {
  EXO_SAFETY_RULES,
  createExamplePassport,
  verifyExoSafetyPassport,
  formatSarif,
  formatTextReport,
} from '@syzygy-pqc/exo-safety-audit';

const passport = createExamplePassport('TIER_2_ASSAULT', 'EU');
const report = verifyExoSafetyPassport(passport, { strict: true });

console.log(report.verdict); // "CERTIFIED_SAFE"
console.log(report.passedCount, '/', report.totalRules); // 36 / 36

const sarifDoc = formatSarif(report, 'assault-passport.json');
console.log(formatTextReport(report));
```

---

## GitHub Actions & SARIF 2.1.0 Code Scanning

```yaml
name: Validate Exosuit Human-Safety Passport

on:
  push:
  pull_request:

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: '22'
      - name: Validate Safety Passport
        uses: arrowv14342492abdoul-ship-it/syzygy-exo-safety-audit@v1
        with:
          passport: ./passports/tier2-assault.json
          strict: 'true'
          sarif-output: syzygy-exo-safety-audit.sarif
      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: syzygy-exo-safety-audit.sarif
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
| **Apache-2.0 Open-Core** | Local CLI, GitHub Actions, SARIF / CycloneDX CBOM | **€0 Forever** | `yarn add @syzygy-pqc/exo-safety-audit` |
| **Pro Starter (Self-Serve Card / SEPA)** | 14-day business-email trial or instant `.syzygy-lic.json` ML-DSA-87 license (`--license`) | **From €349/mo** | [Start Pro / 14d Trial](https://syzygy-pqc.eu/?dealroom=commercial&pkg=exo-safety-audit&cliff=cnsa2-cra-nis2-jan1&sku=syz-pqc-radar-mtc-starter-mo) |
| **Enterprise Suite (`SYZ-SUPPLY-OS Robotics Safety`)** | Multi-cluster SLA, DORA Art. 28 exit escrow, PEPPOL BIS 3.0 PO / SEPA Instant (-1% rebate) | **Fixed-Firm Commercial** | [Commercial Deal-Room](https://syzygy-pqc.eu/?dealroom=commercial&pkg=exo-safety-audit&cliff=cnsa2-cra-nis2-jan1&sku=syz-pqc-radar-mtc-starter-mo) |
| **Autonomous `x402` v2 API** | Pay-per-call Base Mainnet EURC/USDC or prepaid credits (`POST /api/x402/invoke/dual-pqc-sign`) | **Micro-metered** | [`dual-pqc-sign`](https://syzygy-pqc.eu/api/x402/invoke/dual-pqc-sign) |

- **Offline License Verification:** Pass `--license ./org.syzygy-lic.json` (or `SYZYGY_LICENSE`) for offline FIPS 204 ML-DSA-87 attestation badges in CI logs.
- **Sovereign Portal & Security Contact:** [https://syzygy-pqc.eu](https://syzygy-pqc.eu/?dealroom=commercial) · `security@syzygy-pqc.eu` · Maintained by **Syzygy Holdings B.V.** (Netherlands · Standalone EU Entity).
<!-- SYZYGY_W87_PLG_END -->
