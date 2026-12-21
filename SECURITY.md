# Security Policy

## Supported Versions

`@syzygy-pqc/exo-safety-audit` is maintained under the Apache-2.0 open-source license by **Syzygy Holdings B.V. (Standalone EU Entity)** and **Syzygy Defense, Inc. (Standalone US Entity)**.

| Version | Supported | Notes |
| :--- | :--- | :--- |
| `1.0.x` | Yes | Current production release (36 open-physics human-safety rules `EXO-001`..`EXO-036`, Dual-PQC v2 verification, OASIS SARIF 2.1.0) |
| `< 1.0` | No | Upgrade to `1.0.0` or later |

## Supply-Chain, Cleanroom & Open-Physics Guarantees

1. **Zero Runtime Dependencies (`"dependencies": {}`)**: Uses strictly Node.js (>= 20) standard library built-ins (`node:crypto`, `node:fs`, `node:path`). There is zero third-party npm transitive dependency attack surface.
2. **100% Offline & Zero Telemetry**: All 36 biomechanical, ballistic, thermal physiology, optical/RF, and cryptographic checks execute locally and offline with zero outbound network calls and zero telemetry.
3. **Strict Open Published Human-Safety Boundary**: `@syzygy-pqc/exo-safety-audit` encodes **strictly open published human-safety standards** (USAARL 2025-30, ACH CO/PD 05-04, NIJ 0101.07, VPAM, STANAG 2920, USARIEM/Natick thermal physiology, NIST FIPS 180-4 / 202 / 204 / 205). It contains zero ITAR-controlled technical data, zero classified weapon parameters, and zero internal commercial pricing or unit-cost disclosures.
4. **Governance Leak Guard (`EXO-036`)**: Automatically flags legacy parent/subsidiary corporate hierarchy strings and accidental internal unit-cost or commercial-margin field leaks anywhere inside audited JSON safety passports.
5. **Independent Ergonomics & Safety Auditability**: Safety engineers, occupational ergonomists, test laboratories, and procurement auditors can independently verify every threshold offline on air-gapped workstations.

## Reporting a Vulnerability

If you discover a security vulnerability, rule bypass, boundary-condition defect on any of the 36 rules (`EXO-001`..`EXO-036`), or canonicalization issue:

1. **Do NOT open a public GitHub issue** for unpatched security vulnerabilities.
2. Submit a private report via **GitHub Security Advisories** at:
   `https://github.com/arrowv14342492abdoul-ship-it/syzygy-exo-safety-audit/security/advisories/new`
3. Include:
   - Affected `@syzygy-pqc/exo-safety-audit` version and Node.js version
   - Affected rule ID(s) (`EXO-001`..`EXO-036`)
   - Minimal sanitized JSON reproduction passport (never include classified, export-controlled, or proprietary commercial data)
4. We aim to acknowledge reports within **48 hours** and release a verified patch with regression tests within **7 days** for critical findings.
