# Security Policy

## Supported Versions

`@syzygy-pqc/exo-safety-audit` is maintained under the Apache-2.0 open-source license by **Syzygy Holdings B.V. (Standalone EU Entity)** and **Syzygy Defense, Inc. (Standalone US Entity)**.

| Version | Supported | Notes |
| :--- | :--- | :--- |
| `1.1.x` | Yes | Current release (`syzygy.praetorian.safety-passport.v1`, 36 rules `EXO-001`..`EXO-036`, real `@noble/post-quantum` ML-DSA-87 + SLH-DSA-SHAKE-256s verification, USAARL Knox-Box & ISO 10218-1/2:2025 / ISO 13482 physics cross-checks, SARIF 2.1.0 & CycloneDX 1.6 CBOM) |
| `< 1.1` | No | Upgrade to `1.1.0` or later (fixes EXO-033 digest equality and EXO-035 live PQC verification) |

## Cryptographic & Supply-Chain Guarantees

1. **Minimal Supply-Chain Footprint (`1` Audited Dependency)**: Runtime dependencies are strictly limited to `@noble/post-quantum` (`^0.8.0`) and Node.js (`>= 22.0.0`) built-in modules (`node:crypto`, `node:fs`, `node:path`).
2. **Real Live Dual-Hash & Dual-PQC Verification**: `EXO-033` verifies canonical `SHA-512` and `SHA3-512` digests with `crypto.timingSafeEqual`; `EXO-034`/`EXO-035` verify decoded key/signature byte lengths and live `ml_dsa87.verify()` + `slh_dsa_shake_256s.verify()` signatures over the canonical dual-combiner with optional public-key pinning.
3. **Strict Open-Physics Cleanroom Boundary**: Zero ITAR-controlled technical data, zero classified weapons parameters, and zero commercial cost/margin fields (`EXO-036`).
4. **Offline Air-Gapped Execution**: Zero outbound network calls and zero telemetry.

## Reporting a Vulnerability

1. **Do NOT open a public GitHub issue** for unpatched security vulnerabilities.
2. Submit a private report via **GitHub Security Advisories** at `https://github.com/arrowv14342492abdoul-ship-it/syzygy-exo-safety-audit/security/advisories/new` or contact `security@syzygy-pqc.eu`.
3. Include the affected version, rule ID(s), and a minimal sanitized reproduction JSON passport.
