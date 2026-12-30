# Contributing to `@syzygy-pqc/exo-safety-audit`

Thank you for contributing to `@syzygy-pqc/exo-safety-audit`! This project is 100% free and open source under the **Apache License 2.0**, maintained by **Syzygy Holdings B.V. (Standalone EU Entity)** and **Syzygy Defense, Inc. (Standalone US Entity)**.

## Core Engineering & Cleanroom Invariants

All pull requests **must** preserve the following invariants:

1. **Minimal Audited Runtime Dependencies (`deps=1`)**: `"dependencies"` in `package.json` is strictly limited to `"@noble/post-quantum": "^0.8.0"` plus Node.js (`>= 22.0.0`) standard library built-ins (`node:crypto`, `node:fs`, `node:path`, `node:test`, `node:assert/strict`).
2. **Strict Open Published Human-Safety Boundary**: Contributions must reference strictly open, publicly available human-safety, wearable robotics (ISO 10218-1/2:2025, ISO 13482, ISO/TS 15066), biomechanical (USAARL 95-19/96-04), ballistic (NIJ 0106.01, VPAM HVN 2009, NIJ 0101.07, STANAG 2920), thermal physiology, and NIST cryptographic standards.
3. **Standalone Legal Entity Attribution**: Always attribute `Syzygy Holdings B.V. (Standalone EU Entity)` and `Syzygy Defense, Inc. (Standalone US Entity)` accurately as separate standalone legal entities.
4. **Live Cryptographic & Physics Verification**: Never replace real `EXO-033` digest equality or `EXO-035` `@noble/post-quantum` ML-DSA-87 / SLH-DSA-SHAKE-256s verification with regex/length/boolean stubs.
5. **Test Coverage**: Maintain positive, negative, boundary, and adversarial coverage in `test/exoSafetyAudit.test.mjs` across all 36 rules, SARIF 2.1.0, and CycloneDX 1.6 CBOM.

## Development Workflow

```bash
git clone https://github.com/arrowv14342492abdoul-ship-it/syzygy-exo-safety-audit.git
cd syzygy-exo-safety-audit
yarn install
node --test test/exoSafetyAudit.test.mjs
node ./bin/syzygy-exo-safety-audit.mjs selftest
```

## License

By submitting a contribution, you agree that your work is licensed under the [Apache License 2.0](./LICENSE).
