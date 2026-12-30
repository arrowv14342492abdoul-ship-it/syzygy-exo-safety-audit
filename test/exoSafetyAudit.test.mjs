/**
 * @fileoverview Comprehensive adversarial Node.js (`node:test`) test suite
 * for @syzygy-pqc/exo-safety-audit v1.1.0.
 *
 * Covers:
 *   - 36-rule catalog invariants (EXO-001..EXO-036 across 6 families x 6 rules)
 *   - Valid Tier 1 (TIER_1_SHADOW), Tier 2 (TIER_2_ASSAULT), and Tier 3 (TIER_3_BREACH)
 *     passports across EU_ITAR_FREE & US_FEDERAL_DOD_IC passing 36/36 rules
 *   - Exact boundary & failure tests for EVERY SINGLE RULE (EXO-001 through EXO-036)
 *   - Tier-scaled physiological thresholds (EXO-018 endurance & EXO-021 heat extraction)
 *   - Advisory WARN & --strict escalation semantics
 *   - Legacy corporate hierarchy & internal unit-cost / commercial-margin leak rejection (EXO-036)
 *   - OASIS SARIF 2.1.0 schema & plain-text report formatting
 *   - CLI subcommands (`verify`, `sarif`, `selftest`, `rules`, `example`, `version`, `--help`) & exit codes
 *   - Cleanroom 1-dependency (@noble/post-quantum), executable bin bit, standalone legal entity & zero-leak checks
 *   - Malformed / null / empty input safety
 *
 * Copyright 2026 Syzygy Holdings B.V. (Standalone EU Entity) & Syzygy Defense, Inc. (Standalone US Entity).
 * Licensed under the Apache License, Version 2.0.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  PACKAGE_NAME,
  PACKAGE_VERSION,
  SCHEMA_VERSION,
  DUAL_HASH_DOMAIN_SEPARATOR,
  ML_DSA_87_PUBLIC_KEY_BYTES,
  ML_DSA_87_SIGNATURE_BYTES,
  SLH_DSA_256S_PUBLIC_KEY_BYTES,
  SLH_DSA_256S_SIGNATURE_BYTES,
  VALID_TIERS,
  RULE_FAMILIES,
  EXO_SAFETY_RULES,
  getRuleById,
  listRulesByFamily,
  canonicalizeJson,
  computeDualDigest,
  signExoSafetyPassport,
  normalizeTierArg,
  verifyExoSafetyPassport,
  createExamplePassport,
  createUnsafeSamplePassport,
  formatSarif,
  formatCycloneDxCbom,
  formatTextReport,
} from '../src/index.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PKG_ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(PKG_ROOT, 'bin', 'syzygy-exo-safety-audit.mjs');

function clonePassport(mutator, tier = 'TIER_2_ASSAULT', jurisdiction = 'EU') {
  const doc = createExamplePassport(tier, jurisdiction);
  mutator(doc);
  return doc;
}

function getFinding(report, ruleId) {
  const f = report.findings.find((item) => item.ruleId === ruleId);
  assert.ok(f, `Expected finding entry for ${ruleId}`);
  return f;
}

// ===========================================================================
// 1. Catalog, Metadata & Tier Normalization Invariants
// ===========================================================================

test('01. Catalog defines exactly 36 unique rules EXO-001..EXO-036 across 6 families (6 each)', () => {
  assert.equal(EXO_SAFETY_RULES.length, 36);
  assert.equal(RULE_FAMILIES.length, 6);
  assert.equal(VALID_TIERS.length, 3);
  assert.equal(SCHEMA_VERSION, 'syzygy.praetorian.safety-passport.v1');
  assert.equal(ML_DSA_87_SIGNATURE_BYTES, 4627);
  assert.equal(SLH_DSA_256S_SIGNATURE_BYTES, 29792);

  const ids = new Set();
  for (let i = 0; i < 36; i += 1) {
    const expectedId = `EXO-${String(i + 1).padStart(3, '0')}`;
    const rule = EXO_SAFETY_RULES[i];
    assert.equal(rule.id, expectedId);
    assert.ok(!ids.has(rule.id));
    ids.add(rule.id);
    assert.ok(rule.title.length > 5);
    assert.ok(rule.standardBasis.length > 5);
    assert.ok(rule.remediation.length > 10);
    assert.equal(getRuleById(expectedId), rule);
  }

  for (const fam of RULE_FAMILIES) {
    assert.equal(listRulesByFamily(fam).length, 6, `Family ${fam} must have exactly 6 rules`);
  }
});

test('02. Valid TIER_1_SHADOW, TIER_2_ASSAULT, and TIER_3_BREACH passports pass 36/36 in EU and US modes', () => {
  for (const tier of VALID_TIERS) {
    for (const jur of ['EU', 'US']) {
      const p = createExamplePassport(tier, jur);
      const report = verifyExoSafetyPassport(p, { strict: true });

      assert.equal(report.ok, true, `${tier} (${jur}) must pass strict mode`);
      assert.equal(report.verdict, 'CERTIFIED_SAFE');
      assert.equal(report.totalRules, 36);
      assert.equal(report.passedCount, 36);
      assert.equal(report.failedCount, 0);
      assert.equal(report.warningCount, 0);
      assert.equal(report.scorePct, 100);
      assert.equal(report.tier, tier);
      assert.equal(
        p.contractingEntity,
        jur === 'EU' ? 'Syzygy Holdings B.V.' : 'Syzygy Defense, Inc.'
      );
      assert.equal(
        p.jurisdictionMode,
        jur === 'EU' ? 'EU_ITAR_FREE' : 'US_FEDERAL_DOD_IC'
      );
      assert.match(p.securityAndPqc.dualHashSha512, /^[0-9a-f]{128}$/);
      assert.match(p.securityAndPqc.dualHashSha3_512, /^[0-9a-f]{128}$/);
      assert.notEqual(p.securityAndPqc.dualHashSha512, p.securityAndPqc.dualHashSha3_512);
    }
  }
});

test('03. Tier alias normalization and invalid tier/jurisdiction rejection', () => {
  assert.equal(normalizeTierArg(undefined), 'TIER_2_ASSAULT');
  assert.equal(normalizeTierArg('1'), 'TIER_1_SHADOW');
  assert.equal(normalizeTierArg('shadow'), 'TIER_1_SHADOW');
  assert.equal(normalizeTierArg('tier-2'), 'TIER_2_ASSAULT');
  assert.equal(normalizeTierArg('BREACH'), 'TIER_3_BREACH');
  assert.equal(normalizeTierArg('TIER_99_UNKNOWN'), null);
  assert.throws(() => createExamplePassport('TIER_99_UNKNOWN', 'EU'), /Unsupported tier/);
  assert.throws(() => createExamplePassport('TIER_1_SHADOW', 'MARS'), /Unsupported jurisdiction/);
});

test('04. Canonical JSON & Dual-Hash digest determinism and non-finite rejection', () => {
  const a = createExamplePassport('TIER_1_SHADOW', 'EU');
  const b = {
    securityAndPqc: { ...a.securityAndPqc, dualHashSha512: 'f'.repeat(128) },
    sensorsAndCognition: a.sensorsAndCognition,
    thermalStealth: a.thermalStealth,
    biomechanics: a.biomechanics,
    armor: a.armor,
    helmet: a.helmet,
    jurisdictionMode: a.jurisdictionMode,
    contractingEntity: a.contractingEntity,
    tier: a.tier,
    generatedAtUtc: a.generatedAtUtc,
    passportId: a.passportId,
    schemaVersion: a.schemaVersion,
  };
  const dA = computeDualDigest(a);
  const dB = computeDualDigest(b);
  assert.equal(dA.sha512, dB.sha512);
  assert.equal(dA.sha3_512, dB.sha3_512);
  assert.equal(dA.dualCombiner, dB.dualCombiner);
  assert.equal(dA.domainSeparator, DUAL_HASH_DOMAIN_SEPARATOR);
  assert.throws(() => canonicalizeJson({ x: NaN }), /Non-finite/);
  assert.throws(() => canonicalizeJson({ x: Infinity }), /Non-finite/);
});

test('05. Unsafe sample fixture is rejected across all 6 rule families', () => {
  const unsafe = createUnsafeSamplePassport();
  const report = verifyExoSafetyPassport(unsafe);
  assert.equal(report.ok, false);
  assert.equal(report.verdict, 'REJECTED_UNSAFE_OR_NONCOMPLIANT');
  for (const id of ['EXO-002', 'EXO-010', 'EXO-016', 'EXO-019', 'EXO-025', 'EXO-031', 'EXO-036']) {
    assert.equal(getFinding(report, id).status, 'FAIL', `Expected ${id} to FAIL on unsafe fixture`);
  }
});

// ===========================================================================
// 2. Family 1: USAARL 2025-30 Helmet Cervical Safety (EXO-001..EXO-006)
// ===========================================================================

test('06. EXO-001 fails on invalid schemaVersion, empty passportId, bad timestamp, or bad tier/jurisdiction', () => {
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.schemaVersion = 'v0'; })), 'EXO-001').status,
    'FAIL'
  );
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.passportId = '   '; })), 'EXO-001').status,
    'FAIL'
  );
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.generatedAtUtc = 'not-a-date'; })), 'EXO-001').status,
    'FAIL'
  );
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.tier = 'TIER_4_INVALID'; })), 'EXO-001').status,
    'FAIL'
  );
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.jurisdictionMode = 'UNKNOWN'; })), 'EXO-001').status,
    'FAIL'
  );
});

test('07. EXO-002 enforces helmet.headSupportedMassKg <= 2.50 boundary', () => {
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.helmet.headSupportedMassKg = 2.5; })), 'EXO-002').status,
    'PASS'
  );
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.helmet.headSupportedMassKg = 2.51; })), 'EXO-002').status,
    'FAIL'
  );
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.helmet.headSupportedMassKg = 0; })), 'EXO-002').status,
    'FAIL'
  );
});

test('08. EXO-003 enforces helmet.cgOffsetCm within [-2.0, +9.5] cm envelope', () => {
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.helmet.cgOffsetCm = -2.0; })), 'EXO-003').status,
    'PASS'
  );
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.helmet.cgOffsetCm = 9.5; })), 'EXO-003').status,
    'PASS'
  );
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.helmet.cgOffsetCm = -2.01; })), 'EXO-003').status,
    'FAIL'
  );
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.helmet.cgOffsetCm = 9.51; })), 'EXO-003').status,
    'FAIL'
  );
});

test('09. EXO-004 enforces helmet.staticNeckMomentKgCm <= 29.8 kg·cm rec / <= 38.0 kg·cm hard Knox-Box limit', () => {
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.helmet.staticNeckMomentKgCm = 29.8; })), 'EXO-004').status,
    'PASS'
  );
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.helmet.staticNeckMomentKgCm = 38.0; })), 'EXO-004').status,
    'WARN'
  );
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.helmet.staticNeckMomentKgCm = 38.01; })), 'EXO-004').status,
    'FAIL'
  );
});

test('10. EXO-005 enforces helmet.bluntImpactPeakG strictly < 150 G (150 G fails)', () => {
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.helmet.bluntImpactPeakG = 149.9; })), 'EXO-005').status,
    'PASS'
  );
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.helmet.bluntImpactPeakG = 150; })), 'EXO-005').status,
    'FAIL'
  );
});

test('11. EXO-006 enforces helmet.shellThicknessMm in [4.0, 14.0] mm and emits WARN if ballisticStandard omitted', () => {
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.helmet.shellThicknessMm = 4.0; })), 'EXO-006').status,
    'PASS'
  );
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.helmet.shellThicknessMm = 14.0; })), 'EXO-006').status,
    'PASS'
  );
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.helmet.shellThicknessMm = 3.9; })), 'EXO-006').status,
    'FAIL'
  );
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.helmet.shellThicknessMm = 14.1; })), 'EXO-006').status,
    'FAIL'
  );

  const missingStd = signExoSafetyPassport(clonePassport((p) => { p.helmet.ballisticStandard = ''; }));
  const rLoose = verifyExoSafetyPassport(missingStd, { strict: false });
  const rStrict = verifyExoSafetyPassport(missingStd, { strict: true });
  assert.equal(getFinding(rLoose, 'EXO-006').status, 'WARN');
  assert.equal(rLoose.verdict, 'ADVISORY_WARNINGS');
  assert.equal(rLoose.ok, true);
  assert.equal(rStrict.ok, false);
});

// ===========================================================================
// 3. Family 2: Ballistics & Primary Blast TBI (EXO-007..EXO-012)
// ===========================================================================

test('12. EXO-007 enforces helmet.blastIcpAttenuationPct >= 45.0%', () => {
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.helmet.blastIcpAttenuationPct = 45.0; })), 'EXO-007').status,
    'PASS'
  );
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.helmet.blastIcpAttenuationPct = 44.9; })), 'EXO-007').status,
    'FAIL'
  );
});

test('13. EXO-008 enforces helmet.underWashAmplificationRatio <= 0.75', () => {
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.helmet.underWashAmplificationRatio = 0.75; })), 'EXO-008').status,
    'PASS'
  );
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.helmet.underWashAmplificationRatio = 0.76; })), 'EXO-008').status,
    'FAIL'
  );
});

test('14. EXO-009 enforces armor.nijBfdMm <= 44.0 mm and warns when ballisticRating omitted', () => {
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.armor.nijBfdMm = 44.0; })), 'EXO-009').status,
    'PASS'
  );
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.armor.nijBfdMm = 44.1; })), 'EXO-009').status,
    'FAIL'
  );
  const noRating = clonePassport((p) => { p.armor.ballisticRating = ''; });
  assert.equal(getFinding(verifyExoSafetyPassport(noRating), 'EXO-009').status, 'WARN');
});

test('15. EXO-010 enforces armor.vpamBfdMm <= 25.0 mm strict European VPAM ceiling', () => {
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.armor.vpamBfdMm = 25.0; })), 'EXO-010').status,
    'PASS'
  );
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.armor.vpamBfdMm = 25.1; })), 'EXO-010').status,
    'FAIL'
  );
});

test('16. EXO-011 enforces armor.multiHitShots >= 3 integer', () => {
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.armor.multiHitShots = 3; })), 'EXO-011').status,
    'PASS'
  );
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.armor.multiHitShots = 2; })), 'EXO-011').status,
    'FAIL'
  );
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.armor.multiHitShots = 3.5; })), 'EXO-011').status,
    'FAIL'
  );
});

test('17. EXO-012 enforces armor.stfJointV50Ms >= 750 m/s STANAG 2920 17-gr FSP', () => {
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.armor.stfJointV50Ms = 750; })), 'EXO-012').status,
    'PASS'
  );
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.armor.stfJointV50Ms = 749.9; })), 'EXO-012').status,
    'FAIL'
  );
});

// ===========================================================================
// 4. Family 3: Biomechanics, QDD Limp-Home & Energy (EXO-013..EXO-018)
// ===========================================================================

test('18. EXO-013 enforces biomechanics.passiveLoadBypassPct >= 40.0%', () => {
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.biomechanics.passiveLoadBypassPct = 40.0; })), 'EXO-013').status,
    'PASS'
  );
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.biomechanics.passiveLoadBypassPct = 39.9; })), 'EXO-013').status,
    'FAIL'
  );
});

test('19. EXO-014 enforces biomechanics.qddUnpoweredBackdriveNm <= 0.45 N·m', () => {
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.biomechanics.qddUnpoweredBackdriveNm = 0.45; })), 'EXO-014').status,
    'PASS'
  );
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.biomechanics.qddUnpoweredBackdriveNm = 0.46; })), 'EXO-014').status,
    'FAIL'
  );
});

test('20. EXO-015 enforces biomechanics.netMetabolicReductionPct >= 20.0%', () => {
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.biomechanics.netMetabolicReductionPct = 20.0; })), 'EXO-015').status,
    'PASS'
  );
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.biomechanics.netMetabolicReductionPct = 19.9; })), 'EXO-015').status,
    'FAIL'
  );
});

test('21. EXO-016 enforces biomechanics.rareEarthMagnetGrams === 0', () => {
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.biomechanics.rareEarthMagnetGrams = 0; })), 'EXO-016').status,
    'PASS'
  );
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.biomechanics.rareEarthMagnetGrams = 0.5; })), 'EXO-016').status,
    'FAIL'
  );
});

test('22. EXO-017 enforces batteryWhPerKg >= 350 AND batteryThermalBarrierCertified === true', () => {
  assert.equal(
    getFinding(
      verifyExoSafetyPassport(clonePassport((p) => {
        p.biomechanics.batteryWhPerKg = 350;
        p.biomechanics.batteryThermalBarrierCertified = true;
      })),
      'EXO-017'
    ).status,
    'PASS'
  );
  assert.equal(
    getFinding(
      verifyExoSafetyPassport(clonePassport((p) => { p.biomechanics.batteryWhPerKg = 349; })),
      'EXO-017'
    ).status,
    'FAIL'
  );
  assert.equal(
    getFinding(
      verifyExoSafetyPassport(clonePassport((p) => { p.biomechanics.batteryThermalBarrierCertified = false; })),
      'EXO-017'
    ).status,
    'FAIL'
  );
});

test('23. EXO-018 enforces tier-scaled cqbEnduranceHours (>= 6.0 Tier 1; >= 8.0 Tier 2/3)', () => {
  assert.equal(
    getFinding(
      verifyExoSafetyPassport(clonePassport((p) => { p.biomechanics.cqbEnduranceHours = 6.0; }, 'TIER_1_SHADOW')),
      'EXO-018'
    ).status,
    'PASS'
  );
  assert.equal(
    getFinding(
      verifyExoSafetyPassport(clonePassport((p) => { p.biomechanics.cqbEnduranceHours = 5.9; }, 'TIER_1_SHADOW')),
      'EXO-018'
    ).status,
    'FAIL'
  );
  assert.equal(
    getFinding(
      verifyExoSafetyPassport(clonePassport((p) => { p.biomechanics.cqbEnduranceHours = 7.9; }, 'TIER_2_ASSAULT')),
      'EXO-018'
    ).status,
    'FAIL'
  );
  assert.equal(
    getFinding(
      verifyExoSafetyPassport(clonePassport((p) => { p.biomechanics.cqbEnduranceHours = 8.0; }, 'TIER_3_BREACH')),
      'EXO-018'
    ).status,
    'PASS'
  );
});

// ===========================================================================
// 5. Family 4: Natick Thermal Physiology & IR Stealth (EXO-019..EXO-024)
// ===========================================================================

test('24. EXO-019 enforces thermalStealth.peakCoreTempC strictly < 38.6 °C (38.6 fails)', () => {
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.thermalStealth.peakCoreTempC = 38.59; })), 'EXO-019').status,
    'PASS'
  );
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.thermalStealth.peakCoreTempC = 38.6; })), 'EXO-019').status,
    'FAIL'
  );
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.thermalStealth.peakCoreTempC = 34.0; })), 'EXO-019').status,
    'FAIL'
  );
});

test('25. EXO-020 enforces thermalStealth.pcmBlackoutMinutes >= 30', () => {
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.thermalStealth.pcmBlackoutMinutes = 30; })), 'EXO-020').status,
    'PASS'
  );
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.thermalStealth.pcmBlackoutMinutes = 29; })), 'EXO-020').status,
    'FAIL'
  );
});

test('26. EXO-021 enforces tier-scaled heatExtractionWatts (>= 120 W Tier 1; >= 240 W Tier 2/3)', () => {
  assert.equal(
    getFinding(
      verifyExoSafetyPassport(clonePassport((p) => { p.thermalStealth.heatExtractionWatts = 120; }, 'TIER_1_SHADOW')),
      'EXO-021'
    ).status,
    'PASS'
  );
  assert.equal(
    getFinding(
      verifyExoSafetyPassport(clonePassport((p) => { p.thermalStealth.heatExtractionWatts = 119; }, 'TIER_1_SHADOW')),
      'EXO-021'
    ).status,
    'FAIL'
  );
  assert.equal(
    getFinding(
      verifyExoSafetyPassport(clonePassport((p) => { p.thermalStealth.heatExtractionWatts = 239; }, 'TIER_2_ASSAULT')),
      'EXO-021'
    ).status,
    'FAIL'
  );
  assert.equal(
    getFinding(
      verifyExoSafetyPassport(clonePassport((p) => { p.thermalStealth.heatExtractionWatts = 240; }, 'TIER_3_BREACH')),
      'EXO-021'
    ).status,
    'PASS'
  );
});

test('27. EXO-022 enforces thermalStealth.vo2LwIRDeltaEmissivity <= -0.45 (and >= -1.0)', () => {
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.thermalStealth.vo2LwIRDeltaEmissivity = -0.45; })), 'EXO-022').status,
    'PASS'
  );
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.thermalStealth.vo2LwIRDeltaEmissivity = -0.44; })), 'EXO-022').status,
    'FAIL'
  );
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.thermalStealth.vo2LwIRDeltaEmissivity = 0.5; })), 'EXO-022').status,
    'FAIL'
  );
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.thermalStealth.vo2LwIRDeltaEmissivity = -1.2; })), 'EXO-022').status,
    'FAIL'
  );
});

test('28. EXO-023 enforces thermalStealth.actuatorAcousticDba <= 28.0 dBA', () => {
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.thermalStealth.actuatorAcousticDba = 28.0; })), 'EXO-023').status,
    'PASS'
  );
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.thermalStealth.actuatorAcousticDba = 28.1; })), 'EXO-023').status,
    'FAIL'
  );
});

test('29. EXO-024 enforces thermalStealth.blackoutExternalPlumeWatts === 0', () => {
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.thermalStealth.blackoutExternalPlumeWatts = 0; })), 'EXO-024').status,
    'PASS'
  );
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.thermalStealth.blackoutExternalPlumeWatts = 1; })), 'EXO-024').status,
    'FAIL'
  );
});

// ===========================================================================
// 6. Family 5: Passive RF-Vision, SiC Waveguide & Neuro-HUD (EXO-025..EXO-030)
// ===========================================================================

test('30. EXO-025 enforces sensorsAndCognition.passiveRfVisionEmissionMw === 0', () => {
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.sensorsAndCognition.passiveRfVisionEmissionMw = 0; })), 'EXO-025').status,
    'PASS'
  );
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.sensorsAndCognition.passiveRfVisionEmissionMw = 0.001; })), 'EXO-025').status,
    'FAIL'
  );
});

test('31. EXO-026 enforces sensorsAndCognition.sicWaveguideTransmittancePct >= 80%', () => {
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.sensorsAndCognition.sicWaveguideTransmittancePct = 80; })), 'EXO-026').status,
    'PASS'
  );
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.sensorsAndCognition.sicWaveguideTransmittancePct = 79.9; })), 'EXO-026').status,
    'FAIL'
  );
});

test('32. EXO-027 enforces sensorsAndCognition.exteriorEyeGlowNits === 0', () => {
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.sensorsAndCognition.exteriorEyeGlowNits = 0; })), 'EXO-027').status,
    'PASS'
  );
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.sensorsAndCognition.exteriorEyeGlowNits = 0.05; })), 'EXO-027').status,
    'FAIL'
  );
});

test('33. EXO-028 enforces sensorsAndCognition.memsAcousticLatencyMs <= 15.0 ms', () => {
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.sensorsAndCognition.memsAcousticLatencyMs = 15.0; })), 'EXO-028').status,
    'PASS'
  );
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.sensorsAndCognition.memsAcousticLatencyMs = 15.1; })), 'EXO-028').status,
    'FAIL'
  );
});

test('34. EXO-029 enforces sensorsAndCognition.neuroHudAutoDeclutterThresholdPct in [65, 85]%', () => {
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.sensorsAndCognition.neuroHudAutoDeclutterThresholdPct = 65; })), 'EXO-029').status,
    'PASS'
  );
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.sensorsAndCognition.neuroHudAutoDeclutterThresholdPct = 85; })), 'EXO-029').status,
    'PASS'
  );
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.sensorsAndCognition.neuroHudAutoDeclutterThresholdPct = 64.9; })), 'EXO-029').status,
    'FAIL'
  );
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.sensorsAndCognition.neuroHudAutoDeclutterThresholdPct = 85.1; })), 'EXO-029').status,
    'FAIL'
  );
});

test('35. EXO-030 enforces autoTourniquetAlertSec <= 3.0 s AND quantumNavIndoorSlamCepM <= 0.60 m', () => {
  assert.equal(
    getFinding(
      verifyExoSafetyPassport(clonePassport((p) => {
        p.sensorsAndCognition.autoTourniquetAlertSec = 3.0;
        p.sensorsAndCognition.quantumNavIndoorSlamCepM = 0.6;
      })),
      'EXO-030'
    ).status,
    'PASS'
  );
  assert.equal(
    getFinding(
      verifyExoSafetyPassport(clonePassport((p) => { p.sensorsAndCognition.autoTourniquetAlertSec = 3.1; })),
      'EXO-030'
    ).status,
    'FAIL'
  );
  assert.equal(
    getFinding(
      verifyExoSafetyPassport(clonePassport((p) => { p.sensorsAndCognition.quantumNavIndoorSlamCepM = 0.61; })),
      'EXO-030'
    ).status,
    'FAIL'
  );
});

// ===========================================================================
// 7. Family 6: Dual-PQC v2, Zeroization & Governance (EXO-031..EXO-036)
// ===========================================================================

test('36. EXO-031 enforces securityAndPqc.tamperZeroizeMicroseconds <= 18.4 µs (> 0)', () => {
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.securityAndPqc.tamperZeroizeMicroseconds = 18.4; })), 'EXO-031').status,
    'PASS'
  );
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.securityAndPqc.tamperZeroizeMicroseconds = 18.41; })), 'EXO-031').status,
    'FAIL'
  );
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.securityAndPqc.tamperZeroizeMicroseconds = 0; })), 'EXO-031').status,
    'FAIL'
  );
});

test('37. EXO-032 enforces securityAndPqc.cheriMemorySafeCompute === true', () => {
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.securityAndPqc.cheriMemorySafeCompute = false; })), 'EXO-032').status,
    'FAIL'
  );
});

test('38. EXO-033 enforces 128-hex format on dualHashSha512 AND dualHashSha3_512', () => {
  assert.equal(
    getFinding(
      verifyExoSafetyPassport(clonePassport((p) => { p.securityAndPqc.dualHashSha512 = 'deadbeef'; })),
      'EXO-033'
    ).status,
    'FAIL'
  );
  assert.equal(
    getFinding(
      verifyExoSafetyPassport(clonePassport((p) => { p.securityAndPqc.dualHashSha3_512 = 'z'.repeat(128); })),
      'EXO-033'
    ).status,
    'FAIL'
  );
});

test('39. EXO-034 enforces exact FIPS 204 ML-DSA-87 (4627 B) & FIPS 205 SLH-DSA-256s (29792 B)', () => {
  assert.equal(
    getFinding(
      verifyExoSafetyPassport(clonePassport((p) => { p.securityAndPqc.mlDsa87SignatureBytes = 4626; })),
      'EXO-034'
    ).status,
    'FAIL'
  );
  assert.equal(
    getFinding(
      verifyExoSafetyPassport(clonePassport((p) => { p.securityAndPqc.slhDsa256sSignatureBytes = 29791; })),
      'EXO-034'
    ).status,
    'FAIL'
  );
});

test('40. EXO-035 enforces live ML-DSA-87 + SLH-DSA-SHAKE-256s verification AND zeroItarLeakDeclared === true', () => {
  assert.equal(
    getFinding(
      verifyExoSafetyPassport(clonePassport((p) => {
        const b = Buffer.from(p.securityAndPqc.mlDsa87SignatureHex, 'hex');
        b[0] ^= 0x01;
        p.securityAndPqc.mlDsa87SignatureHex = b.toString('hex');
      })),
      'EXO-035'
    ).status,
    'FAIL'
  );
  assert.equal(
    getFinding(
      verifyExoSafetyPassport(clonePassport((p) => { p.securityAndPqc.zeroItarLeakDeclared = false; })),
      'EXO-035'
    ).status,
    'FAIL'
  );
});

test('41. EXO-036 rejects non-standalone entity, legacy hierarchy wording, and unit-cost/margin field leaks anywhere in JSON', () => {
  // Invalid standalone entity
  assert.equal(
    getFinding(
      verifyExoSafetyPassport(clonePassport((p) => { p.contractingEntity = 'Random LLC'; })),
      'EXO-036'
    ).status,
    'FAIL'
  );

  // Legacy EU hierarchy string embedded in a nested note field
  const legacyEuStr = ['EU', 'Parent'].join(' ');
  assert.equal(
    getFinding(
      verifyExoSafetyPassport(clonePassport((p) => { p.auditNote = `Issued by ${legacyEuStr} office`; })),
      'EXO-036'
    ).status,
    'FAIL'
  );

  // Legacy US hierarchy string embedded in a nested field
  const legacyUsStr = ['US', 'Subsidiary'].join(' ');
  assert.equal(
    getFinding(
      verifyExoSafetyPassport(clonePassport((p) => { p.helmet.note = `Manufactured via ${legacyUsStr}`; })),
      'EXO-036'
    ).status,
    'FAIL'
  );

  // Unit-cost key leak
  const costKey = ['unit', 'C', 'ogsUsd'].join('');
  assert.equal(
    getFinding(
      verifyExoSafetyPassport(clonePassport((p) => { p.biomechanics[costKey] = 14800; })),
      'EXO-036'
    ).status,
    'FAIL'
  );

  // Commercial gross-margin key leak
  const marginKey = ['gross', 'MarginPct'].join('');
  assert.equal(
    getFinding(
      verifyExoSafetyPassport(clonePassport((p) => { p[marginKey] = 64.5; })),
      'EXO-036'
    ).status,
    'FAIL'
  );

  // Benign engineering safety-margin phrase must NOT false-positive
  assert.equal(
    getFinding(
      verifyExoSafetyPassport(clonePassport((p) => {
        p.auditNote = 'Ballistic safety margin validated per open NIJ 0101.07 test report.';
      })),
      'EXO-036'
    ).status,
    'PASS'
  );
});

// ===========================================================================
// 8. OASIS SARIF 2.1.0 & Plain-Text Report Formatters
// ===========================================================================

test('42. formatSarif emits OASIS SARIF 2.1.0 with 36 driver rules and exact non-passing results', () => {
  const validSarif = formatSarif(
    verifyExoSafetyPassport(createExamplePassport('TIER_1_SHADOW', 'EU')),
    'tier1-shadow.json'
  );
  assert.equal(validSarif.$schema, 'https://json.schemastore.org/sarif-2.1.0.json');
  assert.equal(validSarif.version, '2.1.0');
  assert.equal(validSarif.runs.length, 1);
  assert.equal(validSarif.runs[0].tool.driver.name, PACKAGE_NAME);
  assert.equal(validSarif.runs[0].tool.driver.rules.length, 36);
  assert.equal(validSarif.runs[0].results.length, 0);

  const unsafeReport = verifyExoSafetyPassport(createUnsafeSamplePassport());
  const unsafeSarif = formatSarif(unsafeReport, '/tmp/unsafe.json');
  assert.equal(unsafeSarif.runs[0].results.length, unsafeReport.failedCount);
  assert.equal(
    unsafeSarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri,
    'tmp/unsafe.json'
  );
  assert.ok(unsafeSarif.runs[0].results[0].partialFingerprints.primaryLocationLineHash.length === 32);
});

test('43. formatTextReport renders verdict, digests, 6 families, and failing findings cleanly', () => {
  const txtOk = formatTextReport(verifyExoSafetyPassport(createExamplePassport('TIER_2_ASSAULT', 'EU')));
  assert.match(txtOk, /CERTIFIED_SAFE/);
  assert.match(txtOk, /36\/36 PASS/);
  assert.match(txtOk, /USAARL_HELMET_CERVICAL/);
  assert.match(txtOk, /Syzygy Holdings B\.V\./);

  const txtFail = formatTextReport(verifyExoSafetyPassport(createUnsafeSamplePassport()));
  assert.match(txtFail, /REJECTED_UNSAFE_OR_NONCOMPLIANT/);
  assert.match(txtFail, /EXO-002/);
  assert.match(txtFail, /EXO-019/);
  assert.match(txtFail, /EXO-036/);
});

// ===========================================================================
// 9. CLI Subcommands & Exit Codes
// ===========================================================================

test('44. CLI `selftest`, `version`, `--help`, and `rules --json` exit 0 with valid output', () => {
  const selfOut = execFileSync(process.execPath, [CLI_PATH, 'selftest'], { encoding: 'utf8' });
  assert.match(selfOut, /ALL SELF-TESTS PASSED \(6\/6\)/);

  const selfJson = JSON.parse(
    execFileSync(process.execPath, [CLI_PATH, 'selftest', '--json'], { encoding: 'utf8' })
  );
  assert.equal(selfJson.ok, true);
  assert.equal(selfJson.totalRules, 36);

  const verOut = execFileSync(process.execPath, [CLI_PATH, 'version'], { encoding: 'utf8' });
  assert.equal(verOut.trim(), `${PACKAGE_NAME} v${PACKAGE_VERSION}`);

  const helpOut = execFileSync(process.execPath, [CLI_PATH, '--help'], { encoding: 'utf8' });
  assert.match(helpOut, /USAGE:/);
  assert.match(helpOut, /sarif <file> \[-o\|--out <out\.sarif>\]/);
  assert.match(helpOut, /cbom <file> \[-o\|--out <out\.cdx\.json>\]/);

  const rulesJson = JSON.parse(
    execFileSync(process.execPath, [CLI_PATH, 'rules', '--json'], { encoding: 'utf8' })
  );
  assert.equal(rulesJson.totalRules, 36);
  assert.equal(rulesJson.rules.length, 36);
});

test('45. CLI `example`, `verify`, `sarif -o`, and `cbom -o` end-to-end exit codes (0, 1, 2)', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'syzygy-exo-safety-audit-'));
  try {
    const t1File = path.join(tmpDir, 't1.json');
    const t3File = path.join(tmpDir, 't3.json');
    const unsafeFile = path.join(tmpDir, 'unsafe.json');
    const warnFile = path.join(tmpDir, 'warn.json');
    const sarifOutFile = path.join(tmpDir, 'report.sarif');
    const cbomOutFile = path.join(tmpDir, 'report.cdx.json');

    assert.equal(
      spawnSync(process.execPath, [CLI_PATH, 'example', 'TIER_1_SHADOW', '-o', t1File], { encoding: 'utf8' }).status,
      0
    );
    assert.equal(
      spawnSync(process.execPath, [CLI_PATH, 'example', 'TIER_3_BREACH', '--jurisdiction', 'US', '-o', t3File], {
        encoding: 'utf8',
      }).status,
      0
    );
    assert.equal(
      spawnSync(process.execPath, [CLI_PATH, 'example', '--unsafe', '-o', unsafeFile], { encoding: 'utf8' }).status,
      0
    );

    const verT1 = spawnSync(process.execPath, [CLI_PATH, 'verify', t1File, '--json', '--strict'], {
      encoding: 'utf8',
    });
    assert.equal(verT1.status, 0);
    assert.equal(JSON.parse(verT1.stdout).verdict, 'CERTIFIED_SAFE');

    const sarifT3 = spawnSync(process.execPath, [CLI_PATH, 'sarif', t3File, '-o', sarifOutFile], {
      encoding: 'utf8',
    });
    assert.equal(sarifT3.status, 0);
    const parsedSarif = JSON.parse(fs.readFileSync(sarifOutFile, 'utf8'));
    assert.equal(parsedSarif.version, '2.1.0');
    assert.equal(parsedSarif.runs[0].tool.driver.rules.length, 36);
    assert.equal(parsedSarif.runs[0].results.length, 0);

    const cbomT3 = spawnSync(process.execPath, [CLI_PATH, 'cbom', t3File, '-o', cbomOutFile], {
      encoding: 'utf8',
    });
    assert.equal(cbomT3.status, 0);
    const parsedCbom = JSON.parse(fs.readFileSync(cbomOutFile, 'utf8'));
    assert.equal(parsedCbom.bomFormat, 'CycloneDX');
    assert.equal(parsedCbom.specVersion, '1.6');
    assert.equal(parsedCbom.components.length, 4);

    const sarifUnsafe = spawnSync(process.execPath, [CLI_PATH, 'sarif', unsafeFile, '-o', sarifOutFile], {
      encoding: 'utf8',
    });
    assert.equal(sarifUnsafe.status, 1);
    const unsafeSarifDoc = JSON.parse(fs.readFileSync(sarifOutFile, 'utf8'));
    assert.ok(unsafeSarifDoc.runs[0].results.length >= 9);

    // Warning passport (re-signed so only EXO-006 warns): exit 0 without --strict, exit 1 with --strict
    const warnDoc = signExoSafetyPassport(clonePassport((p) => { p.helmet.ballisticStandard = ''; }));
    fs.writeFileSync(warnFile, JSON.stringify(warnDoc, null, 2), 'utf8');
    assert.equal(spawnSync(process.execPath, [CLI_PATH, 'verify', warnFile], { encoding: 'utf8' }).status, 0);
    assert.equal(
      spawnSync(process.execPath, [CLI_PATH, 'verify', warnFile, '--strict'], { encoding: 'utf8' }).status,
      1
    );

    // Invalid CLI usage returns exit code 2
    assert.equal(spawnSync(process.execPath, [CLI_PATH, 'bogus-cmd'], { encoding: 'utf8' }).status, 2);
    assert.equal(spawnSync(process.execPath, [CLI_PATH, 'verify'], { encoding: 'utf8' }).status, 2);
    assert.equal(spawnSync(process.execPath, [CLI_PATH, 'sarif'], { encoding: 'utf8' }).status, 2);
    assert.equal(
      spawnSync(process.execPath, [CLI_PATH, 'example', 'TIER_99_BOGUS'], { encoding: 'utf8' }).status,
      2
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

// ===========================================================================
// 10. Cleanroom, Executable Bin, 1-Dependency Posture & Adversarial Invariants
// ===========================================================================

test('46. Cleanroom invariant: strict 1-dep (@noble/post-quantum), Node >= 22, executable bin, zero leaks, standalone entities', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(PKG_ROOT, 'package.json'), 'utf8'));
  assert.deepEqual(pkg.dependencies, { '@noble/post-quantum': '^0.8.0' });
  assert.equal(pkg.license, 'Apache-2.0');
  assert.equal(pkg.type, 'module');
  assert.equal(pkg.engines.node, '>=22.0.0');
  assert.equal(pkg.bin['syzygy-exo-safety-audit'], 'bin/syzygy-exo-safety-audit.mjs');

  const stat = fs.statSync(CLI_PATH);
  assert.ok((stat.mode & 0o111) !== 0, 'bin/syzygy-exo-safety-audit.mjs must be executable (chmod +x)');

  const filesToScan = [
    'package.json',
    'src/rules.mjs',
    'src/verifier.mjs',
    'src/index.mjs',
    'bin/syzygy-exo-safety-audit.mjs',
    'README.md',
    'LICENSE',
    'NOTICE',
    'SECURITY.md',
    'CONTRIBUTING.md',
    'action.yml',
    '.github/workflows/ci.yml',
  ];

  const forbiddenPatterns = [
    new RegExp(['eu', 'parent'].join('\\s+'), 'i'),
    new RegExp(['us', 'subsidiary'].join('\\s+'), 'i'),
    new RegExp(['gross', 'margin'].join('\\s+'), 'i'),
    new RegExp(['internal', 'pricing', 'formula'].join('\\s+'), 'i'),
    new RegExp(`\\b${['C', 'OGS'].join('')}\\b`),
    /BEGIN RSA PRIVATE KEY/,
    /AKIA[0-9A-Z]{16}/,
  ];

  for (const rel of filesToScan) {
    const fullPath = path.join(PKG_ROOT, rel);
    assert.ok(fs.existsSync(fullPath), `Expected deliverable file ${rel} to exist`);
    const content = fs.readFileSync(fullPath, 'utf8');
    for (const pat of forbiddenPatterns) {
      assert.doesNotMatch(content, pat, `Cleanroom violation (${pat}) in ${rel}`);
    }
  }
});

test('47. Malformed, null, primitive, or empty passport inputs fail 36/36 safely without uncaught exceptions', () => {
  for (const bad of [null, undefined, {}, [], 'not-an-object', 42]) {
    const report = verifyExoSafetyPassport(bad);
    assert.equal(report.ok, false);
    assert.equal(report.verdict, 'REJECTED_UNSAFE_OR_NONCOMPLIANT');
    assert.equal(report.totalRules, 36);
    assert.equal(report.failedCount, 36);
    assert.equal(report.scorePct, 0);
  }
});

// ===========================================================================
// 11. Wave 89 Adversarial Cryptographic, Physics & CLI Hardening Suite (48-59)
// ===========================================================================

test('48. Adversarial EXO-033: forged 128-hex "0".repeat(128) & payload tamper after signing MUST FAIL', () => {
  const forged = clonePassport((p) => {
    p.securityAndPqc.dualHashSha512 = '0'.repeat(128);
    p.securityAndPqc.dualHashSha3_512 = 'f'.repeat(128);
  });
  const rForged = verifyExoSafetyPassport(forged, { strict: true });
  assert.equal(rForged.ok, false);
  assert.equal(getFinding(rForged, 'EXO-033').status, 'FAIL');

  const tamperedBody = clonePassport((p) => {
    p.helmet.headSupportedMassKg = 2.04;
  });
  const rTamper = verifyExoSafetyPassport(tamperedBody, { strict: true });
  assert.equal(getFinding(rTamper, 'EXO-033').status, 'FAIL');
  assert.equal(getFinding(rTamper, 'EXO-035').status, 'FAIL');
});

test('49. Adversarial EXO-034: missing/truncated real signature hex fails even if integer counters say 4627/29792', () => {
  const noSigs = clonePassport((p) => {
    p.securityAndPqc.mlDsa87SignatureBytes = ML_DSA_87_SIGNATURE_BYTES;
    p.securityAndPqc.slhDsa256sSignatureBytes = SLH_DSA_256S_SIGNATURE_BYTES;
    delete p.securityAndPqc.mlDsa87SignatureHex;
    delete p.securityAndPqc.slhDsa256sSignatureHex;
  });
  const rep = verifyExoSafetyPassport(noSigs);
  assert.equal(getFinding(rep, 'EXO-034').status, 'FAIL');
  assert.equal(getFinding(rep, 'EXO-035').status, 'FAIL');
});

test('50. Adversarial EXO-035: 1-bit flip in SLH-DSA-SHAKE-256s signature rejected even if pqcSignatureVerified=true', () => {
  const badSlh = clonePassport((p) => {
    const b = Buffer.from(p.securityAndPqc.slhDsa256sSignatureHex, 'hex');
    b[b.length - 1] ^= 0x80;
    p.securityAndPqc.slhDsa256sSignatureHex = b.toString('hex');
    p.securityAndPqc.pqcSignatureVerified = true;
  });
  const rep = verifyExoSafetyPassport(badSlh);
  assert.equal(getFinding(rep, 'EXO-034').status, 'PASS');
  assert.equal(getFinding(rep, 'EXO-035').status, 'FAIL');
});

test('51. Adversarial EXO-035: trusted public-key pinning blocks attacker self-signed replacement', () => {
  const legit = createExamplePassport('TIER_2_ASSAULT', 'EU');
  const pinnedOpts = {
    strict: true,
    trustedMlDsa87PublicKeyHex: legit.securityAndPqc.mlDsa87PublicKeyHex,
    trustedSlhDsa256sPublicKeyHex: legit.securityAndPqc.slhDsa256sPublicKeyHex,
  };
  assert.equal(verifyExoSafetyPassport(legit, pinnedOpts).ok, true);

  // Attacker re-signs tampered passport with fresh attacker keypair
  const attackerPassport = signExoSafetyPassport(clonePassport((p) => { p.passportId = 'FORGED-BY-ATTACKER'; }));
  assert.equal(getFinding(verifyExoSafetyPassport(attackerPassport, pinnedOpts), 'EXO-035').status, 'FAIL');
});

test('52. Adversarial EXO-004 physics: 2.5 kg * 9.5 cm = 23.75 kg·cm with 0.0 neck moment FAILS hard', () => {
  const impossible = clonePassport((p) => {
    p.helmet.headSupportedMassKg = 2.5;
    p.helmet.cgOffsetCm = 9.5;
    p.helmet.staticNeckMomentKgCm = 0.0;
  });
  const f = getFinding(verifyExoSafetyPassport(impossible), 'EXO-004');
  assert.equal(f.status, 'FAIL');
  assert.match(f.evidence, /Physically impossible/);
});

test('53. Adversarial EXO-006 ballistic hygiene: torso-only NIJ 0101.07 on helmet shell FAILS', () => {
  const badHelmetStd = clonePassport((p) => {
    p.helmet.ballisticStandard = 'NIJ 0101.07 RF3';
  });
  const f = getFinding(verifyExoSafetyPassport(badHelmetStd), 'EXO-006');
  assert.equal(f.status, 'FAIL');
  assert.match(f.evidence, /torso-only/);
});

test('54. Adversarial EXO-014 ISO 10218/13482 E-Stop (> 150 ms) & ISO/TS 15066 pinch force (> 140 N) FAIL', () => {
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.biomechanics.emergencyStopTimeMs = 151; })), 'EXO-014').status,
    'FAIL'
  );
  assert.equal(
    getFinding(verifyExoSafetyPassport(clonePassport((p) => { p.biomechanics.maxPinchForceN = 145; })), 'EXO-014').status,
    'FAIL'
  );
});

test('55. Adversarial EXO-014 inertial braking physics: I*omega/tau = 300 ms vs declared 50 ms FAILS', () => {
  const impossibleBrake = clonePassport((p) => {
    p.biomechanics.jointInertiaKgM2 = 0.5;
    p.biomechanics.maxJointAngularVelRadS = 6.0;
    p.biomechanics.maxBrakingTorqueNm = 10.0; // min time = 300 ms!
    p.biomechanics.emergencyStopTimeMs = 50.0;
  });
  const f = getFinding(verifyExoSafetyPassport(impossibleBrake), 'EXO-014');
  assert.equal(f.status, 'FAIL');
  assert.match(f.evidence, /I\*omega\/tau=300/);
});

test('56. CycloneDX 1.6 CBOM dynamically reflects verified assets with exact NIST CSOR OIDs (0 fake assets on {})', () => {
  const valid = createExamplePassport('TIER_2_ASSAULT', 'EU');
  const cbom = formatCycloneDxCbom(verifyExoSafetyPassport(valid), valid, 'valid.json');
  assert.equal(cbom.bomFormat, 'CycloneDX');
  assert.equal(cbom.specVersion, '1.6');
  const oids = cbom.components.map((c) => c.cryptoProperties.oid);
  assert.ok(oids.includes('2.16.840.1.101.3.4.2.3'));  // SHA-512
  assert.ok(oids.includes('2.16.840.1.101.3.4.2.10')); // SHA3-512
  assert.ok(oids.includes('2.16.840.1.101.3.4.3.19')); // ML-DSA-87
  assert.ok(oids.includes('2.16.840.1.101.3.4.3.30')); // SLH-DSA-SHAKE-256s
  for (const comp of cbom.components) {
    assert.ok(comp.cryptoProperties.algorithmProperties.cryptoFunctions.every((fn) => ['digest', 'sign', 'verify'].includes(fn)));
  }

  const emptyCbom = formatCycloneDxCbom(verifyExoSafetyPassport({}), {}, 'empty.json');
  assert.equal(emptyCbom.components.length, 0);
});

test('57. CLI accepts --quiet, --license, and --crl without exit code 2', () => {
  const rQuiet = spawnSync(process.execPath, [CLI_PATH, 'selftest', '--quiet'], { encoding: 'utf8' });
  assert.equal(rQuiet.status, 0);
  const rLic = spawnSync(process.execPath, [CLI_PATH, 'version', '--license', '/tmp/nonexistent-lic.json', '--crl', '/tmp/nonexistent-crl.json', '--quiet'], { encoding: 'utf8' });
  assert.equal(rLic.status, 0);
});

test('58. CLI usage exit 2 does not print misleading "Non-compliant findings detected" CTA', () => {
  const rBad = spawnSync(process.execPath, [CLI_PATH, '--unknown-flag-xyz'], { encoding: 'utf8' });
  assert.equal(rBad.status, 2);
  assert.doesNotMatch(rBad.stderr, /Non-compliant findings detected/);
});

test('59. Real public-key lengths exported & verified (ML-DSA-87 2592 B, SLH-DSA-SHAKE-256s 64 B)', () => {
  const p = createExamplePassport('TIER_1_SHADOW', 'EU');
  assert.equal(Buffer.from(p.securityAndPqc.mlDsa87PublicKeyHex, 'hex').length, ML_DSA_87_PUBLIC_KEY_BYTES);
  assert.equal(Buffer.from(p.securityAndPqc.slhDsa256sPublicKeyHex, 'hex').length, SLH_DSA_256S_PUBLIC_KEY_BYTES);
});

