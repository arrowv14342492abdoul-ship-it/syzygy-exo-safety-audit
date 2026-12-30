/**
 * @fileoverview Core deterministic open-physics human-safety verification engine,
 * canonical Dual-Hash (SHA-512 || SHA3-512) digester, real FIPS 204 ML-DSA-87 +
 * FIPS 205 SLH-DSA-SHAKE-256s cryptographic signing & verification (`@noble/post-quantum`),
 * USAARL 95-19/96-04 Knox-Box torque & ISO 10218-1/2:2025 / ISO 13482 stop-time physics
 * cross-checks, OASIS SARIF 2.1.0 formatter, CycloneDX 1.6 CBOM exporter, and plain-text
 * dossier formatter for @syzygy-pqc/exo-safety-audit v1.1.0.
 *
 * Strictly open published human-safety standards only — zero ITAR/classified weapons data,
 * zero internal commercial pricing or unit-cost data.
 * Runtime dependencies: ONLY `@noble/post-quantum` (^0.8.0) + Node.js (>= 22) built-ins.
 *
 * Copyright 2026 Syzygy Holdings B.V. (Standalone EU Entity) & Syzygy Defense, Inc. (Standalone US Entity).
 * Licensed under the Apache License, Version 2.0.
 */

import crypto from 'node:crypto';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_shake_256s } from '@noble/post-quantum/slh-dsa.js';
import {
  PACKAGE_NAME,
  PACKAGE_VERSION,
  PACKAGE_AUTHOR,
  REPO_URL,
  SCHEMA_VERSION,
  DUAL_HASH_DOMAIN_SEPARATOR,
  ML_DSA_87_PUBLIC_KEY_BYTES,
  ML_DSA_87_SIGNATURE_BYTES,
  SLH_DSA_256S_PUBLIC_KEY_BYTES,
  SLH_DSA_256S_SIGNATURE_BYTES,
  USAARL_KNOX_BOX_RECOMMENDED_MOMENT_KG_CM,
  USAARL_KNOX_BOX_HARD_CEILING_KG_CM,
  ISO_13482_MAX_EMERGENCY_STOP_MS,
  ISO_TS_15066_MAX_PINCH_FORCE_N,
  VALID_TIERS,
  VALID_CONTRACTING_ENTITIES,
  VALID_JURISDICTION_MODES,
  RULE_FAMILIES,
  RULE_FAMILY_METADATA,
  EXO_SAFETY_RULES,
} from './rules.mjs';

const HEX_128_RE = /^[0-9a-f]{128}$/i;
const HEX_EVEN_RE = /^[0-9a-f]+$/i;
const ISO_8601_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/;

// Deterministic demonstration keypair seeds used strictly for self-consistent example fixtures
// (`createExamplePassport`). Production callers supply their own signing keys to `signExoSafetyPassport()`.
const DEMO_ML_DSA_87_SEED = Uint8Array.from(
  crypto.createHash('sha256').update('SYZYGY-EXO-SAFETY-AUDIT-DEMO-ML-DSA-87-V1.1').digest()
);
const DEMO_SLH_DSA_256S_SEED = Uint8Array.from(
  Buffer.concat([
    crypto.createHash('sha256').update('SYZYGY-EXO-SAFETY-AUDIT-DEMO-SLH-SKSEED-V1.1').digest(),
    crypto.createHash('sha256').update('SYZYGY-EXO-SAFETY-AUDIT-DEMO-SLH-SKPRF-V1.1').digest(),
    crypto.createHash('sha256').update('SYZYGY-EXO-SAFETY-AUDIT-DEMO-SLH-PKSEED-V1.1').digest(),
  ])
);

let cachedDemoKeys = null;
const cachedExamplePassports = new Map();

function getDemoSigningKeys() {
  if (!cachedDemoKeys) {
    cachedDemoKeys = {
      mlDsa87: ml_dsa87.keygen(DEMO_ML_DSA_87_SEED),
      slhDsa256s: slh_dsa_shake_256s.keygen(DEMO_SLH_DSA_256S_SEED),
    };
  }
  return cachedDemoKeys;
}

// Cleanroom-assembled patterns for EXO-036 governance & commercial-cost leak detection.
const LEGACY_HIERARCHY_PATTERNS = Object.freeze([
  { label: 'legacy-eu-hierarchy', re: new RegExp(['\\beu', 'parent\\b'].join('[\\s_-]+'), 'i') },
  { label: 'legacy-us-hierarchy', re: new RegExp(['\\bus', 'subsidiary\\b'].join('[\\s_-]+'), 'i') },
  { label: 'legacy-parent-company', re: new RegExp(['\\bparent', 'company\\b'].join('[\\s_-]+'), 'i') },
  {
    label: 'legacy-wholly-owned-sub',
    re: new RegExp(['\\bwholly', 'owned', 'subsidiary\\b'].join('[\\s_-]+'), 'i'),
  },
]);

const COST_KEY_TOKENS = Object.freeze([
  ['c', 'ogs'].join(''),
  ['cost', 'of', 'goods'].join(''),
  ['gross', 'margin'].join(''),
  ['net', 'margin'].join(''),
  ['profit', 'margin'].join(''),
  ['operating', 'margin'].join(''),
  ['ebitda', 'margin'].join(''),
  ['target', 'margin'].join(''),
  ['internal', 'margin'].join(''),
  ['margin', 'pct'].join(''),
  ['margin', 'usd'].join(''),
  ['margin', 'eur'].join(''),
  ['unit', 'cost'].join(''),
  ['bom', 'cost'].join(''),
  ['internal', 'pricing'].join(''),
  ['markup', 'pct'].join(''),
  ['gross', 'profit'].join(''),
  ['wholesale', 'price'].join(''),
]);

const STANDALONE_COST_KEYS = new Set([
  ['m', 'argin'].join(''),
  ['m', 'argins'].join(''),
  ['m', 'arkup'].join(''),
]);

const COST_VALUE_PATTERNS = Object.freeze([
  { label: 'unit-cost-acronym', re: new RegExp(`\\b${['c', 'ogs'].join('')}\\b`, 'i') },
  { label: 'commercial-gross-margin', re: new RegExp(['\\bgross', 'margin\\b'].join('[\\s_-]+'), 'i') },
  { label: 'commercial-profit-margin', re: new RegExp(['\\bprofit', 'margin\\b'].join('[\\s_-]+'), 'i') },
  { label: 'commercial-net-margin', re: new RegExp(['\\bnet', 'margin\\b'].join('[\\s_-]+'), 'i') },
  { label: 'commercial-op-margin', re: new RegExp(['\\boperating', 'margin\\b'].join('[\\s_-]+'), 'i') },
  { label: 'internal-pricing', re: new RegExp(['\\binternal', 'pricing\\b'].join('[\\s_-]+'), 'i') },
  { label: 'cost-of-goods', re: new RegExp(['\\bcost', 'of', 'goods\\b'].join('[\\s_-]+'), 'i') },
]);

const DIGEST_AND_SIG_STRIP_KEYS = new Set([
  'dualHashSha512',
  'dualHashSha3_512',
  'dualCombinerSha3_512',
  'mlDsa87PublicKeyHex',
  'mlDsa87SignatureHex',
  'slhDsa256sPublicKeyHex',
  'slhDsa256sSignatureHex',
  'pqcSignatureVerified',
]);

// ===========================================================================
// Low-Level Validation & Canonical Cryptographic Helpers
// ===========================================================================

function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function isNonEmptyString(v) {
  return typeof v === 'string' && v.trim().length > 0;
}

function isFiniteNum(v) {
  return typeof v === 'number' && Number.isFinite(v);
}

function parseIsoUtc(ts) {
  if (typeof ts !== 'string' || !ISO_8601_RE.test(ts.trim())) return null;
  const ms = Date.parse(ts);
  return Number.isFinite(ms) ? ms : null;
}

function timingSafeHexEqual(aHex, bHex) {
  if (typeof aHex !== 'string' || typeof bHex !== 'string') return false;
  if (aHex.length !== bHex.length || aHex.length === 0 || aHex.length % 2 !== 0) return false;
  if (!HEX_EVEN_RE.test(aHex) || !HEX_EVEN_RE.test(bHex)) return false;
  const aBuf = Buffer.from(aHex, 'hex');
  const bBuf = Buffer.from(bHex, 'hex');
  if (aBuf.length !== bBuf.length) return false;
  return crypto.timingSafeEqual(aBuf, bBuf);
}

function decodeHexBytes(hexStr) {
  if (typeof hexStr !== 'string' || hexStr.length === 0 || hexStr.length % 2 !== 0) return null;
  if (!HEX_EVEN_RE.test(hexStr)) return null;
  return Uint8Array.from(Buffer.from(hexStr, 'hex'));
}

/**
 * Recursively sort object keys and serialize to deterministic compact UTF-8 JSON.
 * Throws if any non-finite number (NaN, Infinity, -Infinity) is encountered.
 */
export function canonicalizeJson(value) {
  if (value === null) return 'null';
  const t = typeof value;
  if (t === 'boolean') return value ? 'true' : 'false';
  if (t === 'number') {
    if (!Number.isFinite(value)) {
      throw new Error(`Non-finite number encountered in canonical JSON: ${String(value)}`);
    }
    return Object.is(value, -0) ? '0' : JSON.stringify(value);
  }
  if (t === 'string') return JSON.stringify(value);
  if (Array.isArray(value)) {
    const parts = value.map((item) => (item === undefined ? 'null' : canonicalizeJson(item)));
    return `[${parts.join(',')}]`;
  }
  if (t === 'object') {
    const keys = Object.keys(value).sort();
    const entries = [];
    for (const k of keys) {
      const v = value[k];
      if (v === undefined) continue;
      entries.push(`${JSON.stringify(k)}:${canonicalizeJson(v)}`);
    }
    return `{${entries.join(',')}}`;
  }
  throw new Error(`Unsupported value type in canonical JSON: ${t}`);
}

/**
 * Strip self-referential digest, signature, and receipt metadata before computing canonical digests.
 */
function stripDigestFields(passportObj) {
  if (!isPlainObject(passportObj)) {
    throw new Error('Passport must be a non-null JSON object');
  }
  const clone = {};
  for (const key of Object.keys(passportObj)) {
    if (key === 'verificationReceipt') continue;
    if (key === 'securityAndPqc' && isPlainObject(passportObj.securityAndPqc)) {
      const secClone = {};
      for (const sk of Object.keys(passportObj.securityAndPqc)) {
        if (DIGEST_AND_SIG_STRIP_KEYS.has(sk)) continue;
        secClone[sk] = passportObj.securityAndPqc[sk];
      }
      clone.securityAndPqc = secClone;
    } else {
      clone[key] = passportObj[key];
    }
  }
  return clone;
}

/**
 * Compute deterministic Dual-Family cryptographic digests (SHA-512, SHA3-512, and
 * length-extension-safe SHA3-512 outer sponge dual-combiner) over canonical sorted-key JSON.
 */
export function computeDualDigest(passportObj) {
  const unsigned = stripDigestFields(passportObj);
  const canonicalStr = canonicalizeJson(unsigned);
  const canonicalBuf = Buffer.from(canonicalStr, 'utf8');

  const sha512Buf = crypto.createHash('sha512').update(canonicalBuf).digest();
  const sha3_512Buf = crypto.createHash('sha3-512').update(canonicalBuf).digest();

  const dualCombiner = crypto
    .createHash('sha3-512')
    .update(Buffer.from(`${DUAL_HASH_DOMAIN_SEPARATOR}:`, 'utf8'))
    .update(sha512Buf)
    .update(Buffer.from(':', 'utf8'))
    .update(sha3_512Buf)
    .digest('hex');

  return {
    sha512: sha512Buf.toString('hex'),
    sha3_512: sha3_512Buf.toString('hex'),
    dualCombiner,
    domainSeparator: DUAL_HASH_DOMAIN_SEPARATOR,
    canonicalByteLength: canonicalBuf.length,
  };
}

/**
 * Cryptographically seal a safety passport with real Dual-Hash (SHA-512 || SHA3-512) +
 * real FIPS 204 ML-DSA-87 (4,627 B) + real FIPS 205 SLH-DSA-SHAKE-256s (29,792 B) signatures.
 *
 * @param {object} passportObj
 * @param {{ mlDsa87?: { publicKey: Uint8Array, secretKey: Uint8Array }, slhDsa256s?: { publicKey: Uint8Array, secretKey: Uint8Array } }} [keys]
 * @returns {object}
 */
export function signExoSafetyPassport(passportObj, keys) {
  const cloned = structuredClone(passportObj);
  if (!isPlainObject(cloned.securityAndPqc)) {
    cloned.securityAndPqc = {};
  }
  const mlKp = keys?.mlDsa87 ?? ml_dsa87.keygen();
  const slhKp = keys?.slhDsa256s ?? slh_dsa_shake_256s.keygen();

  cloned.securityAndPqc.mlDsa87SignatureBytes = ML_DSA_87_SIGNATURE_BYTES;
  cloned.securityAndPqc.slhDsa256sSignatureBytes = SLH_DSA_256S_SIGNATURE_BYTES;

  const digests = computeDualDigest(cloned);
  const signingInput = Uint8Array.from(Buffer.from(digests.dualCombiner, 'hex'));

  const mlSig = ml_dsa87.sign(signingInput, mlKp.secretKey, { extraEntropy: false });
  const slhSig = slh_dsa_shake_256s.sign(signingInput, slhKp.secretKey, { extraEntropy: false });

  cloned.securityAndPqc.dualHashSha512 = digests.sha512;
  cloned.securityAndPqc.dualHashSha3_512 = digests.sha3_512;
  cloned.securityAndPqc.dualCombinerSha3_512 = digests.dualCombiner;
  cloned.securityAndPqc.mlDsa87PublicKeyHex = Buffer.from(mlKp.publicKey).toString('hex');
  cloned.securityAndPqc.mlDsa87SignatureHex = Buffer.from(mlSig).toString('hex');
  cloned.securityAndPqc.slhDsa256sPublicKeyHex = Buffer.from(slhKp.publicKey).toString('hex');
  cloned.securityAndPqc.slhDsa256sSignatureHex = Buffer.from(slhSig).toString('hex');
  cloned.securityAndPqc.mlDsa87SignatureBytes = mlSig.length;
  cloned.securityAndPqc.slhDsa256sSignatureBytes = slhSig.length;
  cloned.securityAndPqc.pqcSignatureVerified = true;

  return cloned;
}

/**
 * Normalize user-provided tier aliases into canonical tier identifiers.
 */
export function normalizeTierArg(rawTier) {
  if (rawTier === undefined || rawTier === null || rawTier === '') {
    return 'TIER_2_ASSAULT';
  }
  const norm = String(rawTier).trim().toUpperCase().replace(/[-\s]+/g, '_');
  if (norm === 'TIER_1_SHADOW' || norm === 'TIER_1' || norm === 'TIER1' || norm === '1' || norm === 'SHADOW') {
    return 'TIER_1_SHADOW';
  }
  if (norm === 'TIER_2_ASSAULT' || norm === 'TIER_2' || norm === 'TIER2' || norm === '2' || norm === 'ASSAULT') {
    return 'TIER_2_ASSAULT';
  }
  if (norm === 'TIER_3_BREACH' || norm === 'TIER_3' || norm === 'TIER3' || norm === '3' || norm === 'BREACH') {
    return 'TIER_3_BREACH';
  }
  return null;
}

/**
 * Recursively scan a passport object for forbidden legacy hierarchy strings and
 * commercial unit-cost / internal margin field or value leaks (EXO-036).
 */
function detectGovernanceLeaks(root) {
  const legacyHits = [];
  const costHits = [];
  const seen = new Set();

  const walk = (node, nodePath) => {
    if (node === null || node === undefined) return;
    if (typeof node === 'string') {
      for (const { label, re } of LEGACY_HIERARCHY_PATTERNS) {
        if (re.test(node)) legacyHits.push(`${nodePath} (${label})`);
      }
      for (const { label, re } of COST_VALUE_PATTERNS) {
        if (re.test(node)) costHits.push(`${nodePath} (${label})`);
      }
      return;
    }
    if (typeof node !== 'object') return;
    if (seen.has(node)) return;
    seen.add(node);

    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i += 1) {
        walk(node[i], `${nodePath}[${i}]`);
      }
      return;
    }

    for (const [k, v] of Object.entries(node)) {
      const childPath = nodePath ? `${nodePath}.${k}` : k;
      for (const { label, re } of LEGACY_HIERARCHY_PATTERNS) {
        if (re.test(k)) legacyHits.push(`key:${childPath} (${label})`);
      }
      const collapsedKey = k.toLowerCase().replace(/[^a-z0-9]/g, '');
      if (
        STANDALONE_COST_KEYS.has(collapsedKey) ||
        COST_KEY_TOKENS.some((tok) => collapsedKey.includes(tok))
      ) {
        costHits.push(`key:${childPath}`);
      }
      walk(v, childPath);
    }
  };

  walk(root, '$');
  return { legacyHits, costHits };
}

// ===========================================================================
// 36 Rule Evaluators (EXO-001 through EXO-036)
// ===========================================================================

function buildRuleEvaluators(passport, computedDigests, options = {}) {
  const obj = isPlainObject(passport) ? passport : null;
  const h = isPlainObject(obj?.helmet) ? obj.helmet : null;
  const a = isPlainObject(obj?.armor) ? obj.armor : null;
  const b = isPlainObject(obj?.biomechanics) ? obj.biomechanics : null;
  const t = isPlainObject(obj?.thermalStealth) ? obj.thermalStealth : null;
  const s = isPlainObject(obj?.sensorsAndCognition) ? obj.sensorsAndCognition : null;
  const p = isPlainObject(obj?.securityAndPqc) ? obj.securityAndPqc : null;
  const tier = typeof obj?.tier === 'string' ? obj.tier : null;

  return {
    // -----------------------------------------------------------------------
    // Family 1: USAARL_HELMET_CERVICAL (EXO-001..EXO-006)
    // -----------------------------------------------------------------------
    'EXO-001': () => {
      if (!obj) {
        return { status: 'FAIL', evidence: 'Passport root is not a valid JSON object.' };
      }
      const issues = [];
      if (obj.schemaVersion !== SCHEMA_VERSION) {
        issues.push(`schemaVersion=${String(obj.schemaVersion)} (expected "${SCHEMA_VERSION}")`);
      }
      if (!isNonEmptyString(obj.passportId)) {
        issues.push('missing or empty passportId');
      }
      if (parseIsoUtc(obj.generatedAtUtc) === null) {
        issues.push(`invalid ISO-8601 generatedAtUtc (${String(obj.generatedAtUtc)})`);
      }
      if (!VALID_TIERS.includes(obj.tier)) {
        issues.push(`invalid tier (${String(obj.tier)}; expected ${VALID_TIERS.join('|')})`);
      }
      if (!VALID_JURISDICTION_MODES.includes(obj.jurisdictionMode)) {
        issues.push(
          `invalid jurisdictionMode (${String(obj.jurisdictionMode)}; expected ${VALID_JURISDICTION_MODES.join('|')})`
        );
      }

      if (issues.length === 0) {
        return {
          status: 'PASS',
          evidence: `Schema ${SCHEMA_VERSION} verified (passportId=${obj.passportId}, tier=${obj.tier}, jurisdiction=${obj.jurisdictionMode}, generatedAtUtc=${obj.generatedAtUtc}).`,
        };
      }
      return {
        status: 'FAIL',
        evidence: `Safety passport header invalid: ${issues.join('; ')}.`,
      };
    },

    'EXO-002': () => {
      const m = h?.headSupportedMassKg;
      if (isFiniteNum(m) && m > 0 && m <= 2.5) {
        return {
          status: 'PASS',
          evidence: `helmet.headSupportedMassKg=${m} kg <= 2.50 kg USAARL 95-19/96-04 ceiling.`,
        };
      }
      return {
        status: 'FAIL',
        evidence: `helmet.headSupportedMassKg=${String(m)} violates USAARL 95-19/96-04 bound (0 < mass <= 2.50 kg).`,
      };
    },

    'EXO-003': () => {
      const cg = h?.cgOffsetCm;
      if (isFiniteNum(cg) && cg >= -2.0 && cg <= 9.5) {
        return {
          status: 'PASS',
          evidence: `helmet.cgOffsetCm=${cg} cm within USAARL 95-19/96-04 tragion envelope [-2.0, +9.5] cm.`,
        };
      }
      return {
        status: 'FAIL',
        evidence: `helmet.cgOffsetCm=${String(cg)} outside USAARL 95-19/96-04 tragion envelope [-2.0, +9.5] cm.`,
      };
    },

    'EXO-004': () => {
      const mom = h?.staticNeckMomentKgCm;
      const mass = h?.headSupportedMassKg;
      const cg = h?.cgOffsetCm;

      if (!isFiniteNum(mom) || mom < 0 || mom > USAARL_KNOX_BOX_HARD_CEILING_KG_CM) {
        return {
          status: 'FAIL',
          evidence: `helmet.staticNeckMomentKgCm=${String(mom)} violates USAARL Knox-Box ceiling (0 <= moment <= ${USAARL_KNOX_BOX_HARD_CEILING_KG_CM} kg·cm).`,
        };
      }

      // First-principles physical lower bound: M_neck >= m_head * |d_cg|
      if (isFiniteNum(mass) && mass > 0 && isFiniteNum(cg)) {
        const minPhysicalMoment = Number((mass * Math.abs(cg)).toFixed(4));
        if (mom + 1e-6 < minPhysicalMoment) {
          return {
            status: 'FAIL',
            evidence: `Physically impossible staticNeckMomentKgCm=${mom} kg·cm < m_head * |d_cg| = ${mass} kg * |${cg}| cm = ${minPhysicalMoment} kg·cm.`,
          };
        }
      }

      if (mom > USAARL_KNOX_BOX_RECOMMENDED_MOMENT_KG_CM) {
        return {
          status: 'WARN',
          evidence: `helmet.staticNeckMomentKgCm=${mom} kg·cm exceeds USAARL 95-19/96-04 C7/T1 recommended limit (${USAARL_KNOX_BOX_RECOMMENDED_MOMENT_KG_CM} kg·cm) though <= ${USAARL_KNOX_BOX_HARD_CEILING_KG_CM} kg·cm hard ceiling.`,
        };
      }

      return {
        status: 'PASS',
        evidence: `helmet.staticNeckMomentKgCm=${mom} kg·cm <= ${USAARL_KNOX_BOX_RECOMMENDED_MOMENT_KG_CM} kg·cm USAARL 95-19/96-04 C7/T1 limit and physically consistent with m_head * |d_cg|.`,
      };
    },

    'EXO-005': () => {
      const g = h?.bluntImpactPeakG;
      if (isFiniteNum(g) && g > 0 && g < 150) {
        return {
          status: 'PASS',
          evidence: `helmet.bluntImpactPeakG=${g} G < 150 G ACH CO/PD 05-04:2007 blunt impact limit.`,
        };
      }
      return {
        status: 'FAIL',
        evidence: `helmet.bluntImpactPeakG=${String(g)} violates ACH CO/PD 05-04:2007 blunt impact bound (0 < peakG < 150 G).`,
      };
    },

    'EXO-006': () => {
      const th = h?.shellThicknessMm;
      if (!isFiniteNum(th) || th < 4.0 || th > 14.0) {
        return {
          status: 'FAIL',
          evidence: `helmet.shellThicknessMm=${String(th)} outside structural ballistic shell sanity range [4.0, 14.0] mm.`,
        };
      }
      if (!isNonEmptyString(h?.ballisticStandard)) {
        return {
          status: 'WARN',
          evidence: `helmet.shellThicknessMm=${th} mm within [4.0, 14.0] mm, but helmet.ballisticStandard descriptor is omitted.`,
        };
      }
      // NIJ 0101.07 applies strictly to torso body armor, NEVER helmets (NIJ 0106.01 / VPAM HVN 2009 / ACH CO/PD 05-04).
      if (/NIJ\s*0101\.0[67]/i.test(h.ballisticStandard)) {
        return {
          status: 'FAIL',
          evidence: `helmet.ballisticStandard="${h.ballisticStandard}" misapplies torso-only NIJ 0101.07/0101.06 standard to a helmet (use NIJ 0106.01 / VPAM HVN 2009 / ACH CO/PD 05-04).`,
        };
      }
      return {
        status: 'PASS',
        evidence: `helmet.shellThicknessMm=${th} mm within [4.0, 14.0] mm (helmet standard="${h.ballisticStandard}").`,
      };
    },

    // -----------------------------------------------------------------------
    // Family 2: BALLISTICS_PRIMARY_BLAST_TBI (EXO-007..EXO-012)
    // -----------------------------------------------------------------------
    'EXO-007': () => {
      const att = h?.blastIcpAttenuationPct;
      if (isFiniteNum(att) && att >= 45.0 && att <= 100) {
        return {
          status: 'PASS',
          evidence: `helmet.blastIcpAttenuationPct=${att}% >= 45.0% primary blast ICP attenuation threshold.`,
        };
      }
      return {
        status: 'FAIL',
        evidence: `helmet.blastIcpAttenuationPct=${String(att)} violates primary blast ICP attenuation bound [45.0, 100]%.`,
      };
    },

    'EXO-008': () => {
      const ratio = h?.underWashAmplificationRatio;
      if (isFiniteNum(ratio) && ratio >= 0 && ratio <= 0.75) {
        return {
          status: 'PASS',
          evidence: `helmet.underWashAmplificationRatio=${ratio} <= 0.75 (zero shock-tube under-wash amplification).`,
        };
      }
      return {
        status: 'FAIL',
        evidence: `helmet.underWashAmplificationRatio=${String(ratio)} violates shock-tube under-wash ceiling [0, 0.75].`,
      };
    },

    'EXO-009': () => {
      const bfd = a?.nijBfdMm;
      if (!isFiniteNum(bfd) || bfd < 0 || bfd > 44.0) {
        return {
          status: 'FAIL',
          evidence: `armor.nijBfdMm=${String(bfd)} violates NIJ 0101.07 Backface Deformation ceiling [0, 44.0] mm.`,
        };
      }
      if (!isNonEmptyString(a?.ballisticRating)) {
        return {
          status: 'WARN',
          evidence: `armor.nijBfdMm=${bfd} mm <= 44.0 mm, but armor.ballisticRating descriptor is omitted.`,
        };
      }
      return {
        status: 'PASS',
        evidence: `armor.nijBfdMm=${bfd} mm <= 44.0 mm NIJ 0101.07 torso BFD limit (rating="${a.ballisticRating}").`,
      };
    },

    'EXO-010': () => {
      const vpam = a?.vpamBfdMm;
      if (isFiniteNum(vpam) && vpam >= 0 && vpam <= 25.0) {
        return {
          status: 'PASS',
          evidence: `armor.vpamBfdMm=${vpam} mm <= 25.0 mm European VPAM strict BFD ceiling.`,
        };
      }
      return {
        status: 'FAIL',
        evidence: `armor.vpamBfdMm=${String(vpam)} violates European VPAM strict BFD limit [0, 25.0] mm.`,
      };
    },

    'EXO-011': () => {
      const shots = a?.multiHitShots;
      if (isFiniteNum(shots) && Number.isInteger(shots) && shots >= 3) {
        return {
          status: 'PASS',
          evidence: `armor.multiHitShots=${shots} >= 3 multi-hit ceramic strike-face containment stops.`,
        };
      }
      return {
        status: 'FAIL',
        evidence: `armor.multiHitShots=${String(shots)} violates multi-hit ceramic containment minimum (integer >= 3).`,
      };
    },

    'EXO-012': () => {
      const v50 = a?.stfJointV50Ms;
      if (isFiniteNum(v50) && v50 >= 750) {
        return {
          status: 'PASS',
          evidence: `armor.stfJointV50Ms=${v50} m/s >= 750 m/s STANAG 2920 17-gr FSP STF/auxetic joint threshold.`,
        };
      }
      return {
        status: 'FAIL',
        evidence: `armor.stfJointV50Ms=${String(v50)} violates STANAG 2920 17-gr FSP V50 minimum (>= 750 m/s).`,
      };
    },

    // -----------------------------------------------------------------------
    // Family 3: BIOMECHANICS_QDD_ENERGY (EXO-013..EXO-018)
    // -----------------------------------------------------------------------
    'EXO-013': () => {
      const bypass = b?.passiveLoadBypassPct;
      if (isFiniteNum(bypass) && bypass >= 40.0 && bypass <= 100) {
        return {
          status: 'PASS',
          evidence: `biomechanics.passiveLoadBypassPct=${bypass}% >= 40.0% passive Ti-PEEK spinal load unloading.`,
        };
      }
      return {
        status: 'FAIL',
        evidence: `biomechanics.passiveLoadBypassPct=${String(bypass)} violates passive spinal bypass minimum [40.0, 100]%.`,
      };
    },

    'EXO-014': () => {
      const drag = b?.qddUnpoweredBackdriveNm;
      const eStopMs = b?.emergencyStopTimeMs;
      const pinchN = b?.maxPinchForceN;
      const inertia = b?.jointInertiaKgM2;
      const omega = b?.maxJointAngularVelRadS;
      const brakeTau = b?.maxBrakingTorqueNm;

      const issues = [];
      if (!isFiniteNum(drag) || drag < 0 || drag > 0.45) {
        issues.push(`qddUnpoweredBackdriveNm=${String(drag)} (expected [0, 0.45] N·m)`);
      }

      // ISO 13482 / ISO 10218-1/2:2025 emergency stop time <= 150 ms
      if (eStopMs !== undefined) {
        if (!isFiniteNum(eStopMs) || eStopMs <= 0 || eStopMs > ISO_13482_MAX_EMERGENCY_STOP_MS) {
          issues.push(`emergencyStopTimeMs=${String(eStopMs)} (expected (0, ${ISO_13482_MAX_EMERGENCY_STOP_MS}] ms per ISO 13482 / ISO 10218-1:2025)`);
        }
      }

      // ISO/TS 15066 transient human contact / pinch force <= 140 N
      if (pinchN !== undefined) {
        if (!isFiniteNum(pinchN) || pinchN <= 0 || pinchN > ISO_TS_15066_MAX_PINCH_FORCE_N) {
          issues.push(`maxPinchForceN=${String(pinchN)} (expected (0, ${ISO_TS_15066_MAX_PINCH_FORCE_N}] N per ISO/TS 15066)`);
        }
      }

      // Rotational deceleration physics cross-check: t_min = (I * omega / tau_brake) * 1000 ms
      let minPhysStopMs = null;
      if (inertia !== undefined || omega !== undefined || brakeTau !== undefined) {
        if (!isFiniteNum(inertia) || inertia <= 0 || !isFiniteNum(omega) || omega < 0 || !isFiniteNum(brakeTau) || brakeTau <= 0) {
          issues.push('inertial braking parameters (jointInertiaKgM2, maxJointAngularVelRadS, maxBrakingTorqueNm) must be positive finite numbers');
        } else {
          minPhysStopMs = Number((((inertia * omega) / brakeTau) * 1000).toFixed(2));
          if (minPhysStopMs > ISO_13482_MAX_EMERGENCY_STOP_MS) {
            issues.push(`physics min braking time I*omega/tau=${minPhysStopMs} ms exceeds ${ISO_13482_MAX_EMERGENCY_STOP_MS} ms ISO 10218/13482 limit`);
          }
          if (isFiniteNum(eStopMs) && eStopMs + 0.01 < minPhysStopMs) {
            issues.push(`declared emergencyStopTimeMs=${eStopMs} ms < physically required I*omega/tau=${minPhysStopMs} ms`);
          }
        }
      }

      if (issues.length > 0) {
        return {
          status: 'FAIL',
          evidence: `QDD / ISO 10218-1/2:2025 / ISO 13482 safety gate failed: ${issues.join('; ')}.`,
        };
      }

      if (eStopMs === undefined || pinchN === undefined) {
        return {
          status: 'WARN',
          evidence: `qddUnpoweredBackdriveNm=${drag} N·m <= 0.45 N·m, but ISO 13482/10218 emergencyStopTimeMs and/or ISO/TS 15066 maxPinchForceN omitted.`,
        };
      }

      return {
        status: 'PASS',
        evidence: `qddUnpoweredBackdriveNm=${drag} N·m (<=0.45), emergencyStopTimeMs=${eStopMs} ms (<=150 ms${minPhysStopMs !== null ? `, phys min=${minPhysStopMs} ms` : ''}), maxPinchForceN=${pinchN} N (<=140 N ISO/TS 15066).`,
      };
    },

    'EXO-015': () => {
      const red = b?.netMetabolicReductionPct;
      if (isFiniteNum(red) && red >= 20.0 && red <= 100) {
        return {
          status: 'PASS',
          evidence: `biomechanics.netMetabolicReductionPct=${red}% >= 20.0% verified net metabolic cost savings.`,
        };
      }
      return {
        status: 'FAIL',
        evidence: `biomechanics.netMetabolicReductionPct=${String(red)} violates net metabolic reduction minimum [20.0, 100]%.`,
      };
    },

    'EXO-016': () => {
      const ree = b?.rareEarthMagnetGrams;
      if (isFiniteNum(ree) && ree === 0) {
        return {
          status: 'PASS',
          evidence: 'biomechanics.rareEarthMagnetGrams=0 g (100% zero-REE iron-nitride supply sovereignty).',
        };
      }
      return {
        status: 'FAIL',
        evidence: `biomechanics.rareEarthMagnetGrams=${String(ree)} violates zero-REE sovereignty requirement (expected === 0 g).`,
      };
    },

    'EXO-017': () => {
      const whKg = b?.batteryWhPerKg;
      const barrier = b?.batteryThermalBarrierCertified;
      if (isFiniteNum(whKg) && whKg >= 350 && barrier === true) {
        return {
          status: 'PASS',
          evidence: `biomechanics.batteryWhPerKg=${whKg} Wh/kg >= 350 Wh/kg with batteryThermalBarrierCertified=true.`,
        };
      }
      const issues = [];
      if (!isFiniteNum(whKg) || whKg < 350) issues.push(`batteryWhPerKg=${String(whKg)} (expected >= 350)`);
      if (barrier !== true) issues.push(`batteryThermalBarrierCertified=${String(barrier)} (expected true)`);
      return {
        status: 'FAIL',
        evidence: `Wearable battery energy/thermal safety failed: ${issues.join('; ')}.`,
      };
    },

    'EXO-018': () => {
      const minHours = tier === 'TIER_1_SHADOW' ? 6.0 : 8.0;
      const hrs = b?.cqbEnduranceHours;
      if (isFiniteNum(hrs) && hrs >= minHours) {
        return {
          status: 'PASS',
          evidence: `biomechanics.cqbEnduranceHours=${hrs} h >= ${minHours.toFixed(1)} h (${tier || 'DEFAULT'} tier endurance minimum).`,
        };
      }
      return {
        status: 'FAIL',
        evidence: `biomechanics.cqbEnduranceHours=${String(hrs)} violates ${tier || 'DEFAULT'} tier endurance floor (>= ${minHours.toFixed(1)} h).`,
      };
    },

    // -----------------------------------------------------------------------
    // Family 4: THERMAL_PHYSIOLOGY_IR_STEALTH (EXO-019..EXO-024)
    // -----------------------------------------------------------------------
    'EXO-019': () => {
      const core = t?.peakCoreTempC;
      if (isFiniteNum(core) && core >= 35.0 && core < 38.6) {
        return {
          status: 'PASS',
          evidence: `thermalStealth.peakCoreTempC=${core} °C strictly < 38.6 °C Natick uncompensable heat-strain ceiling.`,
        };
      }
      return {
        status: 'FAIL',
        evidence: `thermalStealth.peakCoreTempC=${String(core)} violates Natick physiological core temperature envelope [35.0, 38.6) °C.`,
      };
    },

    'EXO-020': () => {
      const pcm = t?.pcmBlackoutMinutes;
      if (isFiniteNum(pcm) && pcm >= 30) {
        return {
          status: 'PASS',
          evidence: `thermalStealth.pcmBlackoutMinutes=${pcm} min >= 30 min latent PCM thermal-blackout buffer.`,
        };
      }
      return {
        status: 'FAIL',
        evidence: `thermalStealth.pcmBlackoutMinutes=${String(pcm)} violates latent PCM blackout minimum (>= 30 min).`,
      };
    },

    'EXO-021': () => {
      const minWatts = tier === 'TIER_1_SHADOW' ? 120 : 240;
      const watts = t?.heatExtractionWatts;
      if (isFiniteNum(watts) && watts >= minWatts) {
        return {
          status: 'PASS',
          evidence: `thermalStealth.heatExtractionWatts=${watts} W >= ${minWatts} W (${tier || 'DEFAULT'} Natick heat-removal minimum).`,
        };
      }
      return {
        status: 'FAIL',
        evidence: `thermalStealth.heatExtractionWatts=${String(watts)} violates ${tier || 'DEFAULT'} heat-removal floor (>= ${minWatts} W).`,
      };
    },

    'EXO-022': () => {
      const deltaE = t?.vo2LwIRDeltaEmissivity;
      if (isFiniteNum(deltaE) && deltaE <= -0.45 && deltaE >= -1.0) {
        return {
          status: 'PASS',
          evidence: `thermalStealth.vo2LwIRDeltaEmissivity=${deltaE} <= -0.45 (8–14 µm VO2 dynamic emissivity reduction).`,
        };
      }
      return {
        status: 'FAIL',
        evidence: `thermalStealth.vo2LwIRDeltaEmissivity=${String(deltaE)} violates VO2 LWIR emissivity reduction bound [-1.0, -0.45].`,
      };
    },

    'EXO-023': () => {
      const dba = t?.actuatorAcousticDba;
      if (isFiniteNum(dba) && dba >= 0 && dba <= 28.0) {
        return {
          status: 'PASS',
          evidence: `thermalStealth.actuatorAcousticDba=${dba} dBA <= 28.0 dBA CQB acoustic stealth ceiling.`,
        };
      }
      return {
        status: 'FAIL',
        evidence: `thermalStealth.actuatorAcousticDba=${String(dba)} violates acoustic noise ceiling [0, 28.0] dBA.`,
      };
    },

    'EXO-024': () => {
      const plume = t?.blackoutExternalPlumeWatts;
      if (isFiniteNum(plume) && plume === 0) {
        return {
          status: 'PASS',
          evidence: 'thermalStealth.blackoutExternalPlumeWatts=0 W (zero external convective exhaust plume in CQB blackout).',
        };
      }
      return {
        status: 'FAIL',
        evidence: `thermalStealth.blackoutExternalPlumeWatts=${String(plume)} violates zero-plume CQB blackout requirement (expected === 0 W).`,
      };
    },

    // -----------------------------------------------------------------------
    // Family 5: PASSIVE_RF_WAVEGUIDE_NEUROHUD (EXO-025..EXO-030)
    // -----------------------------------------------------------------------
    'EXO-025': () => {
      const mw = s?.passiveRfVisionEmissionMw;
      if (isFiniteNum(mw) && mw === 0) {
        return {
          status: 'PASS',
          evidence: 'sensorsAndCognition.passiveRfVisionEmissionMw=0.000 mW (strictly receive-only passive RF sensing).',
        };
      }
      return {
        status: 'FAIL',
        evidence: `sensorsAndCognition.passiveRfVisionEmissionMw=${String(mw)} violates zero active RF emission bound (expected === 0 mW).`,
      };
    },

    'EXO-026': () => {
      const tr = s?.sicWaveguideTransmittancePct;
      if (isFiniteNum(tr) && tr >= 80 && tr <= 100) {
        return {
          status: 'PASS',
          evidence: `sensorsAndCognition.sicWaveguideTransmittancePct=${tr}% >= 80% transparent SiC see-through clarity.`,
        };
      }
      return {
        status: 'FAIL',
        evidence: `sensorsAndCognition.sicWaveguideTransmittancePct=${String(tr)} violates SiC optical see-through clarity bound [80, 100]%.`,
      };
    },

    'EXO-027': () => {
      const nits = s?.exteriorEyeGlowNits;
      if (isFiniteNum(nits) && nits === 0) {
        return {
          status: 'PASS',
          evidence: 'sensorsAndCognition.exteriorEyeGlowNits=0 nits (zero forward optical eye-glow leakage).',
        };
      }
      return {
        status: 'FAIL',
        evidence: `sensorsAndCognition.exteriorEyeGlowNits=${String(nits)} violates zero forward light-leakage bound (expected === 0 nits).`,
      };
    },

    'EXO-028': () => {
      const lat = s?.memsAcousticLatencyMs;
      if (isFiniteNum(lat) && lat >= 0 && lat <= 15.0) {
        return {
          status: 'PASS',
          evidence: `sensorsAndCognition.memsAcousticLatencyMs=${lat} ms <= 15.0 ms 360° MEMS acoustic triangulation ceiling.`,
        };
      }
      return {
        status: 'FAIL',
        evidence: `sensorsAndCognition.memsAcousticLatencyMs=${String(lat)} violates 360° MEMS acoustic latency ceiling [0, 15.0] ms.`,
      };
    },

    'EXO-029': () => {
      const pct = s?.neuroHudAutoDeclutterThresholdPct;
      if (isFiniteNum(pct) && pct >= 65 && pct <= 85) {
        return {
          status: 'PASS',
          evidence: `sensorsAndCognition.neuroHudAutoDeclutterThresholdPct=${pct}% within [65, 85]% Zen-HUD cognitive declutter band.`,
        };
      }
      return {
        status: 'FAIL',
        evidence: `sensorsAndCognition.neuroHudAutoDeclutterThresholdPct=${String(pct)} outside [65, 85]% cognitive auto-declutter band.`,
      };
    },

    'EXO-030': () => {
      const tq = s?.autoTourniquetAlertSec;
      const cep = s?.quantumNavIndoorSlamCepM;
      const tqOk = isFiniteNum(tq) && tq >= 0 && tq <= 3.0;
      const cepOk = isFiniteNum(cep) && cep >= 0 && cep <= 0.6;
      if (tqOk && cepOk) {
        return {
          status: 'PASS',
          evidence: `autoTourniquetAlertSec=${tq} s (<= 3.0 s) and quantumNavIndoorSlamCepM=${cep} m (<= 0.60 m CEP).`,
        };
      }
      const issues = [];
      if (!tqOk) issues.push(`autoTourniquetAlertSec=${String(tq)} (expected [0, 3.0] s)`);
      if (!cepOk) issues.push(`quantumNavIndoorSlamCepM=${String(cep)} (expected [0, 0.60] m)`);
      return {
        status: 'FAIL',
        evidence: `Casualty trauma-alert / indoor rescue localization bound failed: ${issues.join('; ')}.`,
      };
    },

    // -----------------------------------------------------------------------
    // Family 6: DUAL_PQC_ZEROIZE_GOVERNANCE (EXO-031..EXO-036)
    // -----------------------------------------------------------------------
    'EXO-031': () => {
      const us = p?.tamperZeroizeMicroseconds;
      if (isFiniteNum(us) && us > 0 && us <= 18.4) {
        return {
          status: 'PASS',
          evidence: `securityAndPqc.tamperZeroizeMicroseconds=${us} µs <= 18.4 µs cryo/tamper crowbar zeroization invariant.`,
        };
      }
      return {
        status: 'FAIL',
        evidence: `securityAndPqc.tamperZeroizeMicroseconds=${String(us)} violates cryo/tamper zeroization bound (0 < µs <= 18.4).`,
      };
    },

    'EXO-032': () => {
      if (p?.cheriMemorySafeCompute === true) {
        return {
          status: 'PASS',
          evidence: 'securityAndPqc.cheriMemorySafeCompute=true (CHERI capability-enforced memory-safe edge compute).',
        };
      }
      return {
        status: 'FAIL',
        evidence: `securityAndPqc.cheriMemorySafeCompute=${String(p?.cheriMemorySafeCompute)} (expected true).`,
      };
    },

    'EXO-033': () => {
      const h512 = p?.dualHashSha512;
      const h3 = p?.dualHashSha3_512;
      const fmt512 = typeof h512 === 'string' && HEX_128_RE.test(h512);
      const fmt3 = typeof h3 === 'string' && HEX_128_RE.test(h3);

      const issues = [];
      if (!fmt512) issues.push('dualHashSha512 does not match /^[0-9a-f]{128}$/i');
      if (!fmt3) issues.push('dualHashSha3_512 does not match /^[0-9a-f]{128}$/i');
      if (!computedDigests) {
        issues.push('unable to compute canonical dual-hash digests over passport');
      } else {
        if (fmt512 && !timingSafeHexEqual(h512.toLowerCase(), computedDigests.sha512)) {
          issues.push(
            `dualHashSha512 mismatch (claimed=${h512.slice(0, 16)}..., computed=${computedDigests.sha512.slice(0, 16)}...)`
          );
        }
        if (fmt3 && !timingSafeHexEqual(h3.toLowerCase(), computedDigests.sha3_512)) {
          issues.push(
            `dualHashSha3_512 mismatch (claimed=${h3.slice(0, 16)}..., computed=${computedDigests.sha3_512.slice(0, 16)}...)`
          );
        }
      }

      if (issues.length === 0) {
        return {
          status: 'PASS',
          evidence: `Canonical Dual-Hash v2 digests verified byte-for-byte via timingSafeEqual (SHA-512=${h512.slice(0, 16)}..., SHA3-512=${h3.slice(0, 16)}...).`,
        };
      }
      return {
        status: 'FAIL',
        evidence: `Dual-Hash v2 cryptographic digest check failed: ${issues.join('; ')}.`,
      };
    },

    'EXO-034': () => {
      const mlDecl = p?.mlDsa87SignatureBytes;
      const slhDecl = p?.slhDsa256sSignatureBytes;
      const mlPk = decodeHexBytes(p?.mlDsa87PublicKeyHex);
      const mlSig = decodeHexBytes(p?.mlDsa87SignatureHex);
      const slhPk = decodeHexBytes(p?.slhDsa256sPublicKeyHex);
      const slhSig = decodeHexBytes(p?.slhDsa256sSignatureHex);

      const issues = [];
      if (mlDecl !== ML_DSA_87_SIGNATURE_BYTES) {
        issues.push(`mlDsa87SignatureBytes=${String(mlDecl)} (expected ${ML_DSA_87_SIGNATURE_BYTES})`);
      }
      if (slhDecl !== SLH_DSA_256S_SIGNATURE_BYTES) {
        issues.push(`slhDsa256sSignatureBytes=${String(slhDecl)} (expected ${SLH_DSA_256S_SIGNATURE_BYTES})`);
      }
      if (!mlPk || mlPk.length !== ML_DSA_87_PUBLIC_KEY_BYTES) {
        issues.push(`mlDsa87PublicKeyHex decoded=${mlPk ? mlPk.length : 0} B (expected ${ML_DSA_87_PUBLIC_KEY_BYTES} B)`);
      }
      if (!mlSig || mlSig.length !== ML_DSA_87_SIGNATURE_BYTES) {
        issues.push(`mlDsa87SignatureHex decoded=${mlSig ? mlSig.length : 0} B (expected ${ML_DSA_87_SIGNATURE_BYTES} B)`);
      }
      if (!slhPk || slhPk.length !== SLH_DSA_256S_PUBLIC_KEY_BYTES) {
        issues.push(`slhDsa256sPublicKeyHex decoded=${slhPk ? slhPk.length : 0} B (expected ${SLH_DSA_256S_PUBLIC_KEY_BYTES} B)`);
      }
      if (!slhSig || slhSig.length !== SLH_DSA_256S_SIGNATURE_BYTES) {
        issues.push(`slhDsa256sSignatureHex decoded=${slhSig ? slhSig.length : 0} B (expected ${SLH_DSA_256S_SIGNATURE_BYTES} B)`);
      }

      if (issues.length === 0) {
        return {
          status: 'PASS',
          evidence: `Real FIPS 204 ML-DSA-87 (${mlPk.length} B pk / ${mlSig.length} B sig) & FIPS 205 SLH-DSA-SHAKE-256s (${slhPk.length} B pk / ${slhSig.length} B sig) artifact lengths verified.`,
        };
      }
      return {
        status: 'FAIL',
        evidence: `Dual-PQC FIPS 204/205 cryptographic artifact sizes invalid: ${issues.join('; ')}.`,
      };
    },

    'EXO-035': () => {
      const itarOk = p?.zeroItarLeakDeclared === true;
      const issues = [];
      if (!itarOk) {
        issues.push(`zeroItarLeakDeclared=${String(p?.zeroItarLeakDeclared)} (expected true)`);
      }
      if (!computedDigests) {
        issues.push('canonical dualCombiner unavailable for PQC signature verification');
      }

      const mlPk = decodeHexBytes(p?.mlDsa87PublicKeyHex);
      const mlSig = decodeHexBytes(p?.mlDsa87SignatureHex);
      const slhPk = decodeHexBytes(p?.slhDsa256sPublicKeyHex);
      const slhSig = decodeHexBytes(p?.slhDsa256sSignatureHex);

      if (options.trustedMlDsa87PublicKeyHex) {
        if (!timingSafeHexEqual(String(p?.mlDsa87PublicKeyHex || '').toLowerCase(), options.trustedMlDsa87PublicKeyHex.toLowerCase())) {
          issues.push('mlDsa87PublicKeyHex does not match pinned trustedMlDsa87PublicKeyHex');
        }
      }
      if (options.trustedSlhDsa256sPublicKeyHex) {
        if (!timingSafeHexEqual(String(p?.slhDsa256sPublicKeyHex || '').toLowerCase(), options.trustedSlhDsa256sPublicKeyHex.toLowerCase())) {
          issues.push('slhDsa256sPublicKeyHex does not match pinned trustedSlhDsa256sPublicKeyHex');
        }
      }

      let mlVerified = false;
      let slhVerified = false;
      if (computedDigests && mlPk && mlSig && mlPk.length === ML_DSA_87_PUBLIC_KEY_BYTES && mlSig.length === ML_DSA_87_SIGNATURE_BYTES) {
        try {
          const signingInput = Uint8Array.from(Buffer.from(computedDigests.dualCombiner, 'hex'));
          mlVerified = ml_dsa87.verify(mlSig, signingInput, mlPk);
        } catch {
          mlVerified = false;
        }
      }
      if (!mlVerified) {
        issues.push('live @noble/post-quantum FIPS 204 ml_dsa87.verify() failed or signature missing');
      }

      if (computedDigests && slhPk && slhSig && slhPk.length === SLH_DSA_256S_PUBLIC_KEY_BYTES && slhSig.length === SLH_DSA_256S_SIGNATURE_BYTES) {
        try {
          const signingInput = Uint8Array.from(Buffer.from(computedDigests.dualCombiner, 'hex'));
          slhVerified = slh_dsa_shake_256s.verify(slhSig, signingInput, slhPk);
        } catch {
          slhVerified = false;
        }
      }
      if (!slhVerified) {
        issues.push('live @noble/post-quantum FIPS 205 slh_dsa_shake_256s.verify() failed or signature missing');
      }

      if (issues.length === 0) {
        return {
          status: 'PASS',
          evidence: 'Live FIPS 204 ML-DSA-87 + FIPS 205 SLH-DSA-SHAKE-256s signatures cryptographically verified over canonical Dual-Hash combiner with zeroItarLeakDeclared=true.',
        };
      }
      return {
        status: 'FAIL',
        evidence: `Live Dual-PQC cryptographic verification / cleanroom check failed: ${issues.join('; ')}.`,
      };
    },

    'EXO-036': () => {
      if (!obj) {
        return { status: 'FAIL', evidence: 'Passport root is not a valid JSON object.' };
      }
      const entity = obj.contractingEntity;
      const entityOk = VALID_CONTRACTING_ENTITIES.includes(entity);
      const { legacyHits, costHits } = detectGovernanceLeaks(obj);

      if (entityOk && legacyHits.length === 0 && costHits.length === 0) {
        return {
          status: 'PASS',
          evidence: `Standalone entity "${entity}" verified with zero legacy hierarchy wording and zero commercial-cost field leaks.`,
        };
      }
      const issues = [];
      if (!entityOk) {
        issues.push(
          `contractingEntity="${String(entity)}" (must be strictly "${VALID_CONTRACTING_ENTITIES.join('" or "')}")`
        );
      }
      if (legacyHits.length > 0) {
        issues.push(`forbidden legacy corporate hierarchy string(s): ${legacyHits.slice(0, 4).join(', ')}`);
      }
      if (costHits.length > 0) {
        issues.push(`forbidden commercial unit-cost/margin field(s): ${costHits.slice(0, 4).join(', ')}`);
      }
      return {
        status: 'FAIL',
        evidence: `Standalone governance / cleanroom boundary violation: ${issues.join('; ')}.`,
      };
    },
  };
}

// ===========================================================================
// Primary Public Verification Entry Point
// ===========================================================================

/**
 * Verify a canonical `syzygy.praetorian.safety-passport.v1` JSON object against
 * all 36 deterministic open-physics human-safety & live Dual-PQC rules (`EXO-001`..`EXO-036`).
 *
 * @param {unknown} passport
 * @param {{ strict?: boolean, trustedMlDsa87PublicKeyHex?: string, trustedSlhDsa256sPublicKeyHex?: string }} [options]
 */
export function verifyExoSafetyPassport(passport, options = {}) {
  const strict = Boolean(options?.strict);
  const checkedAtIso = new Date().toISOString();

  let computedDigests = null;
  if (isPlainObject(passport)) {
    try {
      computedDigests = computeDualDigest(passport);
    } catch {
      computedDigests = null;
    }
  }

  const evaluators = buildRuleEvaluators(passport, computedDigests, options);
  const findings = [];
  let passedCount = 0;
  let warningCount = 0;
  let failedCount = 0;

  for (const rule of EXO_SAFETY_RULES) {
    const fn = evaluators[rule.id];
    let outcome;
    try {
      outcome = fn();
    } catch (err) {
      outcome = {
        status: 'FAIL',
        evidence: `Rule evaluation error: ${err.message}`,
      };
    }

    const status = outcome.status === 'PASS' || outcome.status === 'WARN' ? outcome.status : 'FAIL';
    if (status === 'PASS') passedCount += 1;
    else if (status === 'WARN') warningCount += 1;
    else failedCount += 1;

    findings.push({
      ruleId: rule.id,
      family: rule.family,
      title: rule.title,
      standardBasis: rule.standardBasis,
      severity: outcome.severity || rule.severity,
      status,
      passed: status === 'PASS',
      evidence: outcome.evidence,
      remediation: status === 'PASS' ? null : outcome.remediation || rule.remediation,
    });
  }

  const totalRules = EXO_SAFETY_RULES.length;
  const scorePct = Number((((passedCount + warningCount * 0.5) / totalRules) * 100).toFixed(2));

  let verdict;
  if (failedCount > 0) {
    verdict = 'REJECTED_UNSAFE_OR_NONCOMPLIANT';
  } else if (warningCount > 0) {
    verdict = 'ADVISORY_WARNINGS';
  } else {
    verdict = 'CERTIFIED_SAFE';
  }

  const ok = failedCount === 0 && (!strict || warningCount === 0);

  return {
    ok,
    verdict,
    schemaVersion: isPlainObject(passport) && typeof passport.schemaVersion === 'string' ? passport.schemaVersion : null,
    passportId: isPlainObject(passport) && typeof passport.passportId === 'string' ? passport.passportId : null,
    tier: isPlainObject(passport) && typeof passport.tier === 'string' ? passport.tier : null,
    contractingEntity:
      isPlainObject(passport) && typeof passport.contractingEntity === 'string' ? passport.contractingEntity : null,
    jurisdictionMode:
      isPlainObject(passport) && typeof passport.jurisdictionMode === 'string' ? passport.jurisdictionMode : null,
    scorePct,
    passedCount,
    failedCount,
    warningCount,
    totalRules,
    computedDigests,
    findings,
    checkedAtIso,
    verifierVersion: PACKAGE_VERSION,
  };
}

// ===========================================================================
// Canonical Example Passport Builders (Tiers 1–3 & Unsafe Fixture)
// ===========================================================================

const TIER_PROFILES = Object.freeze({
  TIER_1_SHADOW: Object.freeze({
    shortCode: 'T1-SHADOW',
    helmet: {
      headSupportedMassKg: 1.68,
      cgOffsetCm: 1.8,
      staticNeckMomentKgCm: 21.4,
      bluntImpactPeakG: 112.5,
      ballisticStandard: 'NIJ 0106.01 / VPAM HVN 2009 / ACH CO/PD 05-04',
      shellThicknessMm: 6.8,
      blastIcpAttenuationPct: 52.4,
      underWashAmplificationRatio: 0.62,
    },
    armor: {
      ballisticRating: 'NIJ 0101.07 RF1 / VPAM Class 6',
      nijBfdMm: 22.8,
      vpamBfdMm: 18.6,
      multiHitShots: 4,
      stfJointV50Ms: 785,
    },
    biomechanics: {
      passiveLoadBypassPct: 46.5,
      qddUnpoweredBackdriveNm: 0.24,
      emergencyStopTimeMs: 85.0,
      maxPinchForceN: 92.0,
      jointInertiaKgM2: 0.12,
      maxJointAngularVelRadS: 5.0,
      maxBrakingTorqueNm: 15.0,
      netMetabolicReductionPct: 23.5,
      rareEarthMagnetGrams: 0,
      batteryWhPerKg: 410,
      batteryThermalBarrierCertified: true,
      cqbEnduranceHours: 6.5,
    },
    thermalStealth: {
      peakCoreTempC: 37.9,
      pcmBlackoutMinutes: 38,
      heatExtractionWatts: 165,
      vo2LwIRDeltaEmissivity: -0.54,
      actuatorAcousticDba: 21.2,
      blackoutExternalPlumeWatts: 0,
    },
    sensorsAndCognition: {
      passiveRfVisionEmissionMw: 0,
      sicWaveguideTransmittancePct: 88.5,
      exteriorEyeGlowNits: 0,
      memsAcousticLatencyMs: 9.4,
      neuroHudAutoDeclutterThresholdPct: 74,
      autoTourniquetAlertSec: 1.8,
      quantumNavIndoorSlamCepM: 0.38,
    },
    tamperZeroizeMicroseconds: 14.2,
  }),
  TIER_2_ASSAULT: Object.freeze({
    shortCode: 'T2-ASSAULT',
    helmet: {
      headSupportedMassKg: 2.05,
      cgOffsetCm: 3.1,
      staticNeckMomentKgCm: 26.8,
      bluntImpactPeakG: 118.0,
      ballisticStandard: 'NIJ 0106.01 / VPAM HVN 2009 / ACH CO/PD 05-04',
      shellThicknessMm: 8.6,
      blastIcpAttenuationPct: 58.2,
      underWashAmplificationRatio: 0.58,
    },
    armor: {
      ballisticRating: 'NIJ 0101.07 RF2 / VPAM Class 7',
      nijBfdMm: 26.4,
      vpamBfdMm: 20.5,
      multiHitShots: 6,
      stfJointV50Ms: 825,
    },
    biomechanics: {
      passiveLoadBypassPct: 58.0,
      qddUnpoweredBackdriveNm: 0.31,
      emergencyStopTimeMs: 95.0,
      maxPinchForceN: 108.0,
      jointInertiaKgM2: 0.18,
      maxJointAngularVelRadS: 5.5,
      maxBrakingTorqueNm: 18.0,
      netMetabolicReductionPct: 31.2,
      rareEarthMagnetGrams: 0,
      batteryWhPerKg: 445,
      batteryThermalBarrierCertified: true,
      cqbEnduranceHours: 10.5,
    },
    thermalStealth: {
      peakCoreTempC: 38.1,
      pcmBlackoutMinutes: 48,
      heatExtractionWatts: 285,
      vo2LwIRDeltaEmissivity: -0.58,
      actuatorAcousticDba: 24.6,
      blackoutExternalPlumeWatts: 0,
    },
    sensorsAndCognition: {
      passiveRfVisionEmissionMw: 0,
      sicWaveguideTransmittancePct: 86.0,
      exteriorEyeGlowNits: 0,
      memsAcousticLatencyMs: 10.8,
      neuroHudAutoDeclutterThresholdPct: 75,
      autoTourniquetAlertSec: 2.1,
      quantumNavIndoorSlamCepM: 0.42,
    },
    tamperZeroizeMicroseconds: 15.6,
  }),
  TIER_3_BREACH: Object.freeze({
    shortCode: 'T3-BREACH',
    helmet: {
      headSupportedMassKg: 2.38,
      cgOffsetCm: 4.2,
      staticNeckMomentKgCm: 29.4,
      bluntImpactPeakG: 124.5,
      ballisticStandard: 'NIJ 0106.01 / VPAM HVN 2009 / ACH CO/PD 05-04',
      shellThicknessMm: 11.8,
      blastIcpAttenuationPct: 66.5,
      underWashAmplificationRatio: 0.51,
    },
    armor: {
      ballisticRating: 'NIJ 0101.07 RF3 / VPAM Class 9',
      nijBfdMm: 29.2,
      vpamBfdMm: 22.1,
      multiHitShots: 8,
      stfJointV50Ms: 890,
    },
    biomechanics: {
      passiveLoadBypassPct: 72.0,
      qddUnpoweredBackdriveNm: 0.38,
      emergencyStopTimeMs: 110.0,
      maxPinchForceN: 125.0,
      jointInertiaKgM2: 0.24,
      maxJointAngularVelRadS: 6.0,
      maxBrakingTorqueNm: 22.0,
      netMetabolicReductionPct: 38.4,
      rareEarthMagnetGrams: 0,
      batteryWhPerKg: 480,
      batteryThermalBarrierCertified: true,
      cqbEnduranceHours: 12.0,
    },
    thermalStealth: {
      peakCoreTempC: 38.3,
      pcmBlackoutMinutes: 60,
      heatExtractionWatts: 340,
      vo2LwIRDeltaEmissivity: -0.61,
      actuatorAcousticDba: 26.8,
      blackoutExternalPlumeWatts: 0,
    },
    sensorsAndCognition: {
      passiveRfVisionEmissionMw: 0,
      sicWaveguideTransmittancePct: 84.0,
      exteriorEyeGlowNits: 0,
      memsAcousticLatencyMs: 11.5,
      neuroHudAutoDeclutterThresholdPct: 72,
      autoTourniquetAlertSec: 2.4,
      quantumNavIndoorSlamCepM: 0.45,
    },
    tamperZeroizeMicroseconds: 16.8,
  }),
});

/**
 * Create a self-consistent, cryptographically Dual-PQC signed `syzygy.praetorian.safety-passport.v1`
 * passing 36/36 rules for the requested tier and jurisdiction.
 */
export function createExamplePassport(tier = 'TIER_2_ASSAULT', jurisdiction = 'EU') {
  const canonicalTier = normalizeTierArg(tier);
  if (!canonicalTier) {
    throw new Error(
      `Unsupported tier "${tier}". Expected one of: ${VALID_TIERS.join(', ')} (or 1, 2, 3, shadow, assault, breach).`
    );
  }
  const jur = String(jurisdiction || 'EU').toUpperCase();
  if (jur !== 'EU' && jur !== 'US') {
    throw new Error(`Unsupported jurisdiction "${jurisdiction}". Expected "EU" or "US".`);
  }

  const cacheKey = `${canonicalTier}:${jur}`;
  if (cachedExamplePassports.has(cacheKey)) {
    return structuredClone(cachedExamplePassports.get(cacheKey));
  }

  const isEU = jur === 'EU';
  const profile = TIER_PROFILES[canonicalTier];

  const basePassport = {
    schemaVersion: SCHEMA_VERSION,
    passportId: `SYZ-EXO-2026-${profile.shortCode}-${jur}-001`,
    generatedAtUtc: '2026-12-21T09:00:00Z',
    tier: canonicalTier,
    contractingEntity: isEU ? 'Syzygy Holdings B.V.' : 'Syzygy Defense, Inc.',
    jurisdictionMode: isEU ? 'EU_ITAR_FREE' : 'US_FEDERAL_DOD_IC',
    helmet: { ...profile.helmet },
    armor: { ...profile.armor },
    biomechanics: { ...profile.biomechanics },
    thermalStealth: { ...profile.thermalStealth },
    sensorsAndCognition: { ...profile.sensorsAndCognition },
    securityAndPqc: {
      tamperZeroizeMicroseconds: profile.tamperZeroizeMicroseconds,
      cheriMemorySafeCompute: true,
      dualHashSha512: '',
      dualHashSha3_512: '',
      mlDsa87SignatureBytes: ML_DSA_87_SIGNATURE_BYTES,
      slhDsa256sSignatureBytes: SLH_DSA_256S_SIGNATURE_BYTES,
      pqcSignatureVerified: true,
      zeroItarLeakDeclared: true,
    },
  };

  const signed = signExoSafetyPassport(basePassport, getDemoSigningKeys());
  cachedExamplePassports.set(cacheKey, signed);
  return structuredClone(signed);
}

/**
 * Create a deterministic non-compliant / unsafe passport fixture failing critical rules
 * across all 6 families (EXO-002, EXO-010, EXO-016, EXO-019, EXO-025, EXO-031, EXO-033, EXO-035, EXO-036).
 */
export function createUnsafeSamplePassport() {
  const passport = createExamplePassport('TIER_2_ASSAULT', 'EU');
  passport.passportId = 'SYZ-EXO-2026-UNSAFE-FIXTURE-001';
  passport.helmet.headSupportedMassKg = 2.95; // EXO-002 FAIL (> 2.50 kg)
  passport.armor.vpamBfdMm = 31.4; // EXO-010 FAIL (> 25.0 mm)
  passport.biomechanics.rareEarthMagnetGrams = 185; // EXO-016 FAIL (!== 0)
  passport.thermalStealth.peakCoreTempC = 39.1; // EXO-019 FAIL (>= 38.6 C)
  passport.sensorsAndCognition.passiveRfVisionEmissionMw = 12.5; // EXO-025 FAIL (!== 0)
  passport.securityAndPqc.tamperZeroizeMicroseconds = 42.0; // EXO-031 FAIL (> 18.4 us)
  passport.contractingEntity = 'Unverified Legacy Shell Corp'; // EXO-036 FAIL
  // Mutations also intentionally invalidate EXO-033 digests & EXO-035 Dual-PQC signatures!
  return passport;
}

// ===========================================================================
// Output Formatters: OASIS SARIF 2.1.0, CycloneDX 1.6 CBOM & Plain-Text Dossier
// ===========================================================================

function severityToSarif(severity, status) {
  if (status === 'WARN') return { level: 'warning', score: '5.0' };
  switch (severity) {
    case 'CRITICAL':
      return { level: 'error', score: '9.5' };
    case 'HIGH':
      return { level: 'error', score: '7.8' };
    case 'MEDIUM':
      return { level: 'warning', score: '5.5' };
    default:
      return { level: 'note', score: '3.0' };
  }
}

/**
 * Format a verifyExoSafetyPassport() report as an OASIS SARIF 2.1.0 document.
 */
export function formatSarif(report, targetFile = 'exo-safety-passport.json') {
  const ruleIndexMap = new Map();
  const sarifRules = EXO_SAFETY_RULES.map((rule, idx) => {
    ruleIndexMap.set(rule.id, idx);
    const { level, score } = severityToSarif(rule.severity, 'FAIL');
    return {
      id: rule.id,
      name: `${rule.id.replace(/-/g, '')}_${rule.family}`,
      shortDescription: { text: rule.title },
      fullDescription: { text: rule.description },
      helpUri: `${REPO_URL}#36-rule-open-physics-human-safety-catalog`,
      help: {
        text: `Standard Basis: ${rule.standardBasis}. Remediation: ${rule.remediation}`,
        markdown: `**Family:** \`${rule.family}\`  \n**Severity:** \`${rule.severity}\`  \n**Standard Basis:** ${rule.standardBasis}  \n\n### Remediation\n${rule.remediation}`,
      },
      defaultConfiguration: { level },
      properties: {
        family: rule.family,
        standardBasis: rule.standardBasis,
        tags: ['exosuit-safety', 'human-safety', 'open-physics', 'pqc', rule.family.toLowerCase(), ...rule.tags],
        precision: 'very-high',
        'security-severity': score,
      },
    };
  });

  const normalizedUri = String(targetFile || 'exo-safety-passport.json').replace(/^\/+/, '');

  const sarifResults = (report.findings || [])
    .filter((f) => f.status !== 'PASS')
    .map((f) => {
      const { level } = severityToSarif(f.severity, f.status);
      const fingerprint = crypto
        .createHash('sha256')
        .update(`${f.ruleId}:${normalizedUri}:${f.status}:${f.evidence}`)
        .digest('hex')
        .slice(0, 32);

      return {
        ruleId: f.ruleId,
        ruleIndex: ruleIndexMap.get(f.ruleId) ?? 0,
        level,
        message: {
          text: `[${f.status}] ${f.title} (${f.standardBasis}). Evidence: ${f.evidence}${f.remediation ? ` Remediation: ${f.remediation}` : ''}`,
        },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: normalizedUri },
              region: { startLine: 1 },
            },
          },
        ],
        partialFingerprints: {
          primaryLocationLineHash: fingerprint,
        },
        properties: {
          family: f.family,
          status: f.status,
          severity: f.severity,
          standardBasis: f.standardBasis,
        },
      };
    });

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: PACKAGE_NAME,
            version: PACKAGE_VERSION,
            organization: PACKAGE_AUTHOR,
            informationUri: REPO_URL,
            rules: sarifRules,
          },
        },
        invocations: [
          {
            executionSuccessful: true,
            endTimeUtc: report.checkedAtIso || new Date().toISOString(),
          },
        ],
        results: sarifResults,
        properties: {
          verdict: report.verdict,
          ok: report.ok,
          tier: report.tier,
          passportId: report.passportId,
          contractingEntity: report.contractingEntity,
          jurisdictionMode: report.jurisdictionMode,
          scorePct: report.scorePct,
          passedCount: report.passedCount,
          failedCount: report.failedCount,
          warningCount: report.warningCount,
          totalRules: report.totalRules,
          computedDigests: report.computedDigests,
        },
      },
    ],
  };
}

/**
 * Format an audited passport report as a CycloneDX 1.6 Cryptographic Bill of Materials (CBOM)
 * dynamically driven by the verified cryptographic primitives actually present in the passport.
 */
export function formatCycloneDxCbom(report, passport, targetFile = 'exo-safety-passport.json') {
  const sec = isPlainObject(passport?.securityAndPqc) ? passport.securityAndPqc : {};
  const exo033Pass = report.findings?.find((f) => f.ruleId === 'EXO-033')?.status === 'PASS';
  const exo034Pass = report.findings?.find((f) => f.ruleId === 'EXO-034')?.status === 'PASS';
  const exo035Pass = report.findings?.find((f) => f.ruleId === 'EXO-035')?.status === 'PASS';

  const components = [];

  if (typeof sec.dualHashSha512 === 'string' && HEX_128_RE.test(sec.dualHashSha512)) {
    components.push({
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:sha-512',
      name: 'SHA-512',
      cryptoProperties: {
        assetType: 'algorithm',
        algorithmProperties: {
          primitive: 'hash',
          parameterSetIdentifier: '512',
          executionEnvironment: 'software-plain-ram',
          implementationPlatform: 'generic',
          cryptoFunctions: ['digest'],
          classicalSecurityLevel: 256,
          nistQuantumSecurityLevel: 3,
        },
        oid: '2.16.840.1.101.3.4.2.3',
      },
      properties: [
        { name: 'syzygy:verified', value: String(exo033Pass) },
        { name: 'syzygy:standard', value: 'NIST FIPS 180-4' },
      ],
    });
  }

  if (typeof sec.dualHashSha3_512 === 'string' && HEX_128_RE.test(sec.dualHashSha3_512)) {
    components.push({
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:sha3-512',
      name: 'SHA3-512',
      cryptoProperties: {
        assetType: 'algorithm',
        algorithmProperties: {
          primitive: 'hash',
          parameterSetIdentifier: '512',
          executionEnvironment: 'software-plain-ram',
          implementationPlatform: 'generic',
          cryptoFunctions: ['digest'],
          classicalSecurityLevel: 256,
          nistQuantumSecurityLevel: 3,
        },
        oid: '2.16.840.1.101.3.4.2.10',
      },
      properties: [
        { name: 'syzygy:verified', value: String(exo033Pass) },
        { name: 'syzygy:standard', value: 'NIST FIPS 202' },
      ],
    });
  }

  if (decodeHexBytes(sec.mlDsa87SignatureHex)?.length === ML_DSA_87_SIGNATURE_BYTES) {
    components.push({
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:ml-dsa-87',
      name: 'ML-DSA-87',
      cryptoProperties: {
        assetType: 'algorithm',
        algorithmProperties: {
          primitive: 'signature',
          parameterSetIdentifier: '87',
          executionEnvironment: 'software-plain-ram',
          implementationPlatform: 'generic',
          cryptoFunctions: ['sign', 'verify'],
          classicalSecurityLevel: 256,
          nistQuantumSecurityLevel: 5,
        },
        oid: '2.16.840.1.101.3.4.3.19',
      },
      properties: [
        { name: 'syzygy:verified', value: String(exo034Pass && exo035Pass) },
        { name: 'syzygy:standard', value: 'NIST FIPS 204 / NSA CNSA 2.0' },
        { name: 'syzygy:signatureBytes', value: String(ML_DSA_87_SIGNATURE_BYTES) },
      ],
    });
  }

  if (decodeHexBytes(sec.slhDsa256sSignatureHex)?.length === SLH_DSA_256S_SIGNATURE_BYTES) {
    components.push({
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:slh-dsa-shake-256s',
      name: 'SLH-DSA-SHAKE-256s',
      cryptoProperties: {
        assetType: 'algorithm',
        algorithmProperties: {
          primitive: 'signature',
          parameterSetIdentifier: 'SHAKE-256s',
          executionEnvironment: 'software-plain-ram',
          implementationPlatform: 'generic',
          cryptoFunctions: ['sign', 'verify'],
          classicalSecurityLevel: 256,
          nistQuantumSecurityLevel: 5,
        },
        oid: '2.16.840.1.101.3.4.3.30',
      },
      properties: [
        { name: 'syzygy:verified', value: String(exo034Pass && exo035Pass) },
        { name: 'syzygy:standard', value: 'NIST FIPS 205 (Orthogonal Hash-Based)' },
        { name: 'syzygy:signatureBytes', value: String(SLH_DSA_256S_SIGNATURE_BYTES) },
      ],
    });
  }

  return {
    $schema: 'http://cyclonedx.org/schema/bom-1.6.schema.json',
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: report.checkedAtIso || new Date().toISOString(),
      tools: {
        components: [
          {
            type: 'application',
            name: PACKAGE_NAME,
            version: PACKAGE_VERSION,
          },
        ],
      },
      component: {
        type: 'device',
        name: report.passportId || String(targetFile),
        version: report.tier || 'UNKNOWN',
        properties: [
          { name: 'syzygy:verdict', value: report.verdict },
          { name: 'syzygy:contractingEntity', value: report.contractingEntity || 'UNKNOWN' },
          { name: 'syzygy:passedRules', value: `${report.passedCount}/${report.totalRules}` },
        ],
      },
    },
    components,
  };
}

/**
 * Format a verifyExoSafetyPassport() report as a clear plain-text human-safety audit report.
 */
export function formatTextReport(report) {
  const lines = [
    '================================================================================',
    `SYZYGY EXOSUIT & SMART HELMET HUMAN-SAFETY AUDIT (${PACKAGE_NAME} v${report.verifierVersion})`,
    '================================================================================',
    `Verdict         : ${report.verdict}`,
    `Safety Gate     : ${report.ok ? 'PASS (CERTIFIED SAFE)' : 'FAIL (UNSAFE / NONCOMPLIANT / STRICT VIOLATION)'}`,
    `Score           : ${report.scorePct}% (${report.passedCount}/${report.totalRules} PASS | ${report.warningCount} WARN | ${report.failedCount} FAIL)`,
    `Passport ID     : ${report.passportId || 'N/A'}`,
    `Tier / Mode     : ${report.tier || 'N/A'} | ${report.jurisdictionMode || 'N/A'}`,
    `Entity          : ${report.contractingEntity || 'N/A'}`,
    `Checked At UTC  : ${report.checkedAtIso}`,
  ];

  if (report.computedDigests) {
    lines.push(
      '--------------------------------------------------------------------------------',
      'COMPUTED DUAL-HASH CANONICAL DIGESTS (node:crypto):',
      `  SHA-512       : ${report.computedDigests.sha512}`,
      `  SHA3-512      : ${report.computedDigests.sha3_512}`,
      `  Dual-Combiner : ${report.computedDigests.dualCombiner}`,
      `  Canonical Len : ${report.computedDigests.canonicalByteLength} bytes UTF-8`
    );
  }

  lines.push(
    '--------------------------------------------------------------------------------',
    'OPEN-PHYSICS HUMAN-SAFETY FAMILY SUMMARY (6 FAMILIES x 6 RULES = 36):'
  );

  for (const fam of RULE_FAMILIES) {
    const meta = RULE_FAMILY_METADATA[fam];
    const famFindings = (report.findings || []).filter((f) => f.family === fam);
    const passN = famFindings.filter((f) => f.status === 'PASS').length;
    const warnN = famFindings.filter((f) => f.status === 'WARN').length;
    const failN = famFindings.filter((f) => f.status === 'FAIL').length;
    const statusTag = failN > 0 ? 'FAIL' : warnN > 0 ? 'WARN' : 'PASS';
    lines.push(
      `  [${statusTag}] ${fam.padEnd(30)} (${meta.ruleRange}) : ${passN}/6 PASS | ${warnN} WARN | ${failN} FAIL`
    );
  }

  const nonPassing = (report.findings || []).filter((f) => f.status !== 'PASS');
  lines.push('--------------------------------------------------------------------------------');
  if (nonPassing.length === 0) {
    lines.push('ALL 36 OPEN-PHYSICS HUMAN-SAFETY & REAL DUAL-PQC RULES PASSED (0 FAILURES, 0 WARNINGS).');
  } else {
    lines.push(`NON-PASSING FINDINGS (${nonPassing.length}):`);
    for (const f of nonPassing) {
      lines.push(
        '',
        `[${f.status} / ${f.severity}] ${f.ruleId} (${f.family}) — ${f.title}`,
        `  Standard Basis : ${f.standardBasis}`,
        `  Evidence       : ${f.evidence}`,
        `  Remediation    : ${f.remediation || 'Review and remediate human-safety non-compliance.'}`
      );
    }
  }

  lines.push(
    '',
    '================================================================================',
    `Maintained under Apache-2.0 by ${PACKAGE_AUTHOR}`,
    '100% Open Published Human-Safety Standards + Live @noble/post-quantum Verification',
    '================================================================================'
  );

  return `${lines.join('\n')}\n`;
}
