#!/usr/bin/env node
/* SYZYGY_W87_LICENSE_PLG_HOOK */
import {
  resolveSyzygyLicense as __syzResolveLic,
  verifySyzygyLicenseOffline as __syzVerifyLic,
  formatCiAttestationBadge as __syzFmtBadge,
  emitProUpgradeCta as __syzEmitCta,
} from './_syzygyLicenseClient.mjs';
let __syzUsageErr = false;
try {
  const __syzArgv = process.argv.slice(2);
  const __syzJson = __syzArgv.includes('--json') || __syzArgv.includes('--sarif') || __syzArgv.includes('--cbom') || __syzArgv.some((a) => a.startsWith('--format=json') || a.startsWith('--format=sarif'));
  const __syzQuiet = __syzArgv.includes('--quiet') || process.env.SYZYGY_QUIET === '1';
  const __syzLic = __syzResolveLic(__syzArgv, process.env);
  if (__syzLic.present && __syzLic.certificate) {
    const __syzV = __syzVerifyLic(__syzLic.certificate, { crlObj: __syzLic.crl, env: process.env });
    const __syzBadge = __syzFmtBadge(__syzV);
    if (__syzBadge && !__syzJson && !__syzQuiet) process.stderr.write(`${__syzBadge}\n`);
  }
  process.on('exit', (code) => {
    try {
      if (__syzUsageErr) return;
      __syzEmitCta({ pkgSlug: 'exo-safety-audit', starterSkuId: 'syz-pqc-radar-mtc-starter-mo', cliffSlug: 'cnsa2-cra-nis2-jan1', quiet: __syzQuiet, jsonMode: __syzJson, exitCode: typeof code === 'number' ? code : 0 });
    } catch {}
  });
} catch {}
/* END_SYZYGY_W87_LICENSE_PLG_HOOK */
/**
 * @fileoverview Executable CLI for @syzygy-pqc/exo-safety-audit v1.1.0.
 * Runtime dependencies: ONLY `@noble/post-quantum` (^0.8.0) + Node.js (>= 22) built-ins.
 *
 * Commands:
 *   verify <file> [--strict] [--json] [--sarif] [--cbom] [--trusted-mldsa-pk <hex>] [--trusted-slhdsa-pk <hex>] [-o|--out <file>]
 *   sarif <file> [-o|--out <out.sarif>] [--strict]
 *   cbom <file> [-o|--out <out.cdx.json>] [--strict]
 *   selftest [--json] [-o|--out <file>]
 *   rules [--json] [--family <FAMILY>] [-o|--out <file>]
 *   example [tier] [--jurisdiction EU|US] [--unsafe] [-o|--out <file>]
 *   version
 *   --help
 *
 * Copyright 2026 Syzygy Holdings B.V. (Standalone EU Entity) & Syzygy Defense, Inc. (Standalone US Entity).
 * Licensed under the Apache License, Version 2.0.
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  PACKAGE_NAME,
  PACKAGE_VERSION,
  PACKAGE_AUTHOR,
  SCHEMA_VERSION,
  VALID_TIERS,
  RULE_FAMILIES,
  EXO_SAFETY_RULES,
  listRulesByFamily,
  normalizeTierArg,
  verifyExoSafetyPassport,
  createExamplePassport,
  createUnsafeSamplePassport,
  formatSarif,
  formatCycloneDxCbom,
  formatTextReport,
} from '../src/index.mjs';

const HELP_TEXT = `${PACKAGE_NAME} v${PACKAGE_VERSION}
Open-Physics Tactical Exosuit & Smart Helmet Human-Safety Validator (Live FIPS 204/205 PQC)
${PACKAGE_AUTHOR} | Apache-2.0 License
Schema: ${SCHEMA_VERSION} | Strictly Open Published Human-Safety Standards Only

USAGE:
  syzygy-exo-safety-audit <command> [options]

COMMANDS:
  verify <file> [--strict] [--json|--sarif|--cbom] [--trusted-mldsa-pk <hex>] [--trusted-slhdsa-pk <hex>] [-o|--out <file>]
      Validate a safety passport JSON file against all 36 rules (EXO-001..EXO-036) + live Dual-PQC verification.
  sarif <file> [-o|--out <out.sarif>] [--strict]
      Validate a safety passport JSON file and emit an OASIS SARIF 2.1.0 report.
  cbom <file> [-o|--out <out.cdx.json>] [--strict]
      Validate a safety passport JSON file and emit a CycloneDX 1.6 Cryptographic Bill of Materials (CBOM).
  selftest [--json] [-o|--out <file>]
      Run built-in end-to-end self-verification across Tier 1/2/3 passports, unsafe fixture, SARIF 2.1.0, and CycloneDX 1.6.
  rules [--json] [--family <FAMILY>] [-o|--out <file>]
      List all 36 open-physics human-safety rules (EXO-001..EXO-036).
  example [tier] [--jurisdiction EU|US] [--unsafe] [-o|--out <file>]
      Emit a cryptographically signed compliant example passport (tier: ${VALID_TIERS.join(' | ')}; default: TIER_2_ASSAULT).
  version
      Print CLI version.
  --help, -h
      Show this help message.

GLOBAL OPTIONS:
  --license <path|b64>  Optional offline ML-DSA-87 .syzygy-lic.json license attestation
  --crl <path>          Optional offline signed revocation list
  --quiet               Suppress non-essential banner/CTA stderr output

FAMILIES:
  ${RULE_FAMILIES.join(', ')}

EXIT CODES:
  0   CERTIFIED_SAFE (or ADVISORY_WARNINGS without --strict)
  1   REJECTED_UNSAFE_OR_NONCOMPLIANT, ADVISORY_WARNINGS under --strict, or invalid/unreadable JSON
  2   Invalid usage, missing required arguments, or unsupported flags/commands
`;

const BOOLEAN_FLAGS = new Set(['json', 'sarif', 'cbom', 'strict', 'unsafe', 'help', 'version', 'quiet']);
const VALUE_FLAGS = new Set([
  'jurisdiction',
  'out',
  'family',
  'license',
  'crl',
  'trusted-mldsa-pk',
  'trusted-slhdsa-pk',
]);

function parseArgs(argv) {
  const flags = {};
  const positionals = [];

  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === '-h' || token === '--help') {
      flags.help = true;
    } else if (token === '-V' || token === '--version') {
      flags.version = true;
    } else if (token === '-o') {
      const next = argv[i + 1];
      if (next === undefined || next.startsWith('-')) {
        return { error: 'Flag -o requires an output file path.' };
      }
      flags.out = next;
      i += 1;
    } else if (token.startsWith('-o=')) {
      const val = token.slice(3);
      if (!val) return { error: 'Flag -o requires an output file path.' };
      flags.out = val;
    } else if (token.startsWith('--')) {
      const eq = token.indexOf('=');
      const key = eq !== -1 ? token.slice(2, eq) : token.slice(2);
      if (BOOLEAN_FLAGS.has(key)) {
        if (eq !== -1) {
          const v = token.slice(eq + 1).toLowerCase();
          flags[key] = v === 'true' || v === '1';
        } else {
          flags[key] = true;
        }
      } else if (VALUE_FLAGS.has(key)) {
        if (eq !== -1) {
          flags[key] = token.slice(eq + 1);
        } else {
          const next = argv[i + 1];
          if (next === undefined || next.startsWith('-')) {
            return { error: `Flag --${key} requires a value.` };
          }
          flags[key] = next;
          i += 1;
        }
      } else {
        return { error: `Unknown option: --${key}` };
      }
    } else if (token.startsWith('-') && token.length > 1) {
      return { error: `Unknown short option: ${token}` };
    } else {
      positionals.push(token);
    }
  }

  return { flags, positionals, error: null };
}

function emitOutput(content, outPath) {
  const finalStr = content.endsWith('\n') ? content : `${content}\n`;
  if (outPath) {
    const resolved = path.resolve(outPath);
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    fs.writeFileSync(resolved, finalStr, 'utf8');
    return resolved;
  }
  process.stdout.write(finalStr);
  return null;
}

function loadPassportFile(filePath) {
  let raw;
  try {
    raw = fs.readFileSync(path.resolve(filePath), 'utf8');
  } catch (err) {
    process.stderr.write(`Error reading safety passport "${filePath}": ${err.message}\n`);
    return { ok: false };
  }

  try {
    return { ok: true, passport: JSON.parse(raw) };
  } catch (err) {
    process.stderr.write(`Error parsing JSON safety passport "${filePath}": ${err.message}\n`);
    return { ok: false };
  }
}

function buildVerifyOptions(flags) {
  return {
    strict: Boolean(flags.strict),
    trustedMlDsa87PublicKeyHex: flags['trusted-mldsa-pk'] || undefined,
    trustedSlhDsa256sPublicKeyHex: flags['trusted-slhdsa-pk'] || undefined,
  };
}

function handleVerify(positionals, flags) {
  if (positionals.length !== 1) {
    __syzUsageErr = true;
    process.stderr.write('Error: `verify` requires exactly one <file> argument.\n');
    return 2;
  }
  const formatCount = Number(Boolean(flags.json)) + Number(Boolean(flags.sarif)) + Number(Boolean(flags.cbom));
  if (formatCount > 1) {
    __syzUsageErr = true;
    process.stderr.write('Error: Cannot combine --json, --sarif, and --cbom simultaneously.\n');
    return 2;
  }

  const filePath = positionals[0];
  const loaded = loadPassportFile(filePath);
  if (!loaded.ok) return 1;

  const report = verifyExoSafetyPassport(loaded.passport, buildVerifyOptions(flags));

  let output;
  if (flags.sarif) {
    output = JSON.stringify(formatSarif(report, filePath), null, 2);
  } else if (flags.cbom) {
    output = JSON.stringify(formatCycloneDxCbom(report, loaded.passport, filePath), null, 2);
  } else if (flags.json) {
    output = JSON.stringify(report, null, 2);
  } else {
    output = formatTextReport(report);
  }

  const written = emitOutput(output, flags.out);
  if (written && !flags.quiet) {
    process.stderr.write(
      `Safety audit ${report.verdict} (${report.passedCount}/${report.totalRules} PASS, ${report.warningCount} WARN, ${report.failedCount} FAIL). Report written to ${written}\n`
    );
  }

  return report.ok ? 0 : 1;
}

function handleSarif(positionals, flags) {
  if (positionals.length !== 1) {
    __syzUsageErr = true;
    process.stderr.write('Error: `sarif` requires exactly one <file> argument.\n');
    return 2;
  }

  const filePath = positionals[0];
  const loaded = loadPassportFile(filePath);
  if (!loaded.ok) return 1;

  const report = verifyExoSafetyPassport(loaded.passport, buildVerifyOptions(flags));
  const sarifJson = JSON.stringify(formatSarif(report, filePath), null, 2);

  const written = emitOutput(sarifJson, flags.out);
  if (written && !flags.quiet) {
    process.stderr.write(
      `OASIS SARIF 2.1.0 report (${report.verdict}: ${report.passedCount}/${report.totalRules} PASS, ${report.warningCount} WARN, ${report.failedCount} FAIL) written to ${written}\n`
    );
  }

  return report.ok ? 0 : 1;
}

function handleCbom(positionals, flags) {
  if (positionals.length !== 1) {
    __syzUsageErr = true;
    process.stderr.write('Error: `cbom` requires exactly one <file> argument.\n');
    return 2;
  }

  const filePath = positionals[0];
  const loaded = loadPassportFile(filePath);
  if (!loaded.ok) return 1;

  const report = verifyExoSafetyPassport(loaded.passport, buildVerifyOptions(flags));
  const cbomJson = JSON.stringify(formatCycloneDxCbom(report, loaded.passport, filePath), null, 2);

  const written = emitOutput(cbomJson, flags.out);
  if (written && !flags.quiet) {
    process.stderr.write(
      `CycloneDX 1.6 CBOM (${report.verdict}: ${report.passedCount}/${report.totalRules} PASS) written to ${written}\n`
    );
  }

  return report.ok ? 0 : 1;
}

function handleSelftest(flags) {
  const t1Eu = createExamplePassport('TIER_1_SHADOW', 'EU');
  const t2Us = createExamplePassport('TIER_2_ASSAULT', 'US');
  const t3Eu = createExamplePassport('TIER_3_BREACH', 'EU');
  const unsafe = createUnsafeSamplePassport();

  const r1 = verifyExoSafetyPassport(t1Eu, { strict: true });
  const r2 = verifyExoSafetyPassport(t2Us, { strict: true });
  const r3 = verifyExoSafetyPassport(t3Eu, { strict: true });
  const rUnsafe = verifyExoSafetyPassport(unsafe, { strict: false });
  const sarif = formatSarif(rUnsafe, 'sample-unsafe-passport.json');
  const cbom = formatCycloneDxCbom(r2, t2Us, 'tier2-assault-us.json');

  const unsafeFailedIds = new Set(
    rUnsafe.findings.filter((f) => f.status === 'FAIL').map((f) => f.ruleId)
  );
  const requiredCatches = ['EXO-002', 'EXO-010', 'EXO-016', 'EXO-019', 'EXO-025', 'EXO-031', 'EXO-033', 'EXO-035', 'EXO-036'];
  const allCaught = requiredCatches.every((id) => unsafeFailedIds.has(id));

  const checks = [
    {
      name: 'TIER_1_SHADOW (EU_ITAR_FREE / Syzygy Holdings B.V.) 36/36 PASS (Live Dual-PQC)',
      passed: r1.ok === true && r1.verdict === 'CERTIFIED_SAFE' && r1.passedCount === 36 && r1.failedCount === 0,
      detail: `${r1.verdict} (${r1.passedCount}/${r1.totalRules})`,
    },
    {
      name: 'TIER_2_ASSAULT (US_FEDERAL_DOD_IC / Syzygy Defense, Inc.) 36/36 PASS (Live Dual-PQC)',
      passed: r2.ok === true && r2.verdict === 'CERTIFIED_SAFE' && r2.passedCount === 36 && r2.failedCount === 0,
      detail: `${r2.verdict} (${r2.passedCount}/${r2.totalRules})`,
    },
    {
      name: 'TIER_3_BREACH (EU_ITAR_FREE / Syzygy Holdings B.V.) 36/36 PASS (Live Dual-PQC)',
      passed: r3.ok === true && r3.verdict === 'CERTIFIED_SAFE' && r3.passedCount === 36 && r3.failedCount === 0,
      detail: `${r3.verdict} (${r3.passedCount}/${r3.totalRules})`,
    },
    {
      name: 'Unsafe fixture rejection across all 6 families incl. live digest & PQC tamper (EXO-002..EXO-036)',
      passed:
        rUnsafe.ok === false &&
        rUnsafe.verdict === 'REJECTED_UNSAFE_OR_NONCOMPLIANT' &&
        allCaught,
      detail: `${rUnsafe.verdict} (failed=${rUnsafe.failedCount}, caught=[${requiredCatches.filter((id) => unsafeFailedIds.has(id)).join(', ')}])`,
    },
    {
      name: 'OASIS SARIF 2.1.0 schema & 36-rule driver output',
      passed:
        sarif.version === '2.1.0' &&
        Array.isArray(sarif.runs) &&
        sarif.runs[0]?.tool?.driver?.rules?.length === 36 &&
        sarif.runs[0]?.results?.length === rUnsafe.failedCount + rUnsafe.warningCount,
      detail: `version=${sarif.version}, rules=${sarif.runs[0]?.tool?.driver?.rules?.length}, results=${sarif.runs[0]?.results?.length}`,
    },
    {
      name: 'CycloneDX 1.6 CBOM with exact NIST CSOR OIDs (4 verified cryptographic assets)',
      passed:
        cbom.bomFormat === 'CycloneDX' &&
        cbom.specVersion === '1.6' &&
        cbom.components.length === 4,
      detail: `bomFormat=${cbom.bomFormat}, specVersion=${cbom.specVersion}, components=${cbom.components.length}`,
    },
  ];

  const allPassed = checks.every((c) => c.passed);

  if (flags.json) {
    emitOutput(
      JSON.stringify(
        {
          ok: allPassed,
          package: PACKAGE_NAME,
          version: PACKAGE_VERSION,
          schemaVersion: SCHEMA_VERSION,
          totalRules: EXO_SAFETY_RULES.length,
          checks,
        },
        null,
        2
      ),
      flags.out
    );
  } else {
    const lines = [
      '================================================================================',
      `SYZYGY EXO-SAFETY-AUDIT SELF-TEST (${PACKAGE_NAME} v${PACKAGE_VERSION})`,
      '================================================================================',
      ...checks.map((c) => `  [${c.passed ? 'PASS' : 'FAIL'}] ${c.name} -> ${c.detail}`),
      '--------------------------------------------------------------------------------',
      `RESULT: ${allPassed ? 'ALL SELF-TESTS PASSED (6/6)' : 'SELF-TEST FAILED'}`,
      '================================================================================',
    ];
    emitOutput(lines.join('\n'), flags.out);
  }

  return allPassed ? 0 : 1;
}

function handleExample(positionals, flags) {
  if (positionals.length > 1) {
    __syzUsageErr = true;
    process.stderr.write('Error: `example` accepts at most one optional [tier] positional argument.\n');
    return 2;
  }

  const jur = (flags.jurisdiction || 'EU').toUpperCase();
  if (jur !== 'EU' && jur !== 'US') {
    __syzUsageErr = true;
    process.stderr.write(`Error: Invalid --jurisdiction "${flags.jurisdiction}". Expected EU or US.\n`);
    return 2;
  }

  if (flags.unsafe) {
    const unsafe = createUnsafeSamplePassport();
    const written = emitOutput(JSON.stringify(unsafe, null, 2), flags.out);
    if (written && !flags.quiet) {
      process.stderr.write(`Generated unsafe sample safety passport -> ${written}\n`);
    }
    return 0;
  }

  const canonicalTier = normalizeTierArg(positionals[0]);
  if (!canonicalTier) {
    __syzUsageErr = true;
    process.stderr.write(
      `Error: Unknown tier "${positionals[0]}". Expected one of: ${VALID_TIERS.join(', ')} (or 1, 2, 3, shadow, assault, breach).\n`
    );
    return 2;
  }

  const passport = createExamplePassport(canonicalTier, jur);
  const written = emitOutput(JSON.stringify(passport, null, 2), flags.out);
  if (written && !flags.quiet) {
    process.stderr.write(`Generated Dual-PQC signed ${canonicalTier} (${jur}) safety passport -> ${written}\n`);
  }
  return 0;
}

function handleRules(flags) {
  const family = flags.family ? String(flags.family).toUpperCase() : undefined;
  if (family && !RULE_FAMILIES.includes(family)) {
    __syzUsageErr = true;
    process.stderr.write(
      `Error: Unknown --family "${flags.family}". Expected one of: ${RULE_FAMILIES.join(', ')}\n`
    );
    return 2;
  }
  const rules = listRulesByFamily(family);
  if (flags.json) {
    emitOutput(JSON.stringify({ totalRules: rules.length, rules }, null, 2), flags.out);
    return 0;
  }

  const lines = [
    `${PACKAGE_NAME} v${PACKAGE_VERSION} — Open-Physics Human-Safety Rules (${rules.length})`,
    '--------------------------------------------------------------------------------',
  ];
  for (const r of rules) {
    lines.push(`${r.id} [${r.severity.padEnd(8)}] (${r.family}) ${r.title}`);
    lines.push(`       Standard Basis: ${r.standardBasis}`);
  }
  emitOutput(lines.join('\n'), flags.out);
  return 0;
}

function main() {
  const rawArgs = process.argv.slice(2);

  if (
    rawArgs.length === 0 ||
    rawArgs[0] === '--help' ||
    rawArgs[0] === '-h' ||
    rawArgs[0] === 'help'
  ) {
    process.stdout.write(HELP_TEXT);
    return 0;
  }

  if (
    rawArgs.length === 1 &&
    (rawArgs[0] === 'version' || rawArgs[0] === '--version' || rawArgs[0] === '-V')
  ) {
    process.stdout.write(`${PACKAGE_NAME} v${PACKAGE_VERSION}\n`);
    return 0;
  }

  const command = rawArgs[0];
  const parsed = parseArgs(rawArgs.slice(1));
  if (parsed.error) {
    __syzUsageErr = true;
    process.stderr.write(`Error: ${parsed.error}\nRun \`syzygy-exo-safety-audit --help\` for usage.\n`);
    return 2;
  }

  const { flags, positionals } = parsed;
  if (flags.help) {
    process.stdout.write(HELP_TEXT);
    return 0;
  }
  if (flags.version) {
    process.stdout.write(`${PACKAGE_NAME} v${PACKAGE_VERSION}\n`);
    return 0;
  }

  switch (command) {
    case 'verify':
      return handleVerify(positionals, flags);
    case 'sarif':
      return handleSarif(positionals, flags);
    case 'cbom':
      return handleCbom(positionals, flags);
    case 'selftest':
      return handleSelftest(flags);
    case 'rules':
      return handleRules(flags);
    case 'example':
      return handleExample(positionals, flags);
    case 'version':
      process.stdout.write(`${PACKAGE_NAME} v${PACKAGE_VERSION}\n`);
      return 0;
    default:
      __syzUsageErr = true;
      process.stderr.write(
        `Error: Unknown command "${command}". Run \`syzygy-exo-safety-audit --help\` for usage.\n`
      );
      return 2;
  }
}

process.exitCode = main();
