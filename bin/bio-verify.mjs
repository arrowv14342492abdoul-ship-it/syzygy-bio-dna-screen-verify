#!/usr/bin/env node
/* SYZYGY_W87_LICENSE_PLG_HOOK */
import {
  resolveSyzygyLicense as __syzResolveLic,
  verifySyzygyLicenseOffline as __syzVerifyLic,
  formatCiAttestationBadge as __syzFmtBadge,
  emitProUpgradeCta as __syzEmitCta,
  spkiPemToRawMlDsa87Bytes as __syzSpkiToRaw,
} from './_syzygyLicenseClient.mjs';
import { ml_dsa87 as __syzMlDsa87 } from '@noble/post-quantum/ml-dsa.js';
try {
  const __syzArgv = process.argv.slice(2);
  const __syzJson = __syzArgv.includes('--json') || __syzArgv.some((a) => a.startsWith('--format=json'));
  const __syzQuiet = __syzArgv.includes('--quiet') || process.env.SYZYGY_QUIET === '1';
  const __syzLic = __syzResolveLic(__syzArgv, process.env);
  if (__syzLic.present && __syzLic.certificate) {
    const __syzV = __syzVerifyLic(__syzLic.certificate, {
      crlObj: __syzLic.crl,
      env: process.env,
      verifyMlDsa87: (t, sig, pem) => {
        const pk = __syzSpkiToRaw(pem);
        return pk ? __syzMlDsa87.verify(sig, t, pk) : false;
      },
    });
    const __syzBadge = __syzFmtBadge(__syzV);
    if (__syzBadge && !__syzJson && !__syzQuiet) process.stderr.write(`${__syzBadge}\n`);
  }
  process.on('exit', (code) => {
    try {
      __syzEmitCta({ pkgSlug: 'bio-dna-screen-verify', starterSkuId: 'syz-bio-screen-starter-mo', cliffSlug: 'ca-ab1864-jan1', quiet: __syzQuiet, jsonMode: __syzJson, exitCode: typeof code === 'number' ? code : 0 });
    } catch {}
  });
} catch {}
/* END_SYZYGY_W87_LICENSE_PLG_HOOK */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/bio-dna-screen-verify v1.0.0 CLI (`syzygy-bio-verify`)
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  PACKAGE_NAME,
  PACKAGE_VERSION,
  PROFILES,
  auditBioScreenBundle,
  buildCycloneDxCbom,
  buildSarifReport,
  createGoldenBioScreenBundle,
} from '../src/index.mjs';

const VALUE_FLAGS = new Set(['--bundle', '--profile', '--sarif', '--cbom', '--license', '--crl', '--format']);

function parseArgs(argv) {
  const flags = {};
  const positionals = [];
  for (let i = 0; i < argv.length; i++) {
    const tok = argv[i];
    if (tok === '-h' || tok === '--help') flags.help = true;
    else if (tok === '-v' || tok === '--version') flags.version = true;
    else if (tok === '--self-test' || tok === '--selftest' || tok === 'selftest' || tok === 'self-test') flags.selfTest = true;
    else if (tok === '--strict') flags.strict = true;
    else if (tok === '--json') flags.json = true;
    else if (tok === '--quiet') flags.quiet = true;
    else if (VALUE_FLAGS.has(tok) && i + 1 < argv.length) flags[tok.slice(2)] = argv[++i];
    else if (tok.startsWith('--') && tok.includes('=')) {
      const idx = tok.indexOf('=');
      flags[tok.slice(2, idx)] = tok.slice(idx + 1);
    } else if (tok.startsWith('-')) {
      flags.unknownFlag = tok;
    } else {
      positionals.push(tok);
    }
  }
  return { flags, positionals };
}

function writeJson(outPath, data) {
  const abs = path.resolve(outPath);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, `${JSON.stringify(data, null, 2)}\n`, 'utf8');
}

function printHelp() {
  console.log(`${PACKAGE_NAME} v${PACKAGE_VERSION} (Apache-2.0 · 20 Rules BIO-01..20 · 1 runtime dep: @noble/post-quantum)
Biosafety Boundary: 100% synthetic non-biological sentinel k-mers ONLY (zero real pathogen sequences).

Usage:
  syzygy-bio-verify --self-test [--profile all] [--sarif <f>] [--cbom <f>] [--json]
  syzygy-bio-verify --bundle <file.json> [--profile all|statute|vole_psi|split_order|benchtop] [--strict] [--sarif <f>] [--cbom <f>]
  syzygy-bio-verify --version
`);
}

const { flags, positionals } = parseArgs(process.argv.slice(2));

if (flags.version) {
  console.log(PACKAGE_VERSION);
  process.exit(0);
}

if (flags.help) {
  printHelp();
  process.exit(0);
}

if (flags.unknownFlag) {
  console.error(`[ERROR] Unknown flag: ${flags.unknownFlag}`);
  process.exit(2);
}

const profile = flags.profile || 'all';
if (!PROFILES[profile]) {
  console.error(`[ERROR] Unknown profile '${profile}'. Valid profiles: ${Object.keys(PROFILES).join(', ')}`);
  process.exit(2);
}

const bundleFile = flags.bundle || positionals[0] || '';
if (!flags.selfTest && !bundleFile) {
  printHelp();
  process.exit(2);
}

let bundle;
let artifactUri = 'golden-bioshield-selftest.json';
if (flags.selfTest) {
  bundle = createGoldenBioScreenBundle();
} else {
  const abs = path.resolve(bundleFile);
  if (!fs.existsSync(abs) || fs.statSync(abs).isDirectory()) {
    console.error(`[ERROR] Bundle file not found: ${bundleFile}`);
    process.exit(1);
  }
  try {
    bundle = JSON.parse(fs.readFileSync(abs, 'utf8'));
    artifactUri = bundleFile;
  } catch (err) {
    console.error(`[ERROR] Invalid JSON bundle: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  }
}

let report;
try {
  report = auditBioScreenBundle(bundle, { profile, strict: Boolean(flags.strict) });
} catch (err) {
  console.error(`[ERROR] Audit failed: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
}

if (flags.sarif) writeJson(flags.sarif, buildSarifReport(report, artifactUri, PACKAGE_VERSION));
if (flags.cbom) writeJson(flags.cbom, buildCycloneDxCbom(report, PACKAGE_VERSION));

if (flags.json || flags.format === 'json') {
  console.log(JSON.stringify(report, null, 2));
} else {
  for (const r of report.rules) {
    console.log(`  [${r.passed ? 'PASS' : 'FAIL'}] ${r.id} (${r.group}) — ${r.message}`);
  }
  console.log(
    report.ok
      ? `\n[PASS] ${PACKAGE_NAME} v${PACKAGE_VERSION} (${profile}): ${report.passedCount}/${report.totalCount} rules verified.`
      : `\n[FAIL] ${PACKAGE_NAME} v${PACKAGE_VERSION} (${profile}): ${report.passedCount}/${report.totalCount} passed (${report.failedCount} failed).`,
  );
}

process.exit(report.exitCode);
