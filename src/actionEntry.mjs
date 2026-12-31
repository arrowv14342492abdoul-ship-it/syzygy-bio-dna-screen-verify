/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Pre-bundled offline Node 24 GitHub Action entrypoint (`dist/action.mjs`) for
 * `@syzygy-pqc/bio-dna-screen-verify@1.0.0` (20 Rules · 1 runtime dep @noble/post-quantum bundled).
 */

import fs from 'node:fs';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import {
  PACKAGE_NAME,
  PACKAGE_VERSION,
  PROFILES,
  auditBioScreenBundle,
  buildCycloneDxCbom,
  buildSarifReport,
  createGoldenBioScreenBundle,
} from './index.mjs';
import {
  formatCiAttestationBadge,
  resolveSyzygyLicense,
  spkiPemToRawMlDsa87Bytes,
  verifySyzygyLicenseOffline,
} from '../bin/_syzygyLicenseClient.mjs';

function readInput(name, fallback = '') {
  const key = `INPUT_${name.replace(/[^A-Za-z0-9]/g, '_').toUpperCase()}`;
  return (process.env[key] || fallback).trim();
}

function writeStepSummary({ profile, passed, exitCode, passedCount, totalCount, failedIds, badge }) {
  const summaryPath = (process.env.GITHUB_STEP_SUMMARY || '').trim();
  if (!summaryPath) return;
  const verdict = passed ? 'PASS' : `FAIL (EXIT ${exitCode})`;
  const lines = [
    `### SYZYGY Bio-Shield DNA Screening Audit — \`${PACKAGE_NAME}@${PACKAGE_VERSION}\``,
    '',
    '| Verdict | Rules Verified | Profile | Runtime Deps | Biosafety Boundary |',
    '| :---: | :---: | :---: | :---: | :--- |',
    `| **${verdict}** | ${passedCount}/${totalCount} | \`${profile}\` | 1 (\`@noble/post-quantum\`) | Synthetic Non-Biological Sentinels Only |`,
  ];
  if (failedIds.length > 0) {
    lines.push('', `**Failed Rules:** ${failedIds.map((id) => `\`${id}\``).join(', ')}`);
  }
  if (badge) {
    lines.push('', `> ${badge}`);
  }
  lines.push('');
  fs.appendFileSync(summaryPath, lines.join('\n'), 'utf8');
}

export function runAction() {
  const bundlePath = readInput('bundle', '');
  const profile = readInput('profile', 'all') || 'all';
  const strict = readInput('strict', 'false').toLowerCase() === 'true';
  const sarifOut = readInput('sarif-out', '');
  const cbomOut = readInput('cbom-out', '');
  const licInput = readInput('license', '');

  if (!PROFILES[profile]) {
    console.error(`Error: Unknown profile '${profile}'. Valid: ${Object.keys(PROFILES).join(', ')}`);
    return 1;
  }

  let badge = null;
  if (licInput) {
    const resolved = resolveSyzygyLicense([], { SYZYGY_LICENSE: licInput });
    if (resolved.certificate) {
      const verdict = verifySyzygyLicenseOffline(resolved.certificate, {
        env: process.env,
        verifyMlDsa87: (t, sig, pem) => {
          const pk = spkiPemToRawMlDsa87Bytes(pem);
          return pk ? ml_dsa87.verify(sig, t, pk) : false;
        },
      });
      badge = formatCiAttestationBadge(verdict);
    }
  }

  let bundle;
  let artifactLabel = 'golden-bioshield-selftest.json';
  if (!bundlePath) {
    bundle = createGoldenBioScreenBundle();
  } else {
    if (!fs.existsSync(bundlePath) || fs.statSync(bundlePath).isDirectory()) {
      console.error(`Error: Bundle file not found or is a directory: ${bundlePath}`);
      return 1;
    }
    try {
      bundle = JSON.parse(fs.readFileSync(bundlePath, 'utf8'));
      artifactLabel = bundlePath;
    } catch (err) {
      console.error(`Error: Failed to parse JSON bundle: ${err instanceof Error ? err.message : String(err)}`);
      return 1;
    }
  }

  const report = auditBioScreenBundle(bundle, { profile, strict });
  if (sarifOut) fs.writeFileSync(sarifOut, `${JSON.stringify(buildSarifReport(report, artifactLabel, PACKAGE_VERSION), null, 2)}\n`, 'utf8');
  if (cbomOut) fs.writeFileSync(cbomOut, `${JSON.stringify(buildCycloneDxCbom(report, PACKAGE_VERSION), null, 2)}\n`, 'utf8');

  const failedIds = report.rules.filter((r) => !r.passed).map((r) => r.id);
  writeStepSummary({
    profile,
    passed: report.ok,
    exitCode: report.exitCode,
    passedCount: report.passedCount,
    totalCount: report.totalCount,
    failedIds,
    badge,
  });

  if (report.ok) {
    console.log(`[PASS] ${PACKAGE_NAME}@${PACKAGE_VERSION} (${profile}): ${report.passedCount}/${report.totalCount} rules verified (synthetic sentinels only).`);
  } else {
    console.error(`[FAIL] ${PACKAGE_NAME}@${PACKAGE_VERSION} (${profile}): ${report.passedCount}/${report.totalCount} passed; failed=${failedIds.join(',')}`);
  }
  return report.exitCode;
}

const exitCode = runAction();
process.exit(exitCode);
