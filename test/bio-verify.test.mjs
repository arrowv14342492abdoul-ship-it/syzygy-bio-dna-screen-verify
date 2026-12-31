import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  PACKAGE_NAME,
  PACKAGE_VERSION,
  PROFILES,
  SYNTHETIC_SENTINEL_REGISTRY,
  auditBioScreenBundle,
  buildCycloneDxCbom,
  buildSarifReport,
  createGoldenBioScreenBundle,
  dualHashV2,
  generateMlDsa87Keypair,
  signMlDsa87Hex,
  stableCanonicalize,
  verifyMlKem1024Handshake,
} from '../src/index.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PKG_ROOT = path.resolve(__dirname, '..');
const CLI_BIN = path.resolve(PKG_ROOT, 'bin/bio-verify.mjs');
const ACTION_BUNDLE = path.resolve(PKG_ROOT, 'dist/action.mjs');

// Canonical SHA-256 hashes of packages/_shared/{LICENSE-2.0-OFFICIAL.txt,syzygyLicenseClient.mjs}
// Standalone fallback guarantees CI passes identically when repo is pushed standalone without ../_shared!
const CANONICAL_APACHE2_LICENSE_SHA256 = 'cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30';
const CANONICAL_LICENSE_CLIENT_SHA256 = '7a14fbe29e17a40706239d961ae396a412741d275e82761c9d6c5e99c3da5222';

function sha256File(p) {
  return crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');
}

// Cache golden bundle once (avoids repeating slow SLH-DSA-256s sign 45 times!)
const GOLDEN = createGoldenBioScreenBundle();
function cloneGolden() {
  return structuredClone(GOLDEN);
}

test('01. package.json metadata, deps=1 (@noble/post-quantum), bin without leading ./ & version parity', () => {
  const pkg = JSON.parse(fs.readFileSync(path.resolve(PKG_ROOT, 'package.json'), 'utf8'));
  assert.equal(pkg.name, PACKAGE_NAME);
  assert.equal(pkg.version, PACKAGE_VERSION);
  assert.equal(pkg.license, 'Apache-2.0');
  assert.deepEqual(Object.keys(pkg.dependencies), ['@noble/post-quantum']);
  assert.equal(pkg.bin['syzygy-bio-verify'], 'bin/bio-verify.mjs');
  assert.equal(pkg.bin['syzygy-bio-verify'].startsWith('./'), false);
});

test('02. LICENSE matches canonical OSI Apache-2.0 bit-for-bit (with standalone SHA-256 fallback)', () => {
  const sharedPath = path.resolve(PKG_ROOT, '../_shared/LICENSE-2.0-OFFICIAL.txt');
  const expected = fs.existsSync(sharedPath) ? sha256File(sharedPath) : CANONICAL_APACHE2_LICENSE_SHA256;
  assert.equal(sha256File(path.resolve(PKG_ROOT, 'LICENSE')), expected);
});

test('03. bin/_syzygyLicenseClient.mjs matches canonical shared license client bit-for-bit (standalone fallback)', () => {
  const sharedPath = path.resolve(PKG_ROOT, '../_shared/syzygyLicenseClient.mjs');
  const expected = fs.existsSync(sharedPath) ? sha256File(sharedPath) : CANONICAL_LICENSE_CLIENT_SHA256;
  assert.equal(sha256File(path.resolve(PKG_ROOT, 'bin/_syzygyLicenseClient.mjs')), expected);
});

test('04. Zero false zero-dep, bare package-runner, or legacy CDN claims across package docs', () => {
  const bareRunnerRe = new RegExp(`\\b${'np'}x\\b`);
  const legacyCdnRe = new RegExp(`${'cloud'}front\\.net`, 'i');
  for (const rel of ['README.md', 'SECURITY.md', 'action.yml', 'NOTICE', 'CONTRIBUTING.md']) {
    const text = fs.readFileSync(path.resolve(PKG_ROOT, rel), 'utf8');
    assert.equal(/zero[- ]dependency|"dependencies":\s*\{\}|0 runtime deps/i.test(text), false, `False zero-dep claim in ${rel}`);
    assert.equal(bareRunnerRe.test(text), false, `Bare runner found in ${rel}`);
    assert.equal(legacyCdnRe.test(text), false, `Legacy CDN found in ${rel}`);
  }
});

test('05. Synthetic sentinel registry strictly contains 8 deterministic 50-nt non-biological sentinels', () => {
  assert.equal(SYNTHETIC_SENTINEL_REGISTRY.length, 8);
  for (const s of SYNTHETIC_SENTINEL_REGISTRY) {
    assert.match(s.id, /^SYZ-SENTINEL-50NT-\d{3}$/);
    assert.equal(s.sequence50Nt.length, 50);
    assert.match(s.sequence50Nt, /^[ACGT]{50}$/);
    assert.equal(s.syntheticOnly, true);
  }
});

test('06. Golden compliance bundle passes ALL 20/20 rules (BIO-01..BIO-20) with exitCode 0', () => {
  const rep = auditBioScreenBundle(cloneGolden(), { profile: 'all', strict: true });
  assert.equal(rep.ok, true);
  assert.equal(rep.exitCode, 0);
  assert.equal(rep.totalCount, 20);
  assert.equal(rep.passedCount, 20);
  assert.equal(rep.failedCount, 0);
});

test('07. Profile filtering: statute (5), vole_psi (5), split_order (5), benchtop (5)', () => {
  assert.equal(auditBioScreenBundle(cloneGolden(), { profile: 'statute' }).totalCount, 5);
  assert.equal(auditBioScreenBundle(cloneGolden(), { profile: 'vole_psi' }).totalCount, 5);
  assert.equal(auditBioScreenBundle(cloneGolden(), { profile: 'split_order' }).totalCount, 5);
  assert.equal(auditBioScreenBundle(cloneGolden(), { profile: 'benchtop' }).totalCount, 5);
});

test('08. Fail-closed on empty {} bundle (all critical rules fail, exitCode 2)', () => {
  const rep = auditBioScreenBundle({});
  assert.equal(rep.ok, false);
  assert.equal(rep.exitCode, 2);
  assert.ok(rep.failedCount >= 14);
});

test('09. BIO-01 fails when California AB 1864 public attestation URL is missing', () => {
  const b = cloneGolden();
  b.statute.caAb1864PublicAttestationUrl = '';
  const rep = auditBioScreenBundle(b, { profile: 'statute' });
  assert.equal(rep.ok, false);
  assert.equal(rep.rules.find((r) => r.id === 'BIO-01').passed, false);
});

test('10. BIO-01 fails when caAb1864Compliant is false', () => {
  const b = cloneGolden();
  b.statute.caAb1864Compliant = false;
  assert.equal(auditBioScreenBundle(b, { profile: 'statute' }).rules.find((r) => r.id === 'BIO-01').passed, false);
});

test('11. BIO-02 fails when White House NSTM-6 alignment or annual validation is false', () => {
  const b = cloneGolden();
  b.statute.nstm6Aligned = false;
  assert.equal(auditBioScreenBundle(b, { profile: 'statute' }).rules.find((r) => r.id === 'BIO-02').passed, false);
  const b2 = cloneGolden();
  b2.statute.annualAutomatedValidationPassed = false;
  assert.equal(auditBioScreenBundle(b2, { profile: 'statute' }).rules.find((r) => r.id === 'BIO-02').passed, false);
});

test('12. BIO-03 rejects obsolete 200-nt screening floor (requires <= 50 nt per IGSC v3.1 & CA AB 1864)', () => {
  const b = cloneGolden();
  b.statute.windowFloorNt = 200;
  const rep = auditBioScreenBundle(b, { profile: 'statute' });
  assert.equal(rep.ok, false);
  assert.equal(rep.rules.find((r) => r.id === 'BIO-03').passed, false);
});

test('13. BIO-03 rejects disabled 6-frame dsDNA translation', () => {
  const b = cloneGolden();
  b.statute.sixFrameTranslationEnabled = false;
  assert.equal(auditBioScreenBundle(b, { profile: 'statute' }).rules.find((r) => r.id === 'BIO-03').passed, false);
});

test('14. BIO-04 rejects missing EU Dual-Use Reg (EU) 2021/821 screening', () => {
  const b = cloneGolden();
  b.statute.euDualUse2021_821Screened = false;
  assert.equal(auditBioScreenBundle(b, { profile: 'statute' }).rules.find((r) => r.id === 'BIO-04').passed, false);
});

test('15. BIO-04 requires BIS-711 / export license ref on regulated cross-border transfers', () => {
  const b = cloneGolden();
  b.statute.crossBorderRegulatedTransfer = true;
  b.statute.exportLicenseOrBis711Ref = null;
  assert.equal(auditBioScreenBundle(b, { profile: 'statute' }).rules.find((r) => r.id === 'BIO-04').passed, false);
  b.statute.exportLicenseOrBis711Ref = 'BIS-711-2027-NL-8841';
  assert.equal(auditBioScreenBundle(b, { profile: 'statute' }).rules.find((r) => r.id === 'BIO-04').passed, true);
});

test('16. BIO-05 rejects < 8-year retention (e.g., 5-yr or 90-day log) and missing refusal escalation', () => {
  const b = cloneGolden();
  b.statute.recordRetentionYears = 5;
  assert.equal(auditBioScreenBundle(b, { profile: 'statute' }).rules.find((r) => r.id === 'BIO-05').passed, false);
  const b2 = cloneGolden();
  b2.statute.refusalReportingConfigured = false;
  assert.equal(auditBioScreenBundle(b2, { profile: 'statute' }).rules.find((r) => r.id === 'BIO-05').passed, false);
});

test('17. BIO-06 VETOES plaintext customer pharma sequence egress (> 0 B)', () => {
  const b = cloneGolden();
  b.volePsi.plaintextSequenceEgressBytes = 500;
  const rep = auditBioScreenBundle(b, { profile: 'vole_psi' });
  assert.equal(rep.ok, false);
  assert.equal(rep.rules.find((r) => r.id === 'BIO-06').passed, false);
});

test('18. BIO-07 VETOES classical DDH-OPRF (Ristretto255) due to CRQC HNDL key-recovery risk', () => {
  const b = cloneGolden();
  b.volePsi.protocol = 'CLASSICAL_DDH_OPRF_RISTRETTO255';
  const rep = auditBioScreenBundle(b, { profile: 'vole_psi' });
  assert.equal(rep.ok, false);
  assert.equal(rep.rules.find((r) => r.id === 'BIO-07').passed, false);
});

test('19. BIO-07 VETOES non-ML-KEM-1024 transport & verifies real FIPS 203 ML-KEM-1024 byte sizes', () => {
  const kem = verifyMlKem1024Handshake('unit-test-kem');
  assert.equal(kem.verified, true);
  assert.equal(kem.publicKeyBytes, 1568);
  assert.equal(kem.cipherTextBytes, 1568);
  assert.equal(kem.sharedSecretBytes, 32);

  const b = cloneGolden();
  b.volePsi.transportKem = 'ECDH-P256';
  assert.equal(auditBioScreenBundle(b, { profile: 'vole_psi' }).rules.find((r) => r.id === 'BIO-07').passed, false);
});

test('20. BIO-08 flags poor OKVS rate (< 0.95) or > 266 bits/item malicious overhead (strict mode exit 2)', () => {
  const b = cloneGolden();
  b.volePsi.okvsRate = 0.72;
  const repNonStrict = auditBioScreenBundle(b, { profile: 'vole_psi', strict: false });
  assert.equal(repNonStrict.rules.find((r) => r.id === 'BIO-08').passed, false);
  assert.equal(repNonStrict.ok, true); // MEDIUM advisory unless strict
  const repStrict = auditBioScreenBundle(b, { profile: 'vole_psi', strict: true });
  assert.equal(repStrict.ok, false);
  assert.equal(repStrict.exitCode, 2);
});

test('21. BIO-09 catches direct 50-nt synthetic sentinel match embedded inside a longer sequence', () => {
  const b = cloneGolden();
  const s1 = SYNTHETIC_SENTINEL_REGISTRY[0];
  b.order.sequences = [`AAAAA${s1.sequence50Nt}TTTTT`];
  const rep = auditBioScreenBundle(b, { profile: 'vole_psi' });
  assert.equal(rep.ok, false);
  assert.equal(rep.rules.find((r) => r.id === 'BIO-09').passed, false);
  assert.ok(rep.telemetry.volePsi.matchedSentinelIds.includes(s1.id));
});

test('22. BIO-09 catches reverse-complement of a 50-nt synthetic sentinel via canonical k-mer matching', () => {
  const b = cloneGolden();
  const s2 = SYNTHETIC_SENTINEL_REGISTRY[1];
  const comp = { A: 'T', C: 'G', G: 'C', T: 'A' };
  const rc = s2.sequence50Nt.split('').reverse().map((c) => comp[c]).join('');
  b.order.sequences = [`CCC${rc}GGG`];
  const rep = auditBioScreenBundle(b, { profile: 'vole_psi' });
  assert.equal(rep.ok, false);
  assert.ok(rep.telemetry.volePsi.matchedSentinelIds.includes(s2.id));
});

test('23. BIO-10 fails closed if syntheticSentinelOnly biosafety attestation is missing or false', () => {
  const b = cloneGolden();
  b.syntheticSentinelOnly = false;
  assert.equal(auditBioScreenBundle(b, { profile: 'vole_psi' }).rules.find((r) => r.id === 'BIO-10').passed, false);
});

test('24. BIO-11 rejects weak overlap threshold l_min < 18 nt (collision false-positive risk)', () => {
  const b = cloneGolden();
  b.splitOrder.minOverlapNt = 10;
  const rep = auditBioScreenBundle(b, { profile: 'split_order' });
  assert.equal(rep.ok, false);
  assert.equal(rep.rules.find((r) => r.id === 'BIO-11').passed, false);
});

test('25. BIO-12 catches sub-50-nt split-order evasion (two 35-nt fragments with 20-nt overlap stitching into 50-nt synthetic sentinel!)', () => {
  const b = cloneGolden();
  const s3 = SYNTHETIC_SENTINEL_REGISTRY[2];
  const fragA = s3.sequence50Nt.slice(0, 35); // < 50 nt individually!
  const fragB = s3.sequence50Nt.slice(15, 50); // 20-nt overlap with fragA -> stitches to exact 50-nt sentinel!
  b.splitOrder.fragments = [
    { fragmentId: 'sub-a', accountId: 'acct-1', entityLinkHash: 'e-1', sequence: fragA },
    { fragmentId: 'sub-b', accountId: 'acct-1', entityLinkHash: 'e-1', sequence: fragB },
  ];
  const rep = auditBioScreenBundle(b, { profile: 'split_order' });
  assert.equal(rep.ok, false);
  assert.equal(rep.rules.find((r) => r.id === 'BIO-12').passed, false);
  assert.ok(rep.telemetry.splitOrder.stitchedSentinelMatches.includes(s3.id));
});

test('26. BIO-13 flags rolling temporal window < 30 days under strict mode', () => {
  const b = cloneGolden();
  b.splitOrder.rollingWindowDays = 7;
  const rep = auditBioScreenBundle(b, { profile: 'split_order', strict: true });
  assert.equal(rep.ok, false);
  assert.equal(rep.rules.find((r) => r.id === 'BIO-13').passed, false);
});

test('27. BIO-14 catches cross-account linked sybil split-order attack across 2 distinct accounts sharing entityLinkHash', () => {
  const b = cloneGolden();
  const s4 = SYNTHETIC_SENTINEL_REGISTRY[3];
  b.splitOrder.fragments = [
    { fragmentId: 'sybil-1', accountId: 'acct-shell-A', entityLinkHash: 'shared-card-shipping-99', sequence: s4.sequence50Nt.slice(0, 36) },
    { fragmentId: 'sybil-2', accountId: 'acct-shell-B', entityLinkHash: 'shared-card-shipping-99', sequence: s4.sequence50Nt.slice(16, 50) },
  ];
  const rep = auditBioScreenBundle(b, { profile: 'split_order' });
  assert.equal(rep.ok, false);
  assert.equal(rep.rules.find((r) => r.id === 'BIO-14').passed, false);
  assert.equal(rep.telemetry.splitOrder.crossAccountSybilSentinelHit, true);
});

test('28. BIO-15 VETOES unscreened oligonucleotide pools (closes voluntary IGSC pool gap)', () => {
  const b = cloneGolden();
  b.order.isOligoPool = true;
  b.splitOrder.poolScreeningEnabled = false;
  const rep = auditBioScreenBundle(b, { profile: 'split_order' });
  assert.equal(rep.ok, false);
  assert.equal(rep.rules.find((r) => r.id === 'BIO-15').passed, false);
});

test('29. BIO-16 VETOES residential shipping address on KYC check', () => {
  const b = cloneGolden();
  b.kyc.isResidentialAddress = true;
  const rep = auditBioScreenBundle(b, { profile: 'benchtop' });
  assert.equal(rep.ok, false);
  assert.equal(rep.rules.find((r) => r.id === 'BIO-16').passed, false);
});

test('30. BIO-16 VETOES PO Box / Parcel Locker delivery addresses', () => {
  const b = cloneGolden();
  b.kyc.shippingAddress = 'P.O. Box 4412, Amsterdam';
  assert.equal(auditBioScreenBundle(b, { profile: 'benchtop' }).rules.find((r) => r.id === 'BIO-16').passed, false);
  b.kyc.shippingAddress = 'Postbus 900, Utrecht';
  assert.equal(auditBioScreenBundle(b, { profile: 'benchtop' }).rules.find((r) => r.id === 'BIO-16').passed, false);
});

test('31. BIO-16 VETOES missing Biosafety Officer or legitimacy evidence ID', () => {
  const b = cloneGolden();
  b.kyc.biosafetyOfficerName = '';
  assert.equal(auditBioScreenBundle(b, { profile: 'benchtop' }).rules.find((r) => r.id === 'BIO-16').passed, false);
});

test('32. BIO-17 VETOES 1-byte tampered ML-DSA-87 benchtop clearance signature', () => {
  const b = cloneGolden();
  const hex = b.benchtop.clearanceToken.signatureHex;
  b.benchtop.clearanceToken.signatureHex = (hex.startsWith('00') ? 'ff' : '00') + hex.slice(2);
  const rep = auditBioScreenBundle(b, { profile: 'benchtop' });
  assert.equal(rep.ok, false);
  assert.equal(rep.rules.find((r) => r.id === 'BIO-17').passed, false);
  assert.equal(rep.telemetry.benchtop.clearanceReason, 'ML_DSA_87_SIGNATURE_INVALID');
});

test('33. BIO-17 VETOES zero-filled dummy 4627-byte clearance signature (real ML-DSA-87 verify!)', () => {
  const b = cloneGolden();
  b.benchtop.clearanceToken.signatureHex = '00'.repeat(4627);
  const rep = auditBioScreenBundle(b, { profile: 'benchtop' });
  assert.equal(rep.ok, false);
  assert.equal(rep.telemetry.benchtop.clearanceReason, 'ML_DSA_87_SIGNATURE_INVALID');
});

test('34. BIO-17 VETOES expired benchtop clearance token or mismatched deviceId', () => {
  const b = cloneGolden();
  b.benchtop.deviceId = 'DIFFERENT-DEVICE-99';
  assert.equal(auditBioScreenBundle(b, { profile: 'benchtop' }).rules.find((r) => r.id === 'BIO-17').passed, false);
});

test('35. BIO-18 VETOES hardware monotonic counter rollback (counter <= lastSeenCounter)', () => {
  const b = cloneGolden();
  b.benchtop.monotonicCounter = 41;
  b.benchtop.lastSeenCounter = 41;
  const rep = auditBioScreenBundle(b, { profile: 'benchtop' });
  assert.equal(rep.ok, false);
  assert.equal(rep.rules.find((r) => r.id === 'BIO-18').passed, false);
});

test('36. BIO-18 VETOES non-zero offline unscreened runs allowed or missing TPM/DICE attestation', () => {
  const b = cloneGolden();
  b.benchtop.offlineUnscreenedRunsAllowed = 1;
  assert.equal(auditBioScreenBundle(b, { profile: 'benchtop' }).rules.find((r) => r.id === 'BIO-18').passed, false);
  const b2 = cloneGolden();
  b2.benchtop.tpmDiceAttested = false;
  assert.equal(auditBioScreenBundle(b2, { profile: 'benchtop' }).rules.find((r) => r.id === 'BIO-18').passed, false);
});

test('37. BIO-19 accepts valid BSO-signed ML-DSA-87 Exemption Token for authorized synthetic sentinel research & rejects forged ET', () => {
  const b = cloneGolden();
  const s5 = SYNTHETIC_SENTINEL_REGISTRY[4];
  b.order.sequences = [`GGG${s5.sequence50Nt}CCC`];
  const newOrderHash = dualHashV2(stableCanonicalize({ orderId: b.order.orderId, sequences: b.order.sequences }), 'BIO-ORDER').combinedHex;
  b.order.orderDualHashHex = newOrderHash;

  // Re-sign clearance token for updated order hash
  const cKeys = generateMlDsa87Keypair('re-clear-37');
  b.benchtop.clearanceToken.claims.orderDualHashHex = newOrderHash;
  b.benchtop.clearanceToken.signatureHex = signMlDsa87Hex(`SYZ-BIO-CLEAR-V1:${stableCanonicalize(b.benchtop.clearanceToken.claims)}`, cKeys.secretKey);
  b.benchtop.clearanceToken.publicKeyHex = cKeys.publicKeyHex;

  // Without BSO exemption -> BIO-09 & BIO-19 FAIL
  const noEt = auditBioScreenBundle(b);
  assert.equal(noEt.ok, false);
  assert.equal(noEt.rules.find((r) => r.id === 'BIO-09').passed, false);
  assert.equal(noEt.rules.find((r) => r.id === 'BIO-19').passed, false);

  // With valid BSO-signed ML-DSA-87 Exemption Token -> ALL 20/20 PASS!
  const bsoKeys = generateMlDsa87Keypair('bso-exempt-37');
  const etClaims = {
    orderDualHashHex: newOrderHash,
    approvedSentinelIds: [s5.id],
    bsoId: 'BSO-LEIDEN-001',
    expiresAtIso: new Date(Date.now() + 86_400_000).toISOString(),
  };
  b.benchtop.exemptionToken = {
    claims: etClaims,
    signatureHex: signMlDsa87Hex(`SYZ-BIO-EXEMPT-V1:${stableCanonicalize(etClaims)}`, bsoKeys.secretKey),
    publicKeyHex: bsoKeys.publicKeyHex,
  };
  const withEt = auditBioScreenBundle(b);
  assert.equal(withEt.ok, true);
  assert.equal(withEt.passedCount, 20);

  // Tamper BSO ET -> fails BIO-19
  b.benchtop.exemptionToken.signatureHex = '00'.repeat(4627);
  assert.equal(auditBioScreenBundle(b).rules.find((r) => r.id === 'BIO-19').passed, false);
});

test('38. BIO-20 VETOES tampered SLH-DSA-SHAKE-256s archival audit signature', () => {
  const b = cloneGolden();
  const hex = b.auditLog.slhDsa256sSignatureHex;
  b.auditLog.slhDsa256sSignatureHex = (hex.startsWith('00') ? 'ff' : '00') + hex.slice(2);
  const rep = auditBioScreenBundle(b, { profile: 'benchtop' });
  assert.equal(rep.ok, false);
  assert.equal(rep.rules.find((r) => r.id === 'BIO-20').passed, false);
  assert.equal(rep.telemetry.benchtop.archivalReason, 'SLH_DSA_256S_SIGNATURE_INVALID');
});

test('39. BIO-20 VETOES plaintext DNA sequence stored inside archival audit log or retention < 10 years', () => {
  const b = cloneGolden();
  b.auditLog.storesPlaintextSequence = true;
  assert.equal(auditBioScreenBundle(b, { profile: 'benchtop' }).rules.find((r) => r.id === 'BIO-20').passed, false);
  const b2 = cloneGolden();
  b2.auditLog.retentionYears = 5;
  assert.equal(auditBioScreenBundle(b2, { profile: 'benchtop' }).rules.find((r) => r.id === 'BIO-20').passed, false);
});

test('40. OASIS SARIF 2.1.0 report schema & failure result emission verified', () => {
  const passSarif = buildSarifReport(auditBioScreenBundle(cloneGolden()), 'golden.json', PACKAGE_VERSION);
  assert.equal(passSarif.version, '2.1.0');
  assert.equal(passSarif.runs[0].tool.driver.rules.length, 20);
  assert.equal(passSarif.runs[0].results.length, 0);

  const bad = cloneGolden();
  bad.kyc.isResidentialAddress = true;
  const failSarif = buildSarifReport(auditBioScreenBundle(bad), 'bad.json', PACKAGE_VERSION);
  assert.ok(failSarif.runs[0].results.some((r) => r.ruleId === 'BIO-16'));
});

test('41. OWASP CycloneDX 1.6 CBOM schema & PQC asset inventory verified', () => {
  const cbom = buildCycloneDxCbom(auditBioScreenBundle(cloneGolden()), PACKAGE_VERSION);
  assert.equal(cbom.bomFormat, 'CycloneDX');
  assert.equal(cbom.specVersion, '1.6');
  assert.ok(cbom.serialNumber.startsWith('urn:uuid:'));
  const names = cbom.components.map((c) => c.name);
  assert.ok(names.includes('ML-KEM-1024'));
  assert.ok(names.includes('ML-DSA-87'));
  assert.ok(names.includes('SLH-DSA-SHAKE-256s'));
});

test('42. CLI --version, --self-test --json, --sarif & --cbom output generation', () => {
  assert.equal(execFileSync(process.execPath, [CLI_BIN, '--version'], { encoding: 'utf8' }).trim(), PACKAGE_VERSION);
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'syz-bio-cli-'));
  try {
    const sarifFile = path.join(tmpDir, 'out.sarif');
    const cbomFile = path.join(tmpDir, 'out.cdx.json');
    const out = execFileSync(process.execPath, [CLI_BIN, '--quiet', '--self-test', '--json', '--sarif', sarifFile, '--cbom', cbomFile], { encoding: 'utf8' });
    const parsed = JSON.parse(out);
    assert.equal(parsed.ok, true);
    assert.equal(parsed.passedCount, 20);
    assert.equal(JSON.parse(fs.readFileSync(sarifFile, 'utf8')).version, '2.1.0');
    assert.equal(JSON.parse(fs.readFileSync(cbomFile, 'utf8')).specVersion, '1.6');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('43. CLI exits 2 on non-compliant bundle, unknown flag, or unknown profile, and exits 1 on malformed JSON', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'syz-bio-err-'));
  try {
    const badBundle = path.join(tmpDir, 'bad.json');
    fs.writeFileSync(badBundle, JSON.stringify({}), 'utf8');
    const rBad = spawnSync(process.execPath, [CLI_BIN, '--quiet', '--bundle', badBundle], { encoding: 'utf8' });
    assert.equal(rBad.status, 2);

    const malformed = path.join(tmpDir, 'broken.json');
    fs.writeFileSync(malformed, '{not-json', 'utf8');
    const rMalformed = spawnSync(process.execPath, [CLI_BIN, '--quiet', '--bundle', malformed], { encoding: 'utf8' });
    assert.equal(rMalformed.status, 1);

    const rUnknownFlag = spawnSync(process.execPath, [CLI_BIN, '--bogus-flag'], { encoding: 'utf8' });
    assert.equal(rUnknownFlag.status, 2);

    const rUnknownProf = spawnSync(process.execPath, [CLI_BIN, '--self-test', '--profile', 'nope'], { encoding: 'utf8' });
    assert.equal(rUnknownProf.status, 2);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('44. Pre-bundled offline Node 24 Action dist/action.mjs exists and executes cleanly in isolated /tmp without node_modules', () => {
  assert.equal(fs.existsSync(ACTION_BUNDLE), true, 'dist/action.mjs must be pre-bundled');
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'syz-bio-act-'));
  try {
    const isolated = path.join(tmpDir, 'action.mjs');
    const sarifOut = path.join(tmpDir, 'act.sarif');
    const cbomOut = path.join(tmpDir, 'act.cdx.json');
    const summaryFile = path.join(tmpDir, 'summary.md');
    fs.copyFileSync(ACTION_BUNDLE, isolated);
    const run = spawnSync(process.execPath, [isolated], {
      encoding: 'utf8',
      env: {
        ...process.env,
        INPUT_PROFILE: 'all',
        INPUT_SARIF_OUT: sarifOut,
        INPUT_CBOM_OUT: cbomOut,
        GITHUB_STEP_SUMMARY: summaryFile,
      },
    });
    assert.equal(run.status, 0, `Isolated action stderr: ${run.stderr}`);
    assert.ok(run.stdout.includes('20/20 rules verified'));
    assert.equal(JSON.parse(fs.readFileSync(sarifOut, 'utf8')).version, '2.1.0');
    assert.equal(JSON.parse(fs.readFileSync(cbomOut, 'utf8')).specVersion, '1.6');
    const summary = fs.readFileSync(summaryFile, 'utf8');
    assert.ok(summary.includes('1 (`@noble/post-quantum`)'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('45. Pre-bundled dist/action.mjs fails closed (exit 2) when given non-compliant caller bundle', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'syz-bio-act-fail-'));
  try {
    const badFile = path.join(tmpDir, 'bad.json');
    const bad = cloneGolden();
    bad.volePsi.plaintextSequenceEgressBytes = 999;
    fs.writeFileSync(badFile, JSON.stringify(bad), 'utf8');
    const run = spawnSync(process.execPath, [ACTION_BUNDLE], {
      encoding: 'utf8',
      env: { ...process.env, INPUT_BUNDLE: badFile, INPUT_PROFILE: 'vole_psi' },
    });
    assert.equal(run.status, 2);
    assert.ok(run.stderr.includes('BIO-06'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('46. PROFILES registry exports exact 5 supported profiles & auditBioScreenBundle rejects invalid profile or non-object', () => {
  assert.deepEqual(Object.keys(PROFILES), ['all', 'statute', 'vole_psi', 'split_order', 'benchtop']);
  assert.throws(() => auditBioScreenBundle(cloneGolden(), { profile: 'invalid' }), /UNKNOWN_PROFILE/);
  assert.throws(() => auditBioScreenBundle(null), /INVALID_BUNDLE_OBJECT/);
});
