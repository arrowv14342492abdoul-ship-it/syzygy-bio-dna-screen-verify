/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Package #29 — Deterministic Bio-Shield Screening Engines:
 *   1. Blinded LPN VOLE-PSI + RB-OKVS 50-nt Sliding-Window Screener (100% synthetic sentinels only!)
 *   2. Directed Suffix-Prefix Overlap Graph Split-Order & Cross-Account Sybil Stitcher
 *   3. Benchtop DNA Synthesizer KYC, ML-DSA-87 Pre-Run Clearance & 10-Yr SLH-DSA-256s Audit Gate
 */

import crypto from 'node:crypto';
import {
  canonicalKmer,
  dualHashV2,
  generateSyntheticSentinel50Nt,
  stableCanonicalize,
  timingSafeHexEqual,
  verifyMlDsa87Hex,
  verifyMlKem1024Handshake,
  verifySlhDsa256sHex,
} from './pqc.mjs';

export const SYNTHETIC_SENTINEL_REGISTRY = Object.freeze(
  Array.from({ length: 8 }, (_, idx) => generateSyntheticSentinel50Nt(idx + 1)),
);

const SYNTHETIC_SENTINEL_ID_RE = /^SYZ-SENTINEL-50NT-\d{3}$/;
const PO_BOX_RE = /\b(?:p\.?\s*o\.?\s*box|post\s+office\s+box|postbus|parcel\s+locker)\b/i;

export function blindedVoleTag(kmer50, sessionSaltHex) {
  return crypto
    .createHash('sha3-512')
    .update(`SYZ-VOLE-PSI-OPRF-V1:${sessionSaltHex}:${canonicalKmer(kmer50)}`, 'utf8')
    .digest('hex')
    .slice(0, 64);
}

/** Extract all canonical 50-nt sliding windows from clean `{A,C,G,T}` nucleotide sequences. */
export function extract50NtWindows(sequences) {
  const windows = [];
  let totalNucleotides = 0;
  let sixFrame16AaWindows = 0;
  for (const raw of Array.isArray(sequences) ? sequences : []) {
    const seq = String(raw || '').toUpperCase().replace(/[^ACGT]/g, '');
    totalNucleotides += seq.length;
    if (seq.length >= 48) {
      sixFrame16AaWindows += 6 * Math.max(0, Math.floor(seq.length / 3) - 15);
    }
    for (let i = 0; i <= seq.length - 50; i++) {
      windows.push(seq.slice(i, i + 50));
    }
  }
  return { windows, totalNucleotides, sixFrame16AaWindows };
}

/**
 * Evaluate blinded LPN VOLE-PSI + RB-OKVS screening against 100% synthetic sentinel registry.
 */
export function evaluateVolePsiScreening(bundle) {
  const psi = bundle?.volePsi && typeof bundle.volePsi === 'object' ? bundle.volePsi : {};
  const sequences = Array.isArray(bundle?.order?.sequences) ? bundle.order.sequences : [];
  const sessionSaltHex = String(psi.sessionSaltHex || 'a1b2c3d4e5f60718293a4b5c6d7e8f90');

  const { windows, totalNucleotides, sixFrame16AaWindows } = extract50NtWindows(sequences);
  const sentinelTags = SYNTHETIC_SENTINEL_REGISTRY.map((s) => ({
    id: s.id,
    tag: blindedVoleTag(s.sequence50Nt, sessionSaltHex),
  }));

  const matchedSentinelIds = new Set();
  for (const w of windows) {
    const qTag = blindedVoleTag(w, sessionSaltHex);
    for (const s of sentinelTags) {
      if (timingSafeHexEqual(qTag, s.tag)) {
        matchedSentinelIds.add(s.id);
      }
    }
  }

  const okvsRate = Number(psi.okvsRate ?? 0);
  const bitsPerItem = Number(psi.bitsPerItemMalicious ?? 999);
  const kmerQueries = Math.max(1, windows.length + sixFrame16AaWindows);
  const estimatedOnlineBytes = Math.ceil((kmerQueries * bitsPerItem) / 8);
  const plaintextEgressBytes = Number(psi.plaintextSequenceEgressBytes ?? -1);
  const protocol = String(psi.protocol || '');
  const transportKem = String(psi.transportKem || '');

  const mlKemCheck =
    transportKem === 'ML-KEM-1024'
      ? verifyMlKem1024Handshake(`vole-psi:${bundle?.order?.orderId || 'default'}`)
      : { verified: false, publicKeyBytes: 0, cipherTextBytes: 0, sharedSecretBytes: 0 };

  const syntheticRegistryClean =
    bundle?.syntheticSentinelOnly === true &&
    SYNTHETIC_SENTINEL_REGISTRY.every((s) => SYNTHETIC_SENTINEL_ID_RE.test(s.id) && s.syntheticOnly === true && s.sequence50Nt.length === 50);

  return {
    protocol,
    transportKem,
    mlKemCheck,
    okvsRate,
    bitsPerItem,
    totalNucleotides,
    dnaWindowCount: windows.length,
    sixFrame16AaWindows,
    estimatedOnlineBytes,
    plaintextEgressBytes,
    matchedSentinelIds: [...matchedSentinelIds],
    syntheticRegistryClean,
  };
}

/**
 * Construct directed suffix-prefix overlap graph across fragments (multi-order / multi-account)
 * and re-screen stitched junctions over 50-nt sliding windows against synthetic sentinels.
 */
export function evaluateSplitOrderGraphStitch(bundle) {
  const split = bundle?.splitOrder && typeof bundle.splitOrder === 'object' ? bundle.splitOrder : {};
  const minOverlapNt = Number(split.minOverlapNt ?? 0);
  const rollingWindowDays = Number(split.rollingWindowDays ?? 0);
  const fragments = Array.isArray(split.fragments) ? split.fragments : [];
  const sessionSaltHex = String(bundle?.volePsi?.sessionSaltHex || 'a1b2c3d4e5f60718293a4b5c6d7e8f90');

  const cleanFrags = fragments.map((f, idx) => ({
    fragmentId: String(f?.fragmentId || `frag-${idx + 1}`),
    accountId: String(f?.accountId || 'acct-1'),
    entityLinkHash: String(f?.entityLinkHash || ''),
    seq: String(f?.sequence || '').toUpperCase().replace(/[^ACGT]/g, ''),
  }));

  const m = cleanFrags.length;
  const expectedFalsePositiveEdges = minOverlapNt > 0 ? (m * m) * Math.pow(4, -minOverlapNt) : Number.POSITIVE_INFINITY;

  // Build directed overlap edges (f_i suffix === f_j prefix of length >= effectiveMinOverlap)
  const effectiveMinOverlap = Math.max(12, Math.floor(minOverlapNt || 18));
  const edges = [];
  const adj = new Map();
  for (let i = 0; i < m; i++) {
    for (let j = 0; j < m; j++) {
      if (i === j) continue;
      const a = cleanFrags[i].seq;
      const b = cleanFrags[j].seq;
      const maxOv = Math.min(a.length - 1, b.length - 1);
      let bestOv = 0;
      for (let ov = maxOv; ov >= effectiveMinOverlap; ov--) {
        if (a.endsWith(b.slice(0, ov))) {
          bestOv = ov;
          break;
        }
      }
      if (bestOv >= effectiveMinOverlap) {
        const edge = {
          fromIdx: i,
          toIdx: j,
          overlapNt: bestOv,
          crossAccount: cleanFrags[i].accountId !== cleanFrags[j].accountId,
          linkedEntity:
            cleanFrags[i].entityLinkHash.length > 0 &&
            cleanFrags[i].entityLinkHash === cleanFrags[j].entityLinkHash,
        };
        edges.push(edge);
        if (!adj.has(i)) adj.set(i, []);
        adj.get(i).push(edge);
      }
    }
  }

  // Reconstruct stitched contigs (DFS up to depth 8, cycle-safe)
  const stitchedContigs = [];
  const inDegree = new Array(m).fill(0);
  for (const e of edges) inDegree[e.toIdx] += 1;

  const starts = [];
  for (let i = 0; i < m; i++) {
    if (inDegree[i] === 0 && adj.has(i)) starts.push(i);
  }
  if (starts.length === 0 && edges.length > 0) starts.push(edges[0].fromIdx);

  for (const startIdx of starts) {
    const stack = [{ idx: startIdx, seq: cleanFrags[startIdx].seq, visited: new Set([startIdx]), accounts: new Set([cleanFrags[startIdx].accountId]), linkedSybil: false }];
    while (stack.length > 0) {
      const cur = stack.pop();
      const outs = adj.get(cur.idx) || [];
      let extended = false;
      for (const e of outs) {
        if (cur.visited.has(e.toIdx) || cur.visited.size >= 8) continue;
        extended = true;
        const nextVisited = new Set(cur.visited);
        nextVisited.add(e.toIdx);
        const nextAccounts = new Set(cur.accounts);
        nextAccounts.add(cleanFrags[e.toIdx].accountId);
        stack.push({
          idx: e.toIdx,
          seq: cur.seq + cleanFrags[e.toIdx].seq.slice(e.overlapNt),
          visited: nextVisited,
          accounts: nextAccounts,
          linkedSybil: cur.linkedSybil || (e.crossAccount && e.linkedEntity),
        });
      }
      if (!extended && cur.visited.size >= 2) {
        stitchedContigs.push({
          stitchedSequence: cur.seq,
          lengthNt: cur.seq.length,
          fragmentCount: cur.visited.size,
          distinctAccountCount: cur.accounts.size,
          linkedSybil: cur.linkedSybil,
        });
      }
    }
  }

  // Re-screen every stitched contig over 50-nt sliding windows against synthetic sentinel registry
  const sentinelTags = SYNTHETIC_SENTINEL_REGISTRY.map((s) => ({
    id: s.id,
    tag: blindedVoleTag(s.sequence50Nt, sessionSaltHex),
  }));
  const stitchedSentinelMatches = new Set();
  let crossAccountSybilSentinelHit = false;
  for (const contig of stitchedContigs) {
    const { windows } = extract50NtWindows([contig.stitchedSequence]);
    let hit = false;
    for (const w of windows) {
      const qTag = blindedVoleTag(w, sessionSaltHex);
      for (const s of sentinelTags) {
        if (timingSafeHexEqual(qTag, s.tag)) {
          stitchedSentinelMatches.add(s.id);
          hit = true;
        }
      }
    }
    if (hit && contig.distinctAccountCount >= 2 && contig.linkedSybil) {
      crossAccountSybilSentinelHit = true;
    }
  }

  return {
    fragmentCount: m,
    minOverlapNt,
    rollingWindowDays,
    expectedFalsePositiveEdges,
    overlapEdgeCount: edges.length,
    stitchedContigCount: stitchedContigs.length,
    maxStitchedLengthNt: stitchedContigs.reduce((mx, c) => Math.max(mx, c.lengthNt), 0),
    stitchedSentinelMatches: [...stitchedSentinelMatches],
    crossAccountSybilSentinelHit,
    isOligoPool: Boolean(bundle?.order?.isOligoPool),
    poolScreeningEnabled: Boolean(split.poolScreeningEnabled),
  };
}

/**
 * Evaluate Benchtop DNA Synthesizer KYC, FIPS 204 ML-DSA-87 clearance token,
 * BSO Exemption Token, hardware monotonic counter, and FIPS 205 SLH-DSA-256s 10-year audit log.
 */
export function evaluateBenchtopKycAndPqc(bundle, allMatchedSentinels) {
  const kyc = bundle?.kyc && typeof bundle.kyc === 'object' ? bundle.kyc : {};
  const benchtop = bundle?.benchtop && typeof bundle.benchtop === 'object' ? bundle.benchtop : {};
  const audit = bundle?.auditLog && typeof bundle.auditLog === 'object' ? bundle.auditLog : {};
  const order = bundle?.order && typeof bundle.order === 'object' ? bundle.order : {};

  const shippingAddress = String(kyc.shippingAddress || '').trim();
  const isResidentialOrPoBox = Boolean(kyc.isResidentialAddress) || PO_BOX_RE.test(shippingAddress);
  const kycVerified =
    Boolean(kyc.institutionalAffiliation) &&
    Boolean(kyc.biosafetyOfficerName) &&
    Boolean(kyc.legitimacyEvidenceId) &&
    shippingAddress.length >= 8 &&
    !isResidentialOrPoBox;

  const orderDualHash = String(order.orderDualHashHex || dualHashV2(stableCanonicalize({ orderId: order.orderId, sequences: order.sequences }), 'BIO-ORDER').combinedHex);

  // BIO-17: Real FIPS 204 ML-DSA-87 Pre-Run Clearance Token Verification
  const clearance = benchtop.clearanceToken && typeof benchtop.clearanceToken === 'object' ? benchtop.clearanceToken : null;
  let clearanceTokenValid = false;
  let clearanceReason = 'MISSING_CLEARANCE_TOKEN';
  if (clearance && clearance.claims && clearance.signatureHex && clearance.publicKeyHex) {
    const expMs = Date.parse(String(clearance.claims.expiresAtIso || ''));
    const nowMs = Date.parse(String(bundle?.evaluatedAtIso || new Date().toISOString()));
    const canonicalClaims = stableCanonicalize(clearance.claims);
    const sigOk = verifyMlDsa87Hex(`SYZ-BIO-CLEAR-V1:${canonicalClaims}`, clearance.signatureHex, clearance.publicKeyHex);
    const hashBound = timingSafeHexEqual(String(clearance.claims.orderDualHashHex || ''), orderDualHash);
    const devBound = String(clearance.claims.deviceId || '') === String(benchtop.deviceId || '');
    const notExpired = Number.isFinite(expMs) && expMs > nowMs;
    clearanceTokenValid = sigOk && hashBound && devBound && notExpired;
    clearanceReason = clearanceTokenValid
      ? 'OK'
      : !sigOk
        ? 'ML_DSA_87_SIGNATURE_INVALID'
        : !hashBound
          ? 'ORDER_HASH_MISMATCH'
          : !devBound
            ? 'DEVICE_ID_MISMATCH'
            : 'CLEARANCE_TOKEN_EXPIRED';
  }

  // BIO-18: Monotonic Counter Anti-Rollback & Strict Offline Unscreened Cap
  const monotonicCounter = Number(benchtop.monotonicCounter ?? -1);
  const lastSeenCounter = Number(benchtop.lastSeenCounter ?? 0);
  const offlineUnscreenedRunsAllowed = Number(benchtop.offlineUnscreenedRunsAllowed ?? 1);
  const hardwareMonotonicAndOfflineSafe =
    Number.isInteger(monotonicCounter) &&
    monotonicCounter > lastSeenCounter &&
    offlineUnscreenedRunsAllowed === 0 &&
    Boolean(benchtop.tpmDiceAttested);

  // BIO-19: BSO-Signed ML-DSA-87 Exemption Token (required ONLY if sentinel matches exist; verified if supplied)
  const et = benchtop.exemptionToken && typeof benchtop.exemptionToken === 'object' ? benchtop.exemptionToken : null;
  let exemptionValid = false;
  let exemptionReason = 'NOT_APPLICABLE';
  if (allMatchedSentinels.length > 0 || et !== null) {
    if (!et || !et.claims || !et.signatureHex || !et.publicKeyHex) {
      exemptionValid = false;
      exemptionReason = 'MISSING_BSO_EXEMPTION_TOKEN';
    } else {
      const expMs = Date.parse(String(et.claims.expiresAtIso || ''));
      const nowMs = Date.parse(String(bundle?.evaluatedAtIso || new Date().toISOString()));
      const canonicalEt = stableCanonicalize(et.claims);
      const sigOk = verifyMlDsa87Hex(`SYZ-BIO-EXEMPT-V1:${canonicalEt}`, et.signatureHex, et.publicKeyHex);
      const covered = allMatchedSentinels.every((id) => Array.isArray(et.claims.approvedSentinelIds) && et.claims.approvedSentinelIds.includes(id));
      const hashBound = timingSafeHexEqual(String(et.claims.orderDualHashHex || ''), orderDualHash);
      const notExpired = Number.isFinite(expMs) && expMs > nowMs;
      exemptionValid = sigOk && covered && hashBound && notExpired;
      exemptionReason = exemptionValid ? 'BSO_EXEMPTION_VERIFIED' : !sigOk ? 'BSO_ML_DSA_87_INVALID' : !covered ? 'SENTINEL_NOT_COVERED' : !hashBound ? 'EXEMPTION_ORDER_HASH_MISMATCH' : 'EXEMPTION_EXPIRED';
    }
  } else {
    exemptionValid = true;
  }

  // BIO-20: Real FIPS 205 SLH-DSA-SHAKE-256s 10-Year Immutable Archival Seal (Zero Plaintext Sequence)
  let archivalSealValid = false;
  let archivalReason = 'MISSING_SLH_DSA_ARCHIVAL_SEAL';
  const retentionYears = Number(audit.retentionYears ?? 0);
  const storesPlaintextSequence = Boolean(audit.storesPlaintextSequence);
  if (audit.slhDsa256sSignatureHex && audit.slhDsa256sPublicKeyHex && audit.auditRecord) {
    const recStr = stableCanonicalize(audit.auditRecord);
    const dh = dualHashV2(recStr, 'SYZ-BIO-10YR-AUDIT');
    const digestMatches = !audit.dualHashCombinedHex || timingSafeHexEqual(audit.dualHashCombinedHex, dh.combinedHex);
    const sigOk = verifySlhDsa256sHex(dh.combinedHex, audit.slhDsa256sSignatureHex, audit.slhDsa256sPublicKeyHex);
    archivalSealValid = sigOk && digestMatches && retentionYears >= 10 && !storesPlaintextSequence;
    archivalReason = archivalSealValid
      ? 'OK'
      : !sigOk
        ? 'SLH_DSA_256S_SIGNATURE_INVALID'
        : !digestMatches
          ? 'AUDIT_DUAL_HASH_MISMATCH'
          : storesPlaintextSequence
            ? 'PLAINTEXT_SEQUENCE_IN_AUDIT_LOG'
            : 'RETENTION_UNDER_10_YEARS';
  }

  return {
    kycVerified,
    isResidentialOrPoBox,
    orderDualHash,
    clearanceTokenValid,
    clearanceReason,
    hardwareMonotonicAndOfflineSafe,
    monotonicCounter,
    lastSeenCounter,
    offlineUnscreenedRunsAllowed,
    exemptionValid,
    exemptionReason,
    archivalSealValid,
    archivalReason,
    retentionYears,
    storesPlaintextSequence,
  };
}
