/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Package #29 — Real NIST FIPS 203/204/205 PQC Primitives & Synthetic Sentinel Generator
 * Runtime Dependency: `@noble/post-quantum` (^0.8.0) + Node.js built-in `node:crypto`.
 *
 * Biosafety Invariant: Synthetic sentinel sequences are generated deterministically from
 * SHA3-512 hashes mapped to `{A, C, G, T}` — 100% synthetic and non-biological.
 */

import crypto from 'node:crypto';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { slh_dsa_shake_256s } from '@noble/post-quantum/slh-dsa.js';

export const FIPS_203_ML_KEM_1024_PK_BYTES = 1568;
export const FIPS_203_ML_KEM_1024_CT_BYTES = 1568;
export const FIPS_204_ML_DSA_87_PK_BYTES = 2592;
export const FIPS_204_ML_DSA_87_SIG_BYTES = 4627;
export const FIPS_205_SLH_DSA_256S_PK_BYTES = 64;
export const FIPS_205_SLH_DSA_256S_SIG_BYTES = 29792;

const BASES = ['A', 'C', 'G', 'T'];
const COMPLEMENT = { A: 'T', C: 'G', G: 'C', T: 'A' };

export function timingSafeHexEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  if (a.length === 0 || a.length !== b.length) return false;
  const bufA = Buffer.from(a.toLowerCase(), 'utf8');
  const bufB = Buffer.from(b.toLowerCase(), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function stableCanonicalize(v) {
  if (v === null || typeof v !== 'object') return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(stableCanonicalize).join(',')}]`;
  return `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${stableCanonicalize(v[k])}`).join(',')}}`;
}

export function dualHashV2(input, domain = 'SYZ-BIO-SHIELD-V1') {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(String(input), 'utf8');
  const sha512Hex = crypto
    .createHash('sha512')
    .update(`SYZYGY-V2-SHA2:${domain}:`, 'utf8')
    .update(buf)
    .digest('hex');
  const sha3_512Hex = crypto
    .createHash('sha3-512')
    .update(`SYZYGY-V2-SHA3:${domain}:`, 'utf8')
    .update(buf)
    .digest('hex');
  return {
    algorithm: 'SHA-512||SHA3-512',
    domain,
    sha512Hex,
    sha3_512Hex,
    combinedHex: `${sha512Hex}${sha3_512Hex}`,
  };
}

export function deterministicSeed(label, length) {
  const out = new Uint8Array(length);
  let offset = 0;
  let counter = 0;
  while (offset < length) {
    const h = crypto.createHash('sha3-512').update(`SYZ-BIO-SEED-V1:${label}:${counter++}`, 'utf8').digest();
    const take = Math.min(h.length, length - offset);
    out.set(h.subarray(0, take), offset);
    offset += take;
  }
  return out;
}

/**
 * Generates a deterministic 50-nt synthetic non-biological sentinel sequence from SHA3-512.
 * Guaranteed 100% synthetic — never derived from any biological organism.
 */
export function generateSyntheticSentinel50Nt(index) {
  const id = `SYZ-SENTINEL-50NT-${String(index).padStart(3, '0')}`;
  const digest = crypto.createHash('sha3-512').update(`SYZYGY-NONBIOLOGICAL-SYNTHETIC-SENTINEL:${id}`, 'utf8').digest();
  let seq = '';
  for (let i = 0; seq.length < 50; i++) {
    const byte = digest[i % digest.length];
    seq += BASES[(byte >> 6) & 3];
    if (seq.length < 50) seq += BASES[(byte >> 4) & 3];
    if (seq.length < 50) seq += BASES[(byte >> 2) & 3];
    if (seq.length < 50) seq += BASES[byte & 3];
  }
  return { id, sequence50Nt: seq, syntheticOnly: true };
}

export function reverseComplement(seq) {
  const upper = String(seq || '').toUpperCase();
  let out = '';
  for (let i = upper.length - 1; i >= 0; i--) {
    out += COMPLEMENT[upper[i]] || 'N';
  }
  return out;
}

export function canonicalKmer(kmer) {
  const fwd = String(kmer || '').toUpperCase();
  const rev = reverseComplement(fwd);
  return fwd <= rev ? fwd : rev;
}

export function verifyMlKem1024Handshake(seedLabel = 'vole-psi-transport') {
  const { publicKey, secretKey } = ml_kem1024.keygen(deterministicSeed(seedLabel, 64));
  const { cipherText, sharedSecret } = ml_kem1024.encapsulate(publicKey);
  const decapsulated = ml_kem1024.decapsulate(cipherText, secretKey);
  const matched =
    publicKey.length === FIPS_203_ML_KEM_1024_PK_BYTES &&
    cipherText.length === FIPS_203_ML_KEM_1024_CT_BYTES &&
    decapsulated.length === 32 &&
    crypto.timingSafeEqual(Buffer.from(sharedSecret), Buffer.from(decapsulated));
  return {
    verified: matched,
    publicKeyBytes: publicKey.length,
    cipherTextBytes: cipherText.length,
    sharedSecretBytes: decapsulated.length,
  };
}

export function generateMlDsa87Keypair(seedLabel) {
  const seed = seedLabel ? deterministicSeed(seedLabel, 32) : new Uint8Array(crypto.randomBytes(32));
  const { publicKey, secretKey } = ml_dsa87.keygen(seed);
  return {
    publicKey: new Uint8Array(publicKey),
    secretKey: new Uint8Array(secretKey),
    publicKeyHex: Buffer.from(publicKey).toString('hex'),
  };
}

export function signMlDsa87Hex(messageStr, secretKey) {
  const sig = ml_dsa87.sign(Buffer.from(String(messageStr), 'utf8'), new Uint8Array(secretKey));
  return Buffer.from(sig).toString('hex');
}

export function verifyMlDsa87Hex(messageStr, signatureHex, publicKeyHex) {
  if (typeof signatureHex !== 'string' || typeof publicKeyHex !== 'string') return false;
  if (!/^[0-9a-fA-F]+$/.test(signatureHex) || !/^[0-9a-fA-F]+$/.test(publicKeyHex)) return false;
  const sig = Buffer.from(signatureHex, 'hex');
  const pk = Buffer.from(publicKeyHex, 'hex');
  if (sig.length !== FIPS_204_ML_DSA_87_SIG_BYTES || pk.length !== FIPS_204_ML_DSA_87_PK_BYTES) return false;
  try {
    return ml_dsa87.verify(new Uint8Array(sig), Buffer.from(String(messageStr), 'utf8'), new Uint8Array(pk));
  } catch {
    return false;
  }
}

export function generateSlhDsa256sKeypair(seedLabel) {
  const seed = seedLabel ? deterministicSeed(seedLabel, 96) : new Uint8Array(crypto.randomBytes(96));
  const { publicKey, secretKey } = slh_dsa_shake_256s.keygen(seed);
  return {
    publicKey: new Uint8Array(publicKey),
    secretKey: new Uint8Array(secretKey),
    publicKeyHex: Buffer.from(publicKey).toString('hex'),
  };
}

export function signSlhDsa256sHex(messageStr, secretKey) {
  const sig = slh_dsa_shake_256s.sign(Buffer.from(String(messageStr), 'utf8'), new Uint8Array(secretKey));
  return Buffer.from(sig).toString('hex');
}

export function verifySlhDsa256sHex(messageStr, signatureHex, publicKeyHex) {
  if (typeof signatureHex !== 'string' || typeof publicKeyHex !== 'string') return false;
  if (!/^[0-9a-fA-F]+$/.test(signatureHex) || !/^[0-9a-fA-F]+$/.test(publicKeyHex)) return false;
  const sig = Buffer.from(signatureHex, 'hex');
  const pk = Buffer.from(publicKeyHex, 'hex');
  if (sig.length !== FIPS_205_SLH_DSA_256S_SIG_BYTES || pk.length !== FIPS_205_SLH_DSA_256S_PK_BYTES) return false;
  try {
    return slh_dsa_shake_256s.verify(new Uint8Array(sig), Buffer.from(String(messageStr), 'utf8'), new Uint8Array(pk));
  } catch {
    return false;
  }
}
