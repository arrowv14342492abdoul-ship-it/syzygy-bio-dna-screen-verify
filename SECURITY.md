# Security Policy — `@syzygy-pqc/bio-dna-screen-verify`

## Supported Versions

`@syzygy-pqc/bio-dna-screen-verify` is maintained under the Apache-2.0 open-source license by **Syzygy Holdings B.V. (Standalone EU Entity · Netherlands)** and **Syzygy Defense, Inc. (Independent Standalone US Entity)**.

| Version | Supported | Notes |
| :--- | :--- | :--- |
| `1.0.x` | Yes | Current production release: 20 deterministic fail-closed rules (`BIO-01`..`BIO-20`), real FIPS 203 `ML-KEM-1024`, FIPS 204 `ML-DSA-87`, and FIPS 205 `SLH-DSA-SHAKE-256s` via `@noble/post-quantum`, OASIS SARIF 2.1.0 & CycloneDX 1.6 CBOM |
| `< 1.0.0` | No | Upgrade to `1.0.0` or later |

## Biosafety, Cryptographic & Supply-Chain Guarantees

1. **Strict Defensive Synthetic-Sentinel-Only Boundary**: This package stores, bundles, and screens exclusively against **100% synthetic, deterministic, non-biological sentinel k-mers (`SYZ-SENTINEL-50NT-*`)** derived from `SHA3-512` over `{A, C, G, T}`. **Zero real pathogen, toxin, or regulated biological sequences** exist anywhere in this repository or published npm tarball.
2. **Single Audited PQC Dependency (`deps=1`)**: Uses strictly `@noble/post-quantum` (`^0.8.0`) plus Node.js (`>=22`) built-ins (`node:crypto`, `node:fs`, `node:path`) for portable NIST FIPS 203/204/205 verification.
3. **Zero Plaintext Pharma IP Egress**: Operates 100% offline with zero telemetry and enforces blinded LPN `VOLE-PSI` / `RB-OKVS` screening so customer therapeutic sequences never leave plaintext.
4. **Constant-Time Digest Comparisons**: All `SHA-512`, `SHA3-512`, and blinded PRF tag comparisons use `crypto.timingSafeEqual`.
5. **Pre-Bundled Offline Node 24 Action (`dist/action.mjs`)**: Bundles `@noble/post-quantum` directly so GitHub Actions runners execute offline without external installs.

## Reporting a Vulnerability

1. **Do NOT open a public GitHub issue** for unpatched security vulnerabilities or screening bypasses.
2. Submit a private report via **GitHub Security Advisories** at:
   `https://github.com/arrowv14342492abdoul-ship-it/syzygy-bio-dna-screen-verify/security/advisories/new`
   or email `security@syzygy-pqc.eu`.
3. Include affected `@syzygy-pqc/bio-dna-screen-verify` version, Node.js version, affected rule ID (`BIO-01`..`BIO-20`), and a minimal **synthetic-sentinel-only** JSON reproduction bundle (never submit real pathogen sequences or proprietary customer DNA).
4. Target SLA: acknowledgment within **48 hours**; verified patch + regression tests within **7 days** for critical findings.
