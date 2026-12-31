# Contributing to `@syzygy-pqc/bio-dna-screen-verify`

1. Fork the repository and create a feature branch.
2. Keep runtime dependencies strictly limited to `@noble/post-quantum` (`deps=1`).
3. **Strict Biosafety Invariant:** Never commit, test, or reference real biological pathogen or toxin nucleotide/amino-acid sequences. All tests and fixtures MUST use deterministic synthetic sentinel strings (`SYZ-SENTINEL-50NT-*`).
4. Run `yarn test` (`node --test test/bio-verify.test.mjs`) and `node bin/bio-verify.mjs --self-test` before opening a pull request.
5. Use `yarn` or `npm exec` exclusively for local binary execution in scripts, documentation, and workflows.
