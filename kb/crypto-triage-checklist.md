# Cryptography triage and verification checklist
tags: crypto rsa aes ecc prng hash math

- Read the full challenge source (`workspace.inspect`) and write down the
  exact mathematical equations, moduli, key sizes, padding/mode, nonce/IV
  lifecycle, and oracle interface before writing solver code.
- Check for structural weaknesses first: nonce/IV reuse, predictable PRNG
  seeding, small exponents or shared factors, padding oracles, linear/affine
  relations, ECB block interchange, or length-extension conditions.
- Prototype and validate the algebraic recovery locally in `workbench.run`
  against freshly generated synthetic test keys/plaintexts before running
  against the live service or full ciphertext.
- Verify recovered secrets deterministically by re-encrypting or checking
  hash/signature consistency rather than guessing from partial plaintext.
