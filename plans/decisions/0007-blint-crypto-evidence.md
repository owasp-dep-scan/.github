# 0007. Evidence rules for blint's cryptography inventory

Status: proposed, 2026-12-03. Plans: [blint-crypto-inventory.md](../blint-crypto-inventory.md).

## Context

A cryptography inventory is read by people planning a post-quantum migration and by dep-scan and cdxgen audit rules. A wrong entry costs more than a missing one: an organisation that is told a firmware image uses RSA spends effort finding it, and an inventory full of AES entries for every vectorised `memcpy` is ignored. Published binary crypto detectors show both failure modes. Bitwise-ratio heuristics are described by the "Where's Crypto?" authors as highly prone to false positives on embedded code, constant scanners attribute shared constants to the wrong algorithm, and the ACSAC 2024 reproduction study found that several tools reported nothing in OpenSSL 3.3.1. blint's current `has_crypto_call` flag and `CRYPTO_BEHAVIOR` review have the first problem, and its constant scan has the second.

## Decision

1. **Evidence has a kind and a strength.** Every piece of evidence is recorded with its kind (symbol or import, library version, call-site argument, constant table, constant set in immediates, hardware instruction) and its strength: it names an algorithm, it names a family, or it is a hint. The strength of each hardware instruction and each constant follows the research tables in the plan.
2. **A CBOM asset needs evidence that names it.** An algorithm asset is emitted only from evidence that names the algorithm, or names the family together with the fact that resolves it (an s390x function code, a RISC-V element width, a second constant that disambiguates a shared IV). Hints add weight and appear in the metadata, never in the CBOM on their own.
3. **Nothing is guessed.** A parameter set, key size, curve, mode or padding is recorded only when the evidence shows it. A FIPS certification level is recorded only for an identified module whose version has a known certificate. `executionEnvironment` is never set to `hardware` because a CPU instruction was used.
4. **Checksums and encodings are not cryptography.** CRC, Adler and the Base64 and Base32 alphabets are reported separately and never become CBOM assets.
5. **Facts, not policy.** The CBOM states family, parameters and security levels. Whether an algorithm is weak, deprecated or compliant with a profile such as CNSA 2.0 is decided by dep-scan and cdxgen rules from those facts, not by blint.
6. **Precision gate.** On the cryptography corpus, precision per (binary, algorithm) is at least 95% on stripped builds of every architecture claimed, and an asset found in a hard negative fails the change. Misuse findings follow [0006](0006-blint-memsafe-precision-first.md).
7. **Same identity as cdxgen.** Assets are named and leveled the way cdxgen names and levels them, so that the two tools' inventories of the same system merge into one set of components.

## Consequences

Some real cryptography will be missing from the inventory until enough evidence is found for it, and the documentation says so with measured recall per evidence kind. The inventory blint produces can be trusted enough to plan a migration from, and its evidence kinds let a reader see why each entry is there.
