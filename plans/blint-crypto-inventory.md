# blint cryptography: identification and CBOM

| | |
| --- | --- |
| Epic | https://github.com/owasp-dep-scan/blint/issues/345 |
| Owner | @prabhu |
| AI use | Auto |
| Corpus | a cryptography tier built under D8, beside [blint-memsafe.corpus.json](blint-memsafe.corpus.json) |
| Decisions | [0005 structured decoder](decisions/0005-blint-structured-decoder.md), [0007 crypto evidence](decisions/0007-blint-crypto-evidence.md) |

## Why

On 2 December 2026 the ONCD, NSA and CISA asked owners of systems to accelerate the move to post-quantum cryptography, and every guidance document since NIST IR 8547 (final, 27 October 2026) starts with the same step: find where cryptography is used. For source code, cdxgen builds a CycloneDX cryptographic bill of materials (CBOM). For the binaries and firmware an organisation runs, the machine code is often the only evidence, and no open-source CBOM producer reads it: CBOMkit works on source, and cbomkit-theia reads certificates, keys and configuration files, not executables.

blint should be that producer. It already parses every format and disassembles every architecture this needs, names calls to imported functions, and has a small constant scan. What it has today falls short in five ways:

- **No CBOM.** `cryptoProperties` exists in blint's generated CycloneDX 1.7 model, but nothing emits a `cryptographic-asset` component; the constant scan's result is read only by the implant reviews.
- **The constant scan is narrow.** It runs only for PE images, only over sections named `.rdata`, `.data`, `.text` and `.rodata`, only in little-endian byte order, and only on contiguous bytes. Constants that the compiler turns into instruction immediates are never seen, which is why every constant scanner in the ACSAC 2024 reproduction study missed MD5 at `-O2`. Shared constants are attributed to one algorithm (the SHA-256 IV is also the BLAKE2s and BLAKE3 IV), and CRC-32 and Base64 sit in the same list as SHA-256.
- **The instruction flag is a substring match.** `has_crypto_call` searches the whole assembly text for names from `CRYPTO_INDICATORS`, which includes generic SIMD (`vpxor`, `vpaddd`, `pshufb`, `pmaddwd`) that any vectorised `memset` or codec uses, a mnemonic that does not exist (`npxor`), and drops every entry shorter than four characters. It leaves out the AArch64, ARM32, RISC-V, PowerPC and s390x crypto instructions, and it never says which algorithm.
- **Some crypto instructions are not decoded at all.** nyxstone's ARM32 instances use armv7 triples without `+v8`, so no ARMv8 AES, SHA or `vmull.p64` instruction decodes in ARM or Thumb state. RISC-V lacks `+zvksed,+zvkg` (vector SM4 and GHASH). s390x gets no CPU, so every CPACF instruction from Message-Security-Assist 3 to 9 (`kma`, `kdsa`, `prno`, `kmctr` and others) fails. MIPS never uses the Octeon CPU, so Octeon COP2 crypto fails. The operand model also leaves the AArch64 SHA instructions, `sha256rnds2` and VAES as not parsed.
- **Libraries and APIs are partly covered.** OpenSSL, BoringSSL and NSS are recognised; wolfSSL, Mbed TLS, libsodium, AWS-LC, LibreSSL, libgcrypt, Nettle, GnuTLS, Botan and Crypto++ are not, and no FIPS module is recorded. Call-site recovery reads the algorithm argument of four functions and ignores names shorter than four characters (`L"AES"`, `L"RSA"`). The Go rules list source paths that moved to `crypto/internal/fips140` in Go 1.24, and the Rust rules know two crates. Nothing names a post-quantum algorithm. This is also what blint#74 asks for.

## What the research says

Two reports, kept with the working material for these plans, back this plan: one on hardware cryptography instructions per architecture, checked by decoding each one with LLVM 18, 19 and 22, and one on identification methods, fingerprints, libraries, CBOM fields and evaluation. The conclusions that shape the deliverables:

- **Names beat patterns where they exist.** Symbols, imports, version strings, Go module paths and Rust crate paths survive stripping in most real binaries and name the algorithm, parameter set and mode outright. In the reproduction study (ACSAC 2024, `BARC-Purdue/CryptoBinary`), constant scanners and the machine-learning tool found nothing in OpenSSL 3.3.1, and no tool found RC4 or elliptic-curve code in any experiment.
- **Constants must be matched in the instruction stream as well as in data.** At `-O2` the MD5 sine table, SHA-1 constants and ChaCha words become immediates (`mov`, `movz`/`movk`, `lui`/`addi`). The same constant set matched across a function's immediates is what survives.
- **Post-quantum code is recognisable statically.** ML-KEM and ML-DSA carry number-theoretic-transform tables whose values are fixed by FIPS 203 and 204; matched after normalising their representation (Montgomery form, signed or unsigned, bit-reversed order), Kestrel (arXiv, August 2026) reports 128 of 128 stripped builds found with no false positives.
- **Hardware instructions fall into three strengths.** Some name the algorithm on their own: every AES round instruction on every architecture, the SHA-1, SHA-256, SHA-512, SM3 and SM4 instructions, RISC-V `vghsh`, s390x `kma` (AES-GCM) and `kdsa` (ECDSA and EdDSA), VIA PadLock, Intel Key Locker, and the hardware random-number instructions. Some name a family and need one more fact: s390x `km`, `kimd`, `klmd` and `kmac` take the algorithm from a function code in general register 0, which a preceding `lghi %r0, N` usually sets, and RISC-V `vsha2*` needs the element width from `vsetvli`. The rest are hints: carry-less multiply (`pclmulqdq`, `pmull`, `clmul`, `vpmsumd`) serves both GHASH and CRC folding, GFNI serves AES, SM4, ARIA and non-crypto bit manipulation, and `eor3`, `bcax`, `vpternlogq`, rotates and `mulx`/`adcx`/`adox` appear in ordinary code.
- **Structural methods are expensive and narrow.** Data-flow-graph matching ("Where's Crypto?", USENIX Security 2021) is the only static technique that finds unknown ciphers, but its public tool covers ARM32 only and took 40 minutes on `libcrypto.so.1.1`. Trace-based methods (Aligot, CryptoHunt, CipherXRay, CryptoKnight) need execution and were evaluated on x86 only. Both come last here.
- **The CBOM records facts, not policy.** CycloneDX 1.7 gives `algorithmFamily`, `primitive`, `parameterSetIdentifier`, `mode`, `padding`, `cryptoFunctions`, `implementationPlatform`, `certificationLevel` and the security levels, and `evidence.occurrences` for where each asset was found. cdxgen already defines how assets are named (`crypto/algorithm/<registry name>@<oid>`), how quantum security levels are set, and that a key size or curve not seen is never guessed; blint follows the same rules so the two tools' assets merge. Whether an algorithm is deprecated in 2030 is for dep-scan and cdxgen audit rules to judge.

## Scope

Identification of cryptographic algorithms, protocols, libraries, certificates and key material in every format blint parses (ELF, PE, Mach-O, Android native libraries and APKs, Go and Rust binaries, firmware images once blint#264 unpacks them), on every architecture blint disassembles, and their output as CycloneDX CBOM components in blint's SBOM and in blint's metadata, plus a small set of misuse findings that the memory-safety engine makes provable. .NET and Java bytecode keep their existing reviews; WebAssembly is covered by D3's data scan and by symbols, not by instruction evidence.

This plan uses the memory-safety foundation: the operand model (foundation D1), call names (foundation D3, merged as blint#344), calling conventions (foundation D4) and the finding model (foundation D6). It does not need the memory-safety engine except for D9.

## Deliverables

### D1. Decode every hardware cryptography instruction

Make nyxstone decode, and the operand model parse, every crypto instruction the research lists for the architectures blint claims. In `blint/lib/disassembler.py`: add `+v8,+aes,+sha2` to the ARM32 and Thumb instances, `+zvksed,+zvkg` to RISC-V, a CPU for s390x (`z15`, or the newest the linked LLVM knows), `octeon` for MIPS binaries whose `e_flags` carry an Octeon machine value, `pwr10` for PowerPC 64, and `+sve-aes2` for AArch64 once the decoder links LLVM 20 (decision 0005, amended). Check that each change leaves the decoding of non-crypto code unchanged on the tier-1 builds. In `blint/lib/memsafe/isa/`, parse the forms left as not parsed: the AArch64 SHA-1, SHA-256, SHA-512, SHA-3, SM3 and SM4 instructions, x86 `sha256rnds2` with its implicit `xmm0`, VAES and EVEX forms, and the ARM32 `aes*.8`, `sha*.32` and `vmull.p64` forms, with their implicit registers.

Done when a table-driven test decodes, for every instruction in the research's per-architecture tables that LLVM can decode, bytes assembled with `llvm-mc` into the expected text and operand model on each architecture; when an instruction LLVM cannot decode (Zhaoxin SM3/SM4, POWER `xxaes*` before LLVM 21) is listed in the test as expected not to decode; and when the tier-1 builds decode to the same instructions as before outside the crypto forms, with the number of newly decoded instructions per architecture in the pull request.

### D2. Per-function crypto instruction evidence

Replace the substring flag with exact per-architecture instruction tables built from the research, each entry carrying its strength (names an algorithm, names a family, hint) and the algorithm or family it names. Record per function the algorithms and families found, the instructions and addresses that show them, and the dispatch evidence that shows a hardware and a software path (`cpuid` leaf 1 and 7 feature tests, `getauxval(AT_HWCAP)`, `mrs` of `ID_AA64ISAR0_EL1`, `sysctlbyname` with `hw.optional.arm.FEAT_*`, `riscv_hwprobe`, CPACF query with function code 0). Resolve the family-level instructions where one more fact is local: the s390x function code from the last write of general register 0 in the same block, the RISC-V element width from the governing `vsetvli`, the Octeon COP2 selector, carry-less multiply as GHASH when the function also has AES rounds or loads the GHASH reduction constant and as CRC when it loads CRC folding constants, and `gf2p8affineinvqb` with immediate `0x63` as AES. Keep `has_crypto_call` in the output for compatibility, true only for the first two strengths, and keep `CRYPTO_BEHAVIOR` as a review hint that never becomes CBOM evidence.

Done when crypto fixtures built with and without hardware acceleration for x86-64, AArch64, ARM32 (ARM and Thumb), RISC-V 64, PowerPC 64 LE and s390x report the expected algorithms per function; when the hard negatives (vectorised `memcpy`, `memset` and `strlen`, zlib's CRC folding, a GFNI bit-manipulation routine, ffmpeg's SIMD code) report no algorithm; and when the D8 scorer shows no algorithm named on a negative.

### D3. Constants in every format, byte order and instruction stream

Run the constant scan for ELF, Mach-O and PE, choosing sections by their flags (read-only data, initialised data, code) rather than by name, so `__const`, `.data.rel.ro`, `.noptrdata` and the like are scanned. Match each multi-word signature in both byte orders and pick by the binary's endianness. Report every match, not only the first, with the file offset, the virtual address, the section and the functions that reference it (through blint's cross-references). Collect each function's immediates from the decoded instructions, including those built across `movz`/`movk`, `lui`/`addi`, `addis`/`ori` and `lis`/`ori` pairs, and match constant sets against them (the MD5 sine constants, SHA-1 and SHA-2 initial values and round constants, ChaCha and Salsa words). Separate checksums and encodings (CRC, Adler, Base64, Base32) into their own result so they never reach the CBOM. Attribute shared constants only with disambiguating evidence: the SHA-256 IV with SHA-256 round constants as SHA-256, with the BLAKE2 message schedule as BLAKE2s or BLAKE3; the ChaCha and Salsa constant by rotation amounts or quarter-round order. Lower the confidence of weak signatures such as the AES round constants `1, 2, 4, 8`.

Done when the D8 corpus's `-O0` and `-O2` builds of the reference implementations are found in both data and immediates on every architecture, little- and big-endian (MIPS, PowerPC 64 BE, s390x); when every match in the output carries a file offset, an address and its referencing functions; and when the hard negatives give no crypto constant match.

### D4. Fingerprints for hashes, ciphers, curves, groups and post-quantum schemes

Add the fingerprint families the research lists, each from its defining standard: SHA-3 and Keccak round constants (FIPS 202), BLAKE2 and BLAKE3, SM3 and SM4 (GB/T 32905, 32907), Camellia, ARIA, Whirlpool, RIPEMD-160, Streebog and Kuznyechik, DES and Triple DES tables, Poly1305 clamp, the GHASH reduction constant (SP 800-38D), X25519 and Ed25519 constants in their common limb representations (RFC 7748, 8032), the NIST P-256, P-384 and P-521 and secp256k1 field primes and curve parameters as big-endian bytes and little-endian limbs, the RFC 3526 and RFC 7919 Diffie-Hellman primes, and for post-quantum schemes the ML-KEM and ML-DSA NTT tables (FIPS 203, 204) and the Falcon tables, matched after normalising their representation (Montgomery form, signed and unsigned, bit-reversed order), plus the hybrid group names and code points (`X25519MLKEM768`). Each fingerprint records the algorithm, what it shows (table, IV, curve, prime) and its confidence; a fingerprint that a parameter set implies (ML-KEM-768) is recorded only when the code shows the parameter set.

Done when the D8 corpus's builds of liboqs, the pq-crystals reference code, OpenSSL 3.5 and the reference implementations of each family are identified, stripped and unstripped, at `-O0` and `-O2`, on x86-64 and AArch64 at least; and when the hard negatives, including a QR-code library and matrix code with GF(2^8) tables, give no match.

### D5. Crypto libraries, versions and FIPS modules

Identify the crypto library and its version in every format: OpenSSL 1.0 to 3.x (with providers), BoringSSL, LibreSSL, AWS-LC, wolfSSL, Mbed TLS, libsodium, libgcrypt, Nettle and GnuTLS, NSS, Botan and Crypto++, from version strings, banner functions, exported and internal symbol prefixes and section names. Record FIPS module markers (the OpenSSL FIPS provider and its version, BoringCrypto, AWS-LC FIPS, the Go Cryptographic Module version) so `certificationLevel` can be filled only when a known module is identified. For Go, read the packages from `pclntab` in stripped binaries and update the crypto rules for `crypto/internal/fips140` (Go 1.24 and later) while keeping the older paths; for Rust, use `ring_core_<version>_` prefixes, RustCrypto, `aws-lc-rs` and `rustls` crate paths in symbols and panic strings. Map well-known symbols directly to algorithms (`EVP_aes_256_gcm`, `crypto/internal/fips140/mlkem.*`, `mbedtls_gcm_*`). Windows CNG, CryptoAPI and Apple CommonCrypto, CryptoKit and Security.framework are identified from imports. This closes blint#74.

Done when every library in the D8 corpus is named with its exact version in its shared and statically linked builds, stripped and unstripped, and in a Go and a Rust binary for each of their crypto stacks; when no library is named in a hard negative; and when the components carry a CycloneDX purl where one exists.

### D6. Algorithm names, modes and parameters at call sites

Recover the arguments that name algorithms, modes, padding, curves and groups at call sites, using the call names (foundation D3) and the calling conventions (foundation D4): OpenSSL `EVP_CIPHER_fetch`, `EVP_MD_fetch`, `EVP_PKEY_CTX_new_from_name`, `EVP_get_cipherbyname`, `EVP_get_digestbyname`, `EC_GROUP_new_by_curve_name` and the NID integers, `SSL_CTX_set1_groups_list`, `SSL_CTX_set_ciphersuites`, `SSL_CTX_set_cipher_list` and the protocol version setters; Windows `BCryptOpenAlgorithmProvider`, `BCryptSetProperty` (chaining mode), `NCryptOpenKey` and the CryptoAPI `ALG_ID` values of `CryptCreateHash`, `CryptGenKey` and `CryptDeriveKey`; Apple `CCCrypt` and `CCCryptorCreate` including the options bits for ECB and padding, and `SecKeyCreateRandomKey` attribute constants. Read string arguments of any length when the parameter is known to name an algorithm. Record each recovered value with the call site, the caller and the evidence (constant string, integer, or value that could not be resolved).

Done when the D8 corpus's call-site fixtures (one per API above, for x86-64, AArch64 and Windows x64, with the value passed directly, through a local and through a global) report the expected algorithm, mode and parameter; when a value that cannot be resolved is reported as unresolved and not guessed; and when `L"AES"` and `L"RSA"` are recovered.

### D7. CBOM output

Emit CycloneDX `cryptographic-asset` components from the evidence of D2 to D6 and from evidence blint already has, in blint's SBOM and in a `crypto` block of its metadata: `assetType` algorithm, protocol, certificate and related crypto material; `algorithmFamily` and names from the CycloneDX 1.7 algorithm registry; `primitive`, `parameterSetIdentifier`, `mode`, `padding`, `cryptoFunctions`, `implementationPlatform` (from the binary's architecture and, for hardware instructions, the extension), `executionEnvironment` (`software-plain-ram` for user-space code, never `hardware` for AES-NI), `certificationLevel` only for an identified FIPS module, the classical and NIST quantum security levels by cdxgen's convention, and the OID. Name components with cdxgen's identity (`crypto/algorithm/<registry name>@<oid>[-<parameter set>]`) so cdxgen merges blint's assets with its own. Record where each asset was found in `evidence.occurrences` (location, file byte offset, enclosing symbol, and section, address and evidence kind in `additionalContext`) and, where the call graph gives it, in `evidence.callstack`. Extract DER and PEM certificates and keys embedded in data sections as certificate and related-crypto-material assets, without writing private key bytes to the output. Link the algorithm assets to the library component that provides them. In a binary occurrence, `offset` is the byte offset in the file, and the component's `evidence.identity` names the technique as `binary-analysis`, which is how a reader tells it from a source occurrence, where cdxgen uses `offset` for a column. Ask cdxgen to update its vendored algorithm registry to the 1.7 one (99 families against its 79).

Done when the D8 corpus's ground truth is reproduced as CBOM components that validate against the CycloneDX 1.7 schema with `cdx-validate`; when cdxgen merges a blint CBOM of a container image with its own source CBOM without duplicate components; when no CRC, Base64 or hint-only evidence produces a component; and when no parameter set, key size or curve appears that the evidence did not show.

### D8. Cryptography corpus, scorer and gates

Build a cryptography tier of the corpus, local like the memory-safety corpus and never in CI, following the research's recipe. Libraries: OpenSSL 3.5 (ML-KEM, ML-DSA, SLH-DSA and `X25519MLKEM768`) and 1.1.1w, BoringSSL, AWS-LC with and without FIPS, wolfSSL, Mbed TLS 3.6, libsodium, libgcrypt, Nettle, liboqs and the pq-crystals reference code, Go programs on `crypto/tls` and `crypto/mlkem` with Go 1.23 and a current release, and Rust programs on `ring`, RustCrypto `aes-gcm` and `aws-lc-rs`; reference implementations of every D4 family; call-site fixtures for D6. Hard negatives: zlib, libpng, libjpeg-turbo, ffmpeg, SQLite, a QR-code library and matrix code. Build at `-O0`, `-O2`, `-O3` and `-Os` with GCC and Clang (MSVC for PE) for x86-64, AArch64, ARMv7, MIPS32 big-endian, RISC-V 64, PowerPC 64 LE and s390x where each builds, and with assembly and hardware acceleration enabled and disabled at build time. Take the labels from the unstripped build (functions and tables per algorithm, by symbol and address) and score the stripped twin. Add a scorer that reports precision and recall per (binary, algorithm, parameter set, mode) and per occurrence address, separately for instruction, constant, symbol and call-site evidence, and counts every asset on a hard negative as a false positive. Add the small subset that blint's tests run.

Done when the tier builds on the maintainers' machines with one script, its labels are generated from the unstripped builds, the scorer's self-test passes, and blint's tests carry the subset with its expected results.

### D9. Misuse findings

With the memory-safety engine's value sets (engine D2) and the call-site recovery of D6, report misuse that the code proves, as findings in the foundation D6 model with a trace: a key, IV or nonce argument that is a constant in the binary; ECB mode for data longer than one block; a fixed or reused nonce for GCM or ChaCha20-Poly1305; MD5 or SHA-1 passed to a signature or certificate verification function; certificate verification disabled (`SSL_CTX_set_verify` with `SSL_VERIFY_NONE` on a client, `CURLOPT_SSL_VERIFYPEER` 0); and a random number generator that is not cryptographic feeding a key generation call. Each rule follows decision 0006's precision rules and ships disabled until it meets them.

Done when each rule finds its fixture in the D8 corpus with a trace on x86-64 and AArch64, stays silent on the correct look-alike, and meets decision 0006's default-on bar or ships disabled with the reason in its metadata.

### D10. Unknown and proprietary ciphers

For firmware with ciphers that carry no known constant, add a narrow structural matcher over blint's data flow, in the style of "Where's Crypto?": Feistel and substitution-permutation round shapes built on the existing permutation-table detector, reported as `primitive` block-cipher or hash with `algorithmFamily` unknown. This is Horizon Later and starts after D2 to D4 have been measured.

Done when the XTEA, TEA and a custom Feistel fixture in the D8 corpus are found without names, and when the hard negatives give nothing.

### D11. Algorithms of the binary's own signatures

Record the algorithms that sign the binary itself, as CBOM signature and certificate assets linked to the binary's component: the PE Authenticode signer's digest and public-key algorithm with its key size or curve, and the signature algorithms of the certificates the signature ships (blint records the digest and the signer's encryption algorithm today, without key size or curve); the Mach-O CodeDirectory hash types of every slice and the CMS signer's key algorithm; the APK signature schemes v1 (JAR), v2, v3, v3.1 and v4, read from the APK Signing Block with their signature algorithm identifiers and certificates (blint does not parse the signing block today); MSIX and AppX signatures; Linux kernel module signatures appended after the `~Module signature appended~` marker; and the .NET strong-name key size. Firmware capsule and UEFI image signatures follow blint#264. A signature whose algorithm cannot be read is recorded as present with the algorithm unknown, never guessed.

Done when signed fixtures for each format (PE with RSA-2048, RSA-3072 and ECDSA P-256 signers, a Mach-O signed with SHA-1 and SHA-256 CodeDirectories, APKs signed with each scheme including an EC key, an MSIX package, and a kernel module signed with SHA-256 and SHA-512) report the expected algorithms, key sizes and curves as CBOM assets that validate with `cdx-validate`; and when an unsigned binary reports no signature asset.

## Order of work

```
wave 0  D8 (corpus and scorer) | D1 (decoding) | D5 (libraries) | D7 from existing evidence (symbols, imports, current constants) | D11 (signatures)
wave 1  D2 (instruction evidence) | D3 (constants everywhere) | D6 (call sites, after foundation D4)
wave 2  D4 (fingerprints, post-quantum) | D7 complete (certificates, keys, protocols, cdxgen merge)
wave 3  D9 (misuse, after engine D2)
later   D10
```

D7 starts early on purpose: the research ranks emitting a CBOM from evidence blint already has as the first step, and later deliverables add evidence to the same components.

## Targets and how work is checked

Decision [0007](decisions/0007-blint-crypto-evidence.md) sets the rules. In short: an asset appears in the CBOM only from evidence that names an algorithm or a family plus the fact that resolves it, never from a hint alone; on the D8 corpus, CBOM precision per (binary, algorithm) is at least 95% on stripped builds of every architecture claimed, and any asset on a hard negative fails the change; recall is reported per evidence type and per architecture. Each pull request states the D8 scores before and after for the formats and architectures it touches. Corpus runs follow the memory-safety rules: local, small subsets while working, the full tier only at the end of the epic and before a release.

## Risks and open questions

- Constant and instruction evidence shows that an implementation is present, not that it is called. Assets carry the evidence kind, and dep-scan can weigh a constant-only asset differently from one with a resolved call site.
- Shared constants and generic instructions are the main false-positive sources. D3 and D2 require a second signal before attributing them, and the hard negatives are there to catch regressions.
- blint must keep cdxgen's asset identity so the two inventories merge; D7's merge test checks it.
- The CycloneDX algorithm registry lacks FN-DSA, HQC and separate Streebog and Kuznyechik families. Those assets use the nearest family and say so in their properties until the registry adds them.
- Firmware images need blint#264 to be unpacked first; until then D2 to D5 cover the executables inside an already unpacked image.
