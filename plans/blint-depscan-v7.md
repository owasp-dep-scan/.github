# blint for dep-scan v7

| | |
| --- | --- |
| Epic | https://github.com/owasp-dep-scan/blint/issues/270 |
| Owner | @prabhu |
| AI use | Auto |
| Corpus | none |

## Why

dep-scan v7 moves from blint 3.2 to blint 4 and uses it for binaries, installers, drivers, images, Android and iOS apps (see [depscan-v7-binaries.md](depscan-v7-binaries.md) and [depscan-v7-mobile.md](depscan-v7-mobile.md)). Four things in blint stand in the way.

The default blintdb image for linux-amd64, `ghcr.io/appthreat/blintdb-vcpkg:v4` (`blint/config.py`), does not exist on ghcr, and neither do `blintdb-vcpkg-musl:v4` and `blintdb-meson-musl:v4`; the meson and arm64 images do. A blintdb lookup on the most common CI platform therefore fails. blint's Python API (`blint/api.py`) covers analysis of a single file, but not SBOM generation or diffs, so dep-scan calls internal functions (`run_sbom_mode`, `BlintOptions`, `blintdb_setup`) that carry no compatibility promise, and reviews have no stable ids to suppress or baseline by. Sanitizer and CFI detection runs only for Android ELF files, and x86 CET and stack-clash facts are not collected for any ELF. And 52 commits on `main` since 4.0.1 are unreleased.

## Scope

blint changes that dep-scan v7 needs, released as blint 4.1.0. UEFI firmware support is planned separately in [blint-uefi-firmware-images.md](blint-uefi-firmware-images.md).

## Deliverables

### D1. Default blintdb images that exist

Tracked in [blint#271](https://github.com/owasp-dep-scan/blint/issues/271).

Publish the missing `:v4` images or change the defaults in `blint/config.py` to images that exist, for every platform the defaults cover. Add a CI check that requests the manifest of every default image URL and fails when one is missing, so this cannot recur unnoticed. Done when `blint sbom --use-blintdb` on linux-amd64, linux-amd64 musl, linux-arm64 and darwin-arm64 downloads its default image, and the CI check is required.

### D2. A stable API for SBOMs, diffs and reviews

Tracked in [blint#272](https://github.com/owasp-dep-scan/blint/issues/272).

Add `blint.api.sbom(...)` and `blint.api.diff(...)` entry points with typed results, accept a list of files or a directory, and give each review a stable id the way findings have `finding_id`. Document which functions are covered by semantic versioning, and keep the global lock out of callers' way where it is not needed. Done when dep-scan's `xbom_lib/blint.py` can be written against `blint.api` alone, the API reference lists every public function, and the tests call only the public API.

### D3. Memory-safety facts for every ELF

Tracked in [blint#273](https://github.com/owasp-dep-scan/blint/issues/273).

Report sanitizer instrumentation (ASan, HWASan, UBSan, TSan, MSan) and Clang CFI for all ELF files, not only Android ones, and add x86 CET (IBT and shadow stack from `GNU_PROPERTY`), stack-clash protection and the FORTIFY level where it can be determined. Done when test binaries built with and without each option are told apart, and the new facts appear in metadata and in the hardening checks that dep-scan reads.

### D4. Release blint 4.1.0

Tracked in [blint#274](https://github.com/owasp-dep-scan/blint/issues/274).

Remove the unused `oras` dependency, check the 52 unreleased commits, and release 4.1.0 to PyPI, Homebrew and the container images, with D1 to D3 included. Done when the release is published and dep-scan's foundation plan D7 can pin it.

### D5. GPU code objects and CUDA and ROCm runtime versions

Tracked in [blint#360](https://github.com/owasp-dep-scan/blint/issues/360). Added on 2026-12-06 for dep-scan's memory-safety and hardware isolation analyzers.

ML wheels and containers ship most of their native code as CUDA and ROCm libraries (`libtorch_cuda.so`, cupy), with `.nv_fatbin` and `__nv_relfatbin` sections holding cubin and PTX, `EM_CUDA` and `EM_AMDGPU` objects, clang offload bundles, and SPIR-V in OpenCL, oneAPI and Vulkan payloads. blint does not recognise any of them, and its `has_gpu_call` flag is a substring test that matches ordinary host code. Report GPU code objects as nested components with their target architecture (sm_XX, gfx target) and size, the CUDA or HIP runtime version from `libcudart` and `libamdhip64`, and a binary-level `device-code` not-assessed reason in the memory-safety coverage record; narrow or replace `has_gpu_call`. Defect analysis of device code is out of scope. Done when a PyTorch CUDA wheel's `libtorch_cuda.so` and a ROCm build report their code objects, architectures and runtime version, and a plain x86-64 library reports none.

### D6. Linux kernel modules and kernel images

Tracked in [blint#361](https://github.com/owasp-dep-scan/blint/issues/361). Added on 2026-12-06 for dep-scan's isolation analyzer.

`.ko` files in images and hosts (out-of-tree GPU, storage and security drivers) carry `.modinfo` with `vermagic`, `version`, `srcversion` and `license`, and an appended module signature. Report a component per module with its name, version, the kernel release it was built for and whether it is signed, the Linux counterpart of blint's Windows driver coverage. Done when the NVIDIA open kernel module and an in-tree module from a distro package are reported with name, version, vermagic and signature state.

### D7. Container runtime binaries with versions

Tracked in [blint#362](https://github.com/owasp-dep-scan/blint/issues/362). Added on 2026-12-06 for dep-scan's isolation analyzer.

Go build info names runc, containerd, `containerd-shim-runc-v2`, `nvidia-container-runtime`, `nvidia-ctk` and kubelet, but distro and vendor builds often report the main module version as `(devel)`, with the real version only in `-X main.version` strings; crun, conmon, `nvidia-container-cli` and `libnvidia-container.so` are C and have no banner rules. Without a version, runtime advisories cannot match a static runc in `/usr/local/bin`, a Kubernetes node image or a k3s or RKE2 bundle. Done when static runc 1.1.11 from the GitHub release, Debian's runc, crun 1.14 and `libnvidia-container` 1.16.1 each yield a component whose purl matches vulnerability-db's rows for CVE-2024-21626 and CVE-2024-0132.

## Order for 7.0.0

D5 feeds the memory-safety posture view and stays in 7.0.0. D6 and D7 feed the isolation analyzers, which the maintainer left for after 7.0.0 on 2026-12-06; [blint#361](https://github.com/owasp-dep-scan/blint/issues/361) and [blint#362](https://github.com/owasp-dep-scan/blint/issues/362) are Horizon Later with no milestone.

## Risks and open questions

- Publishing missing blintdb images needs the blint-db builders to run for those platforms; if a platform cannot be built soon, change its default to a smaller image that exists and say so in the release notes.
- [depscan-v7-crypto.md](depscan-v7-crypto.md) D5 needs the signature algorithm of each signed binary, installer and package (Authenticode, Mach-O code signatures, APK signature schemes) and the crypto libraries a binary imports (libcrypto, CNG, CommonCrypto), so a binary's signing key can be listed in the post-quantum migration view and native code is not reported as free of crypto. blint has no issue for this yet; it is not a v7.0.0 blocker.

## Outcome

Filled in when the work ends.
