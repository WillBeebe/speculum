// Package method implements the 7 pre-agreed versioned verification modes for
// Speculum:
//   - byte: exact byte-for-byte SHA-256 and size equivalence.
//   - structural: canonicalized structural equivalence (json-canon,
//     archive-manifest, elf-sections) with explicit allowed drift fields.
//   - behavioral: execution transcript digest and optional exact exit-code
//     equivalence bound to a pinned input vector digest.
//   - numerical: finite floating-point metric comparison under bounded
//     absolute, relative, and IEEE-754 ULP tolerances with explicit NaN/Inf
//     policy.
//   - statistical: multi-sample distributional comparison (mean_ci, ks_stat,
//     wasserstein, pass_rate_delta) with minimum sample counts and an explicit
//     indeterminate margin.
//   - environment: pinned toolchain, OS/arch, compiler, sysroot, and allowed
//     environment variable conformance checks.
//   - provenance: pinned SLSA/in-toto/SBOM/builder-ID provenance conformance
//     and digest equivalence.
//
// Security invariant: this package uses Go stdlib only and NEVER imports
// os/exec or executes external commands.
package method
