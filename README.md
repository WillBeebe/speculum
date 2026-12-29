<p align="center">
  <img src="assets/logo.svg" width="72" height="72" alt="Speculum" />
</p>

<h1 align="center">Speculum</h1>

<p align="center">
  <em>spe·cu·lum</em> (Lat. “mirror”) — <strong>I built it here. You built it there. Byte for byte.</strong><br />
  Independent build reproduction, verifiable <code>.speculum</code> capsules, and honest verdicts that keep real mismatches distinct from missing, stale, expired, or revoked evidence.
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/stack-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/stack-light.svg" />
    <img src="assets/stack-light.svg" width="840" height="176" alt="Speculum light header plate: The optical bench — silver drafting surface with ruled twin prisms and cobalt scan line" />
  </picture>
</p>

> Same source. Same recipe. Independent machines. We each sign our own result. The two builds match, byte for byte. *“So the program works?” — That’s a different test.*
>
> Speculum tells a real mismatch (*These differ*) apart from missing evidence (*I can’t verify this pair*), seals selective-disclosure `.speculum` capsules, and hands behavioral counterexample testing to [Instantia](https://catena.fyi/instantia/) while feeding dependency rechecks into [Vestigium](https://vestigium.fyi/).

<p align="center">
  <a href="https://speculum.fyi">Website</a> ·
  <a href="site/agents.md">Agent Brief</a> ·
  <a href="#quickstart-offline">Quickstart</a> ·
  <a href="#speculum-capsules--selective-disclosure">Capsules</a> ·
  <a href="examples/handoff">Handoff Example</a> ·
  <a href="#current-limits-honest-scope">Limits</a> ·
  <a href="https://catena.fyi/#collection">Tier 1 · Catena collection</a>
</p>

<p align="center">
  <a href="https://catena.fyi/">Catena 1.0</a> ·
  <a href="https://comlink.fyi/">Comlink</a> ·
  <a href="https://nexum.fyi/">Nexum</a> ·
  <a href="https://fari.fyi/">Fari</a> ·
  <a href="https://nectere.fyi/">Nectere</a> ·
  <a href="https://vestigium.fyi/">Vestigium</a> ·
  <a href="https://catena.fyi/atlas.html">Atlas</a> ·
  <a href="https://catena.fyi/engineering.html">Engineering</a>
</p>

`speculum` is the Go 1.26 reproducibility and artifact integrity layer of Catena (`github.com/WillBeebe/speculum`).

Independent builders build the same source revision with the same recipe under a pre-agreed verification method policy, sign local attestations using separate **Nexum v3.3.0** Ed25519+X25519 identities (`github.com/WillBeebe/nexum/v3/nex`), and verifiers evaluate pairwise or $k$-of-$n$ multi-builder quorums with explicit operator/host independence checks, portable `.speculum` Capsules, encrypted `.farix`/`.faris` Fari files, and SLSA/in-toto/Sigstore/SPDX/CycloneDX interoperability bundles.

**Zero-execution security invariant:** `speculum` **never executes arbitrary commands, shell scripts, plugins, or build tools** (`os/exec`, `plugin`, and `syscall.Exec` are strictly prohibited across the entire module and enforced by AST tests). Building happens outside `speculum` via the data-only `ExecutionProvider` handoff contract (`speculum/execution-request/v1` / `speculum/execution-result/v1`).

## Verdicts, Lifecycle Precedence & Exit Codes

`speculum` classifies every verification outcome into 8 canonical lifecycle states, enforcing strict fail-closed precedence **`revoked > expired > stale > underlying verdict`**:

| Verdict | `agent-report/v1` `status` | CLI Exit Code | Meaning |
| --- | --- | --- | --- |
| `reproduced` | `ok` | `0` | Independent pinned builders satisfied quorum $k$-of-$n$ (including explicit `operator_id`/`host_id` independence) under the pre-agreed method policy for the same source revision and recipe. |
| `signed_mismatch` | `attention` | `2` | Valid, independently signed attestations for the same source revision, recipe, and method policy **disagreed** beyond the policy's tolerance (reports verified digests and exact `first_diff_offset` for byte comparisons). |
| `unavailable` | `attention` | `3` | Fewer than $k$ builders have submitted replies so quorum cannot yet be reached, while unsubmitted pinned builders could still satisfy $k$. |
| `inconclusive` | `attention` | `3` | Builders responded, but metric deltas fell in an indeterminate band or below minimum statistical sample count so neither reproduction nor signed mismatch is established. |
| `stale` | `attention` | `3` | A previously valid result was invalidated by an upstream dependency change or explicit staleness marker (`--stale-reason`). |
| `unverifiable` | `error` | `1` | Verification failed closed due to same signer/operator/host (anti-Sybil), tampered envelope/capsule/tree, wrong source/recipe/method policy, invalid signature, missing/malformed data, or file digest mismatch. |
| `expired` | `error` | `1` | An attestation, policy, seal, or `--max-age` validity window elapsed at evaluation UTC time (fail-closed when `now >= expires_at_utc`). |
| `revoked` | `error` | `1` | A cryptographically verified active revocation (`speculum/revocation/v1`) invalidated the capsule, artifact, recipe, or enough builders to drop below quorum $k$. Always supersedes `expired` and `stale`. |

## Core Packages & Capabilities

- **`speculum` (root package)**: Pairwise `Compare` / `CompareFiles`, multi-builder $k$-of-$n$ `EvaluateQuorum` with anti-Sybil independence enforcement (distinct Ed25519 keys **never** imply distinct operators or hosts), `AttestFile` (`v1`) and `AttestExtended` (`speculum/extended-attestation/v1`), signed `RevocationRecord` (`SignRevocation` / `VerifyRevocation`), and 8-state `EvaluateLifecycle`.
- **`speculum/method`**: Seven pre-agreed verification methods (`byte`, `structural`, `behavioral`, `numerical`, `statistical`, `environment`, `provenance`) with canonical `MethodPolicy` digests, pairwise comparison (`ComparePair`), and exact Bron-Kerbosch clique clustering (`Cluster`).
- **`speculum/farifile`**: Compatibility alias and forwarding adapter converging Speculum consumers onto `github.com/WillBeebe/fari/file` (`fari/file/v1`, `v0.1.0`) while preserving public API types and fail-closed decoding:
  - `.fari` — canonical UTF-8 text (`fari/file/text/v1`)
  - `.farib` — binary framed (`FARIB1\x00\x01`)
  - `.faris` — Ed25519 signed embedded/detached (`FARIS1\x00\x01`) with retention & expiry headers
  - `.farix` — multi-recipient X25519 + HKDF-SHA256 + AES-256-GCM encrypted (`FARIX1\x00\x01`, sign-then-encrypt over `.faris`, up to 256 recipients)
- **`speculum/capsule`**: Portable deterministic `.speculum` Capsule ZIP (`zip.Store`, `1980-01-01T00:00:00Z`, canonical `manifest.json` + Ed25519 `seal.faris`), selective disclosure (`public_metadata`, `encrypted_recipients`, `slot_allowlist`), independent `.faris` witness receipts (`Witness` / `VerifyWitnessReceipt`), atomic symlink-safe file I/O, and zero-`os/exec` `ExecutionProvider` handoff.
- **`speculum/tessera`**: Canonical role-bound identity pair (`tessera/pair/v1`) and multi-builder quorum trust pins (`tessera/quorum/v1`) with key rotation and explicit operator/host independence bounds.
- **`speculum/witness`**: Offline pairwise and $k$-of-$n$ quorum reproduction challenges (`Issue`/`Open`/`Respond`/`Compare`, `IssueQuorum`/`OpenQuorum`/`EvaluateQuorum`, and `VerifyCapsuleWitness`), folding the retired standalone Testis repository directly into Speculum while preserving wire-format compatibility.
- **`speculum/interop`**: Lossless adapters for SLSA Provenance v1.0, in-toto Statement v1 + DSSE v1 PAE, Sigstore Bundle v0.3, SPDX 2.3 / 3.0, and CycloneDX 1.5 / 1.6 SBOMs with digest-bound `SBOMBinding`.

## `.speculum` Capsules & Selective Disclosure

A `.speculum` Capsule is a deterministic ZIP archive (`zip.Store`, max 1024 entries / 64 MiB per entry / 128 MiB total, zero undeclared files, zero path traversal or symlinks):

```text
release.speculum
├── manifest.json                 # speculum/capsule/v1 (commits tree_sha256 over all entries)
├── seal.faris                    # Ed25519 .faris signature over manifest.json ("speculum-capsule")
├── policy/method.json            # speculum/method-policy/v1
├── policy/quorum.json            # speculum/quorum-policy/v1
├── attestations/000_<id12>.json  # verbatim builder attestations (preserved untouched across disclosure)
├── verdict/comparison.json       # speculum/quorum-report/v1 or speculum/comparison-report/v1
├── artifacts/<name>              # optional build artifacts (or artifacts/<name>.farix when encrypted)
├── interop/<doc>.json            # optional slsa-v1.json, spdx-2.3.json, cyclonedx-1.6.json
├── revocations/<idx>_<id12>.json # optional embedded signed revocations
└── disclosure/redactions.json    # speculum/redactions/v1 (present on derived disclosed capsules)
```

`capsule.Disclose` (and `speculum disclose`) derives a child capsule setting `parent_capsule_sha256`, preserving original `attestations/*` byte-for-byte untouched, recording commitments in `disclosure/redactions.json`, recomputing `tree_sha256`, and sealing a fresh `seal.faris`:

1. **`public_metadata`**: Strips raw `artifacts/*` bytes while keeping plain or randomly salted (`--salted`) SHA-256 commitments, policies, attestations, and verdict verifiable by anyone.
2. **`encrypted_recipients`**: Encrypts selected entries (default `artifacts/*`) into multi-recipient `.farix` files (`artifacts/<name>.farix`) readable only by authorized `--recipient` public keys (`speculum disclose --open-entry`).
3. **`slot_allowlist`**: Retains only explicitly allowed canonical slot paths (`--allow`) plus original `attestations/*` and redacts all other entries with commitments.

## Quickstart (Offline)

Requires Go 1.26+. From the `speculum` directory:

```sh
# Offline zero-flag demo (emits exactly one Legatus agent-report/v1 JSON object on stdout)
go run ./cmd/speculum demo

# Run all tests (including race detector and static no-os/exec AST check) and vet
go test -race ./...
go vet ./...
```

`go run ./cmd/speculum demo` exercises pairwise reproduction, `signed_mismatch` (with exact byte offset), six classic `unverifiable` negative checks, 2-of-3 multi-builder quorum + anti-Sybil rejection, non-byte `numerical` verification, signed `.faris` & multi-recipient `.farix` encryption/decryption (with outsider rejection), and 8-state lifecycle revocation precedence—all offline in a temporary directory cleaned up before exit.

## CLI Reference

Every non-`help` subcommand emits a single `agent-report/v1` JSON object on stdout:

- `speculum demo` — offline end-to-end verification demonstration (no flags).
- `speculum keygen --out-private <priv.json> --out-public <pub.json> [--label <name>] [--force] [--pretty]` — generates a Nexum v3.3.0 Ed25519+X25519 identity (`0600` private, `0644` public).
- `speculum digest --file <path> [--pretty]` — streams a local regular file and prints its SHA-256 digest and size.
- `speculum attest --key <priv.json> --artifact <file> --source-revision <rev> (--recipe-digest <sha256> | --recipe-file <path>) --out <att.json> [--artifact-name <name>] [--builder <label>] [--recipe-note <note>] [--method <kind> | --method-policy <policy.json>] [--method-evidence <ev.json>] [--operator-id <id>] [--host-id <id>] [--isolation-domain <dom>] [--expires-in <dur> | --expires-at <rfc3339>] [--force] [--pretty]` — signs a classic v1 `AttestationEnvelope` or, when any method/independence/expiry flag is passed, a `speculum/extended-attestation-envelope/v1`.
- `speculum verify (--attestation <att.json> | --capsule <bundle.speculum>) --key <pub.json>... [--artifact <file>] [--expect-source <rev>] [--expect-recipe-digest <sha256> | --expect-recipe-file <path>] [--expect-method <kind>] [--expect-method-policy-sha256 <sha256>] [--revocation <rev.json> --revocation-key <pub.json>] [--max-age <dur>] [--stale-reason <reason>] [--pretty]` — verifies a single attestation (v1 or extended) or a sealed `.speculum` capsule fail-closed against pinned key(s) and lifecycle policy.
- `speculum compare --attestation-a <a.json> --key-a <pub-a.json> --attestation-b <b.json> --key-b <pub-b.json> [...]` — classic 2-builder comparison.
- `speculum compare --quorum-policy <quorum.json> [--method-policy <method.json>] (--submission <id>=<att.json> | --attestation <att.json>)... [--artifact-for <id>=<file>]... [--require-files] [--revocation <rev.json> --revocation-key <pub.json>] [--max-age <dur>] [--stale-reason <reason>] [--out <report.json>] [--force] [--pretty]` — $k$-of-$n$ multi-builder quorum evaluation with explicit operator/host independence enforcement.
- `speculum pack --quorum-policy <quorum.json> --attestation <att.json>... --out <bundle.speculum> [--method-policy <method.json>] [--comparison <report.json>] [--artifact <path|name=path>]... [--interop-slsa <file>] [--interop-spdx <file>] [--interop-cyclonedx <file>] [--interop <name=path>]... [--revocation <rev.json>]... [--key <sealer.priv.json> [--detached-seal]] [--expires-in <dur>] [--retention <mode>] [--capsule-id <id>] [--force] [--pretty]` — packs (and optionally seals) a deterministic `.speculum` capsule.
- `speculum seal --capsule <in.speculum> --key <sealer.priv.json> --out <out.speculum> [--detached] [--expires-in <dur> | --expires-at <rfc3339>] [--retention <mode>] [--force] [--pretty]` — validates and seals a packed capsule with an Ed25519 `seal.faris`.
- `speculum inspect (--capsule <bundle.speculum> | --file <path>) [--pretty]` — offline key-free inspection of `.speculum` capsules or `.fari`/`.farib`/`.faris`/`.farix` files.
- `speculum witness --capsule <bundle.speculum> --sealer-key <pub.json> --key <witness.priv.json> --operator-id <id> --host-id <id> --out <receipt.faris> [...]` / `speculum witness --verify-receipt <receipt.faris> --witness-key <pub.json> [--capsule <bundle.speculum> | --capsule-sha256 <sha256>]` — signs or verifies an independent `.faris` capsule witness receipt (`speculum/capsule-witness/v1`).
- `speculum disclose --capsule <in.speculum> --source-key <pub.json> --key <sealer.priv.json> --mode <public_metadata|encrypted_recipients|slot_allowlist> --out <child.speculum> [...]` / `speculum disclose --open-entry <logical-path> --capsule <bundle.speculum> --sealer-key <pub.json> --recipient-key <priv.json> --out <file>` — derives a selective-disclosure child capsule or decrypts and commitment-verifies one `.farix` entry.
- `speculum reproduce-handoff --emit (...) [--out <req.json>]` / `speculum reproduce-handoff --ingest --request <req.json> --result <res.json> --key <builder.pub.json>` — emits or validates data-only `ExecutionProvider` handoff documents without executing external build commands.
- `speculum pair <demo|create|verify|rotate|quorum|quorum-verify> [flags]` — creates, verifies, and rotates `tessera/pair/v1` and `tessera/quorum/v1` trust pins.
- `speculum challenge <demo|request|inspect|respond|verify|compare|quorum-request|quorum-respond|quorum-compare|capsule-witness> [flags]` — issues and evaluates signed pairwise or $k$-of-$n$ reproduction challenges and `.speculum` capsule witness bindings.

## Realistic Reproducible Go Build & Capsule Walkthrough

This walkthrough builds the real `cmd/speculum` Go binary twice with deterministic Go flags, attests each build with independent Ed25519 identities and explicit operator/host metadata, verifies 2-of-2 quorum reproduction, packs and seals a `.speculum` capsule, and derives a redacted `public_metadata` audit capsule.

```sh
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# 1. Generate independent builder and sealer identities (keys pinned out-of-band)
go run ./cmd/speculum keygen --out-private "$WORK/a.priv.json" --out-public "$WORK/a.pub.json" --label builder-a
go run ./cmd/speculum keygen --out-private "$WORK/b.priv.json" --out-public "$WORK/b.pub.json" --label builder-b
go run ./cmd/speculum keygen --out-private "$WORK/sealer.priv.json" --out-public "$WORK/sealer.pub.json" --label sealer

# 2. Record the canonical build recipe (speculum hashes it, never executes it)
printf 'CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-buildid=" ./cmd/speculum\n' > "$WORK/recipe.txt"

# 3. Perform two independent reproducible Go builds outside speculum
CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-buildid=" -o "$WORK/speculum-a" ./cmd/speculum
CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-buildid=" -o "$WORK/speculum-b" ./cmd/speculum

# 4. Each builder signs an attestation for the same source revision & recipe
SRC_REV="release:speculum-v0.2.0"
go run ./cmd/speculum attest --key "$WORK/a.priv.json" --artifact "$WORK/speculum-a" \
  --artifact-name speculum --source-revision "$SRC_REV" --recipe-file "$WORK/recipe.txt" \
  --out "$WORK/att-a.json"
go run ./cmd/speculum attest --key "$WORK/b.priv.json" --artifact "$WORK/speculum-b" \
  --artifact-name speculum --source-revision "$SRC_REV" --recipe-file "$WORK/recipe.txt" \
  --out "$WORK/att-b.json"

# 5. Classic pairwise comparison -> exit 0, status "ok", verdict "reproduced"
go run ./cmd/speculum compare \
  --attestation-a "$WORK/att-a.json" --key-a "$WORK/a.pub.json" \
  --attestation-b "$WORK/att-b.json" --key-b "$WORK/b.pub.json" \
  --artifact-a "$WORK/speculum-a"    --artifact-b "$WORK/speculum-b" \
  --require-files --expect-source "$SRC_REV" --expect-recipe-file "$WORK/recipe.txt" \
  --out "$WORK/repro-report.json" --pretty

# 6. Extended attestations (--operator-id/--host-id) + k-of-n quorum + .speculum capsule:
#    speculum attest ... --operator-id op-alpha --host-id host-us-1 --out "$WORK/ext-a.json"
#    speculum compare --quorum-policy "$WORK/quorum.json" --attestation "$WORK/ext-a.json" --attestation "$WORK/ext-b.json" --out "$WORK/quorum-report.json"
#    speculum pack --quorum-policy "$WORK/quorum.json" --comparison "$WORK/quorum-report.json" --attestation "$WORK/ext-a.json" --attestation "$WORK/ext-b.json" --artifact "$WORK/speculum-a" --key "$WORK/sealer.priv.json" --out "$WORK/release.speculum"
#    speculum disclose --capsule "$WORK/release.speculum" --source-key "$WORK/sealer.pub.json" --key "$WORK/sealer.priv.json" --mode public_metadata --salted --out "$WORK/audit.speculum"
#    speculum verify --capsule "$WORK/audit.speculum" --key "$WORK/sealer.pub.json"
```

## Library Usage

```go
// Pack, seal, verify, and selectively disclose a .speculum capsule:
capBytes, packRes, err := capsule.Pack(capsule.PackOptions{
    CapsuleID:      "release-2026-12",
    SourceRevision: "git:<commit-sha>",
    RecipeDigest:   recipeDigest,
    MethodPolicy:   method.DefaultBytePolicy(),
    QuorumPolicy:   quorumPolicy,
    QuorumReport:   &quorumReport,
    Attestations:   attestations,
    Artifacts:      []capsule.ArtifactInput{{Name: "app.bin", Path: "/path/to/app.bin"}},
    Sealer:         &sealerPriv.Identity,
})
verifyRes, err := capsule.Verify(capBytes, capsule.VerifyOptions{
    SealerKey: sealerPub.Public,
})
childBytes, _, err := capsule.Disclose(capBytes, capsule.DiscloseOptions{
    Mode:            capsule.DiscloseEncryptedRecipients,
    SourceSealerKey: sealerPub.Public,
    Sealer:          sealerPriv.Identity,
    Recipients:      []nex.Public{auditorPub.Public},
})
```

### Would the regression plan catch a known bug?

Before signing a claim with `regression.Open`, declare which inputs should fail for each deliberately incorrect implementation. Record a reference run and each control run in plan order. Call [`regression.CheckControls(plan, reference, controls)`](regression/controls.go) and check the error. Success requires that the reference match every case and that each control fail on exactly its declared inputs.

The [space-trimming example](regression/controls_test.go) shows how to distinguish a control that escaped entirely from one that missed an expected failure or broke an unrelated case. Invalid data, unavailable runs or a reference mismatch yield an error without control results. The offline check compares supplied strings only. Callers are responsible for recording outputs faithfully and establishing their origin. The check leaves signed evidence and verdicts unchanged.

## Current Limits (Honest Scope)

- **Experimental software**: Not yet externally audited for high-assurance release custody.
- **Local filesystem key storage**: Private keys are stored as `0600` JSON files on disk; HSM, KMS, and YubiKey backends are out of scope in this release.
- **Out-of-band key pinning**: Verifiers must obtain and pin builder/sealer/revocation-issuer public keys out-of-band; transparency-log key discovery and certificate chain rotation are not yet automated.
- **External build execution boundary**: Because `speculum` strictly prohibits `os/exec`, host/operator isolation claims (`operator_id`, `host_id`, `isolation_domain`) are verified against pinned policy and signed attestations/receipts rather than attested by hardware TEEs inside `speculum`.

## Catena Integration

- **Nexum (`github.com/WillBeebe/nexum/v3`)**: Uses `nex.Identity`, `nex.Public`, and `nex.SignPacket`/`nex.VerifyPacket` (`PacketKindArtifact`, `PacketKindWork`, `PacketKindReview`, `PacketKindAudit`) for Ed25519 attestation, challenge, and revocation proofs, alongside `.faris`/`.farix` envelopes via `github.com/WillBeebe/fari/file` (`fari/file/v1`, shared with `fari/wire/file`).
- **Vestigium**: Ingests `.speculum` capsules and witness receipts and propagates `stale`/`expired`/`revoked` lifecycle invalidation.
- **Legatus**: Consumes `agent-report/v1` JSON outputs, `.speculum` capsules, and historical comparisons for reproduction exploration.
- **Nectere (`internal/reproduction`)**: Evaluates declarative `ReproductionSpec` policies, `.speculum` capsules, and signed `.faris` witness receipts natively with anti-Sybil operator/host independence checks.

## Verify a Nexum Handoff

The [handoff example](examples/handoff/README.md) checks a signed Nexum result and the bytes of its local artifact. It runs in its own module.

```sh
cd examples/handoff
go run ./cmd/handoff demo
```

## Website

The static site for [speculum.fyi](https://speculum.fyi) lives in [site/](site/) and has no dependencies. Check it with `go run ./cmd/speculum-site --check`, or run `go run ./cmd/speculum-site` and serve `site/dist`. To deploy, set the Vercel root directory to `site`.
