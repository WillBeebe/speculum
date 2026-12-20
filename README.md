<p align="center">
  <img src="site/logo.svg" width="72" height="72" alt="Speculum" />
</p>

<h1 align="center">Speculum</h1>

<p align="center">
  <strong>Two builders. One byte-identical answer.</strong><br />
  Compare two independently signed builds of the same source and recipe, and tell a real mismatch apart from evidence that cannot be verified.
</p>

<p align="center">
  <a href="https://speculum.fyi">Website</a> ·
  <a href="site/agents.md">Agent Brief</a> ·
  <a href="#quickstart-offline">Quickstart</a> ·
  <a href="examples/handoff">Handoff Example</a> ·
  <a href="#current-limits-honest-scope">Limits</a> ·
  <a href="https://catena.fyi/#collection">Tier 1 · Catena collection</a>
</p>

<p align="center">
  <a href="https://catena.fyi/">Catena</a> ·
  <a href="https://comlink.fyi/">Comlink</a> ·
  <a href="https://nexum.fyi/">Nexum</a> ·
  <a href="https://fari.fyi/">Fari</a> ·
  <a href="https://nectere.fyi/">Nectere</a> ·
  <a href="https://catena.fyi/engineering.html">Engineering</a>
</p>

`speculum` is an experimental Go 1.26 library and CLI (`github.com/WillBeebe/speculum`) for creating and verifying **independent build reproduction reports**.

Two independent builders build the same source revision with the same build recipe, sign local artifact attestations using separate **Nexum v3.3.0** Ed25519 identities (`github.com/WillBeebe/nexum/v3/nex`), and a verifier compares both attestations—along with the actual local artifact files—against **separately pinned public keys**.

`speculum` **never executes arbitrary commands, shell scripts, or build tools** (`os/exec` is not imported anywhere). Building happens outside `speculum`; `speculum` strictly hashes local files, signs Nexum v3.3.0 `SignedPacket` proofs, verifies pinned signatures, and classifies reproduction outcomes cleanly.

## Verdicts & Exit Codes

`speculum` strictly separates genuine build non-reproducibility from verification/input errors:

| Verdict | `agent-report/v1` `status` | CLI Exit Code | Meaning |
| --- | --- | --- | --- |
| `reproduced` | `ok` | `0` | Two distinct, separately pinned Ed25519 signers attested matching artifact digests for the same source revision and build recipe (and any supplied actual files match their attestations and are byte-for-byte identical). |
| `signed_mismatch` | `attention` | `2` | Two distinct, separately pinned Ed25519 signers produced **valid** attestations for the same source revision and build recipe (and any supplied per-side files match their own attestations), **yet the artifacts differ**. Reports both verified digests and exact `first_diff_offset` when both files are supplied. |
| `unverifiable` | `error` | `1` | Verification failed due to same signer (including shared Ed25519 key under different X25519 keys), wrong source revision or recipe digest, tampered envelope/proof, invalid signature, missing/malformed data, or a local file that does not match its signed attestation. |

## Quickstart (Offline)

Requires Go 1.26+. From the `speculum` directory:

```sh
# Offline zero-flag demo (emits exactly one Legatus agent-report/v1 JSON object on stdout)
go run ./cmd/speculum demo

# Run tests and static analysis
go test ./...
go vet ./...
```

`go run ./cmd/speculum demo` creates temporary identities, recipe, and artifact files in a temporary directory, verifies a positive reproduction, verifies a separate `signed_mismatch` (with byte diff offset), runs six negative `unverifiable` checks (`same_signer`, `wrong_source_revision`, `wrong_recipe_digest`, `tampered_attestation`, `missing_data`, `local_artifact_file_mismatch`), deletes its temporary directory, and prints one `agent-report/v1` JSON object to stdout.

## CLI Reference

Every non-`help` subcommand emits one `agent-report/v1` JSON object on stdout:

- `speculum demo` — offline end-to-end verification demonstration (no flags).
- `speculum keygen --out-private <priv.json> --out-public <pub.json> [--label <name>] [--force] [--pretty]` — generates a Nexum v3.3.0 identity (Ed25519 signing + X25519 encryption), writes the private key with mode `0600` and pinned public key with mode `0644`.
- `speculum digest --file <path> [--pretty]` — streams a local regular file and prints its SHA-256 digest and byte size.
- `speculum attest --key <priv.json> --artifact <file> --source-revision <rev> (--recipe-digest <sha256> | --recipe-file <path>) --out <att.json> [--artifact-name <name>] [--builder <label>] [--recipe-note <note>] [--force] [--pretty]` — hashes the local artifact file and signs a Nexum v3.3.0 `SignedPacket` (`PacketKindArtifact`).
- `speculum verify --attestation <att.json> --key <pub.json> [--artifact <file>] [--expect-source <rev>] [--expect-recipe-digest <sha256> | --expect-recipe-file <path>] [--pretty]` — verifies a single attestation against a pinned public key and optional local file/expectations.
- `speculum compare --attestation-a <a.json> --key-a <pub-a.json> --attestation-b <b.json> --key-b <pub-b.json> [--artifact-a <file-a> --artifact-b <file-b> | --artifact <file>] [--require-files] [--expect-source <rev>] [--expect-recipe-digest <sha256> | --expect-recipe-file <path>] [--out <report.json>] [--force] [--pretty]` — compares two independent attestations and optional actual artifact files. Passing `--out` writes the `agent-report/v1` JSON report to disk (ready for `legatus render`).

## Realistic Reproducible Go Build Walkthrough

This walkthrough builds the real `cmd/speculum` Go binary twice using deterministic Go flags (`CGO_ENABLED=0`, `-trimpath`, `-buildvcs=false`, `-ldflags="-buildid="`), attests each build with an independent Ed25519 identity, verifies byte-for-byte reproduction, and then demonstrates a genuine `signed_mismatch` vs an `unverifiable` tamper check. All generated artifacts stay in a temporary directory outside the source tree.

```sh
WORK="$(mktemp -d /tmp/speculum-walkthrough.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

# 1. Generate two separate builder identities (keys pinned out-of-band)
go run ./cmd/speculum keygen \
  --out-private "$WORK/builder-a.private.json" \
  --out-public  "$WORK/builder-a.public.json" \
  --label builder-a

go run ./cmd/speculum keygen \
  --out-private "$WORK/builder-b.private.json" \
  --out-public  "$WORK/builder-b.public.json" \
  --label builder-b

# 2. Record the canonical build recipe (speculum hashes it, never executes it)
cat <<'EOF' > "$WORK/recipe.txt"
CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-buildid=" ./cmd/speculum
EOF

# 3. Perform two independent reproducible Go builds into separate output paths
CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-buildid=" \
  -o "$WORK/speculum-a" ./cmd/speculum

CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-buildid=" \
  -o "$WORK/speculum-b" ./cmd/speculum

# 4. Each builder attests its own local binary for the same source revision & recipe
SRC_REV="release:speculum-v0.1.0-rc1"

go run ./cmd/speculum attest \
  --key "$WORK/builder-a.private.json" \
  --artifact "$WORK/speculum-a" \
  --artifact-name speculum \
  --source-revision "$SRC_REV" \
  --recipe-file "$WORK/recipe.txt" \
  --recipe-note "CGO_ENABLED=0 -trimpath -buildvcs=false -ldflags=-buildid=" \
  --out "$WORK/attest-a.json"

go run ./cmd/speculum attest \
  --key "$WORK/builder-b.private.json" \
  --artifact "$WORK/speculum-b" \
  --artifact-name speculum \
  --source-revision "$SRC_REV" \
  --recipe-file "$WORK/recipe.txt" \
  --recipe-note "CGO_ENABLED=0 -trimpath -buildvcs=false -ldflags=-buildid=" \
  --out "$WORK/attest-b.json"

# 5. Verifier compares both attestations AND actual binaries using pinned public keys
#    Expects exit 0, status "ok", verdict "reproduced", files_compared: true
go run ./cmd/speculum compare \
  --attestation-a "$WORK/attest-a.json" --key-a "$WORK/builder-a.public.json" \
  --attestation-b "$WORK/attest-b.json" --key-b "$WORK/builder-b.public.json" \
  --artifact-a "$WORK/speculum-a"       --artifact-b "$WORK/speculum-b" \
  --require-files \
  --expect-source "$SRC_REV" \
  --expect-recipe-file "$WORK/recipe.txt" \
  --out "$WORK/repro-report.json" \
  --pretty

# 6. Simulate a genuine non-reproducible build (builder B built with different ldflags
#    such as an embedded build-id, producing different binary bytes for the same
#    claimed source revision & recipe) -> exit 2, status "attention", verdict "signed_mismatch"
CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-buildid=nonrepro/1" \
  -o "$WORK/speculum-b-divergent" ./cmd/speculum

go run ./cmd/speculum attest \
  --key "$WORK/builder-b.private.json" \
  --artifact "$WORK/speculum-b-divergent" \
  --artifact-name speculum \
  --source-revision "$SRC_REV" \
  --recipe-file "$WORK/recipe.txt" \
  --out "$WORK/attest-b-divergent.json"

go run ./cmd/speculum compare \
  --attestation-a "$WORK/attest-a.json"           --key-a "$WORK/builder-a.public.json" \
  --attestation-b "$WORK/attest-b-divergent.json" --key-b "$WORK/builder-b.public.json" \
  --artifact-a "$WORK/speculum-a"                 --artifact-b "$WORK/speculum-b-divergent" \
  --require-files \
  --pretty || echo "compare exited with code $? (2 = signed_mismatch)"

# 7. Same-signer check -> exit 1, status "error", verdict "unverifiable" (same_signer)
go run ./cmd/speculum compare \
  --attestation-a "$WORK/attest-a.json" --key-a "$WORK/builder-a.public.json" \
  --attestation-b "$WORK/attest-a.json" --key-b "$WORK/builder-a.public.json" \
  --pretty || echo "compare exited with code $? (1 = unverifiable)"
```

## Library Usage

```go
privA, pubA, err := speculum.GenerateKeyPair("builder-a", time.Now().UTC())
// ...
envA, err := speculum.AttestFile(speculum.AttestOptions{
    Identity:       privA.Identity,
    ArtifactPath:   "/path/to/artifact-a",
    ArtifactName:   "my-binary",
    SourceRevision: "git:<commit-sha>",
    RecipeFile:     "/path/to/recipe.txt",
    BuilderLabel:   "builder-a",
})
// ...
report := speculum.Compare(speculum.CompareOptions{
    AttestationA:           &envA,
    KeyA:                   pubA.Public,
    AttestationB:           &envB,
    KeyB:                   pubB.Public,
    ArtifactPathA:          "/path/to/artifact-a",
    ArtifactPathB:          "/path/to/artifact-b",
    RequireFiles:           true,
    ExpectedSourceRevision: "git:<commit-sha>",
    ExpectedRecipeFile:     "/path/to/recipe.txt",
})
```

## Current Limits (Honest Scope)

- **Experimental software**: Not audited for production release-signing or high-assurance custody.
- **Local filesystem key storage**: Private keys are stored as `0600` JSON files on disk; there is no HSM, YubiKey, KMS, or encrypted passphrase protection yet.
- **Out-of-band key pinning**: Verifiers must obtain and pin `PublicKeyFile` records out-of-band. There is no key discovery, rotation chain, transparency log, or revocation check in this milestone.
- **Pairwise (2-builder) comparisons only**: `Compare` evaluates two builders (`A` and `B`). Multi-builder $k$-of-$n$ quorum policies are not implemented yet.
- **No build-environment isolation**: Because `speculum` never executes commands, it cannot prove that two builders actually ran on separate machines or clean toolchains—it proves cryptographic identity separation, recipe/source agreement, and byte equality of attested artifacts.
- **Single-file artifacts**: Attestations target one regular file at a time (directories and symlinks are rejected). Multi-file release bundles should be packaged into a deterministic archive before attesting.

## Integration Roadmap (Nexum / Comlink / Nectere)

- **Nexum (`github.com/WillBeebe/nexum/v3`)**:
  - *Implemented today*: Uses `nex.NewIdentity`, `nex.Identity`, `nex.Public` (`ID()`, `Validate()`), `nex.PacketGenesisHash`, `nex.SignPacket`, and `nex.VerifyPacket` (`PacketKindArtifact`) for domain-separated Ed25519 attestation proofs.
  - *Planned next*: Package $k$-of-$n$ reproduction attestations and comparison reports into `nex.PacketStreamBuilder` / `nex.PacketStreamSeal` Merkle-committed release bundles, submit verified `ComparisonReport` digests into `nex.EvidenceManifest` records for `nex.Accord` release-approval votes, and support `github.com/WillBeebe/nexum/v3/identity` bound builder credentials with expiration and revocation checks.
- **Comlink**:
  - *Implemented today*: Attestations and pinned keys are exchanged locally as files.
  - *Planned next*: Transport signed `AttestationEnvelope` packets and pinned `nex.Public` identities across Comlink v3 peer channels so remote independent rebuilders can publish attestations directly to verifiers without a central CI intermediary.
- **Nectere**:
  - *Implemented today*: All CLI commands emit Legatus-compatible `agent-report/v1` JSON (`ok` / `attention` / `error`), so `speculum compare --out` integrates directly with `legatus render` and `legatus validate`.
  - *Planned next*: Wire `speculum attest` and `speculum compare` into Nectere independent witness workflows (`nex_work_report` + `nex_witness_review`) so two isolated swarm workers must independently reproduce a binary before an `Accord` gate permits public release.

## Verify a Nexum handoff

The [handoff example](examples/handoff/README.md) checks a signed Nexum result and the bytes of its local artifact. It runs in its own module.

```sh
cd examples/handoff
go run ./cmd/handoff demo
```

## Ecosystem

Run `go run ./cmd/speculum demo` to print an example report for [Legatus](https://github.com/WillBeebe/legatus).

The [Catena roadmap](https://github.com/WillBeebe/catena/blob/main/ROADMAP.md) covers signed agreements, encrypted calls with [Comlink](https://github.com/WillBeebe/comlink), and coordinated work with [Nectere](https://github.com/WillBeebe/nectere).

The [Cogitamus research project](https://cogitamus.fyi/) tests whether a frozen listener can use four examples from two teachers to solve new problems. [Cogito](https://cogitamus.fyi/#cogito) is the individual model that chooses one question before selecting a patch.

## Website

The static site for [speculum.fyi](https://speculum.fyi) lives in [site/](site/) and has no dependencies. Check it with `go run ./cmd/speculum-site --check`, or run `go run ./cmd/speculum-site` and serve `site/dist`. To deploy, set the Vercel root directory to `site`.
