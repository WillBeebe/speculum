# Try Speculum locally

Compare two independently signed builds of the same source and recipe, and tell a real mismatch apart from evidence that cannot be verified.

- Source: https://github.com/WillBeebe/speculum
- Website: https://speculum.fyi/
- Collection: https://catena.fyi (Catena, infrastructure for verifiable multi-agent cooperation)
- [Cogitamus research](https://cogitamus.fyi/) explores how two teachers can help a frozen listener solve new problems. [Cogito](https://cogitamus.fyi/#cogito) is the individual model that chooses what to ask.

## Get Speculum

Use Git and Go 1.26 or newer.

```sh
git clone https://github.com/WillBeebe/speculum.git
cd speculum
```

## Run the demo

The demo creates temporary identities, a recipe and artifacts, runs its checks, deletes its temporary directory and prints one `agent-report/v1` object.

```sh
go run ./cmd/speculum demo
```

## Compare two builds

After two builders attest their own binaries, compare both attestations and both files against pinned public keys. Expect exit 0 and a verdict of `reproduced`. The README walks through key generation and attestation.

This step needs two keys and two attested builds. The walkthrough creates them: https://github.com/WillBeebe/speculum#realistic-reproducible-go-build-walkthrough

```sh
go run ./cmd/speculum compare \
  --attestation-a "$WORK/attest-a.json" --key-a "$WORK/builder-a.public.json" \
  --attestation-b "$WORK/attest-b.json" --key-b "$WORK/builder-b.public.json" \
  --artifact-a "$WORK/speculum-a" --artifact-b "$WORK/speculum-b" \
  --require-files --expect-source "$SRC_REV" \
  --expect-recipe-file "$WORK/recipe.txt" --pretty
```

## Limits

Speculum never executes commands, shell scripts or build tools. Pin each builder’s public key out of band before relying on a comparison.
