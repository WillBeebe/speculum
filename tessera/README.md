# `speculum/tessera`

`github.com/WillBeebe/speculum/tessera` creates, verifies, and rotates role-bound identity pins (`tessera/pair/v1`) and multi-builder quorum trust pins (`tessera/quorum/v1`) for [`speculum/witness`](../witness/) and `speculum pair`.

## Pairwise & Multi-Builder Pinning

- `NewPair`, `Pair.Marshal`, `Verify`, `Rotate` — canonical compact JSON (`tessera/pair/v1`) binding an `owner` and `witness` Nexum public identity with a trailing LF and lowercase SHA-256 fingerprint.
- `NewQuorumMember`, `NewQuorumConfig`, `QuorumConfig.Marshal`, `VerifyQuorumConfig`, `RotateQuorumMember` — canonical `tessera/quorum/v1` multi-builder trust pin enforcing distinct signing/encryption keys and explicit `operator_id` / `host_id` independence minimums.

## CLI

```sh
go run ./cmd/speculum pair demo
go run ./cmd/speculum pair create --owner owner.pub.json --owner-id "$OID" --witness witness.pub.json --witness-id "$WID" --out pair.json
go run ./cmd/speculum pair verify --pair pair.json --pair-sha256 "$PIN"
go run ./cmd/speculum pair rotate --pair pair.json --pair-sha256 "$PIN" --role witness --replacement new.pub.json --replacement-id "$NID" --out next.json
```

Pairing establishes identity separation only; it never proves control of private keys or authorizes executing work.
