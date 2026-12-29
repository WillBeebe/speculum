# AGENTS.md — `speculum`

Speculum (`github.com/WillBeebe/speculum`) provides independent build reproduction, verifiable `.speculum` capsules, and honest quorum verdicts in Go (`speculum.fyi`).

## Language & Tooling Policy (Go + Fari Only — No New Python)

- **Zero new Python:** Never create new `.py` files or inline `python3` blocks in scripts, site builders, CI workflows, Makefiles, validation helpers, or tests.
- **Default to Go + Fari:**
  - Keep capsule creation, quorum/lifecycle evaluation, interop, and CLIs (`cmd/speculum`, `cmd/speculum-site`) in Go 1.26+.
  - Express new verdict/quorum policies in `.fari` where supported.
- The website lives in `WillBeebe/catena-docs` under `sites/speculum/`; `cmd/speculum-site` here only validates agent reports.

## Key Invariant

- Preserve distinct honest verdicts: never collapse real content mismatches into missing, stale, expired, or revoked evidence.

## Build & Verification

```sh
go vet -mod=readonly ./...
go test -mod=readonly -race -count=1 ./...
go run -mod=readonly ./cmd/speculum demo
```
