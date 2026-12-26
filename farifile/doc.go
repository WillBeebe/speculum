// Package farifile provides backwards-compatible type aliases, constants,
// sentinel errors, and forwarding adapters onto github.com/WillBeebe/fari/file
// for the canonical fari/file/v1 wire formats (.fari, .farib, .faris, .farix).
//
// Speculum's internal file consumers now import github.com/WillBeebe/fari/file
// directly; this package remains as a zero-overhead compatibility shim so
// existing callers of github.com/WillBeebe/speculum/farifile preserve exact Go
// type identity, failure semantics, and the zero-os/exec security invariant.
package farifile
