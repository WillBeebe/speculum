package tessera_test

import (
	"bytes"
	"slices"
	"testing"

	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/speculum/tessera"
)

func makeMember(t *testing.T, role, op, host, iso string) tessera.QuorumMember {
	t.Helper()
	k := public(t)
	m, err := tessera.NewQuorumMember(role, k, k.ID(), op, host, iso)
	if err != nil {
		t.Fatalf("NewQuorumMember(%s): %v", role, err)
	}
	return m
}

func TestQuorumConfigAndCanonicalWire(t *testing.T) {
	owner := makeMember(t, tessera.RoleOwner, "op-a", "host-a", "zone-1")
	w1 := makeMember(t, tessera.RoleWitness, "op-b", "host-b", "zone-2")
	w2 := makeMember(t, tessera.RoleReproducer, "op-c", "host-c", "zone-3")

	cfg, err := tessera.NewQuorumConfig(2, 2, 2, owner, w1, w2)
	if err != nil {
		t.Fatalf("NewQuorumConfig: %v", err)
	}
	if cfg.N != 3 || cfg.K != 2 {
		t.Fatalf("unexpected K/N: %+v", cfg)
	}

	// Mutating inputs after construction must not mutate stored keys.
	owner.Key.Signing[0] ^= 1
	if m, ok := cfg.MemberByID(cfg.Owner.ID); !ok || bytes.Equal(m.Key.Signing, owner.Key.Signing) {
		t.Fatal("input mutation changed pinned owner key")
	}

	wire, pin, err := cfg.Marshal()
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if pin != fingerprint(wire) {
		t.Fatal("pin mismatch")
	}
	got, err := tessera.VerifyQuorumConfig(wire, pin)
	if err != nil {
		t.Fatalf("VerifyQuorumConfig: %v", err)
	}
	if got.Owner.ID != cfg.Owner.ID || len(got.Witnesses) != 2 {
		t.Fatalf("round-trip mismatch: %+v", got)
	}

	// Non-canonical and adversarial encodings must be rejected.
	for name, bad := range map[string][]byte{
		"no LF":          bytes.TrimSpace(wire),
		"duplicate key":  bytes.Replace(wire, []byte("{"), []byte(`{"schema":"other",`), 1),
		"case key":       bytes.Replace(wire, []byte(`"owner"`), []byte(`"OWNER"`), 1),
		"unknown field":  bytes.Replace(wire, []byte("{"), []byte(`{"extra":1,`), 1),
		"trailing value": slices.Concat(wire, wire),
		"oversized":      make([]byte, tessera.MaxQuorumBytes+1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := tessera.VerifyQuorumConfig(bad, fingerprint(bad)); err == nil {
				t.Fatalf("accepted bad quorum wire %s", name)
			}
		})
	}
	if _, err := tessera.VerifyQuorumConfig(wire, "0000000000000000000000000000000000000000000000000000000000000000"); err == nil {
		t.Fatal("accepted wrong pin")
	}
}

func TestQuorumValidationAntiSybilAndRotation(t *testing.T) {
	owner := makeMember(t, tessera.RoleOwner, "op-a", "host-a", "")
	w1 := makeMember(t, tessera.RoleWitness, "op-b", "host-b", "")
	w2 := makeMember(t, tessera.RoleWitness, "op-c", "host-c", "")

	// Distinct keys sharing same operator or host must be rejected when min >= 2.
	sameOp := makeMember(t, tessera.RoleWitness, "op-a", "host-b", "")
	if _, err := tessera.NewQuorumConfig(2, 2, 2, owner, sameOp); err == nil {
		t.Fatal("accepted shared operator with min_distinct_operators=2")
	}
	sameHost := makeMember(t, tessera.RoleWitness, "op-b", "host-a", "")
	if _, err := tessera.NewQuorumConfig(2, 2, 2, owner, sameHost); err == nil {
		t.Fatal("accepted shared host with min_distinct_hosts=2")
	}

	// Threshold bounds and missing labels.
	for name, fn := range map[string]func() error{
		"k=1": func() error {
			_, err := tessera.NewQuorumConfig(1, 2, 2, owner, w1)
			return err
		},
		"k>n": func() error {
			_, err := tessera.NewQuorumConfig(3, 2, 2, owner, w1)
			return err
		},
		"no witnesses": func() error {
			_, err := tessera.NewQuorumConfig(2, 2, 2, owner)
			return err
		},
		"min ops 1": func() error {
			_, err := tessera.NewQuorumConfig(2, 1, 2, owner, w1)
			return err
		},
		"min hosts 1": func() error {
			_, err := tessera.NewQuorumConfig(2, 2, 1, owner, w1)
			return err
		},
		"owner role witness": func() error {
			badOwner := makeMember(t, tessera.RoleWitness, "op-a", "host-a", "")
			_, err := tessera.NewQuorumConfig(2, 2, 2, badOwner, w1)
			return err
		},
		"witness role owner": func() error {
			badW := makeMember(t, tessera.RoleOwner, "op-b", "host-b", "")
			_, err := tessera.NewQuorumConfig(2, 2, 2, owner, badW)
			return err
		},
		"shared signing key": func() error {
			dup := makeMember(t, tessera.RoleWitness, "op-b", "host-b", "")
			dup.Key = nex.Public{Signing: slices.Clone(owner.Key.Signing), Encryption: slices.Clone(dup.Key.Encryption)}
			dup.ID = dup.Key.ID()
			_, err := tessera.NewQuorumConfig(2, 2, 2, owner, dup)
			return err
		},
		"shared encryption key": func() error {
			dup := makeMember(t, tessera.RoleWitness, "op-b", "host-b", "")
			dup.Key = nex.Public{Signing: slices.Clone(dup.Key.Signing), Encryption: slices.Clone(owner.Key.Encryption)}
			dup.ID = dup.Key.ID()
			_, err := tessera.NewQuorumConfig(2, 2, 2, owner, dup)
			return err
		},
		"missing operator": func() error {
			_, err := tessera.NewQuorumMember(tessera.RoleWitness, public(t), "", "", "host-b", "")
			return err
		},
		"bad id": func() error {
			k := public(t)
			_, err := tessera.NewQuorumMember(tessera.RoleWitness, k, owner.ID, "op-b", "host-b", "")
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			if err := fn(); err == nil {
				t.Fatalf("expected error for %s", name)
			}
		})
	}

	// Rotate witness.
	cfg, err := tessera.NewQuorumConfig(2, 2, 2, owner, w1)
	if err != nil {
		t.Fatal(err)
	}
	wire, pin, err := cfg.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := tessera.RotateQuorumMember(wire, pin, w1.ID, w2)
	if err != nil {
		t.Fatalf("RotateQuorumMember: %v", err)
	}
	if rotated.Witnesses[0].ID != w2.ID {
		t.Fatalf("expected rotated witness %s, got %s", w2.ID, rotated.Witnesses[0].ID)
	}
	if _, err := tessera.RotateQuorumMember(wire, pin, w1.ID, owner); err == nil {
		t.Fatal("accepted role mismatch on rotation")
	}
	if _, err := tessera.RotateQuorumMember(wire, pin, w1.ID, w1); err == nil {
		t.Fatal("accepted same-key rotation")
	}
}
