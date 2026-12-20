package tessera

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"

	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/speculum"
)

const (
	// QuorumSchema identifies canonical tessera/quorum/v1 pin records.
	QuorumSchema = "tessera/quorum/v1"

	// RoleOwner, RoleWitness, and RoleReproducer enumerate pinned member roles.
	RoleOwner      = "owner"
	RoleWitness    = "witness"
	RoleReproducer = "reproducer"

	// MaxQuorumBytes bounds canonical tessera/quorum/v1 JSON records.
	MaxQuorumBytes = 64 * 1024

	// MaxQuorumMembers caps total pinned builders (owner + witnesses) per quorum.
	MaxQuorumMembers = 64

	// MaxMemberLabelBytes caps operator_id, host_id, and isolation_domain values.
	MaxMemberLabelBytes = 256
)

// QuorumMember binds a pinned Nexum public identity to its role and physical
// operator/host isolation metadata. Distinct cryptographic keys alone never
// establish operator or host independence.
type QuorumMember struct {
	Role            string     `json:"role"` // owner|witness|reproducer
	ID              string     `json:"id"`   // Key.ID()
	Key             nex.Public `json:"key"`
	OperatorID      string     `json:"operator_id"`
	HostID          string     `json:"host_id"`
	IsolationDomain string     `json:"isolation_domain,omitempty"`
}

// QuorumConfig is the canonical tessera/quorum/v1 multi-builder trust pin.
// It is serialized as compact JSON in field order followed by one LF.
type QuorumConfig struct {
	Schema               string         `json:"schema"` // "tessera/quorum/v1"
	K                    int            `json:"k"`
	N                    int            `json:"n"`
	MinDistinctOperators int            `json:"min_distinct_operators"`
	MinDistinctHosts     int            `json:"min_distinct_hosts"`
	Owner                QuorumMember   `json:"owner"`
	Witnesses            []QuorumMember `json:"witnesses"`
}

// NewQuorumMember constructs and validates a QuorumMember, cloning key bytes so
// caller mutations cannot alter pinned state.
func NewQuorumMember(role string, key nex.Public, id, operatorID, hostID, isolationDomain string) (QuorumMember, error) {
	m := QuorumMember{
		Role:            role,
		ID:              id,
		Key:             clone(key),
		OperatorID:      operatorID,
		HostID:          hostID,
		IsolationDomain: isolationDomain,
	}
	if err := m.Validate(); err != nil {
		return QuorumMember{}, err
	}
	return m, nil
}

// Validate checks role, key cryptographic validity, ID binding, and operator/host labels.
func (m QuorumMember) Validate() error {
	switch m.Role {
	case RoleOwner, RoleWitness, RoleReproducer:
	default:
		return fmt.Errorf("invalid quorum member role %q", m.Role)
	}
	if err := speculum.ValidatePublicKey(m.Key); err != nil {
		return fmt.Errorf("member key: %w", err)
	}
	if m.ID == "" || m.ID != m.Key.ID() {
		return errors.New("member public ID does not match pinned key")
	}
	if err := validateLabel("operator_id", m.OperatorID, true); err != nil {
		return err
	}
	if err := validateLabel("host_id", m.HostID, true); err != nil {
		return err
	}
	if err := validateLabel("isolation_domain", m.IsolationDomain, false); err != nil {
		return err
	}
	return nil
}

func cloneMember(m QuorumMember) QuorumMember {
	out := m
	out.Key = clone(m.Key)
	return out
}

// NewQuorumConfig constructs and validates a canonical tessera/quorum/v1 config
// where N = 1 + len(witnesses).
func NewQuorumConfig(k, minDistinctOperators, minDistinctHosts int, owner QuorumMember, witnesses ...QuorumMember) (QuorumConfig, error) {
	clonedWitnesses := make([]QuorumMember, len(witnesses))
	for i, w := range witnesses {
		clonedWitnesses[i] = cloneMember(w)
	}
	cfg := QuorumConfig{
		Schema:               QuorumSchema,
		K:                    k,
		N:                    1 + len(clonedWitnesses),
		MinDistinctOperators: minDistinctOperators,
		MinDistinctHosts:     minDistinctHosts,
		Owner:                cloneMember(owner),
		Witnesses:            clonedWitnesses,
	}
	if err := cfg.Validate(); err != nil {
		return QuorumConfig{}, err
	}
	return cfg, nil
}

// Members returns cloned copies of all N pinned members (owner followed by witnesses).
func (c QuorumConfig) Members() []QuorumMember {
	out := make([]QuorumMember, 0, 1+len(c.Witnesses))
	out = append(out, cloneMember(c.Owner))
	for _, w := range c.Witnesses {
		out = append(out, cloneMember(w))
	}
	return out
}

// MemberByID returns the pinned QuorumMember matching id, if present.
func (c QuorumConfig) MemberByID(id string) (QuorumMember, bool) {
	if id == "" {
		return QuorumMember{}, false
	}
	if c.Owner.ID == id {
		return cloneMember(c.Owner), true
	}
	for _, w := range c.Witnesses {
		if w.ID == id {
			return cloneMember(w), true
		}
	}
	return QuorumMember{}, false
}

// Validate checks schema, quorum bounds, independence minimums, distinct keys,
// and member labels across all N builders.
func (c QuorumConfig) Validate() error {
	if c.Schema != QuorumSchema {
		return errors.New("unexpected quorum schema")
	}
	if len(c.Witnesses) == 0 {
		return errors.New("quorum requires at least one witness")
	}
	total := 1 + len(c.Witnesses)
	if total > MaxQuorumMembers {
		return fmt.Errorf("quorum member count %d exceeds limit %d", total, MaxQuorumMembers)
	}
	if c.N != total {
		return fmt.Errorf("quorum n=%d does not match 1+len(witnesses)=%d", c.N, total)
	}
	if c.K < 2 || c.K > c.N {
		return fmt.Errorf("quorum threshold k=%d must be in [2, %d]", c.K, c.N)
	}
	if c.MinDistinctOperators < 2 || c.MinDistinctOperators > c.N {
		return fmt.Errorf("min_distinct_operators=%d must be in [2, %d]", c.MinDistinctOperators, c.N)
	}
	if c.MinDistinctHosts < 2 || c.MinDistinctHosts > c.N {
		return fmt.Errorf("min_distinct_hosts=%d must be in [2, %d]", c.MinDistinctHosts, c.N)
	}
	if err := c.Owner.Validate(); err != nil {
		return fmt.Errorf("owner: %w", err)
	}
	if c.Owner.Role != RoleOwner {
		return fmt.Errorf("owner role must be %q, got %q", RoleOwner, c.Owner.Role)
	}

	members := make([]QuorumMember, 0, total)
	members = append(members, c.Owner)
	for i, w := range c.Witnesses {
		if err := w.Validate(); err != nil {
			return fmt.Errorf("witness[%d]: %w", i, err)
		}
		if w.Role != RoleWitness && w.Role != RoleReproducer {
			return fmt.Errorf("witness[%d]: role must be %q or %q, got %q", i, RoleWitness, RoleReproducer, w.Role)
		}
		members = append(members, w)
	}

	seenIDs := make(map[string]struct{}, total)
	seenOperators := make(map[string]struct{}, total)
	seenHosts := make(map[string]struct{}, total)
	for i := 0; i < len(members); i++ {
		if _, dup := seenIDs[members[i].ID]; dup {
			return fmt.Errorf("duplicate member id %q", members[i].ID)
		}
		seenIDs[members[i].ID] = struct{}{}
		seenOperators[members[i].OperatorID] = struct{}{}
		seenHosts[members[i].HostID] = struct{}{}
		for j := i + 1; j < len(members); j++ {
			if speculum.SameSigner(members[i].Key, members[j].Key) {
				return errors.New("quorum members share a signing key")
			}
			if bytes.Equal(members[i].Key.Encryption, members[j].Key.Encryption) {
				return errors.New("quorum members share an encryption key")
			}
		}
	}
	if len(seenOperators) < c.MinDistinctOperators {
		return fmt.Errorf("quorum has %d distinct operators, requires at least %d", len(seenOperators), c.MinDistinctOperators)
	}
	if len(seenHosts) < c.MinDistinctHosts {
		return fmt.Errorf("quorum has %d distinct hosts, requires at least %d", len(seenHosts), c.MinDistinctHosts)
	}
	return nil
}

// Marshal returns the canonical quorum record and the lowercase SHA-256 digest
// of those exact bytes, including the trailing newline.
func (c QuorumConfig) Marshal() ([]byte, string, error) {
	if err := c.Validate(); err != nil {
		return nil, "", err
	}
	wire, err := json.Marshal(c)
	if err != nil {
		return nil, "", err
	}
	wire = append(wire, '\n')
	if len(wire) > MaxQuorumBytes {
		return nil, "", errors.New("oversized quorum record")
	}
	sum := sha256.Sum256(wire)
	return wire, hex.EncodeToString(sum[:]), nil
}

// VerifyQuorumConfig rejects missing/mismatched pins, duplicate/case-variant
// JSON keys, unknown fields, and noncanonical encodings.
func VerifyQuorumConfig(wire []byte, expected string) (QuorumConfig, error) {
	if len(wire) > MaxQuorumBytes {
		return QuorumConfig{}, errors.New("oversized quorum record")
	}
	if err := speculum.ValidateSHA256(expected); err != nil {
		return QuorumConfig{}, fmt.Errorf("expected quorum pin: %w", err)
	}
	var cfg QuorumConfig
	if err := decodeStrictJSON(wire, &cfg); err != nil {
		return QuorumConfig{}, fmt.Errorf("quorum: %w", err)
	}
	canonical, pin, err := cfg.Marshal()
	if err != nil {
		return QuorumConfig{}, err
	}
	if !bytes.Equal(wire, canonical) {
		return QuorumConfig{}, errors.New("noncanonical quorum record")
	}
	if subtle.ConstantTimeCompare([]byte(pin), []byte(expected)) != 1 {
		return QuorumConfig{}, errors.New("quorum fingerprint does not match pin")
	}
	return cfg, nil
}

// RotateQuorumMember replaces one pinned member (identified by targetID) with
// a separately authenticated replacement holding fresh signing and encryption keys.
func RotateQuorumMember(wire []byte, currentPin, targetID string, replacement QuorumMember) (QuorumConfig, error) {
	cfg, err := VerifyQuorumConfig(wire, currentPin)
	if err != nil {
		return QuorumConfig{}, err
	}
	if err := replacement.Validate(); err != nil {
		return QuorumConfig{}, err
	}
	var target *QuorumMember
	if cfg.Owner.ID == targetID {
		target = &cfg.Owner
	} else {
		for i := range cfg.Witnesses {
			if cfg.Witnesses[i].ID == targetID {
				target = &cfg.Witnesses[i]
				break
			}
		}
	}
	if target == nil {
		return QuorumConfig{}, fmt.Errorf("member %q not found in quorum", targetID)
	}
	if replacement.Role != target.Role {
		return QuorumConfig{}, fmt.Errorf("replacement role %q does not match target role %q", replacement.Role, target.Role)
	}
	if speculum.SameSigner(target.Key, replacement.Key) || bytes.Equal(target.Key.Encryption, replacement.Key.Encryption) {
		return QuorumConfig{}, errors.New("rotation requires new signing and encryption keys")
	}
	*target = cloneMember(replacement)
	if err := cfg.Validate(); err != nil {
		return QuorumConfig{}, err
	}
	return cfg, nil
}

func validateLabel(name, val string, required bool) error {
	if val == "" {
		if required {
			return fmt.Errorf("%s is required", name)
		}
		return nil
	}
	if len(val) > MaxMemberLabelBytes {
		return fmt.Errorf("%s exceeds %d bytes", name, MaxMemberLabelBytes)
	}
	if strings.TrimSpace(val) != val {
		return fmt.Errorf("%s must not have leading or trailing whitespace", name)
	}
	for _, r := range val {
		if r == 0 || unicode.IsControl(r) {
			return fmt.Errorf("%s contains disallowed control characters", name)
		}
	}
	return nil
}

func decodeStrictJSON(data []byte, dst any) error {
	if err := rejectDuplicateJSONKeys(data); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return errors.New("trailing data after JSON object")
	}
	return nil
}

func rejectDuplicateJSONKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := walkJSONValue(dec); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data after JSON value")
	}
	return nil
}

func walkJSONValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]string)
		for dec.More() {
			kTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := kTok.(string)
			if !ok {
				return errors.New("non-string JSON key")
			}
			lower := strings.ToLower(key)
			if prev, exists := seen[lower]; exists {
				return fmt.Errorf("duplicate or case-variant JSON key %q (conflicts with %q)", key, prev)
			}
			seen[lower] = key
			if err := walkJSONValue(dec); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
	case '[':
		for dec.More() {
			if err := walkJSONValue(dec); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
	}
	return nil
}
