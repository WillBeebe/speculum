// Package reporter signs and verifies detached Nexum v3 attestations and
// day-1 time-bracketed historical proofs for Speculum agent-report/v1 outputs.
//
// Signing never alters the report bytes; existing stdout output stays
// byte-for-byte intact while the signed packet (and optional time proof) are
// written to explicitly requested sidecar files.
package reporter

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/WillBeebe/nexum/v3/contract"
	"github.com/WillBeebe/nexum/v3/contract/attest"
	"github.com/WillBeebe/nexum/v3/contract/trust"
	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/speculum"
	"github.com/WillBeebe/speculum/capsule"
)

// State classifies the cryptographic verification state of an agent-report/v1
// payload independently of the report's own status (ok|attention|error).
type State string

const (
	StateCurrent        State = "current"
	StateHistoricalOnly State = "historical_only"
	StateUnsigned       State = "unsigned"
	StateInvalid        State = "invalid"
	StateTrustOutOfDate State = "trust_out_of_date"
)

// VerificationMapSchema is the wire schema shared between trusted local
// verifiers (such as speculum/reporter) and Legatus's dependency-free renderer.
const VerificationMapSchema = "legatus/verification-map/v1"

// SignOptions configures detached signing (and optional historical time
// bracketing) of an exact agent-report/v1 byte slice.
type SignOptions struct {
	// Signer signs the Nexum artifact packet. If nil, Identity is wrapped with
	// contract.NewLocalSigner.
	Signer   contract.Signer
	Identity nex.Identity

	// View is the verified current trust snapshot under which signing occurs.
	View trust.Snapshot

	// Context fields bound into the attestation envelope.
	Domain    string // Defaults to View.Domain() when empty.
	Principal string // Defaults to speculum.ProjectName when empty.
	Scope     string // Required.
	Audience  string // Required.
	Subject   string // Defaults to the report's project field when empty.

	// Optional task-evidence bindings (both must be present or both absent).
	Attempt  *contract.Attempt
	Manifest *contract.Ref

	// Explicit expiry (or positive Lifetime relative to Now).
	Expires  time.Time
	Lifetime time.Duration
	Now      time.Time

	// Optional day-1 independent time bracketing. Both TimePolicy and
	// TimeAuthorities must be supplied together when bracketing is requested.
	TimePolicy      *attest.TimePolicy
	TimeAuthorities []attest.TimeAuthority
}

// Sidecar holds the canonical detached signed packet and optional historical
// time proof for an exact report payload.
type Sidecar struct {
	Packet       []byte             `json:"packet"`
	Proof        []byte             `json:"proof,omitempty"`
	Attestation  attest.Attestation `json:"attestation"`
	PacketID     string             `json:"packet_id"`
	ReportSHA256 string             `json:"report_sha256"`
	ReportSize   int64              `json:"report_size"`
}

// VerifyOptions configures live and optional historical verification of a
// detached report sidecar against a locally provisioned trust anchor.
type VerifyOptions struct {
	Anchor      trust.Anchor
	TrustBundle []byte

	Principal string // Defaults to speculum.ProjectName when empty.
	Scope     string
	Audience  string
	Subject   string // Defaults to speculum.ProjectName when empty.

	Attempt       *contract.Attempt
	ManifestRef   *contract.Ref
	ManifestBytes []byte

	MaxBytes uint64 // Defaults to 16 MiB when zero.
	MaxAge   time.Duration
	Now      time.Time

	// TimePins enables day-1 historical review when live verification fails due
	// to routine key rotation, key expiry, or report expiry.
	TimePins *attest.TimePins

	// Optional Source path recorded in Outcome for display / map export.
	Source string
}

// Outcome is the verified status of one report, kept strictly separate from
// the report's own ok|attention|error status.
type Outcome struct {
	State           State  `json:"state"`
	Source          string `json:"source,omitempty"`
	ReportSHA256    string `json:"report_sha256"`
	ReportSize      int64  `json:"report_size"`
	PacketID        string `json:"packet_id,omitempty"`
	SignerID        string `json:"signer_id,omitempty"`
	Domain          string `json:"domain,omitempty"`
	Principal       string `json:"principal,omitempty"`
	Role            string `json:"role,omitempty"`
	Scope           string `json:"scope,omitempty"`
	Audience        string `json:"audience,omitempty"`
	CheckedHeadSeq  string `json:"checked_head_sequence,omitempty"`
	CheckedHeadHash string `json:"checked_head_hash,omitempty"`
	SignedAtUTC     string `json:"signed_at_utc,omitempty"`
	EarliestUTC     string `json:"earliest_utc,omitempty"`
	LatestUTC       string `json:"latest_utc,omitempty"`
	Witnesses       int    `json:"witnesses,omitempty"`
	ProfileSHA256   string `json:"profile_sha256,omitempty"`
	FailureCode     string `json:"failure_code,omitempty"`
	Detail          string `json:"detail,omitempty"`
}

// VerificationMap packages one or more trusted local Outcome records for
// consumption by Legatus without coupling Legatus to Nexum.
type VerificationMap struct {
	Schema         string    `json:"schema"`
	GeneratedAtUTC string    `json:"generated_at_utc"`
	Entries        []Outcome `json:"entries"`
}

type reportProbe struct {
	Schema  string `json:"schema"`
	Project string `json:"project"`
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// SignReportBytes signs a detached Nexum v3 attestation over exact reportBytes
// without reserializing or modifying the report bytes. When TimePolicy and
// TimeAuthorities are provided, it also brackets the signature with an
// independent TimeProof usable for day-1 historical review.
func SignReportBytes(ctx context.Context, reportBytes []byte, opts SignOptions) (Sidecar, error) {
	var zero Sidecar
	if len(reportBytes) == 0 {
		return zero, fmt.Errorf("%w: report bytes must not be empty", speculum.ErrInvalidInput)
	}
	if len(reportBytes) > 16<<20 {
		return zero, fmt.Errorf("%w: report exceeds 16 MiB cap", speculum.ErrInvalidInput)
	}
	if opts.View == nil {
		return zero, fmt.Errorf("%w: trust snapshot view is required", speculum.ErrInvalidInput)
	}
	if opts.Now.IsZero() {
		return zero, fmt.Errorf("%w: explicit non-zero UTC now is required", speculum.ErrInvalidInput)
	}

	var probe reportProbe
	if err := json.Unmarshal(reportBytes, &probe); err != nil {
		return zero, fmt.Errorf("%w: report bytes are not valid JSON: %v", speculum.ErrInvalidInput, err)
	}
	if probe.Schema != speculum.AgentReportSchema {
		return zero, fmt.Errorf("%w: report schema %q != %q", speculum.ErrInvalidInput, probe.Schema, speculum.AgentReportSchema)
	}
	if strings.TrimSpace(probe.Project) == "" {
		return zero, fmt.Errorf("%w: report project must not be empty", speculum.ErrInvalidInput)
	}

	subject := opts.Subject
	if subject == "" {
		subject = probe.Project
	} else if subject != probe.Project {
		return zero, fmt.Errorf("%w: report project %q does not match expected subject %q", speculum.ErrInvalidInput, probe.Project, subject)
	}

	domain := opts.Domain
	if domain == "" {
		domain = opts.View.Domain()
	}
	principal := opts.Principal
	if principal == "" {
		principal = speculum.ProjectName
	}

	expires := opts.Expires
	if expires.IsZero() {
		if opts.Lifetime <= 0 {
			return zero, fmt.Errorf("%w: either Expires or positive Lifetime is required", speculum.ErrInvalidInput)
		}
		expires = opts.Now.UTC().Add(opts.Lifetime)
	}

	signer := opts.Signer
	if signer == nil {
		local, err := contract.NewLocalSigner(opts.Identity)
		if err != nil {
			return zero, fmt.Errorf("create local signer: %w", err)
		}
		signer = local
	}

	digest := sha256Hex(reportBytes)
	body := attest.Attestation{
		Schema:    attest.Schema,
		Domain:    domain,
		Head:      opts.View.Head(),
		Principal: principal,
		Role:      "reporter",
		Scope:     opts.Scope,
		Audience:  opts.Audience,
		Kind:      speculum.AgentReportSchema,
		Subject:   subject,
		Attempt:   opts.Attempt,
		Payload: contract.Ref{
			SHA256:    digest,
			Size:      strconv.Itoa(len(reportBytes)),
			MediaType: "application/json",
		},
		Manifest: opts.Manifest,
		Expires:  expires.UTC().Format(time.RFC3339Nano),
	}

	codec := attest.NewCodec()
	var (
		pkt   attest.SignedReport
		proof []byte
		err   error
	)
	switch {
	case opts.TimePolicy != nil && len(opts.TimeAuthorities) > 0:
		var tp attest.TimeProof
		pkt, tp, err = attest.SignBracketed(ctx, codec, signer, opts.View, body, *opts.TimePolicy, opts.TimeAuthorities, opts.Now.UTC())
		if err != nil {
			return zero, err
		}
		proof, err = json.Marshal(tp)
		if err != nil {
			return zero, err
		}
		if err := json.Unmarshal(pkt.PayloadBytes, &body); err != nil {
			return zero, err
		}
	case opts.TimePolicy != nil || len(opts.TimeAuthorities) > 0:
		return zero, fmt.Errorf("%w: TimePolicy and TimeAuthorities must both be set when time bracketing", speculum.ErrInvalidInput)
	default:
		pkt, err = codec.Sign(ctx, signer, opts.View, body, opts.Now.UTC())
		if err != nil {
			return zero, err
		}
	}

	rawPkt, err := json.Marshal(pkt)
	if err != nil {
		return zero, err
	}
	pid, err := pkt.TryPacketHash()
	if err != nil {
		return zero, err
	}
	return Sidecar{
		Packet:       rawPkt,
		Proof:        proof,
		Attestation:  body,
		PacketID:     pid,
		ReportSHA256: digest,
		ReportSize:   int64(len(reportBytes)),
	}, nil
}

// VerifyReportBytes classifies reportBytes and its detached packet (and optional
// historical time proof) into one of five explicit states: current,
// historical_only, unsigned, invalid, or trust_out_of_date.
func VerifyReportBytes(reportBytes, packetBytes, proofBytes []byte, opts VerifyOptions) Outcome {
	out := Outcome{
		Source:       opts.Source,
		ReportSHA256: sha256Hex(reportBytes),
		ReportSize:   int64(len(reportBytes)),
		Domain:       opts.Anchor.Domain,
		Role:         "reporter",
		Scope:        opts.Scope,
		Audience:     opts.Audience,
	}
	principal := opts.Principal
	if principal == "" {
		principal = speculum.ProjectName
	}
	subject := opts.Subject
	if subject == "" {
		subject = speculum.ProjectName
	}
	out.Principal = principal

	if len(packetBytes) == 0 {
		out.State = StateUnsigned
		out.Detail = "no detached attestation packet supplied"
		return out
	}

	ledger, err := trust.ReplayPinned(opts.TrustBundle, opts.Anchor, opts.Now)
	if err != nil {
		return classifyFailure(out, err)
	}
	out.CheckedHeadSeq = ledger.Head().Sequence
	out.CheckedHeadHash = ledger.Head().Hash

	maxBytes := opts.MaxBytes
	if maxBytes == 0 {
		maxBytes = 16 << 20
	}
	want := attest.Expect{
		Domain:    opts.Anchor.Domain,
		Principal: principal,
		Role:      "reporter",
		Scope:     opts.Scope,
		Audience:  opts.Audience,
		Kind:      speculum.AgentReportSchema,
		Subject:   subject,
		Attempt:   opts.Attempt,
		Manifest:  opts.ManifestRef,
		MaxBytes:  maxBytes,
		MaxAge:    opts.MaxAge,
	}

	var manifestReader io.Reader
	if opts.ManifestBytes != nil {
		manifestReader = bytes.NewReader(opts.ManifestBytes)
	}

	v, liveErr := attest.NewCodec().Verify(packetBytes, bytes.NewReader(reportBytes), manifestReader, ledger, want, opts.Now)
	if liveErr == nil {
		out.State = StateCurrent
		out.PacketID = v.PacketID
		out.SignerID = v.SignerID
		out.SignedAtUTC = v.SignedAt.UTC().Format(time.RFC3339Nano)
		out.CheckedHeadSeq = v.CheckedAt.Sequence
		out.CheckedHeadHash = v.CheckedAt.Hash
		out.Detail = "verified against current trust snapshot"
		return out
	}

	var fail *contract.Failure
	if errors.As(liveErr, &fail) && (fail.Code == contract.CodeInactiveKey || fail.Code == contract.CodeExpired) && opts.TimePins != nil && len(proofBytes) > 0 {
		hist, histErr := attest.VerifyHistorical(
			attest.Archive{
				Packet:   packetBytes,
				Payload:  reportBytes,
				Manifest: opts.ManifestBytes,
				Proof:    proofBytes,
				Log:      opts.TrustBundle,
			},
			opts.Anchor,
			*opts.TimePins,
			want,
			opts.Now,
		)
		if histErr == nil {
			out.State = StateHistoricalOnly
			out.PacketID = hist.PacketID
			out.SignerID = hist.SignerID
			out.ProfileSHA256 = hist.ProfileSHA256
			out.EarliestUTC = hist.Earliest.UTC().Format(time.RFC3339Nano)
			out.LatestUTC = hist.Latest.UTC().Format(time.RFC3339Nano)
			out.Witnesses = hist.Witnesses
			out.CheckedHeadSeq = hist.CheckedAt.Sequence
			out.CheckedHeadHash = hist.CheckedAt.Hash
			out.Detail = "verified for historical review only; no live authority"
			return out
		}
		return classifyFailure(out, histErr)
	}

	return classifyFailure(out, liveErr)
}

func classifyFailure(out Outcome, err error) Outcome {
	var fail *contract.Failure
	if errors.As(err, &fail) {
		out.FailureCode = fail.Code
		out.Detail = fail.Error()
		if fail.Code == contract.CodeStaleHead {
			out.State = StateTrustOutOfDate
			return out
		}
	} else {
		out.Detail = err.Error()
	}
	out.State = StateInvalid
	return out
}

// WriteSidecar writes the detached packet (and optional time proof) atomically
// without following symlinks.
func WriteSidecar(packetPath, proofPath string, s Sidecar, force bool) error {
	if strings.TrimSpace(packetPath) == "" {
		return fmt.Errorf("%w: packet output path is required", speculum.ErrInvalidInput)
	}
	if len(s.Packet) == 0 {
		return fmt.Errorf("%w: sidecar packet is empty", speculum.ErrInvalidInput)
	}
	if err := capsule.WriteFileSafe(packetPath, s.Packet, 0o644, force); err != nil {
		return err
	}
	if len(s.Proof) > 0 {
		if strings.TrimSpace(proofPath) == "" {
			return fmt.Errorf("%w: proof output path is required when sidecar contains a time proof", speculum.ErrInvalidInput)
		}
		if err := capsule.WriteFileSafe(proofPath, s.Proof, 0o644, force); err != nil {
			return err
		}
	}
	return nil
}

// WriteVerificationMap writes a legatus/verification-map/v1 JSON document
// atomically without following symlinks.
func WriteVerificationMap(path string, entries []Outcome, now time.Time, force bool) error {
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("%w: verification map path is required", speculum.ErrInvalidInput)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	vm := VerificationMap{
		Schema:         VerificationMapSchema,
		GeneratedAtUTC: now.UTC().Format(time.RFC3339Nano),
		Entries:        entries,
	}
	if vm.Entries == nil {
		vm.Entries = []Outcome{}
	}
	raw, err := json.MarshalIndent(vm, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return capsule.WriteFileSafe(path, raw, 0o644, force)
}
