package reporter_test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/WillBeebe/nexum/v3/contract"
	"github.com/WillBeebe/nexum/v3/contract/attest"
	"github.com/WillBeebe/nexum/v3/contract/trust"
	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/speculum"
	"github.com/WillBeebe/speculum/reporter"
)

func testIdentity(t *testing.T, label string) nex.Identity {
	t.Helper()
	sig := sha256.Sum256([]byte("SPECULUM REPORTER TEST: sign " + label))
	enc := sha256.Sum256([]byte("SPECULUM REPORTER TEST: enc " + label))
	enc[0] &= 248
	enc[31] &= 127
	enc[31] |= 64
	priv, err := ecdh.X25519().NewPrivateKey(enc[:])
	if err != nil {
		t.Fatal(err)
	}
	return nex.Identity{Signing: ed25519.NewKeyFromSeed(sig[:]), Encryption: priv.Bytes()}
}

func shaHex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

type phaseTimeAuth struct {
	service attest.TimeService
	onBegin func()
	onEnd   func()
}

func (p phaseTimeAuth) Begin(ctx context.Context, profile, intent string) (nex.SignedPacket, error) {
	p.onBegin()
	return p.service.Begin(ctx, profile, intent)
}

func (p phaseTimeAuth) Finish(ctx context.Context, challenge nex.SignedPacket, packet []byte) (nex.SignedPacket, error) {
	p.onEnd()
	return p.service.Finish(ctx, challenge, packet)
}

// TestSpeculumReporterFiveStatesAndHistoricalLifecycle exercises the complete
// Phase 2 first vertical slice on a real Speculum demo agent-report/v1 payload:
// unsigned -> current -> historical_only (after rotation + report expiry) ->
// trust_out_of_date -> invalid (tamper + post-retirement compromise).
func TestSpeculumReporterFiveStatesAndHistoricalLifecycle(t *testing.T) {
	ctx := context.Background()
	demoRes, err := speculum.RunDemo()
	if err != nil {
		t.Fatal(err)
	}
	reportBytes, err := json.Marshal(speculum.AgentReport{
		Schema:  speculum.AgentReportSchema,
		Project: speculum.ProjectName,
		Status:  speculum.StatusOK,
		Summary: "Speculum offline verification passed.",
		Result:  demoRes,
	})
	if err != nil {
		t.Fatal(err)
	}

	store, err := trust.NewFileKeyLog(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	rootSigner, _ := contract.NewLocalSigner(testIdentity(t, "root"))
	rootPub, _ := rootSigner.Public()
	rep1ID := testIdentity(t, "speculum-rep-1")
	rep1Pub, _ := rep1ID.Public()
	rep2ID := testIdentity(t, "speculum-rep-2")
	rep2Pub, _ := rep2ID.Public()

	t1 := time.Date(2026, 12, 20, 12, 1, 0, 0, time.UTC)
	tBegin := time.Date(2026, 12, 20, 12, 3, 10, 0, time.UTC)
	tSign := time.Date(2026, 12, 20, 12, 3, 15, 0, time.UTC)
	tEnd := time.Date(2026, 12, 20, 12, 3, 20, 0, time.UTC)
	tRotate := time.Date(2026, 12, 20, 12, 4, 0, 0, time.UTC)
	tRepExp := time.Date(2026, 12, 20, 12, 6, 0, 0, time.UTC)
	tCompromise := time.Date(2026, 12, 20, 12, 8, 0, 0, time.UTC)
	tClockExp := time.Date(2026, 12, 20, 12, 10, 0, 0, time.UTC)
	tAudit := time.Date(2026, 12, 20, 12, 40, 0, 0, time.UTC)
	tLogExp := time.Date(2026, 12, 20, 13, 0, 0, 0, time.UTC)

	const (
		domain   = "lab.example"
		scope    = "repo:speculum"
		audience = "legatus.example"
	)

	// Head 1: delegate speculum reporter key 1.
	e1, err := store.Append(ctx, rootSigner, trust.Event{
		Schema: trust.EventSchema, Domain: domain, Sequence: "1", Previous: shaHex(nil), Op: "delegate",
		Next: &trust.Delegation{
			Principal: "speculum", Role: "reporter", Scope: scope, Key: rep1Pub,
			NotBefore: t1.Format(time.RFC3339Nano), NotAfter: tLogExp.Format(time.RFC3339Nano),
		},
	}, t1)
	if err != nil {
		t.Fatal(err)
	}
	h1 := trust.Head{Sequence: "1", Hash: mustHash(t, e1)}
	cp1, err := store.Seal(ctx, rootSigner, trust.Checkpoint{
		Schema: trust.CheckpointSchema, Domain: domain, Head: h1, Expires: tLogExp.Format(time.RFC3339Nano),
	}, t1)
	if err != nil {
		t.Fatal(err)
	}
	b1, err := trust.BuildBundle([]nex.SignedPacket{e1}, cp1)
	if err != nil {
		t.Fatal(err)
	}
	anchor1 := trust.Anchor{Root: rootPub, Domain: domain, Floor: h1, MaxAge: time.Hour}
	snap1, err := trust.ReplayPinned(b1, anchor1, tSign)
	if err != nil {
		t.Fatal(err)
	}

	// 2-of-3 independent time authorities.
	clockNow := tBegin
	tp := attest.TimePolicy{
		Schema: attest.TimePolicySchema, FariSHA256: attest.PolicySHA256, Quorum: "2", MaxSpanMS: "30000",
	}
	var auths []attest.TimeAuthority
	for i := 1; i <= 3; i++ {
		name := "clock-" + strconv.Itoa(i)
		s, _ := contract.NewLocalSigner(testIdentity(t, name))
		pub, _ := s.Public()
		tp.Authorities = append(tp.Authorities, attest.Authority{
			Operator: name, Key: pub,
			From: t1.Format(time.RFC3339Nano), Until: tClockExp.Format(time.RFC3339Nano), ErrorMS: "250",
		})
		if i <= 2 {
			auths = append(auths, phaseTimeAuth{
				service: attest.TimeService{Signer: s, Clock: func() (time.Time, error) { return clockNow, nil }},
				onBegin: func() { clockNow = tBegin },
				onEnd:   func() { clockNow = tEnd },
			})
		}
	}
	slices.SortFunc(tp.Authorities, func(a, b attest.Authority) int { return strings.Compare(a.Key.ID(), b.Key.ID()) })

	// Sign exact report bytes with 2-of-3 time bracket.
	sidecar, err := reporter.SignReportBytes(ctx, reportBytes, reporter.SignOptions{
		Identity:        rep1ID,
		View:            snap1,
		Scope:           scope,
		Audience:        audience,
		Expires:         tRepExp,
		Now:             tSign,
		TimePolicy:      &tp,
		TimeAuthorities: auths,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1) Unsigned state when no sidecar packet is supplied.
	unsigned := reporter.VerifyReportBytes(reportBytes, nil, nil, reporter.VerifyOptions{
		Anchor: anchor1, TrustBundle: b1, Scope: scope, Audience: audience, MaxAge: time.Minute, Now: tSign.Add(10 * time.Second),
	})
	if unsigned.State != reporter.StateUnsigned {
		t.Fatalf("got state %q want unsigned", unsigned.State)
	}

	// 2) Current state while key and report are live.
	current := reporter.VerifyReportBytes(reportBytes, sidecar.Packet, sidecar.Proof, reporter.VerifyOptions{
		Anchor: anchor1, TrustBundle: b1, Scope: scope, Audience: audience, MaxAge: time.Minute, Now: tSign.Add(10 * time.Second),
	})
	if current.State != reporter.StateCurrent || current.PacketID != sidecar.PacketID || current.SignerID != rep1Pub.ID() {
		t.Fatalf("got %+v want current", current)
	}

	// Head 2: routine rotation rep1 -> rep2.
	e2, err := store.Append(ctx, rootSigner, trust.Event{
		Schema: trust.EventSchema, Domain: domain, Sequence: "2", Previous: h1.Hash, Op: "rotate", Target: rep1Pub.ID(),
		Next: &trust.Delegation{
			Principal: "speculum", Role: "reporter", Scope: scope, Key: rep2Pub,
			NotBefore: tRotate.Format(time.RFC3339Nano), NotAfter: tLogExp.Format(time.RFC3339Nano),
		},
	}, tRotate)
	if err != nil {
		t.Fatal(err)
	}
	h2 := trust.Head{Sequence: "2", Hash: mustHash(t, e2)}
	cp2, err := store.Seal(ctx, rootSigner, trust.Checkpoint{
		Schema: trust.CheckpointSchema, Domain: domain, Head: h2, Expires: tLogExp.Format(time.RFC3339Nano),
	}, tRotate)
	if err != nil {
		t.Fatal(err)
	}
	b2, err := trust.BuildBundle([]nex.SignedPacket{e1, e2}, cp2)
	if err != nil {
		t.Fatal(err)
	}
	anchor2 := trust.Anchor{Root: rootPub, Domain: domain, Floor: h2, MaxAge: time.Hour}
	pins := attest.TimePins{
		Policy: tp, RootOperator: "admin", SignerOperator: "builder", AsOf: tAudit.Add(-time.Minute), MaxAge: 2 * time.Minute,
	}

	// 3) Historical-only state at tAudit (after routine rotation AND report expiry).
	hist := reporter.VerifyReportBytes(reportBytes, sidecar.Packet, sidecar.Proof, reporter.VerifyOptions{
		Anchor: anchor2, TrustBundle: b2, Scope: scope, Audience: audience, MaxAge: time.Minute, Now: tAudit, TimePins: &pins,
	})
	if hist.State != reporter.StateHistoricalOnly || hist.Witnesses != 2 || hist.CheckedHeadSeq != "2" {
		t.Fatalf("got %+v want historical_only", hist)
	}

	// 4) Trust-out-of-date state when clock status (AsOf) or trust checkpoint is stale.
	stalePins := pins
	stalePins.AsOf = tAudit.Add(-10 * time.Minute)
	stale := reporter.VerifyReportBytes(reportBytes, sidecar.Packet, sidecar.Proof, reporter.VerifyOptions{
		Anchor: anchor2, TrustBundle: b2, Scope: scope, Audience: audience, MaxAge: time.Minute, Now: tAudit, TimePins: &stalePins,
	})
	if stale.State != reporter.StateTrustOutOfDate || stale.FailureCode != contract.CodeStaleHead {
		t.Fatalf("got %+v want trust_out_of_date", stale)
	}

	// 5a) Invalid state on single trailing newline mutation.
	tampered := reporter.VerifyReportBytes(append(bytes.Clone(reportBytes), '\n'), sidecar.Packet, sidecar.Proof, reporter.VerifyOptions{
		Anchor: anchor2, TrustBundle: b2, Scope: scope, Audience: audience, MaxAge: time.Minute, Now: tAudit, TimePins: &pins,
	})
	if tampered.State != reporter.StateInvalid || tampered.FailureCode != contract.CodeDigestMismatch {
		t.Fatalf("got %+v want invalid(digest_mismatch)", tampered)
	}

	// 5b) Invalid state after post-retirement compromise tombstone at Head 3.
	e3, err := store.Append(ctx, rootSigner, trust.Event{
		Schema: trust.EventSchema, Domain: domain, Sequence: "3", Previous: h2.Hash, Op: "revoke", Target: rep1Pub.ID(), Reason: "compromise",
	}, tCompromise)
	if err != nil {
		t.Fatal(err)
	}
	h3 := trust.Head{Sequence: "3", Hash: mustHash(t, e3)}
	cp3, err := store.Seal(ctx, rootSigner, trust.Checkpoint{
		Schema: trust.CheckpointSchema, Domain: domain, Head: h3, Expires: tLogExp.Format(time.RFC3339Nano),
	}, tCompromise)
	if err != nil {
		t.Fatal(err)
	}
	b3, err := trust.BuildBundle([]nex.SignedPacket{e1, e2, e3}, cp3)
	if err != nil {
		t.Fatal(err)
	}
	anchor3 := trust.Anchor{Root: rootPub, Domain: domain, Floor: h3, MaxAge: time.Hour}
	compromised := reporter.VerifyReportBytes(reportBytes, sidecar.Packet, sidecar.Proof, reporter.VerifyOptions{
		Anchor: anchor3, TrustBundle: b3, Scope: scope, Audience: audience, MaxAge: time.Minute, Now: tAudit, TimePins: &pins,
	})
	if compromised.State != reporter.StateInvalid || compromised.FailureCode != contract.CodeRevoked {
		t.Fatalf("got %+v want invalid(revoked)", compromised)
	}

	// Sidecar + VerificationMap atomic writes succeed cleanly.
	outDir := t.TempDir()
	if err := reporter.WriteSidecar(filepath.Join(outDir, "report.attest.json"), filepath.Join(outDir, "report.timeproof.json"), sidecar, false); err != nil {
		t.Fatal(err)
	}
	if err := reporter.WriteVerificationMap(filepath.Join(outDir, "verification-map.json"), []reporter.Outcome{current, hist, unsigned, stale, compromised}, tAudit, false); err != nil {
		t.Fatal(err)
	}
}

func mustHash(t *testing.T, p nex.SignedPacket) string {
	t.Helper()
	id, err := p.TryPacketHash()
	if err != nil {
		t.Fatal(err)
	}
	return id
}
