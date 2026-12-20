package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/WillBeebe/nexum/v3/contract"
	"github.com/WillBeebe/nexum/v3/contract/trust"
	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/speculum"
	"github.com/WillBeebe/speculum/reporter"
)

func TestCLIReportSignAndVerifyRoundTrip(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 20, 12, 5, 0, 0, time.UTC)
	t1 := now.Add(-4 * time.Minute)
	logExp := now.Add(time.Hour)

	rootPriv, rootPub, err := speculum.GenerateKeyPair("root", t1)
	if err != nil {
		t.Fatal(err)
	}
	repPriv, repPub, err := speculum.GenerateKeyPair("speculum", t1)
	if err != nil {
		t.Fatal(err)
	}
	rootPrivPath := filepath.Join(dir, "root.priv.json")
	rootPubPath := filepath.Join(dir, "root.pub.json")
	repPrivPath := filepath.Join(dir, "rep.priv.json")
	repPubPath := filepath.Join(dir, "rep.pub.json")
	if err := speculum.WriteKeyPair(rootPrivPath, rootPubPath, rootPriv, rootPub, true); err != nil {
		t.Fatal(err)
	}
	if err := speculum.WriteKeyPair(repPrivPath, repPubPath, repPriv, repPub, true); err != nil {
		t.Fatal(err)
	}

	store, err := trust.NewFileKeyLog(filepath.Join(dir, "floors"))
	if err != nil {
		t.Fatal(err)
	}
	rootSigner, _ := contract.NewLocalSigner(rootPriv.Identity)
	emptyHash := sha256.Sum256(nil)
	e1, err := store.Append(context.Background(), rootSigner, trust.Event{
		Schema: trust.EventSchema, Domain: "lab.example", Sequence: "1", Previous: hex.EncodeToString(emptyHash[:]), Op: "delegate",
		Next: &trust.Delegation{
			Principal: "speculum", Role: "reporter", Scope: "repo:demo", Key: repPub.Public,
			NotBefore: t1.Format(time.RFC3339Nano), NotAfter: logExp.Format(time.RFC3339Nano),
		},
	}, t1)
	if err != nil {
		t.Fatal(err)
	}
	h1Hash, _ := e1.TryPacketHash()
	cp1, err := store.Seal(context.Background(), rootSigner, trust.Checkpoint{
		Schema: trust.CheckpointSchema, Domain: "lab.example",
		Head:    trust.Head{Sequence: "1", Hash: h1Hash},
		Expires: logExp.Format(time.RFC3339Nano),
	}, t1)
	if err != nil {
		t.Fatal(err)
	}
	bundleBytes, err := trust.BuildBundle([]nex.SignedPacket{e1}, cp1)
	if err != nil {
		t.Fatal(err)
	}
	bundlePath := filepath.Join(dir, "bundle.json")
	if err := os.WriteFile(bundlePath, bundleBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	// Capture an exact speculum demo stdout report.
	var demoOut, demoErr bytes.Buffer
	if code := run([]string{"demo"}, &demoOut, &demoErr); code != exitOK {
		t.Fatalf("demo exit=%d out=%s", code, demoOut.String())
	}
	reportPath := filepath.Join(dir, "demo-report.json")
	if err := os.WriteFile(reportPath, demoOut.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}

	// Sign detached sidecar via CLI.
	packetPath := filepath.Join(dir, "demo-report.attest.json")
	var signOut, signErr bytes.Buffer
	code := run([]string{
		"report-sign",
		"--report", reportPath,
		"--key", repPrivPath,
		"--trust-bundle", bundlePath,
		"--root-key", rootPubPath,
		"--domain", "lab.example",
		"--floor-seq", "1",
		"--floor-hash", h1Hash,
		"--scope", "repo:demo",
		"--audience", "legatus.example",
		"--now", now.Format(time.RFC3339Nano),
		"--out-packet", packetPath,
	}, &signOut, &signErr)
	if code != exitOK {
		t.Fatalf("report-sign exit=%d out=%s", code, signOut.String())
	}

	// Verify live via CLI and emit a Legatus verification map.
	verMapPath := filepath.Join(dir, "verification-map.json")
	var verOut, verErr bytes.Buffer
	code = run([]string{
		"report-verify",
		"--report", reportPath,
		"--packet", packetPath,
		"--trust-bundle", bundlePath,
		"--root-key", rootPubPath,
		"--domain", "lab.example",
		"--floor-seq", "1",
		"--floor-hash", h1Hash,
		"--scope", "repo:demo",
		"--audience", "legatus.example",
		"--now", now.Add(time.Minute).Format(time.RFC3339Nano),
		"--out-verification", verMapPath,
	}, &verOut, &verErr)
	if code != exitOK {
		t.Fatalf("report-verify exit=%d out=%s", code, verOut.String())
	}

	rawVM, err := os.ReadFile(verMapPath)
	if err != nil {
		t.Fatal(err)
	}
	var vm reporter.VerificationMap
	if err := json.Unmarshal(rawVM, &vm); err != nil {
		t.Fatal(err)
	}
	if vm.Schema != reporter.VerificationMapSchema || len(vm.Entries) != 1 || vm.Entries[0].State != reporter.StateCurrent {
		t.Fatalf("unexpected verification map: %+v", vm)
	}

	// Without --packet, CLI classifies report as unsigned (exitAttention).
	var unsOut, unsErr bytes.Buffer
	code = run([]string{"report-verify", "--report", reportPath}, &unsOut, &unsErr)
	if code != exitAttention {
		t.Fatalf("unsigned report-verify exit=%d want %d out=%s", code, exitAttention, unsOut.String())
	}
}
