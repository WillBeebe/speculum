package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/WillBeebe/speculum"
	"github.com/WillBeebe/speculum/capsule"
	"github.com/WillBeebe/speculum/tessera"
)

const pairUsage = "usage: speculum pair <demo|create|verify|rotate|quorum|quorum-verify> [flags]"

func runPair(args []string, stdout io.Writer) int {
	if len(args) == 0 {
		return emitError(stdout, pairUsage, map[string]any{"command": "pair"})
	}
	op := args[0]
	switch op {
	case "quorum", "quorum-verify":
		return runPairQuorum(op, args[1:], stdout)
	case "demo", "create", "verify", "rotate":
	default:
		return emitError(stdout, pairUsage, map[string]any{"command": "pair", "op": op})
	}

	fs := flag.NewFlagSet("pair "+op, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var owner, ownerID, witnessPath, witnessID, out, pairPath, pin, role, replacement, replacementID string
	pretty := fs.Bool("pretty", false, "Pretty-print JSON output")
	required := 0
	bind := func(name string, dest *string) {
		required++
		fs.Func(name, name, func(value string) error {
			if value == "" || *dest != "" {
				return fmt.Errorf("--%s requires one nonempty value", name)
			}
			*dest = value
			return nil
		})
	}
	switch op {
	case "demo":
	case "create":
		bind("owner", &owner)
		bind("owner-id", &ownerID)
		bind("witness", &witnessPath)
		bind("witness-id", &witnessID)
		bind("out", &out)
	case "verify", "rotate":
		bind("pair", &pairPath)
		bind("pair-sha256", &pin)
		if op == "rotate" {
			bind("role", &role)
			bind("replacement", &replacement)
			bind("replacement-id", &replacementID)
			bind("out", &out)
		}
	}
	if err := fs.Parse(args[1:]); err != nil {
		return emitError(stdout, fmt.Sprintf("Invalid pair %s flags: %v", op, err), map[string]any{"command": "pair", "op": op})
	}
	seenRequired := 0
	fs.Visit(func(f *flag.Flag) {
		if f.Name != "pretty" {
			seenRequired++
		}
	})
	if seenRequired != required || fs.NArg() != 0 {
		return emitError(stdout, pairUsage, map[string]any{"command": "pair", "op": op})
	}

	var (
		p   tessera.Pair
		err error
	)
	switch op {
	case "create":
		a, loadErr := speculum.LoadPublicKey(owner)
		if loadErr != nil {
			return emitError(stdout, fmt.Sprintf("Load owner key: %v", loadErr), map[string]any{"command": "pair", "op": op})
		}
		b, loadErr := speculum.LoadPublicKey(witnessPath)
		if loadErr != nil {
			return emitError(stdout, fmt.Sprintf("Load witness key: %v", loadErr), map[string]any{"command": "pair", "op": op})
		}
		p, err = tessera.NewPair(a.Public, ownerID, b.Public, witnessID)
	case "verify", "rotate":
		wire, readErr := capsule.ReadFileSafe(pairPath, tessera.MaxPairBytes)
		if readErr != nil {
			return emitError(stdout, fmt.Sprintf("Read pair: %v", readErr), map[string]any{"command": "pair", "op": op})
		}
		if op == "verify" {
			p, err = tessera.Verify(wire, pin)
		} else {
			newKey, loadErr := speculum.LoadPublicKey(replacement)
			if loadErr != nil {
				return emitError(stdout, fmt.Sprintf("Load replacement key: %v", loadErr), map[string]any{"command": "pair", "op": op})
			}
			p, err = tessera.Rotate(wire, pin, role, newKey.Public, replacementID)
		}
	case "demo":
		p, err = runPairDemo()
	}
	if err != nil {
		return emitError(stdout, fmt.Sprintf("pair %s failed: %v", op, err), map[string]any{"command": "pair", "op": op})
	}

	wire, newPin, err := p.Marshal()
	if err != nil {
		return emitError(stdout, fmt.Sprintf("Marshal pair: %v", err), map[string]any{"command": "pair", "op": op})
	}
	if out != "" {
		if err := writePairExclusive(out, wire); err != nil {
			return emitError(stdout, fmt.Sprintf("Write pair: %v", err), map[string]any{"command": "pair", "op": op})
		}
	}

	result := map[string]string{
		"command":     "pair " + op,
		"owner_id":    p.Owner.ID(),
		"witness_id":  p.Witness.ID(),
		"pair_sha256": newPin,
	}
	summary := "Checked the owner and witness against the retained pair fingerprint."
	switch op {
	case "create":
		summary = "Pinned distinct owner and witness identities."
	case "rotate":
		summary = "Created a new pair. Adopt its fingerprint explicitly."
		result["previous_pair_sha256"] = pin
		result["replaced_role"] = role
	case "demo":
		summary = "Paired two local identities, rotated the witness and rejected the stale pair."
	}
	return emitReport(stdout, speculum.AgentReport{
		Schema:  speculum.AgentReportSchema,
		Project: speculum.ProjectName,
		Status:  speculum.StatusOK,
		Summary: summary,
		Result:  result,
	}, *pretty, exitOK)
}

func runPairQuorum(op string, args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("pair "+op, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	pretty := fs.Bool("pretty", false, "Pretty-print JSON output")

	switch op {
	case "quorum":
		k := fs.Int("k", 2, "quorum agreement threshold")
		minOps := fs.Int("min-operators", 2, "minimum distinct operators")
		minHosts := fs.Int("min-hosts", 2, "minimum distinct hosts")
		ownerPath := fs.String("owner", "", "owner public.json")
		ownerID := fs.String("owner-id", "", "owner public ID")
		ownerOp := fs.String("owner-operator", "", "owner operator_id")
		ownerHost := fs.String("owner-host", "", "owner host_id")
		ownerIso := fs.String("owner-isolation", "", "optional owner isolation_domain")
		out := fs.String("out", "", "output quorum file")
		var witnesses stringSliceFlag
		fs.Var(&witnesses, "witness", "witness spec: file=...,id=...,operator=...,host=...[,role=witness|reproducer][,isolation=...]")
		if err := fs.Parse(args); err != nil {
			return emitError(stdout, fmt.Sprintf("Invalid pair quorum flags: %v", err), map[string]any{"command": "pair quorum"})
		}
		if fs.NArg() != 0 || *ownerPath == "" || *ownerID == "" || *ownerOp == "" || *ownerHost == "" || *out == "" || len(witnesses) == 0 {
			return emitError(stdout, pairUsage, map[string]any{"command": "pair quorum"})
		}
		ownerPub, err := speculum.LoadPublicKey(*ownerPath)
		if err != nil {
			return emitError(stdout, fmt.Sprintf("Load owner key: %v", err), map[string]any{"command": "pair quorum"})
		}
		ownerMember, err := tessera.NewQuorumMember(tessera.RoleOwner, ownerPub.Public, *ownerID, *ownerOp, *ownerHost, *ownerIso)
		if err != nil {
			return emitError(stdout, err.Error(), map[string]any{"command": "pair quorum"})
		}
		wMembers := make([]tessera.QuorumMember, 0, len(witnesses))
		for _, spec := range witnesses {
			wm, err := parsePairWitnessSpec(spec)
			if err != nil {
				return emitError(stdout, err.Error(), map[string]any{"command": "pair quorum"})
			}
			wMembers = append(wMembers, wm)
		}
		cfg, err := tessera.NewQuorumConfig(*k, *minOps, *minHosts, ownerMember, wMembers...)
		if err != nil {
			return emitError(stdout, err.Error(), map[string]any{"command": "pair quorum"})
		}
		wire, pin, err := cfg.Marshal()
		if err != nil {
			return emitError(stdout, err.Error(), map[string]any{"command": "pair quorum"})
		}
		if err := writePairExclusive(*out, wire); err != nil {
			return emitError(stdout, fmt.Sprintf("Write quorum: %v", err), map[string]any{"command": "pair quorum"})
		}
		return emitReport(stdout, speculum.AgentReport{
			Schema:  speculum.AgentReportSchema,
			Project: speculum.ProjectName,
			Status:  speculum.StatusOK,
			Summary: "Pinned multi-builder Tessera quorum configuration.",
			Result: map[string]string{
				"command":       "pair quorum",
				"owner_id":      cfg.Owner.ID,
				"quorum_sha256": pin,
				"k":             fmt.Sprintf("%d", cfg.K),
				"n":             fmt.Sprintf("%d", cfg.N),
			},
		}, *pretty, exitOK)

	case "quorum-verify":
		qPath := fs.String("quorum", "", "quorum JSON file")
		qPin := fs.String("quorum-sha256", "", "expected quorum SHA-256")
		if err := fs.Parse(args); err != nil {
			return emitError(stdout, fmt.Sprintf("Invalid pair quorum-verify flags: %v", err), map[string]any{"command": "pair quorum-verify"})
		}
		if fs.NArg() != 0 || *qPath == "" || *qPin == "" {
			return emitError(stdout, pairUsage, map[string]any{"command": "pair quorum-verify"})
		}
		wire, err := capsule.ReadFileSafe(*qPath, tessera.MaxQuorumBytes)
		if err != nil {
			return emitError(stdout, fmt.Sprintf("Read quorum: %v", err), map[string]any{"command": "pair quorum-verify"})
		}
		cfg, err := tessera.VerifyQuorumConfig(wire, *qPin)
		if err != nil {
			return emitError(stdout, fmt.Sprintf("Verify quorum: %v", err), map[string]any{"command": "pair quorum-verify"})
		}
		return emitReport(stdout, speculum.AgentReport{
			Schema:  speculum.AgentReportSchema,
			Project: speculum.ProjectName,
			Status:  speculum.StatusOK,
			Summary: "Verified multi-builder Tessera quorum configuration against retained fingerprint.",
			Result: map[string]string{
				"command":       "pair quorum-verify",
				"owner_id":      cfg.Owner.ID,
				"quorum_sha256": *qPin,
				"k":             fmt.Sprintf("%d", cfg.K),
				"n":             fmt.Sprintf("%d", cfg.N),
			},
		}, *pretty, exitOK)
	}
	return emitError(stdout, pairUsage, map[string]any{"command": "pair"})
}

func parsePairWitnessSpec(raw string) (tessera.QuorumMember, error) {
	role := tessera.RoleWitness
	var file, id, op, host, iso string
	for _, part := range strings.Split(raw, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			return tessera.QuorumMember{}, fmt.Errorf("invalid --witness segment %q", part)
		}
		switch strings.TrimSpace(k) {
		case "file":
			file = strings.TrimSpace(v)
		case "id":
			id = strings.TrimSpace(v)
		case "operator":
			op = strings.TrimSpace(v)
		case "host":
			host = strings.TrimSpace(v)
		case "role":
			role = strings.TrimSpace(v)
		case "isolation":
			iso = strings.TrimSpace(v)
		default:
			return tessera.QuorumMember{}, fmt.Errorf("unknown --witness key %q", k)
		}
	}
	if file == "" || id == "" || op == "" || host == "" {
		return tessera.QuorumMember{}, errors.New("--witness requires file=...,id=...,operator=...,host=...")
	}
	pub, err := speculum.LoadPublicKey(file)
	if err != nil {
		return tessera.QuorumMember{}, err
	}
	return tessera.NewQuorumMember(role, pub.Public, id, op, host, iso)
}

func writePairExclusive(path string, wire []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".speculum-pair-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(wire)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Link(f.Name(), path)
}

func runPairDemo() (tessera.Pair, error) {
	var public [3]speculum.PublicKeyFile
	for i, label := range []string{"owner", "first witness", "second witness"} {
		_, pub, err := speculum.GenerateKeyPair(label, time.Now())
		if err != nil {
			return tessera.Pair{}, err
		}
		public[i] = pub
	}
	first, err := tessera.NewPair(public[0].Public, public[0].PublicID, public[1].Public, public[1].PublicID)
	if err != nil {
		return tessera.Pair{}, err
	}
	original, oldPin, err := first.Marshal()
	if err != nil {
		return tessera.Pair{}, err
	}
	next, err := tessera.Rotate(original, oldPin, "witness", public[2].Public, public[2].PublicID)
	if err != nil {
		return tessera.Pair{}, err
	}
	wire, pin, err := next.Marshal()
	if err != nil {
		return tessera.Pair{}, err
	}
	if _, err = tessera.Verify(original, pin); err == nil {
		return tessera.Pair{}, errors.New("stale pair accepted")
	}
	return tessera.Verify(wire, pin)
}
