package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/speculum"
	"github.com/WillBeebe/speculum/capsule"
	"github.com/WillBeebe/speculum/tessera"
	"github.com/WillBeebe/speculum/witness"
)

const challengeUsage = "usage: speculum challenge <demo|request|inspect|respond|verify|compare|quorum-request|quorum-respond|quorum-compare|capsule-witness> [flags]"

type challengeSubmissionSpec struct {
	BuilderID    string `json:"builder_id"`
	ReplyPath    string `json:"reply_path,omitempty"`
	ArtifactPath string `json:"artifact_path,omitempty"`
	CapsulePath  string `json:"capsule_path,omitempty"`
}

func runChallenge(args []string, stdout io.Writer) int {
	result, pretty, err := runChallengeAt(args, time.Now().UTC())
	report := speculum.AgentReport{
		Schema:  speculum.AgentReportSchema,
		Project: speculum.ProjectName,
		Status:  speculum.StatusOK,
		Summary: "Checked the signed reproduction challenge.",
		Result:  result,
	}
	code := exitOK
	if err != nil {
		report.Status = speculum.StatusError
		report.Summary = fmt.Sprintf("Could not verify the reproduction challenge: %v", err)
		report.Result = map[string]string{"verdict": witness.VerdictUnverifiable}
		code = exitError
	} else if r, ok := result.(witness.Result); ok {
		switch r.Verdict {
		case witness.VerdictReproduced:
			report.Summary = "Two pinned signers returned matching artifacts. Both files verified."
		case witness.VerdictSignedMismatch:
			report.Status, report.Summary, code = speculum.StatusAttention, "Valid signatures, different artifacts.", exitSignedMismatch
		case witness.VerdictUnavailable:
			report.Status, report.Summary, code = speculum.StatusAttention, "Witness reply unavailable.", exitAttention
		default:
			report.Status, report.Summary, code = speculum.StatusError, "Unverifiable reproduction challenge.", exitError
		}
	} else if r, ok := result.(witness.QuorumResult); ok {
		report.Status, report.Summary, code = classifyChallengeVerdict(r.Verdict)
	} else if r, ok := result.(witness.CapsuleWitnessResult); ok {
		report.Status, report.Summary, code = classifyChallengeVerdict(r.Verdict)
	}
	return emitReport(stdout, report, pretty, code)
}

func runChallengeAt(args []string, now time.Time) (any, bool, error) {
	if len(args) == 0 {
		return nil, false, errors.New(challengeUsage)
	}
	op := args[0]
	if op == "demo" && len(args) == 1 {
		res, err := runChallengeDemo(now)
		return res, false, err
	}
	switch op {
	case "quorum-request", "quorum-respond", "quorum-compare", "capsule-witness":
		return runChallengeQuorumOp(op, args[1:], now)
	}
	fs := flag.NewFlagSet("challenge "+op, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	pairPath := fs.String("pair", "", "local Tessera pair")
	pin := fs.String("pair-sha256", "", "independent pair fingerprint")
	source := fs.String("source", "", "locally selected source file")
	recipe := fs.String("recipe", "", "locally selected recipe")
	request := fs.String("request", "", "request file, new for request")
	nowFlag := fs.String("now", "", "optional UTC RFC3339 evaluation timestamp")
	pretty := fs.Bool("pretty", false, "Pretty-print JSON output")
	var key, role, reply, artifact, ownerReply, witnessReply, ownerFile, witnessFile string
	if op == "request" || op == "respond" {
		fs.StringVar(&key, "key", "", "local private key")
	}
	switch op {
	case "request", "inspect":
	case "respond", "verify":
		fs.StringVar(&role, "role", "", "owner or witness")
		fs.StringVar(&reply, "reply", "", "reply file, new for respond")
		if op == "respond" {
			fs.StringVar(&artifact, "artifact", "", "local output file")
		}
	case "compare":
		fs.StringVar(&ownerReply, "owner-reply", "", "signed owner reply")
		fs.StringVar(&witnessReply, "witness-reply", "", "signed witness reply")
		fs.StringVar(&ownerFile, "owner-file", "", "local original")
		fs.StringVar(&witnessFile, "witness-file", "", "received witness output")
	default:
		return nil, false, errors.New(challengeUsage)
	}
	if err := fs.Parse(args[1:]); err != nil {
		return nil, false, err
	}
	if fs.NArg() != 0 || *request == "" || speculum.ValidateSHA256(*pin) != nil {
		return nil, *pretty, errors.New("provide request path, pair fingerprint and named arguments")
	}
	evalNow := now.UTC()
	if *nowFlag != "" {
		parsed, err := time.Parse(time.RFC3339Nano, *nowFlag)
		if err != nil {
			return nil, *pretty, fmt.Errorf("invalid --now timestamp: %w", err)
		}
		evalNow = parsed.UTC()
	}
	var p witness.Pair
	if err := readChallengeRecord(*pairPath, &p, *pin); err != nil {
		return nil, *pretty, err
	}
	src, err := speculum.HashFile(*source)
	if err != nil {
		return nil, *pretty, err
	}
	rec, err := speculum.HashFile(*recipe)
	if err != nil {
		return nil, *pretty, err
	}
	inputs := witness.Inputs{Source: src.SHA256, Recipe: rec.SHA256}
	var packet nex.SignedPacket
	if op == "request" {
		k, err := speculum.LoadPrivateKey(key)
		if err != nil {
			return nil, *pretty, err
		}
		packet, err = witness.Issue(p, inputs, k.Identity, evalNow)
		if err != nil {
			return nil, *pretty, err
		}
		if err := writeChallengePacket(*request, packet); err != nil {
			return nil, *pretty, err
		}
	} else if err := readChallengeRecord(*request, &packet, ""); err != nil {
		return nil, *pretty, err
	}
	job, err := witness.Open(p, inputs, packet, evalNow)
	if err != nil {
		return nil, *pretty, err
	}
	data := map[string]any{
		"request_id": job.ID(),
		"inputs":     inputs,
		"witness_id": p.Witness.ID(),
		"issued_at":  packet.CreatedAtUTC,
	}
	switch op {
	case "respond":
		k, err := speculum.LoadPrivateKey(key)
		if err != nil {
			return nil, *pretty, err
		}
		response, err := job.Respond(role, k.Identity, artifact, evalNow)
		if err != nil {
			return nil, *pretty, err
		}
		if err := speculum.WriteAttestation(reply, response, false); err != nil {
			return nil, *pretty, err
		}
		data["role"] = role
	case "verify":
		response, err := speculum.LoadAttestation(reply)
		if err != nil {
			return nil, *pretty, err
		}
		d, err := job.Verify(role, &response, evalNow)
		if err != nil {
			return nil, *pretty, err
		}
		data["role"], data["sha256"], data["size"] = role, d.SHA256, d.Size
	case "compare":
		if ownerReply == "" || ownerFile == "" || witnessReply == "" || witnessFile == "" {
			return nil, *pretty, errors.New("provide both reply paths and both artifact paths")
		}
		a, err := speculum.LoadAttestation(ownerReply)
		if err != nil {
			return nil, *pretty, err
		}
		if _, err := os.Lstat(witnessReply); errors.Is(err, os.ErrNotExist) {
			res, err := job.Compare(&a, nil, ownerFile, "", evalNow)
			return res, *pretty, err
		}
		b, err := speculum.LoadAttestation(witnessReply)
		if err != nil {
			return nil, *pretty, err
		}
		res, err := job.Compare(&a, &b, ownerFile, witnessFile, evalNow)
		return res, *pretty, err
	}
	return data, *pretty, nil
}

func runChallengeQuorumOp(op string, args []string, now time.Time) (any, bool, error) {
	fs := flag.NewFlagSet("challenge "+op, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	quorumPath := fs.String("quorum", "", "local Tessera quorum config")
	quorumPin := fs.String("quorum-sha256", "", "independent quorum fingerprint")
	source := fs.String("source", "", "locally selected source file")
	recipe := fs.String("recipe", "", "locally selected recipe")
	methodKind := fs.String("method", witness.MethodByte, "verification method")
	methodPolicyPath := fs.String("method-policy", "", "local method policy file")
	methodPolicySHA := fs.String("method-policy-sha256", "", "lowercase SHA-256 of method policy")
	capsulePolicySHA := fs.String("capsule-policy-sha256", "", "optional capsule policy SHA-256")
	capsuleManifestSHA := fs.String("capsule-manifest-sha256", "", "optional capsule manifest SHA-256")
	requestPath := fs.String("request", "", "quorum request file")
	nowFlag := fs.String("now", "", "optional UTC RFC3339 evaluation timestamp")
	pretty := fs.Bool("pretty", false, "Pretty-print JSON output")

	var (
		keyPath, builderID, artifact, artifactName, methodDigest, capsuleSHA, replyPath string
		submissionsPath, revocationsPath, revocationKeysPath, staleReason               string
		capsulePath, sealerKeyPath, expectedArtifactSHA                                 string
		requireFiles, indeterminateMargin                                               bool
		submissionFlags                                                                 stringSliceFlag
	)

	switch op {
	case "quorum-request":
		fs.StringVar(&keyPath, "key", "", "owner private key")
	case "quorum-respond":
		fs.StringVar(&keyPath, "key", "", "builder private key")
		fs.StringVar(&builderID, "builder", "", "optional builder ID (defaults to key public ID)")
		fs.StringVar(&artifact, "artifact", "", "local artifact file")
		fs.StringVar(&artifactName, "artifact-name", "output", "artifact name")
		fs.StringVar(&methodDigest, "method-digest", "", "canonical method digest (required for non-byte)")
		fs.StringVar(&capsuleSHA, "capsule-sha256", "", "optional bound capsule digest")
		fs.StringVar(&replyPath, "reply", "", "output WitnessEnvelope JSON path")
	case "quorum-compare":
		fs.StringVar(&submissionsPath, "submissions", "", "JSON file listing builder submissions")
		fs.Var(&submissionFlags, "submission", "builder submission: builder_id=...,reply=...[,artifact=...][,capsule=...]")
		fs.StringVar(&revocationsPath, "revocations", "", "optional JSON array of RevocationRecord")
		fs.StringVar(&revocationKeysPath, "revocation-keys", "", "optional comma-separated PublicKeyFile paths or JSON key list")
		fs.StringVar(&staleReason, "stale-reason", "", "optional staleness reason")
		fs.BoolVar(&requireFiles, "require-files", false, "require local artifact files for all submitted replies")
		fs.BoolVar(&indeterminateMargin, "indeterminate-margin", false, "mark numerical/statistical indeterminate zone")
	case "capsule-witness":
		fs.StringVar(&capsulePath, "capsule", "", "path to .speculum capsule")
		fs.StringVar(&sealerKeyPath, "sealer-key", "", "optional pinned sealer PublicKeyFile (defaults to owner)")
		fs.StringVar(&revocationsPath, "revocations", "", "optional JSON array of RevocationRecord")
		fs.StringVar(&revocationKeysPath, "revocation-keys", "", "optional comma-separated PublicKeyFile paths or JSON key list")
		fs.StringVar(&expectedArtifactSHA, "expected-artifact-sha256", "", "optional expected agreed artifact SHA-256")
		fs.StringVar(&staleReason, "stale-reason", "", "optional staleness reason")
	default:
		return nil, false, errors.New(challengeUsage)
	}

	if err := fs.Parse(args); err != nil {
		return nil, false, err
	}
	if fs.NArg() != 0 || *requestPath == "" || *quorumPath == "" || speculum.ValidateSHA256(*quorumPin) != nil {
		return nil, *pretty, errors.New("provide --quorum, --quorum-sha256, --source, --recipe, --request, and method policy")
	}

	evalNow := now.UTC()
	if *nowFlag != "" {
		parsed, err := time.Parse(time.RFC3339Nano, *nowFlag)
		if err != nil {
			return nil, *pretty, fmt.Errorf("invalid --now timestamp: %w", err)
		}
		evalNow = parsed.UTC()
	}

	quorumWire, err := capsule.ReadFileSafe(*quorumPath, tessera.MaxQuorumBytes)
	if err != nil {
		return nil, *pretty, err
	}
	cfg, err := tessera.VerifyQuorumConfig(quorumWire, *quorumPin)
	if err != nil {
		return nil, *pretty, err
	}
	src, err := speculum.HashFile(*source)
	if err != nil {
		return nil, *pretty, err
	}
	rec, err := speculum.HashFile(*recipe)
	if err != nil {
		return nil, *pretty, err
	}
	var methodPolicyBytes []byte
	policyDigest := *methodPolicySHA
	if *methodPolicyPath != "" {
		methodPolicyBytes, err = capsule.ReadFileSafe(*methodPolicyPath, 1<<20)
		if err != nil {
			return nil, *pretty, err
		}
		sum := sha256.Sum256(methodPolicyBytes)
		computed := hex.EncodeToString(sum[:])
		if policyDigest != "" && policyDigest != computed {
			return nil, *pretty, errors.New("--method-policy-sha256 does not match --method-policy file")
		}
		policyDigest = computed
	}
	inputs := witness.QuorumInputs{
		Source:              src.SHA256,
		Recipe:              rec.SHA256,
		Method:              *methodKind,
		MethodPolicySHA256:  policyDigest,
		CapsulePolicySHA256: *capsulePolicySHA,
	}

	var packet nex.SignedPacket
	if op == "quorum-request" {
		k, err := speculum.LoadPrivateKey(keyPath)
		if err != nil {
			return nil, *pretty, err
		}
		packet, err = witness.IssueQuorumRequest(witness.QuorumIssueOptions{
			Config:                cfg,
			Inputs:                inputs,
			Key:                   k.Identity,
			CapsuleManifestDigest: *capsuleManifestSHA,
			Now:                   evalNow,
		})
		if err != nil {
			return nil, *pretty, err
		}
		if err := writeChallengePacket(*requestPath, packet); err != nil {
			return nil, *pretty, err
		}
	} else if err := readChallengeRecord(*requestPath, &packet, ""); err != nil {
		return nil, *pretty, err
	}

	allowExpired := op == "quorum-compare" || op == "capsule-witness"
	job, err := witness.OpenQuorumWithOptions(cfg, inputs, packet, witness.QuorumOpenOptions{
		CapsuleManifestDigest: *capsuleManifestSHA,
		AllowExpired:          allowExpired,
		Now:                   evalNow,
	})
	if err != nil {
		return nil, *pretty, err
	}

	switch op {
	case "quorum-request":
		return map[string]any{
			"request_id":  job.ID(),
			"quorum_pin":  job.ConfigSHA256(),
			"inputs":      job.Inputs(),
			"issued_at":   packet.CreatedAtUTC,
			"expires_at":  job.ExpiresAt().Format(time.RFC3339Nano),
			"witness_ids": job.Request().WitnessIDs,
		}, *pretty, nil
	case "quorum-respond":
		if replyPath == "" || artifact == "" {
			return nil, *pretty, errors.New("quorum-respond requires --reply and --artifact")
		}
		k, err := speculum.LoadPrivateKey(keyPath)
		if err != nil {
			return nil, *pretty, err
		}
		env, err := job.Respond(witness.QuorumRespondOptions{
			BuilderID:     builderID,
			Key:           k.Identity,
			ArtifactPath:  artifact,
			ArtifactName:  artifactName,
			MethodDigest:  methodDigest,
			CapsuleSHA256: capsuleSHA,
			Now:           evalNow,
		})
		if err != nil {
			return nil, *pretty, err
		}
		if err := writeChallengeJSONExclusive(replyPath, env); err != nil {
			return nil, *pretty, err
		}
		return map[string]any{
			"request_id":      job.ID(),
			"builder_id":      env.Payload.BuilderID,
			"role":            env.Payload.Role,
			"artifact_sha256": env.Payload.ArtifactSHA256,
			"method":          env.Payload.Method,
			"method_digest":   env.Payload.MethodDigest,
		}, *pretty, nil
	case "quorum-compare":
		subs, err := loadChallengeSubmissions(submissionsPath, submissionFlags)
		if err != nil {
			return nil, *pretty, err
		}
		revs, revKeys, err := loadChallengeRevocationsAndKeys(revocationsPath, revocationKeysPath)
		if err != nil {
			return nil, *pretty, err
		}
		return job.EvaluateQuorum(witness.QuorumEvalOptions{
			Submissions:         subs,
			Revocations:         revs,
			RevocationKeys:      revKeys,
			MethodPolicyBytes:   methodPolicyBytes,
			StaleReason:         staleReason,
			RequireFiles:        requireFiles,
			IndeterminateMargin: indeterminateMargin,
			Now:                 evalNow,
		}), *pretty, nil
	case "capsule-witness":
		if capsulePath == "" {
			return nil, *pretty, errors.New("capsule-witness requires --capsule")
		}
		var sealerKey nex.Public
		if sealerKeyPath != "" {
			pk, err := speculum.LoadPublicKey(sealerKeyPath)
			if err != nil {
				return nil, *pretty, err
			}
			sealerKey = pk.Public
		}
		revs, revKeys, err := loadChallengeRevocationsAndKeys(revocationsPath, revocationKeysPath)
		if err != nil {
			return nil, *pretty, err
		}
		return job.VerifyCapsuleWitness(witness.CapsuleWitnessOptions{
			CapsulePath:         capsulePath,
			SealerKey:           sealerKey,
			Revocations:         revs,
			RevocationKeys:      revKeys,
			ExpectedArtifactSHA: expectedArtifactSHA,
			StaleReason:         staleReason,
			Now:                 evalNow,
		}), *pretty, nil
	}
	return nil, *pretty, errors.New(challengeUsage)
}

func readChallengeRecord(path string, dst any, pin string) error {
	b, err := capsule.ReadFileSafe(path, 1<<16)
	if err != nil {
		return err
	}
	if pin != "" && fmt.Sprintf("%x", sha256.Sum256(b)) != pin {
		return errors.New("incorrect pair fingerprint")
	}
	if err := json.Unmarshal(b, dst); err != nil {
		return err
	}
	canonical, err := json.Marshal(dst)
	if err != nil || !bytes.Equal(b, append(canonical, '\n')) {
		return errors.New("expected canonical JSON with a trailing newline")
	}
	return nil
}

func writeChallengePacket(path string, packet nex.SignedPacket) error {
	b, err := json.Marshal(packet)
	if err != nil {
		return err
	}
	return capsule.WriteFileSafe(path, append(b, '\n'), 0o600, false)
}

func writeChallengeJSONExclusive(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return capsule.WriteFileSafe(path, append(b, '\n'), 0o600, false)
}

func loadChallengeSubmissions(filePath string, inline []string) ([]witness.QuorumSubmission, error) {
	if filePath != "" && len(inline) > 0 {
		return nil, errors.New("specify either --submissions or --submission, not both")
	}
	var specs []challengeSubmissionSpec
	if filePath != "" {
		raw, err := capsule.ReadFileSafe(filePath, 1<<20)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &specs); err != nil {
			return nil, err
		}
	} else {
		for _, item := range inline {
			spec, err := parseChallengeSubmissionFlag(item)
			if err != nil {
				return nil, err
			}
			specs = append(specs, spec)
		}
	}
	if len(specs) == 0 {
		return nil, errors.New("provide --submissions or at least one --submission")
	}
	out := make([]witness.QuorumSubmission, 0, len(specs))
	for _, sp := range specs {
		sub := witness.QuorumSubmission{
			BuilderID:    sp.BuilderID,
			ArtifactPath: sp.ArtifactPath,
			CapsulePath:  sp.CapsulePath,
		}
		if sp.ReplyPath != "" {
			raw, err := capsule.ReadFileSafe(sp.ReplyPath, 1<<20)
			if err != nil {
				return nil, err
			}
			var env witness.WitnessEnvelope
			if err := json.Unmarshal(raw, &env); err != nil {
				return nil, fmt.Errorf("reply %s: %w", sp.ReplyPath, err)
			}
			sub.Reply = &env
		}
		out = append(out, sub)
	}
	return out, nil
}

func parseChallengeSubmissionFlag(raw string) (challengeSubmissionSpec, error) {
	var sp challengeSubmissionSpec
	for _, part := range strings.Split(raw, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			return sp, fmt.Errorf("invalid --submission segment %q", part)
		}
		switch strings.TrimSpace(k) {
		case "builder_id":
			sp.BuilderID = strings.TrimSpace(v)
		case "reply":
			sp.ReplyPath = strings.TrimSpace(v)
		case "artifact":
			sp.ArtifactPath = strings.TrimSpace(v)
		case "capsule":
			sp.CapsulePath = strings.TrimSpace(v)
		default:
			return sp, fmt.Errorf("unknown --submission key %q", k)
		}
	}
	if sp.BuilderID == "" {
		return sp, errors.New("--submission requires builder_id=...")
	}
	return sp, nil
}

func loadChallengeRevocationsAndKeys(revPath, keysPath string) ([]witness.RevocationRecord, []nex.Public, error) {
	var revs []witness.RevocationRecord
	if revPath != "" {
		raw, err := capsule.ReadFileSafe(revPath, 1<<20)
		if err != nil {
			return nil, nil, err
		}
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) > 0 && trimmed[0] == '{' {
			var single witness.RevocationRecord
			if err := json.Unmarshal(trimmed, &single); err != nil {
				return nil, nil, fmt.Errorf("revocation: %w", err)
			}
			revs = append(revs, single)
		} else if err := json.Unmarshal(trimmed, &revs); err != nil {
			return nil, nil, fmt.Errorf("revocations: %w", err)
		}
	}
	var keys []nex.Public
	if keysPath != "" {
		for _, p := range strings.Split(keysPath, ",") {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			pk, err := speculum.LoadPublicKey(p)
			if err == nil {
				keys = append(keys, pk.Public)
				continue
			}
			raw, readErr := capsule.ReadFileSafe(p, 1<<20)
			if readErr != nil {
				return nil, nil, err
			}
			var pubFiles []speculum.PublicKeyFile
			if jsonErr := json.Unmarshal(raw, &pubFiles); jsonErr == nil && len(pubFiles) > 0 && pubFiles[0].Schema == speculum.PublicKeyFileSchema {
				for _, pf := range pubFiles {
					keys = append(keys, pf.Public)
				}
				continue
			}
			var arr []nex.Public
			if jsonErr := json.Unmarshal(raw, &arr); jsonErr != nil {
				return nil, nil, err
			}
			keys = append(keys, arr...)
		}
	}
	return revs, keys, nil
}

func classifyChallengeVerdict(verdict string) (speculum.ReportStatus, string, int) {
	switch verdict {
	case witness.VerdictReproduced:
		return speculum.StatusOK, "Quorum reproduction verified.", exitOK
	case witness.VerdictSignedMismatch:
		return speculum.StatusAttention, "Valid signatures, differing outputs.", exitSignedMismatch
	case witness.VerdictUnavailable:
		return speculum.StatusAttention, "Witness reply unavailable.", exitAttention
	case witness.VerdictInconclusive:
		return speculum.StatusAttention, "Quorum evaluation inconclusive.", exitAttention
	case witness.VerdictStale:
		return speculum.StatusAttention, "Reproduction evidence marked stale.", exitAttention
	case witness.VerdictExpired:
		return speculum.StatusError, "Reproduction request, reply, or capsule expired.", exitError
	case witness.VerdictRevoked:
		return speculum.StatusError, "Reproduction target or signer revoked.", exitError
	default:
		return speculum.StatusError, "Could not verify the reproduction challenge.", exitError
	}
}

func runChallengeDemo(now time.Time) (witness.Result, error) {
	var zero witness.Result
	dir, err := os.MkdirTemp("", "speculum-challenge-")
	if err != nil {
		return zero, err
	}
	defer os.RemoveAll(dir)
	a, err := nex.NewIdentity()
	if err != nil {
		return zero, err
	}
	b, err := nex.NewIdentity()
	if err != nil {
		return zero, err
	}
	pa, err := a.Public()
	if err != nil {
		return zero, err
	}
	pb, err := b.Public()
	if err != nil {
		return zero, err
	}
	p := witness.Pair{Schema: tessera.Schema, Owner: pa, Witness: pb}
	input := []byte("a shared local example")
	recipe := []byte("sha256/v1")
	in := witness.Inputs{Source: fmt.Sprintf("%x", sha256.Sum256(input)), Recipe: fmt.Sprintf("%x", sha256.Sum256(recipe))}
	pkt, err := witness.Issue(p, in, a, now)
	if err != nil {
		return zero, err
	}
	job, err := witness.Open(p, in, pkt, now)
	if err != nil {
		return zero, err
	}
	left, right := filepath.Join(dir, "left"), filepath.Join(dir, "right")
	for _, name := range []string{left, right} {
		result := sha256.Sum256(input)
		if err := os.WriteFile(name, result[:], 0o600); err != nil {
			return zero, err
		}
	}
	ra, err := job.Respond(witness.Owner, a, left, now)
	if err != nil {
		return zero, err
	}
	rb, err := job.Respond(witness.Witness, b, right, now)
	if err != nil {
		return zero, err
	}
	return job.Compare(&ra, &rb, left, right, now)
}
