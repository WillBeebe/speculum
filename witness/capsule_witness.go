package witness

import (
	"errors"
	"fmt"
	"time"

	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/speculum"
	"github.com/WillBeebe/speculum/capsule"
)

// CapsuleEntry aliases speculum/capsule CapsuleEntry wire metadata.
type CapsuleEntry = capsule.CapsuleEntry

// CapsuleManifest aliases speculum/capsule manifest.json wire schema.
type CapsuleManifest = capsule.CapsuleManifest

// CapsuleWitnessOptions configures verification of a .speculum capsule bound
// to a QuorumJob challenge.
type CapsuleWitnessOptions struct {
	CapsulePath         string
	CapsuleBytes        []byte
	SealerKey           nex.Public
	Revocations         []RevocationRecord
	RevocationKeys      []nex.Public
	ExpectedArtifactSHA string
	StaleReason         string
	Now                 time.Time
}

// CapsuleWitnessResult captures the verified capsule metadata and 8-state verdict.
type CapsuleWitnessResult struct {
	RequestID            string   `json:"request_id"`
	Verdict              string   `json:"verdict"`
	CapsuleSHA256        string   `json:"capsule_sha256,omitempty"`
	ManifestSHA256       string   `json:"manifest_sha256,omitempty"`
	TreeSHA256           string   `json:"tree_sha256,omitempty"`
	SignerID             string   `json:"signer_id,omitempty"`
	DisclosureMode       string   `json:"disclosure_mode,omitempty"`
	Method               string   `json:"method,omitempty"`
	MethodPolicySHA256   string   `json:"method_policy_sha256,omitempty"`
	SourceRevision       string   `json:"source_revision,omitempty"`
	RecipeDigest         string   `json:"recipe_digest,omitempty"`
	AgreedArtifactSHA256 string   `json:"agreed_artifact_sha256,omitempty"`
	RedactedCount        int      `json:"redacted_count,omitempty"`
	EncryptedCount       int      `json:"encrypted_count,omitempty"`
	Issues               []string `json:"issues,omitempty"`
}

// VerifyCapsuleWitness verifies a .speculum ZIP capsule's manifest.json,
// tree_sha256, seal.faris Ed25519 signature, selective disclosure rules,
// revocations, expiry, and quorum-challenge bindings via speculum/capsule.
func (j *QuorumJob) VerifyCapsuleWitness(opts CapsuleWitnessOptions) CapsuleWitnessResult {
	if j == nil {
		return CapsuleWitnessResult{Verdict: VerdictUnverifiable, Issues: []string{"missing quorum job"}}
	}
	res := CapsuleWitnessResult{
		RequestID: j.id,
		Verdict:   VerdictUnverifiable,
	}
	if err := j.cfg.Validate(); err != nil {
		res.Issues = append(res.Issues, err.Error())
		return res
	}
	if err := j.inputs.validate(); err != nil {
		res.Issues = append(res.Issues, err.Error())
		return res
	}
	if opts.ExpectedArtifactSHA != "" && speculum.ValidateSHA256(opts.ExpectedArtifactSHA) != nil {
		res.Issues = append(res.Issues, "expected_artifact_sha requires lowercase SHA-256")
		return res
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	if now.Before(j.issued) {
		res.Issues = append(res.Issues, "evaluation clock precedes request issued timestamp")
		return res
	}

	sealerKey := opts.SealerKey
	if len(sealerKey.Signing) == 0 && len(sealerKey.Encryption) == 0 {
		sealerKey = j.cfg.Owner.Key
	}
	if err := speculum.ValidatePublicKey(sealerKey); err != nil {
		res.Issues = append(res.Issues, fmt.Sprintf("sealer key: %v", err))
		return res
	}

	raw, err := readCapsuleBytes(opts)
	if err != nil {
		res.Issues = append(res.Issues, err.Error())
		return res
	}

	vRes, vErr := capsule.Verify(raw, capsule.VerifyOptions{
		SealerKey:                  sealerKey,
		Revocations:                opts.Revocations,
		RevocationKeys:             opts.RevocationKeys,
		ExpectedMethod:             j.inputs.Method,
		ExpectedMethodPolicySHA256: j.inputs.MethodPolicySHA256,
		ExpectedSourceRevision:     j.inputs.Source,
		ExpectedRecipeDigest:       j.inputs.Recipe,
		StaleReason:                opts.StaleReason,
		Now:                        now,
	})

	res.CapsuleSHA256 = vRes.CapsuleSHA256
	res.ManifestSHA256 = vRes.ManifestSHA256
	res.TreeSHA256 = vRes.TreeSHA256
	res.SignerID = vRes.SignerID
	res.DisclosureMode = vRes.DisclosureMode
	res.Method = vRes.Method
	res.MethodPolicySHA256 = vRes.MethodPolicySHA256
	res.SourceRevision = vRes.SourceRevision
	res.RecipeDigest = vRes.RecipeDigest
	res.AgreedArtifactSHA256 = vRes.AgreedArtifactSHA256
	res.RedactedCount = vRes.RedactedCount
	res.EncryptedCount = vRes.EncryptedCount
	for _, iss := range vRes.Issues {
		res.Issues = append(res.Issues, iss.Detail)
	}

	if vRes.Verdict == speculum.VerdictUnverifiable {
		if len(res.Issues) == 0 && vErr != nil {
			res.Issues = append(res.Issues, vErr.Error())
		}
		return res
	}
	if j.req.CapsuleManifestDigest != "" && res.ManifestSHA256 != j.req.CapsuleManifestDigest {
		res.Issues = append(res.Issues, "capsule manifest digest does not match bound capsule_manifest_digest")
		return res
	}
	if opts.ExpectedArtifactSHA != "" && res.AgreedArtifactSHA256 != opts.ExpectedArtifactSHA {
		res.Issues = append(res.Issues, "capsule agreed_artifact_sha256 does not match expected_artifact_sha")
		return res
	}
	if vRes.Verdict == speculum.VerdictRevoked {
		res.Verdict = VerdictRevoked
		return res
	}
	if vRes.Verdict == speculum.VerdictExpired || !now.Before(j.expires) {
		res.Verdict = VerdictExpired
		if vRes.Verdict != speculum.VerdictExpired {
			res.Issues = append(res.Issues, "quorum request expired")
		}
		return res
	}
	res.Verdict = string(vRes.Verdict)
	return res
}

func readCapsuleBytes(opts CapsuleWitnessOptions) ([]byte, error) {
	if len(opts.CapsuleBytes) > 0 && opts.CapsulePath != "" {
		return nil, errors.New("specify either capsule_path or capsule_bytes, not both")
	}
	if len(opts.CapsuleBytes) > 0 {
		if len(opts.CapsuleBytes) > capsule.MaxTotalBytes {
			return nil, errors.New("capsule exceeds max size")
		}
		return opts.CapsuleBytes, nil
	}
	if opts.CapsulePath == "" {
		return nil, errors.New("capsule path or bytes required")
	}
	raw, err := capsule.ReadFileSafe(opts.CapsulePath, capsule.MaxTotalBytes)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, errors.New("capsule file is empty")
	}
	return raw, nil
}
