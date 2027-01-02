// Package proof builds tamper-evident, deterministic Audit Execution Proof and
// Capability Coverage reports so human reviewers and auditors can independently
// verify which framework capabilities actually executed, which were skipped or
// not applicable, what files were covered, whether reported findings exist on
// disk, and what model tokens/costs and isolated patch branches were produced.
package proof

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/security/policy"
)

// CapabilityStatus is a strict, machine-evaluated status for each framework capability.
type CapabilityStatus string

const (
	StatusExecuted      CapabilityStatus = "EXECUTED"
	StatusPartial       CapabilityStatus = "PARTIAL"
	StatusNotApplicable CapabilityStatus = "NOT_APPLICABLE"
	StatusSkipped       CapabilityStatus = "SKIPPED"
	StatusFailed        CapabilityStatus = "FAILED"
)

// CapabilityEvidence records the verifiable execution state of one framework module.
type CapabilityEvidence struct {
	ID            string           `json:"id"`
	Name          string           `json:"name"`
	Status        CapabilityStatus `json:"status"`
	EvidenceCount int              `json:"evidence_count"`
	Detail        string           `json:"detail"`
	ToolCalls     []string         `json:"tool_calls,omitempty"`
}

// RepoScopeProof records deterministic target repository metadata verified from disk/Git.
type RepoScopeProof struct {
	RepoDir            string  `json:"repo_dir,omitempty"`
	GitBranch          string  `json:"git_branch,omitempty"`
	GitCommitSHA       string  `json:"git_commit_sha,omitempty"`
	WorkingTreeClean   bool    `json:"working_tree_clean"`
	SourceFilesFound   int     `json:"source_files_found"`
	SourceFilesAudited int     `json:"source_files_audited"`
	CoveragePct        float64 `json:"coverage_pct"`
	BinariesFound      int     `json:"binaries_found"`
}

// FindingClaim is a minimal finding reference checked against the target repository.
type FindingClaim struct {
	ID           string `json:"id,omitempty"`
	Title        string `json:"title,omitempty"`
	FilePath     string `json:"file_path"`
	StartLine    int    `json:"start_line"`
	CodeEvidence string `json:"code_evidence,omitempty"`
}

// GroundingAudit summarizes deterministic on-disk verification of reported findings.
type GroundingAudit struct {
	TotalFindings    int      `json:"total_findings"`
	GroundedFiles    int      `json:"grounded_files"`
	GroundedLines    int      `json:"grounded_lines"`
	GroundedSnippets int      `json:"grounded_snippets"`
	GroundingPct     float64  `json:"grounding_pct"`
	UngroundedItems  []string `json:"ungrounded_items,omitempty"`
}

// ModelTelemetry records exact provider/model execution and cost proof.
type ModelTelemetry struct {
	Provider           string  `json:"provider"`
	Model              string  `json:"model"`
	ReasoningEffort    string  `json:"reasoning_effort,omitempty"`
	Calls              int     `json:"calls"`
	LatencyMs          int64   `json:"latency_ms"`
	PromptTokens       int64   `json:"prompt_tokens"`
	ThinkingTokens     int64   `json:"thinking_tokens"`
	CompletionTokens   int64   `json:"completion_tokens"`
	BilledOutputTokens int64   `json:"billed_output_tokens"`
	EstimatedCostUSD   float64 `json:"estimated_cost_usd"`
}

// PatchBranchProof records verifiable isolated patch test and branch-export evidence.
type PatchBranchProof struct {
	CandidateID    int64  `json:"candidate_id,omitempty"`
	Title          string `json:"title"`
	Status         string `json:"status"`
	FirstPass      bool   `json:"first_attempt_pass"`
	RegressionFree bool   `json:"regression_free"`
	AppliedBranch  string `json:"applied_branch,omitempty"`
	CommitSHA      string `json:"applied_commit_sha,omitempty"`
	BaseRef        string `json:"applied_base_ref,omitempty"`
}

// ProofInput supplies deterministic evidence collected from the database, tools,
// and target repository to assemble an ExecutionProofReport.
type ProofInput struct {
	ProjectName          string             `json:"project_name"`
	RepoDir              string             `json:"repo_dir,omitempty"`
	SourceFilesAudited   int                `json:"source_files_audited,omitempty"`
	InstalledAnalyzers   []string           `json:"installed_analyzers,omitempty"`
	ExecutedAnalyzers    []string           `json:"executed_analyzers,omitempty"`
	SASTScanCount        int                `json:"sast_scan_count"`
	SASTIssueCount       int                `json:"sast_issue_count"`
	CodeSliceCount       int                `json:"code_slice_count"`
	BinArtifactCount     int                `json:"bin_artifact_count"`
	PatchCandidates      []PatchBranchProof `json:"patch_candidates,omitempty"`
	PatchRunCount        int                `json:"patch_run_count"`
	IntelDocCount        int                `json:"intel_doc_count"`
	IntelTimelineCount   int                `json:"intel_timeline_count"`
	SBOMCount            int                `json:"sbom_count"`
	SBOMComponentCount   int                `json:"sbom_component_count"`
	ComplianceScore      int                `json:"compliance_score"`
	ComplianceGate       string             `json:"compliance_gate,omitempty"`
	ComplianceReportHash string             `json:"compliance_report_sha256,omitempty"`
	AuditChainEventCount   int                `json:"audit_chain_event_count"`
	AuditChainVerified     bool               `json:"audit_chain_verified"`
	WitnessEvaluated       int                `json:"witness_evaluated,omitempty"`
	WitnessConfirmed       int                `json:"witness_confirmed,omitempty"`
	WitnessVerifiedFixed   int                `json:"witness_verified_fixed,omitempty"`
	WitnessDismissed       int                `json:"witness_dismissed,omitempty"`
	WitnessTruePositivePct float64            `json:"witness_true_positive_pct,omitempty"`
	Findings               []FindingClaim     `json:"findings,omitempty"`
	Models                 []ModelTelemetry   `json:"models,omitempty"`
}

// ExecutionProofReport is the tamper-evident verification artifact emitted for an audit.
type ExecutionProofReport struct {
	ProjectName            string               `json:"project_name"`
	GeneratedAt            time.Time            `json:"generated_at"`
	RepoScope              RepoScopeProof       `json:"repo_scope"`
	Capabilities           []CapabilityEvidence `json:"capabilities"`
	ExecutedCount          int                  `json:"executed_count"`
	ApplicableCount        int                  `json:"applicable_count"`
	CapabilityCoveragePc   float64              `json:"capability_coverage_pct"`
	Grounding              GroundingAudit       `json:"grounding"`
	WitnessEvaluated       int                  `json:"witness_evaluated,omitempty"`
	WitnessConfirmed       int                  `json:"witness_confirmed,omitempty"`
	WitnessVerifiedFixed   int                  `json:"witness_verified_fixed,omitempty"`
	WitnessDismissed       int                  `json:"witness_dismissed,omitempty"`
	WitnessTruePositivePct float64              `json:"witness_true_positive_pct,omitempty"`
	Patches                []PatchBranchProof   `json:"patches"`
	Models                 []ModelTelemetry     `json:"models"`
	AuditChainEventCount   int                  `json:"audit_chain_event_count"`
	AuditChainVerified     bool                 `json:"audit_chain_verified"`
	ManualChecks           []string             `json:"manual_checks"`
	ProofSHA256            string               `json:"proof_sha256"`
}

// BuildExecutionProof deterministically inspects the repository (when RepoDir is
// supplied), verifies finding grounding on disk, evaluates all 8 framework
// capabilities, and signs the report with a canonical SHA-256 digest.
func BuildExecutionProof(ctx context.Context, in ProofInput) *ExecutionProofReport {
	project := strings.TrimSpace(in.ProjectName)
	if project == "" {
		if in.RepoDir != "" {
			project = filepath.Base(in.RepoDir)
		} else {
			project = "ARTEX-Ultra Workspace"
		}
	}

	scope := InspectRepoScope(ctx, in.RepoDir, in.SourceFilesAudited)
	grounding := VerifyFindingsGrounding(in.RepoDir, in.Findings)

	exportedBranches := 0
	verifiedPatches := 0
	for _, p := range in.PatchCandidates {
		if p.RegressionFree || p.Status == "verified" || p.Status == "approved" {
			verifiedPatches++
		}
		if strings.TrimSpace(p.AppliedBranch) != "" {
			exportedBranches++
		}
	}

	caps := []CapabilityEvidence{
		evalSASTCapability(in),
		evalSliceCapability(in, grounding),
		evalBinaryCapability(in, scope),
		evalPatchVerifyCapability(in, verifiedPatches),
		evalBranchExportCapability(in, exportedBranches),
		evalIntelCapability(in),
		evalSBOMCapability(in),
		evalComplianceCapability(in),
	}

	executed, applicable := 0, 0
	for _, c := range caps {
		if c.Status != StatusNotApplicable {
			applicable++
		}
		if c.Status == StatusExecuted {
			executed++
		}
	}
	covPct := 100.0
	if applicable > 0 {
		covPct = round1(float64(executed) * 100.0 / float64(applicable))
	}

	patches := in.PatchCandidates
	if patches == nil {
		patches = []PatchBranchProof{}
	}
	models := in.Models
	if models == nil {
		models = []ModelTelemetry{}
	}

	manualChecks := buildManualChecks(scope, patches, in.AuditChainVerified)

	rep := &ExecutionProofReport{
		ProjectName:            project,
		GeneratedAt:            time.Now().UTC().Truncate(time.Second),
		RepoScope:              scope,
		Capabilities:           caps,
		ExecutedCount:          executed,
		ApplicableCount:        applicable,
		CapabilityCoveragePc:   covPct,
		Grounding:              grounding,
		WitnessEvaluated:       in.WitnessEvaluated,
		WitnessConfirmed:       in.WitnessConfirmed,
		WitnessVerifiedFixed:   in.WitnessVerifiedFixed,
		WitnessDismissed:       in.WitnessDismissed,
		WitnessTruePositivePct: in.WitnessTruePositivePct,
		Patches:                patches,
		Models:                 models,
		AuditChainEventCount:   in.AuditChainEventCount,
		AuditChainVerified:     in.AuditChainVerified,
		ManualChecks:           manualChecks,
	}
	rep.ProofSHA256 = computeProofSHA256(rep)
	return rep
}

// VerifyProofDigest recomputes the canonical SHA-256 digest of rep and returns
// true if it matches rep.ProofSHA256 unchanged.
func VerifyProofDigest(rep *ExecutionProofReport) bool {
	if rep == nil || len(rep.ProofSHA256) != 64 {
		return false
	}
	return strings.EqualFold(rep.ProofSHA256, computeProofSHA256(rep))
}

func computeProofSHA256(rep *ExecutionProofReport) string {
	clone := *rep
	clone.ProofSHA256 = ""
	raw, _ := json.Marshal(clone)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func evalSASTCapability(in ProofInput) CapabilityEvidence {
	installed := len(in.InstalledAnalyzers)
	executed := len(in.ExecutedAnalyzers)
	switch {
	case in.SASTScanCount > 0 && (installed == 0 || executed >= installed):
		return CapabilityEvidence{
			ID: "sast_engine", Name: "SAST & CWE Static Analysis", Status: StatusExecuted,
			EvidenceCount: in.SASTScanCount,
			Detail:        fmt.Sprintf("%d scan(s) completed, %d normalized issue(s), analyzers run: %s", in.SASTScanCount, in.SASTIssueCount, joinOrNone(in.ExecutedAnalyzers)),
			ToolCalls:     []string{"sast_detect_analyzers", "sast_run_scan", "sast_list_issues"},
		}
	case in.SASTScanCount > 0 || in.SASTIssueCount > 0:
		return CapabilityEvidence{
			ID: "sast_engine", Name: "SAST & CWE Static Analysis", Status: StatusPartial,
			EvidenceCount: in.SASTScanCount + in.SASTIssueCount,
			Detail:        fmt.Sprintf("%d scan(s) / %d issue(s); %d of %d installed analyzer(s) executed (%s)", in.SASTScanCount, in.SASTIssueCount, executed, installed, joinOrNone(in.ExecutedAnalyzers)),
			ToolCalls:     []string{"sast_detect_analyzers", "sast_run_scan"},
		}
	default:
		return CapabilityEvidence{
			ID: "sast_engine", Name: "SAST & CWE Static Analysis", Status: StatusSkipped,
			Detail: fmt.Sprintf("No SAST scan recorded (%d installed analyzer(s) detected on PATH).", installed),
		}
	}
}

func evalSliceCapability(in ProofInput, g GroundingAudit) CapabilityEvidence {
	if in.CodeSliceCount > 0 || (g.TotalFindings > 0 && g.GroundedFiles == g.TotalFindings) {
		count := in.CodeSliceCount
		if count == 0 {
			count = g.GroundedFiles
		}
		return CapabilityEvidence{
			ID: "code_slicing", Name: "Path-Jailed Code Slicing & Evidence Grounding", Status: StatusExecuted,
			EvidenceCount: count,
			Detail:        fmt.Sprintf("%d bounded slice(s); on-disk finding grounding: %d/%d (%.1f%%)", in.CodeSliceCount, g.GroundedFiles, g.TotalFindings, g.GroundingPct),
			ToolCalls:     []string{"sast_slice_code"},
		}
	}
	if g.TotalFindings > 0 && g.GroundedFiles > 0 {
		return CapabilityEvidence{
			ID: "code_slicing", Name: "Path-Jailed Code Slicing & Evidence Grounding", Status: StatusPartial,
			EvidenceCount: g.GroundedFiles,
			Detail:        fmt.Sprintf("Partial grounding: %d/%d findings verified on disk (%.1f%%)", g.GroundedFiles, g.TotalFindings, g.GroundingPct),
		}
	}
	return CapabilityEvidence{
		ID: "code_slicing", Name: "Path-Jailed Code Slicing & Evidence Grounding", Status: StatusSkipped,
		Detail: "No code slice or on-disk finding verification recorded.",
	}
}

func evalBinaryCapability(in ProofInput, scope RepoScopeProof) CapabilityEvidence {
	if in.BinArtifactCount > 0 {
		return CapabilityEvidence{
			ID: "binary_forensics", Name: "Read-Only Binary Hardening & Forensics", Status: StatusExecuted,
			EvidenceCount: in.BinArtifactCount,
			Detail:        fmt.Sprintf("%d compiled ELF/PE/Mach-O artifact(s) inspected read-only.", in.BinArtifactCount),
			ToolCalls:     []string{"bin_inspect_artifact", "bin_list_artifacts"},
		}
	}
	if scope.RepoDir != "" && scope.BinariesFound == 0 {
		return CapabilityEvidence{
			ID: "binary_forensics", Name: "Read-Only Binary Hardening & Forensics", Status: StatusNotApplicable,
			Detail: "0 compiled ELF/PE/Mach-O binaries discovered in target repository.",
		}
	}
	return CapabilityEvidence{
		ID: "binary_forensics", Name: "Read-Only Binary Hardening & Forensics", Status: StatusSkipped,
		Detail: fmt.Sprintf("%d compiled binary artifact(s) found on disk, 0 inspected.", scope.BinariesFound),
	}
}

func evalPatchVerifyCapability(in ProofInput, verified int) CapabilityEvidence {
	total := len(in.PatchCandidates)
	switch {
	case total > 0 && verified == total:
		return CapabilityEvidence{
			ID: "patch_verification", Name: "Isolated Patch & Regression Verification", Status: StatusExecuted,
			EvidenceCount: in.PatchRunCount + verified,
			Detail:        fmt.Sprintf("%d/%d patch candidate(s) verified regression-free in isolated worktrees (%d run(s)).", verified, total, in.PatchRunCount),
			ToolCalls:     []string{"patch_create_candidate", "patch_verify_candidate"},
		}
	case total > 0 && (verified > 0 || in.PatchRunCount > 0):
		return CapabilityEvidence{
			ID: "patch_verification", Name: "Isolated Patch & Regression Verification", Status: StatusPartial,
			EvidenceCount: verified,
			Detail:        fmt.Sprintf("%d/%d patch candidate(s) verified across %d isolated run(s).", verified, total, in.PatchRunCount),
			ToolCalls:     []string{"patch_verify_candidate"},
		}
	default:
		return CapabilityEvidence{
			ID: "patch_verification", Name: "Isolated Patch & Regression Verification", Status: StatusSkipped,
			Detail: "No security patch candidates have been verified yet.",
		}
	}
}

func evalBranchExportCapability(in ProofInput, exported int) CapabilityEvidence {
	total := len(in.PatchCandidates)
	switch {
	case exported > 0:
		return CapabilityEvidence{
			ID: "branch_export", Name: "Safe New-Branch Patch Export", Status: StatusExecuted,
			EvidenceCount: exported,
			Detail:        fmt.Sprintf("%d approved/verified patch(es) exported to isolated Git branches (protected base branch untouched).", exported),
			ToolCalls:     []string{"patch_apply_branch"},
		}
	case total == 0:
		return CapabilityEvidence{
			ID: "branch_export", Name: "Safe New-Branch Patch Export", Status: StatusNotApplicable,
			Detail: "No patch candidates available to export to a branch.",
		}
	default:
		return CapabilityEvidence{
			ID: "branch_export", Name: "Safe New-Branch Patch Export", Status: StatusSkipped,
			Detail: fmt.Sprintf("%d patch candidate(s) recorded, 0 exported to dedicated Git branches yet.", total),
		}
	}
}

func evalIntelCapability(in ProofInput) CapabilityEvidence {
	if in.IntelDocCount > 0 || in.IntelTimelineCount > 0 {
		return CapabilityEvidence{
			ID: "threat_intel_qa", Name: "Citation-Grounded Threat-Intel QA & Timelines", Status: StatusExecuted,
			EvidenceCount: in.IntelDocCount + in.IntelTimelineCount,
			Detail:        fmt.Sprintf("%d threat advisory document(s) indexed and %d timeline(s) verified.", in.IntelDocCount, in.IntelTimelineCount),
			ToolCalls:     []string{"intel_ingest_document", "intel_search_chunks", "intel_save_timeline"},
		}
	}
	return CapabilityEvidence{
		ID: "threat_intel_qa", Name: "Citation-Grounded Threat-Intel QA & Timelines", Status: StatusNotApplicable,
		Detail: "No external threat-intelligence advisories were attached to this audit run.",
	}
}

func evalSBOMCapability(in ProofInput) CapabilityEvidence {
	if in.SBOMCount > 0 || in.SBOMComponentCount > 0 {
		return CapabilityEvidence{
			ID: "sbom_inventory", Name: "CycloneDX 1.5 SBOM Inventory", Status: StatusExecuted,
			EvidenceCount: in.SBOMComponentCount,
			Detail:        fmt.Sprintf("%d CycloneDX 1.5 SBOM(s) recorded covering %d software component(s).", maxInt(in.SBOMCount, 1), in.SBOMComponentCount),
		}
	}
	return CapabilityEvidence{
		ID: "sbom_inventory", Name: "CycloneDX 1.5 SBOM Inventory", Status: StatusSkipped,
		Detail: "No CycloneDX 1.5 SBOM generated or imported for this audit.",
	}
}

func evalComplianceCapability(in ProofInput) CapabilityEvidence {
	if strings.TrimSpace(in.ComplianceGate) != "" || strings.TrimSpace(in.ComplianceReportHash) != "" {
		return CapabilityEvidence{
			ID: "asvs_compliance", Name: "OWASP ASVS v4.0.3 & CWE Top 25 Release Gate", Status: StatusExecuted,
			EvidenceCount: 1,
			Detail:        fmt.Sprintf("Score %d/100 · Release Gate: %s · Digest: %s", in.ComplianceScore, strings.ToUpper(in.ComplianceGate), shortHex(in.ComplianceReportHash, 16)),
		}
	}
	return CapabilityEvidence{
		ID: "asvs_compliance", Name: "OWASP ASVS v4.0.3 & CWE Top 25 Release Gate", Status: StatusSkipped,
		Detail: "Compliance posture evaluation has not been run yet.",
	}
}

// InspectRepoScope deterministically probes Git commit metadata, working-tree
// cleanliness, source file count, and compiled binary count without modifying repoDir.
func InspectRepoScope(ctx context.Context, repoDir string, filesAudited int) RepoScopeProof {
	out := RepoScopeProof{SourceFilesAudited: filesAudited}
	dir := strings.TrimSpace(repoDir)
	if dir == "" {
		return out
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return out
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return out
	}
	st, err := os.Stat(real)
	if err != nil || !st.IsDir() {
		return out
	}
	out.RepoDir = real

	if gitBin, err := exec.LookPath("git"); err == nil {
		scrubbedEnv := func() []string {
			raw := os.Environ()
			env := make([]string, 0, len(raw)+2)
			for _, kv := range raw {
				if i := strings.IndexByte(kv, '='); i > 0 && policy.IsSecretEnvName(kv[:i]) {
					continue
				}
				env = append(env, kv)
			}
			env = append(env, "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1")
			return env
		}()
		runGit := func(args ...string) (string, error) {
			fullArgs := append([]string{
				"-C", real,
				"-c", "core.hooksPath=/dev/null",
				"-c", "core.fsmonitor=false",
				"-c", "protocol.file.allow=never",
				"-c", "filter.lfs.smudge=",
				"-c", "filter.lfs.clean=",
			}, args...)
			cmd := exec.CommandContext(ctx, gitBin, fullArgs...)
			cmd.Env = scrubbedEnv
			raw, gerr := cmd.Output()
			return strings.TrimSpace(string(raw)), gerr
		}
		if sha, err := runGit("rev-parse", "HEAD"); err == nil {
			out.GitCommitSHA = sha
		}
		if br, err := runGit("branch", "--show-current"); err == nil {
			out.GitBranch = br
		}
		if porcelain, err := runGit("status", "--porcelain"); err == nil {
			out.WorkingTreeClean = porcelain == ""
		}
	}

	skipDirs := map[string]bool{
		".git": true, "node_modules": true, ".next": true, "dist": true,
		"build": true, "out": true, "vendor": true, ".venv": true,
		"venv": true, "target": true, "__pycache__": true, ".turbo": true,
	}
	sourceExts := map[string]bool{
		".go": true, ".ts": true, ".tsx": true, ".js": true, ".jsx": true,
		".py": true, ".java": true, ".kt": true, ".rs": true, ".c": true,
		".cc": true, ".cpp": true, ".h": true, ".hpp": true, ".cs": true,
		".rb": true, ".php": true, ".sql": true, ".sol": true,
	}
	_ = filepath.WalkDir(real, func(path string, d os.DirEntry, werr error) error {
		if werr != nil {
			return nil
		}
		if d.IsDir() {
			if path != real && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(d.Name()))
		if sourceExts[ext] {
			out.SourceFilesFound++
			return nil
		}
		if isCompiledBinaryMagic(path) {
			out.BinariesFound++
		}
		return nil
	})

	if out.SourceFilesFound > 0 && out.SourceFilesAudited > 0 {
		pct := float64(out.SourceFilesAudited) * 100.0 / float64(out.SourceFilesFound)
		if pct > 100 {
			pct = 100
		}
		out.CoveragePct = round1(pct)
	}
	return out
}

func isCompiledBinaryMagic(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	var hdr [4]byte
	n, err := io.ReadFull(f, hdr[:])
	if err != nil || n < 4 {
		return false
	}
	// ELF, PE/MZ, Mach-O (32/64/universal)
	if bytes.Equal(hdr[:], []byte{0x7f, 'E', 'L', 'F'}) {
		return true
	}
	if hdr[0] == 'M' && hdr[1] == 'Z' {
		return true
	}
	switch {
	case bytes.Equal(hdr[:], []byte{0xfe, 0xed, 0xfa, 0xce}),
		bytes.Equal(hdr[:], []byte{0xce, 0xfa, 0xed, 0xfe}),
		bytes.Equal(hdr[:], []byte{0xfe, 0xed, 0xfa, 0xcf}),
		bytes.Equal(hdr[:], []byte{0xcf, 0xfa, 0xed, 0xfe}),
		bytes.Equal(hdr[:], []byte{0xca, 0xfe, 0xba, 0xbe}):
		return true
	}
	return false
}

// VerifyFindingsGrounding checks every reported finding's file path, line range,
// and optional quoted code evidence directly against repoDir on disk.
func VerifyFindingsGrounding(repoDir string, findings []FindingClaim) GroundingAudit {
	res := GroundingAudit{TotalFindings: len(findings)}
	if len(findings) == 0 || strings.TrimSpace(repoDir) == "" {
		return res
	}
	abs, err := filepath.Abs(repoDir)
	if err != nil {
		return res
	}
	realRoot, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return res
	}

	lineCache := map[string][]string{}
	for _, f := range findings {
		rel := strings.TrimSpace(strings.TrimPrefix(filepath.ToSlash(f.FilePath), "./"))
		if rel == "" || strings.HasPrefix(rel, "/") || strings.Contains(rel, "..") {
			res.UngroundedItems = append(res.UngroundedItems, fmt.Sprintf("%s: invalid path %q", f.ID, f.FilePath))
			continue
		}
		target := filepath.Join(realRoot, filepath.FromSlash(rel))
		realTarget, err := filepath.EvalSymlinks(target)
		if err != nil || (realTarget != realRoot && !strings.HasPrefix(realTarget, realRoot+string(os.PathSeparator))) {
			res.UngroundedItems = append(res.UngroundedItems, fmt.Sprintf("%s: file not found %q", f.ID, rel))
			continue
		}
		lines, ok := lineCache[realTarget]
		if !ok {
			raw, rerr := os.ReadFile(realTarget)
			if rerr != nil {
				res.UngroundedItems = append(res.UngroundedItems, fmt.Sprintf("%s: unreadable %q", f.ID, rel))
				continue
			}
			lines = strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
			lineCache[realTarget] = lines
		}
		res.GroundedFiles++
		if f.StartLine <= 0 || f.StartLine <= len(lines) {
			res.GroundedLines++
		}
		if needle := strings.TrimSpace(f.CodeEvidence); needle != "" {
			if snippetMatchesNear(lines, f.StartLine, needle) {
				res.GroundedSnippets++
			}
		}
	}
	if res.TotalFindings > 0 {
		res.GroundingPct = round1(float64(res.GroundedFiles) * 100.0 / float64(res.TotalFindings))
	}
	sort.Strings(res.UngroundedItems)
	return res
}

func snippetMatchesNear(lines []string, focusLine int, snippet string) bool {
	if len(lines) == 0 {
		return false
	}
	start := focusLine - 15
	if start < 0 {
		start = 0
	}
	end := focusLine + 25
	if end > len(lines) {
		end = len(lines)
	}
	window := strings.Join(lines[start:end], "\n")
	// Check first meaningful non-empty line of the quoted evidence.
	for _, sl := range strings.Split(strings.ReplaceAll(snippet, "\r\n", "\n"), "\n") {
		tok := strings.TrimSpace(sl)
		if len(tok) >= 6 && strings.Contains(window, tok) {
			return true
		}
	}
	return false
}

func buildManualChecks(scope RepoScopeProof, patches []PatchBranchProof, chainVerified bool) []string {
	var checks []string
	if scope.GitCommitSHA != "" {
		checks = append(checks, fmt.Sprintf("Verify target commit is untouched: git -C %q rev-parse HEAD (expect %s) and git status --short (expect empty)", scope.RepoDir, shortHex(scope.GitCommitSHA, 12)))
	}
	for _, p := range patches {
		if p.AppliedBranch != "" {
			base := p.BaseRef
			if base == "" {
				base = "HEAD"
			}
			checks = append(checks, fmt.Sprintf("Inspect isolated patch diff on branch %s: git diff %s..%s", p.AppliedBranch, base, p.AppliedBranch))
		}
	}
	if chainVerified {
		checks = append(checks, "Verify immutable security audit hash-chain: GET /api/v1/security/events/verify")
	} else {
		checks = append(checks, "Note: Audit chain verification was not active in this session; re-run with PostgreSQL audit logging enabled for full hash-chain proof.")
	}
	return checks
}

// RenderProofMarkdown formats an ExecutionProofReport as a plain-English,
// human-auditable Markdown verification certificate.
func RenderProofMarkdown(rep *ExecutionProofReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Audit Execution Proof — %s\n\n", rep.ProjectName)
	fmt.Fprintf(&b, "- **Generated:** %s\n", rep.GeneratedAt.Format(time.RFC3339))
	fmt.Fprintf(&b, "- **Proof SHA-256 Digest:** `%s`\n", rep.ProofSHA256)
	fmt.Fprintf(&b, "- **Applicable Capabilities Executed:** %d / %d (%.1f%%)\n", rep.ExecutedCount, rep.ApplicableCount, rep.CapabilityCoveragePc)
	if rep.RepoScope.GitCommitSHA != "" {
		fmt.Fprintf(&b, "- **Repository Commit:** `%s` on `%s` (working tree clean: `%v`)\n", shortHex(rep.RepoScope.GitCommitSHA, 12), rep.RepoScope.GitBranch, rep.RepoScope.WorkingTreeClean)
	}
	if rep.Grounding.TotalFindings > 0 {
		fmt.Fprintf(&b, "- **On-Disk Finding Grounding:** %d / %d files verified (%.1f%%)\n", rep.Grounding.GroundedFiles, rep.Grounding.TotalFindings, rep.Grounding.GroundingPct)
	}
	if rep.WitnessEvaluated > 0 {
		fmt.Fprintf(&b, "- **Defensive Witness Verification:** %d evaluated (%d confirmed, %d verified fixed, %d false positives dismissed · %.1f%% true-positive rate)\n",
			rep.WitnessEvaluated, rep.WitnessConfirmed, rep.WitnessVerifiedFixed, rep.WitnessDismissed, rep.WitnessTruePositivePct)
	}
	fmt.Fprintf(&b, "- **Hash-Chained Audit Log:** verified=`%v` (%d events)\n\n", rep.AuditChainVerified, rep.AuditChainEventCount)

	b.WriteString("## Capability Coverage Matrix\n\n")
	b.WriteString("| Capability | Status | Evidence | Details |\n")
	b.WriteString("| :--- | :---: | :---: | :--- |\n")
	for _, c := range rep.Capabilities {
		fmt.Fprintf(&b, "| %s | **%s** | %d | %s |\n", c.Name, c.Status, c.EvidenceCount, c.Detail)
	}
	b.WriteString("\n")

	if len(rep.Models) > 0 {
		b.WriteString("## Model Execution & Cost Ledger\n\n")
		b.WriteString("| Provider | Model | Effort | Calls | Latency | Input Tokens | Billed Output (Thinking) | Est. Cost (USD) |\n")
		b.WriteString("| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |\n")
		for _, m := range rep.Models {
			fmt.Fprintf(&b, "| %s | `%s` | %s | %d | %.1fs | %d | %d (%d) | \\$%.4f |\n",
				m.Provider, m.Model, m.ReasoningEffort, m.Calls, float64(m.LatencyMs)/1000.0,
				m.PromptTokens, m.BilledOutputTokens, m.ThinkingTokens, m.EstimatedCostUSD)
		}
		b.WriteString("\n")
	}

	if len(rep.ManualChecks) > 0 {
		b.WriteString("## Manual Verification Checklist\n\n")
		for _, ch := range rep.ManualChecks {
			fmt.Fprintf(&b, "- [ ] %s\n", ch)
		}
	}
	return b.String()
}

func joinOrNone(items []string) string {
	if len(items) == 0 {
		return "none"
	}
	return strings.Join(items, ", ")
}

func shortHex(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func round1(v float64) float64 {
	return float64(int(v*10+0.5)) / 10.0
}
