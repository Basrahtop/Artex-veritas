package proof

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuildExecutionProofGroundingAndDigest(t *testing.T) {
	repo := t.TempDir()
	src := "package auth\n\nfunc CheckOrigin(origin string) bool {\n\treturn origin == \"https://app.example.com\"\n}\n"
	if err := os.MkdirAll(filepath.Join(repo, "pkg", "auth"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "pkg", "auth", "origin.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	if gitBin, err := exec.LookPath("git"); err == nil {
		run := func(args ...string) {
			cmd := exec.Command(gitBin, append([]string{"-C", repo}, args...)...)
			cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=a@b.c", "GIT_COMMITTER_NAME=a", "GIT_COMMITTER_EMAIL=a@b.c")
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("git %v: %v\n%s", args, err, string(out))
			}
		}
		run("init", "-b", "develop")
		run("add", ".")
		run("commit", "-m", "init")
	}

	rep := BuildExecutionProof(context.Background(), ProofInput{
		ProjectName:        "Accordiax-Test",
		RepoDir:            repo,
		SourceFilesAudited: 1,
		InstalledAnalyzers: []string{"semgrep"},
		ExecutedAnalyzers:  []string{"semgrep"},
		SASTScanCount:      1,
		SASTIssueCount:     1,
		CodeSliceCount:     1,
		PatchCandidates: []PatchBranchProof{{
			CandidateID:    1,
			Title:          "Fix CSRF origin check",
			Status:         "approved",
			FirstPass:      true,
			RegressionFree: true,
			AppliedBranch:  "audit/gemini-helium/fix-csrf",
			CommitSHA:      "1234567890abcdef",
			BaseRef:        "develop",
		}},
		PatchRunCount:        1,
		SBOMCount:            1,
		SBOMComponentCount:   12,
		ComplianceScore:      88,
		ComplianceGate:       "pass",
		ComplianceReportHash: "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
		AuditChainEventCount: 5,
		AuditChainVerified:   true,
		Findings: []FindingClaim{
			{ID: "F-1", FilePath: "pkg/auth/origin.go", StartLine: 3, CodeEvidence: "func CheckOrigin(origin string) bool"},
			{ID: "F-2", FilePath: "pkg/auth/missing.go", StartLine: 10},
		},
		Models: []ModelTelemetry{{
			Provider: "google-gemini", Model: "gemini-helium", ReasoningEffort: "high",
			Calls: 5, LatencyMs: 42000, PromptTokens: 50000, ThinkingTokens: 12000,
			CompletionTokens: 3000, BilledOutputTokens: 15000, EstimatedCostUSD: 0.1875,
		}},
	})

	if !VerifyProofDigest(rep) {
		t.Fatal("VerifyProofDigest failed on freshly built report")
	}
	// Mutating any field must invalidate the tamper-evident digest.
	tampered := *rep
	tampered.ExecutedCount = 99
	if VerifyProofDigest(&tampered) {
		t.Fatal("VerifyProofDigest should fail after tampering")
	}

	// Binary forensics and Threat-Intel QA should be NOT_APPLICABLE (0 binaries, 0 docs).
	statusByID := map[string]CapabilityStatus{}
	for _, c := range rep.Capabilities {
		statusByID[c.ID] = c.Status
	}
	if statusByID["binary_forensics"] != StatusNotApplicable {
		t.Fatalf("binary_forensics = %s, want NOT_APPLICABLE", statusByID["binary_forensics"])
	}
	if statusByID["threat_intel_qa"] != StatusNotApplicable {
		t.Fatalf("threat_intel_qa = %s, want NOT_APPLICABLE", statusByID["threat_intel_qa"])
	}
	if statusByID["branch_export"] != StatusExecuted {
		t.Fatalf("branch_export = %s, want EXECUTED", statusByID["branch_export"])
	}
	if rep.Grounding.GroundedFiles != 1 || rep.Grounding.GroundedSnippets != 1 || len(rep.Grounding.UngroundedItems) != 1 {
		t.Fatalf("unexpected grounding result: %+v", rep.Grounding)
	}
	if rep.RepoScope.SourceFilesFound != 1 || !rep.RepoScope.WorkingTreeClean {
		t.Fatalf("unexpected repo scope: %+v", rep.RepoScope)
	}

	md := RenderProofMarkdown(rep)
	for _, needle := range []string{"Accordiax-Test", rep.ProofSHA256, "Capability Coverage Matrix", "audit/gemini-helium/fix-csrf", "Manual Verification Checklist"} {
		if !strings.Contains(md, needle) {
			t.Errorf("markdown proof missing %q", needle)
		}
	}
}
