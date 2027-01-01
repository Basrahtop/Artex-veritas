package compliance

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEvaluatePostureASVSAndGate(t *testing.T) {
	rep := EvaluatePosture(PostureInput{
		ProjectName: "PaymentsAPI",
		Issues: []IssueInput{
			{CWE: "CWE-89", Severity: "critical", TriageStatus: "confirmed"},
			{CWE: "CWE-287", Severity: "high", TriageStatus: "open"},
			{CWE: "CWE-79", Severity: "medium", TriageStatus: "false_positive"}, // excluded
			{CWE: "CWE-532", Severity: "low", TriageStatus: "open"},
		},
		Artifacts: []ArtifactInput{
			{FileName: "svc", HardeningScore: 85, HardeningGrade: "B"},
		},
		Patches: []PatchInput{
			{Status: "approved", FirstAttemptPass: true, RegressionFree: true},
			{Status: "verified", FirstAttemptPass: false, RegressionFree: true},
		},
	})
	if rep.ActiveIssues != 3 {
		t.Fatalf("ActiveIssues = %d, want 3 (false_positive excluded)", rep.ActiveIssues)
	}
	if rep.Gate.Verdict != "block" {
		t.Fatalf("Gate verdict = %q, want block", rep.Gate.Verdict)
	}
	if len(rep.CWETop25Hits) != 2 {
		t.Fatalf("expected 2 CWE Top 25 hits (CWE-89, CWE-287), got %+v", rep.CWETop25Hits)
	}
	if rep.PatchMetrics.FirstAttemptRate != 50.0 || rep.PatchMetrics.Approved != 1 {
		t.Fatalf("unexpected patch metrics: %+v", rep.PatchMetrics)
	}
	if len(rep.ReportSHA256) != 64 {
		t.Fatalf("expected SHA-256 report digest, got %q", rep.ReportSHA256)
	}

	md := RenderMarkdownReport(rep)
	if !strings.Contains(md, "PaymentsAPI") || !strings.Contains(md, "CWE-89") || !strings.Contains(md, "OWASP ASVS") {
		t.Fatalf("markdown report missing expected sections:\n%s", md)
	}

	// Clean posture should pass release gate with grade A.
	clean := EvaluatePosture(PostureInput{
		ProjectName: "CleanSvc",
		Artifacts:   []ArtifactInput{{FileName: "svc", HardeningScore: 95, HardeningGrade: "A"}},
	})
	if clean.Gate.Verdict != "pass" || clean.Grade != "A" {
		t.Fatalf("expected clean pass/A, got verdict=%s grade=%s", clean.Gate.Verdict, clean.Grade)
	}
}

func TestGenerateAndParseCycloneDX(t *testing.T) {
	repo := t.TempDir()
	_ = os.WriteFile(filepath.Join(repo, "go.mod"), []byte("module example.com/app\n\ngo 1.24\n\nrequire (\n\tgithub.com/google/uuid v1.6.0\n)\n"), 0o644)
	_ = os.WriteFile(filepath.Join(repo, "package.json"), []byte(`{"dependencies":{"next":"^16.2.9","react":"19.0.0"}}`), 0o644)
	_ = os.WriteFile(filepath.Join(repo, "requirements.txt"), []byte("# comment\nrequests==2.32.3\nflask>=3.1.0\n"), 0o644)
	_ = os.WriteFile(filepath.Join(repo, "Cargo.toml"), []byte("[dependencies]\nserde = \"1.0.210\"\ntokio = { version = \"1.41.0\", features = [\"full\"] }\n"), 0o644)

	bom, sum, err := GenerateCycloneDX(repo, "polyglot-app")
	if err != nil {
		t.Fatalf("GenerateCycloneDX: %v", err)
	}
	if sum.ComponentCount != 7 {
		t.Fatalf("expected 7 components across 4 ecosystems, got %d (%+v)", sum.ComponentCount, bom.Components)
	}
	if sum.ByEcosystem["golang"] != 1 || sum.ByEcosystem["npm"] != 2 || sum.ByEcosystem["pypi"] != 2 || sum.ByEcosystem["cargo"] != 2 {
		t.Fatalf("unexpected ecosystem breakdown: %+v", sum.ByEcosystem)
	}

	raw, err := json.Marshal(bom)
	if err != nil {
		t.Fatal(err)
	}
	parsed, sum2, err := ParseCycloneDX(raw)
	if err != nil {
		t.Fatalf("ParseCycloneDX: %v", err)
	}
	if parsed.SpecVersion != "1.5" || sum2.ComponentCount != 7 {
		t.Fatalf("round-trip mismatch: %+v", sum2)
	}

	if _, _, err := ParseCycloneDX([]byte(`{"bomFormat":"SPDX"}`)); err == nil {
		t.Fatal("expected error for non-CycloneDX format")
	}
}

func TestGenerateCycloneDXMonorepoWorkspaces(t *testing.T) {
	repo := t.TempDir()
	_ = os.WriteFile(filepath.Join(repo, "package.json"), []byte(`{"devDependencies":{"vitest":"^3.2.4"}}`), 0o644)
	_ = os.MkdirAll(filepath.Join(repo, "apps", "api"), 0o755)
	_ = os.WriteFile(filepath.Join(repo, "apps", "api", "package.json"), []byte(`{"dependencies":{"hono":"^4.7.0","zod":"^3.24.0"}}`), 0o644)
	_ = os.MkdirAll(filepath.Join(repo, "packages", "db"), 0o755)
	_ = os.WriteFile(filepath.Join(repo, "packages", "db", "package.json"), []byte(`{"dependencies":{"drizzle-orm":"^0.45.2"}}`), 0o644)
	// Ensure node_modules manifests are ignored.
	_ = os.MkdirAll(filepath.Join(repo, "node_modules", "ignored-pkg"), 0o755)
	_ = os.WriteFile(filepath.Join(repo, "node_modules", "ignored-pkg", "package.json"), []byte(`{"dependencies":{"should-not-appear":"1.0.0"}}`), 0o644)

	bom, sum, err := GenerateCycloneDX(repo, "monorepo-test")
	if err != nil {
		t.Fatalf("GenerateCycloneDX: %v", err)
	}
	if sum.ComponentCount != 4 {
		t.Fatalf("expected 4 monorepo components (excluding node_modules), got %d: %+v", sum.ComponentCount, bom.Components)
	}
}

func TestEvaluatePostureExcludesWitnessDismissedAndFixed(t *testing.T) {
	blocked := EvaluatePosture(PostureInput{
		ProjectName: "demo-app",
		Issues: []IssueInput{
			{CWE: "CWE-352", Severity: "high", TriageStatus: "open"},
			{CWE: "CWE-89", Severity: "critical", TriageStatus: "open"},
		},
	})
	if blocked.Gate.Verdict != "block" || blocked.ActiveIssues != 2 {
		t.Fatalf("expected blocked gate before witness verification, got %+v", blocked.Gate)
	}

	unblocked := EvaluatePosture(PostureInput{
		ProjectName: "demo-app",
		Issues: []IssueInput{
			{CWE: "CWE-352", Severity: "high", TriageStatus: "open", WitnessVerdict: "VERIFIED_FIXED"},
			{CWE: "CWE-89", Severity: "critical", TriageStatus: "open", WitnessVerdict: "DISMISSED_MITIGATED"},
		},
	})
	if unblocked.Gate.Verdict != "pass" || unblocked.ActiveIssues != 0 {
		t.Fatalf("expected pass gate after witness verification, got gate=%+v active=%d", unblocked.Gate, unblocked.ActiveIssues)
	}
}

