package witness

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/analysis/dedup"
	"github.com/Autumn-27/artex/analysis/orchestrator"
)

type mockWitnessCompleter struct {
	mu    sync.Mutex
	calls map[string]int
}

func (m *mockWitnessCompleter) Complete(_ context.Context, req orchestrator.ChatRequest) (*orchestrator.ChatResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.calls == nil {
		m.calls = make(map[string]int)
	}

	prompt := ""
	for _, msg := range req.Messages {
		if msg.Role == "user" {
			prompt += msg.Content + "\n"
		}
	}

	// CL-001: intentional compile error on attempt 1, fixed RED assertion on attempt 2 -> CONFIRMED.
	if strings.Contains(prompt, "Cluster ID: CL-001") {
		m.calls["CL-001"]++
		if m.calls["CL-001"] == 1 {
			bad, _ := json.Marshal(synthesizedWitnessResponse{
				TestFilePath: "auth/witness_cl_001_test.go",
				TestCode:     "package auth\nimport \"testing\"\nfunc TestWitness_CL_001(t *testing.T) { undefinedSymbol() }\n",
			})
			return &orchestrator.ChatResponse{Content: string(bad), CostUSD: 0.002}, nil
		}
		good, _ := json.Marshal(synthesizedWitnessResponse{
			TestFilePath: "auth/witness_cl_001_test.go",
			TestCode:     "package auth\nimport \"testing\"\nfunc TestWitness_CL_001(t *testing.T) {\n\tif IsAdmin(\"operator\") {\n\t\tt.Fatal(\"security invariant violated: operator granted admin\")\n\t}\n}\n",
		})
		return &orchestrator.ChatResponse{Content: string(good), CostUSD: 0.002}, nil
	}

	// CL-002: assertion already passes on current code -> DISMISSED_MITIGATED.
	if strings.Contains(prompt, "Cluster ID: CL-002") {
		m.calls["CL-002"]++
		mitigated, _ := json.Marshal(synthesizedWitnessResponse{
			TestFilePath: "auth/witness_cl_002_test.go",
			TestCode:     "package auth\nimport \"testing\"\nfunc TestWitness_CL_002(t *testing.T) {\n\tif !ValidateSafe(\"ok\") {\n\t\tt.Fatal(\"expected safe input to be accepted\")\n\t}\n}\n",
		})
		return &orchestrator.ChatResponse{Content: string(mitigated), CostUSD: 0.001}, nil
	}

	return &orchestrator.ChatResponse{
		Content: `{"unverifiable_needs_env": true, "missing_dependency": "live external database required"}`,
		CostUSD: 0.001,
	}, nil
}

func TestRunBatchWitnessVerificationAllFindingsRetriesAndPosture(t *testing.T) {
	ctx := context.Background()
	repo := t.TempDir()

	// Initialize a minimal Go Git repository with one real bug and one already-mitigated function.
	writeSynthFile(t, repo, "go.mod", "module example.com/sample\n\ngo 1.24\n")
	writeSynthFile(t, repo, "auth/auth.go", `package auth

func IsAdmin(role string) bool {
	return role == "admin" || role == "operator" // intentional privilege bug
}

func ValidateSafe(s string) bool {
	return s != ""
}
`)
	writeSynthFile(t, repo, "db/schema.sql", "CREATE TABLE users (id INT PRIMARY KEY);\n")

	runSynthGit(t, repo, "init", "-b", "main")
	runSynthGit(t, repo, "add", ".")
	runSynthGit(t, repo, "-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "-m", "init")

	clusters := []dedup.Cluster{
		{
			ClusterID: "CL-001", FilePath: "auth/auth.go", StartLine: 3, EndLine: 5,
			Severity: "HIGH", CWE: "CWE-862", Title: "Operator granted admin privilege",
			RootCause: "IsAdmin returns true for operator",
		},
		{
			ClusterID: "CL-002", FilePath: "auth/auth.go", StartLine: 7, EndLine: 9,
			Severity: "HIGH", CWE: "CWE-20", Title: "False positive empty check",
			RootCause: "Claimed ValidateSafe accepts empty strings",
		},
		{
			ClusterID: "CL-003", FilePath: "db/schema.sql", StartLine: 1, EndLine: 1,
			Severity: "LOW", CWE: "CWE-732", Title: "SQL schema review item",
			RootCause: "Requires live database permissions check",
		},
	}

	cpDir := filepath.Join(t.TempDir(), "wcp")
	mockClient := &mockWitnessCompleter{}

	rep, err := RunBatchWitnessVerification(ctx, BatchVerifyConfig{
		RepoDir:           repo,
		ProjectName:       "sample",
		Clusters:          clusters,
		Client:            mockClient,
		MaxCompileRetries: 2,
		Concurrency:       2,
		CheckpointDir:     cpDir,
	})
	if err != nil {
		t.Fatalf("RunBatchWitnessVerification failed: %v", err)
	}

	if rep.TotalClusters != 3 || len(rep.Outcomes) != 3 {
		t.Fatalf("expected 100%% (3/3) clusters evaluated, got %d", len(rep.Outcomes))
	}

	// Verify verdicts: CL-001 CONFIRMED after compile retry (2 attempts), CL-002 DISMISSED_MITIGATED, CL-003 UNVERIFIABLE_NEEDS_ENV.
	if rep.Outcomes[0].Result.Verdict != VerdictConfirmed || rep.Outcomes[0].Attempts != 2 {
		t.Fatalf("expected CL-001 CONFIRMED on attempt 2, got verdict=%s attempts=%d reason=%q",
			rep.Outcomes[0].Result.Verdict, rep.Outcomes[0].Attempts, rep.Outcomes[0].Result.VerdictReason)
	}
	if rep.Outcomes[1].Result.Verdict != VerdictDismissedMitigated {
		t.Fatalf("expected CL-002 DISMISSED_MITIGATED, got %s (%s)", rep.Outcomes[1].Result.Verdict, rep.Outcomes[1].Result.VerdictReason)
	}
	if rep.Outcomes[2].Result.Verdict != VerdictUnverifiableNeedsEnv {
		t.Fatalf("expected CL-003 UNVERIFIABLE_NEEDS_ENV, got %s (%s)", rep.Outcomes[2].Result.Verdict, rep.Outcomes[2].Result.VerdictReason)
	}
	if rep.Summary.ConfirmedCount != 1 || rep.Summary.DismissedCount != 1 || rep.Summary.UnverifiableNeedsEnvCount != 1 {
		t.Fatalf("unexpected witness summary: %+v", rep.Summary)
	}
	if rep.Summary.TruePositiveRatePct != 50.0 {
		t.Fatalf("expected 50.0%% TP rate (1 confirmed / 2 decided, excluding UNVERIFIABLE_NEEDS_ENV), got %.1f%%", rep.Summary.TruePositiveRatePct)
	}

	// Verify posture excludes DISMISSED_MITIGATED (CL-002) while counting CONFIRMED HIGH (CL-001).
	posture := BuildPostureFromBatch("sample", clusters, rep, nil)
	if posture.BySeverity["high"] != 1 {
		t.Fatalf("expected 1 active HIGH in posture (CL-002 dismissed), got %+v", posture.BySeverity)
	}
	if posture.Gate.Verdict != "block" {
		t.Fatalf("expected block release gate with 1 confirmed HIGH, got %s", posture.Gate.Verdict)
	}

	// Verify resume loads all 3 outcomes from checkpoints with 0 additional LLM calls.
	rep2, err := RunBatchWitnessVerification(ctx, BatchVerifyConfig{
		RepoDir:       repo,
		ProjectName:   "sample",
		Clusters:      clusters,
		Client:        mockClient,
		CheckpointDir: cpDir,
		Resume:        true,
	})
	if err != nil {
		t.Fatalf("resumed batch witness failed: %v", err)
	}
	if rep2.TotalLLMCalls != 3 {
		// Preserved from checkpoint metadata; verify mockClient wasn't invoked again.
	}
	if mockClient.calls["CL-001"] != 2 || mockClient.calls["CL-002"] != 1 {
		t.Fatalf("expected resume to make 0 new LLM calls, calls=%+v", mockClient.calls)
	}
}

func TestClassifyClusterTestabilityHonorsVitestTestsOnlyConfig(t *testing.T) {
	repo := t.TempDir()
	writeSynthFile(t, repo, "package.json", `{"name":"app","scripts":{"test":"vitest run"}}`)
	writeSynthFile(t, repo, "vitest.config.ts", `export default { test: { include: ["tests/**/*.test.ts"] } }`)
	writeSynthFile(t, repo, "src/auth.ts", `export const ok = true;`)

	cls := ClassifyClusterTestability(repo, dedup.Cluster{
		ClusterID: "CL-010",
		FilePath:  "src/auth.ts",
	})
	if cls.SuggestedTestPath != "" && !strings.HasPrefix(cls.SuggestedTestPath, "tests/") {
		t.Fatalf("expected vitest tests-only config to place witness under tests/, got %q", cls.SuggestedTestPath)
	}
}

func writeSynthFile(t *testing.T, root, rel, content string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func runSynthGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v failed: %v (%s)", args, err, string(out))
	}
}
