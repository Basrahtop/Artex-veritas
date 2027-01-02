package pipeline

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/analysis/cache"
	"github.com/Autumn-27/artex/analysis/orchestrator"
)

type mockPipelineClient struct{}

func (m *mockPipelineClient) Complete(_ context.Context, req orchestrator.ChatRequest) (*orchestrator.ChatResponse, error) {
	user := ""
	for _, msg := range req.Messages {
		if msg.Role == "user" {
			user += msg.Content
		}
	}
	if strings.Contains(user, "Target finding to verify defensively") {
		payload, _ := json.Marshal(map[string]any{
			"unverifiable_needs_env": false,
			"test_file_path":         "auth/witness_cl_001_test.go",
			"test_code":              "package auth\nimport \"testing\"\nfunc TestWitness_CL_001(t *testing.T) {\n\tif AllowAll(\"guest\") { t.Fatal(\"guest must not be allowed\") }\n}\n",
		})
		return &orchestrator.ChatResponse{Content: string(payload), CostUSD: 0.001}, nil
	}
	payload, _ := json.Marshal(map[string]any{
		"findings": []map[string]any{{
			"file_path":     "auth/policy.go",
			"start_line":    3,
			"end_line":      5,
			"severity":      "HIGH",
			"cwe":           "CWE-862",
			"title":         "Guest role granted unrestricted access",
			"root_cause":    "AllowAll always returns true",
			"code_evidence": "return true",
			"remediation":   "Restrict AllowAll to admin role only",
		}},
	})
	return &orchestrator.ChatResponse{
		Content: string(payload),
		Usage:   orchestrator.ChatUsage{PromptTokens: 500, CompletionTokens: 150, BilledOutputTokens: 150, TotalTokens: 650},
		CostUSD: 0.002,
	}, nil
}

func TestEndToEndPipelineEmitsAllArtifactsAndConfirmsWitness(t *testing.T) {
	ctx := context.Background()
	repo := t.TempDir()
	outDir := filepath.Join(t.TempDir(), "audit-out")

	mustWrite(t, repo, "go.mod", "module example.com/demo\n\ngo 1.24\n")
	mustWrite(t, repo, "auth/policy.go", "package auth\n\nfunc AllowAll(role string) bool {\n\treturn true\n}\n")

	runGit(t, repo, "init", "-b", "main")
	runGit(t, repo, "add", ".")
	runGit(t, repo, "-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "-m", "init")

	res, err := Run(ctx, Request{
		ProjectName: "demo-app",
		RepoSource:  repo,
		Models: []orchestrator.ModelSpec{{
			Name:     "deepseek-flash",
			Provider: "deepseek",
			ModelID:  "deepseek-flash",
		}},
		Mode:       cache.ModeIncremental,
		WitnessAll: true,
		OutputDir:  outDir,
		Client:     &mockPipelineClient{},
	})
	if err != nil {
		t.Fatalf("pipeline.Run failed: %v", err)
	}
	if res.Audit.TotalAuditableFiles != 1 {
		t.Fatalf("expected 1 auditable file, got %d", res.Audit.TotalAuditableFiles)
	}
	if res.Dedup.Matrix.TotalUnique != 1 {
		t.Fatalf("expected 1 unique cluster, got %d", res.Dedup.Matrix.TotalUnique)
	}
	if res.Witness == nil || res.Witness.Summary.ConfirmedCount != 1 {
		t.Fatalf("expected 1 witness confirmed finding, got %+v", res.Witness)
	}
	if res.ExecutionProof == nil || res.ExecutionProof.ProofSHA256 == "" {
		t.Fatalf("expected signed ExecutionProof with non-empty SHA-256")
	}

	for _, name := range []string{"report.md", "benchmark.json", "execution_proof.json", "posture.json", "sbom.cdx.json"} {
		if _, err := os.Stat(filepath.Join(outDir, name)); err != nil {
			t.Fatalf("expected artifact %s to be written: %v", name, err)
		}
	}
}

func mustWrite(t *testing.T, root, rel, content string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func runGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v failed: %v (%s)", args, err, string(out))
	}
}
