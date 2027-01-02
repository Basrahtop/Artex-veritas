package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestAnalysisRBACMatrix(t *testing.T) {
	cases := []struct {
		method string
		path   string
		role   string
		allow  bool
	}{
		// Read routes
		{http.MethodGet, "/api/v1/security/analysis/sast/analyzers", "viewer", true},
		{http.MethodGet, "/api/v1/security/analysis/patches", "auditor", true},
		// Write routes require security_operator or higher
		{http.MethodPost, "/api/v1/security/analysis/sast/scans", "viewer", false},
		{http.MethodPost, "/api/v1/security/analysis/sast/scans", "operator", false},
		{http.MethodPost, "/api/v1/security/analysis/sast/scans", "security_operator", true},
		{http.MethodPost, "/api/v1/security/analysis/patches", "security_operator", true},
		{http.MethodPost, "/api/v1/security/analysis/patches/1/apply-branch", "viewer", false},
		{http.MethodPost, "/api/v1/security/analysis/patches/1/apply-branch", "operator", false},
		{http.MethodPost, "/api/v1/security/analysis/patches/1/apply-branch", "security_operator", true},
		{http.MethodPost, "/api/v1/security/analysis/intel/documents", "security_operator", true},
		{http.MethodPost, "/api/v1/security/analysis/intel/verify-citations", "security_operator", true},
		{http.MethodGet, "/api/v1/security/analysis/compliance/posture", "viewer", true},
		{http.MethodGet, "/api/v1/security/analysis/proofs", "viewer", true},
		{http.MethodPost, "/api/v1/security/analysis/proofs/generate", "operator", false},
		{http.MethodPost, "/api/v1/security/analysis/proofs/generate", "security_operator", true},
		{http.MethodGet, "/api/v1/security/analysis/cache/stats", "viewer", true},
		{http.MethodPost, "/api/v1/security/analysis/cache/plan", "operator", false},
		{http.MethodPost, "/api/v1/security/analysis/cache/plan", "security_operator", true},
		{http.MethodGet, "/api/v1/security/analysis/benchmarks", "viewer", true},
		{http.MethodPost, "/api/v1/security/analysis/benchmarks", "operator", false},
		{http.MethodPost, "/api/v1/security/analysis/benchmarks", "security_operator", true},
		{http.MethodGet, "/api/v1/security/analysis/witness", "viewer", true},
		{http.MethodPost, "/api/v1/security/analysis/witness/run", "operator", false},
		{http.MethodPost, "/api/v1/security/analysis/witness/run", "security_operator", false},
		{http.MethodPost, "/api/v1/security/analysis/witness/run", "admin", true},
		{http.MethodPost, "/api/v1/security/analysis/compliance/sboms/generate", "operator", false},
		{http.MethodPost, "/api/v1/security/analysis/compliance/sboms/generate", "security_operator", true},
		// Approve/Reject routes require approver / security_admin / admin (NOT security_operator)
		{http.MethodPost, "/api/v1/security/analysis/patches/1/approve", "security_operator", false},
		{http.MethodPost, "/api/v1/security/analysis/patches/1/reject", "security_operator", false},
		{http.MethodPost, "/api/v1/security/analysis/patches/1/approve", "approver", true},
		{http.MethodPost, "/api/v1/security/analysis/patches/1/reject", "security_admin", true},
		{http.MethodPost, "/api/v1/security/analysis/patches/1/approve", "admin", true},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		got := authorize(req, authIdentity{Username: "u", Role: tc.role})
		if got != tc.allow {
			t.Errorf("%s %s as %s: authorize=%v, want %v", tc.method, tc.path, tc.role, got, tc.allow)
		}
	}
}

func TestAnalysisAnalyzerProbeAndSliceEndpoint(t *testing.T) {
	repo := t.TempDir()
	srv := &Server{m: &Manager{dir: repo}}
	// 1. Analyzer probe works without DB
	rec := httptest.NewRecorder()
	srv.analysisDetectAnalyzers(rec, httptest.NewRequest(http.MethodGet, "/api/v1/security/analysis/sast/analyzers", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("analyzers status = %d, want 200", rec.Code)
	}
	var anBody struct {
		Analyzers []map[string]any `json:"analyzers"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &anBody); err != nil || len(anBody.Analyzers) < 6 {
		t.Fatalf("unexpected analyzers body: err=%v count=%d", err, len(anBody.Analyzers))
	}

	// 2. Code slice endpoint enforces path jail and returns enclosing symbol
	if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("package main\n\nfunc checkAuth(tok string) bool {\n\treturn tok != \"\"\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(map[string]any{
		"repo_root":  repo,
		"file_path":  "app.go",
		"focus_line": 4,
	})
	rec2 := httptest.NewRecorder()
	srv.analysisSliceCode(rec2, httptest.NewRequest(http.MethodPost, "/api/v1/security/analysis/sast/slice", bytes.NewReader(payload)))
	if rec2.Code != http.StatusOK {
		t.Fatalf("slice status = %d body=%s", rec2.Code, rec2.Body.String())
	}
	var sliceResp struct {
		EnclosingFunction string `json:"enclosing_function"`
	}
	if err := json.Unmarshal(rec2.Body.Bytes(), &sliceResp); err != nil || sliceResp.EnclosingFunction != "checkAuth" {
		t.Fatalf("unexpected slice response: %s", rec2.Body.String())
	}

	// Traversal attempt must return 400
	badPayload, _ := json.Marshal(map[string]any{
		"repo_root":  repo,
		"file_path":  "../etc/passwd",
		"focus_line": 1,
	})
	rec3 := httptest.NewRecorder()
	srv.analysisSliceCode(rec3, httptest.NewRequest(http.MethodPost, "/api/v1/security/analysis/sast/slice", bytes.NewReader(badPayload)))
	if rec3.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on traversal, got %d", rec3.Code)
	}
}

func TestAnalysisHostToolsRegistered(t *testing.T) {
	srv := &Server{}
	tools := srv.analysisTools()
	if len(tools) != 23 {
		t.Fatalf("expected 23 analysis host tools, got %d", len(tools))
	}
	binds := analysisToolBindings()
	for _, tool := range tools {
		if len(binds[tool.Name()]) == 0 {
			t.Errorf("analysis tool %q has no default agent binding", tool.Name())
		}
	}
}
