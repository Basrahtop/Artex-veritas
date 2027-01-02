package server

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestOrchestrationRouteRBACAdminOnly(t *testing.T) {
	// POST /api/v1/security/analysis/orchestrate and /api/analysis/orchestrate must require admin.
	for _, path := range []string{
		"/api/v1/security/analysis/orchestrate",
		"/api/v1/security/analysis/orchestrate/orch-123/resume",
		"/api/analysis/orchestrate",
		"/api/analysis/orchestrate/orch-123/resume",
	} {
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader([]byte(`{}`)))
		if authorize(req, authIdentity{Role: "operator"}) {
			t.Fatalf("operator must NOT be authorized for POST %s", path)
		}
		if authorize(req, authIdentity{Role: "security_operator"}) {
			t.Fatalf("security_operator must NOT be authorized for POST %s", path)
		}
		if !authorize(req, authIdentity{Role: "admin"}) {
			t.Fatalf("admin MUST be authorized for POST %s", path)
		}
	}

	// GET read access allowed for auditor/operator/admin.
	getReq := httptest.NewRequest(http.MethodGet, "/api/v1/security/analysis/orchestrate", nil)
	if !authorize(getReq, authIdentity{Role: "auditor"}) {
		t.Fatalf("auditor should be allowed to read orchestration runs")
	}
}

func TestOrchestrationValidationAndWitnessGate(t *testing.T) {
	t.Setenv("ARTEX_ALLOW_WITNESS_EXEC", "false")

	s := &Server{}
	wTrue := true
	_, _, status, err := s.prepareOrchestrationRun(orchestrateStartRequest{
		RepoURL:    "https://github.com/Basrahtop/Artex-veritas",
		Models:     []string{"deepseek-flash"},
		WitnessAll: &wTrue,
	}, "admin", false, "")
	if err == nil || status != http.StatusForbidden {
		t.Fatalf("expected 403 when witness_all=true and ARTEX_ALLOW_WITNESS_EXEC is false, got status=%d err=%v", status, err)
	}

	// Trial cap > 3 rejected cleanly.
	wFalse := false
	_, _, status, err = s.prepareOrchestrationRun(orchestrateStartRequest{
		RepoURL:    "https://github.com/Basrahtop/Artex-veritas",
		Models:     []string{"deepseek-flash"},
		Mode:       "benchmark",
		Trials:     4,
		WitnessAll: &wFalse,
	}, "admin", false, "")
	if err == nil || status != http.StatusBadRequest {
		t.Fatalf("expected 400 when trials=4 exceeds cap of 3, got status=%d err=%v", status, err)
	}

	// Verify host tool registration.
	found := false
	for _, tool := range s.analysisTools() {
		if tool.Name() == "orchestrate_full_repo_audit" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected orchestrate_full_repo_audit to be registered in analysisTools()")
	}
}
