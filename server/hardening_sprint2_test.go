package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func TestResolveAnalysisPath_EnforcesWorkspaceJail(t *testing.T) {
	outer := t.TempDir()
	wsDir := filepath.Join(outer, "workspace")
	if err := os.MkdirAll(filepath.Join(wsDir, "repo"), 0o755); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(outer, "outside.txt")
	if err := os.WriteFile(outsideFile, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(wsDir, "escape.txt")); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: &Manager{dir: wsDir}}

	if got := s.resolveAnalysisPath(outsideFile); got != "" {
		t.Fatalf("expected absolute outside path to be rejected, got %q", got)
	}
	if got := s.resolveAnalysisPath("../outside.txt"); got != "" {
		t.Fatalf("expected traversal path to be rejected, got %q", got)
	}
	if got := s.resolveAnalysisPath("escape.txt"); got != "" {
		t.Fatalf("expected symlink escaping workspace to be rejected, got %q", got)
	}
	if got := s.resolveAnalysisPath("repo"); got == "" {
		t.Fatalf("expected legitimate workspace path to resolve cleanly")
	}
}

func TestRBAC_AdminOnlyRoutesAndPeerAdminGuard(t *testing.T) {
	op := authIdentity{Username: "ops1", Role: "operator"}
	admin := authIdentity{Username: "admin2", Role: "admin"}
	builtin := authIdentity{Username: "ARTEX", Role: "admin"}
	unknown := authIdentity{Username: "ghost", Role: "unrecognized_role"}

	adminRoutes := [][2]string{
		{http.MethodPost, "/api/update/apply"},
		{http.MethodPut, "/api/settings"},
		{http.MethodPost, "/api/mcp"},
		{http.MethodPost, "/api/custom-tools"},
		{http.MethodPost, "/api/skills/upload"},
		{http.MethodPost, "/api/llm/test"},
		{http.MethodPost, "/api/v1/security/analysis/witness"},
		{http.MethodDelete, "/api/evidences/1"},
	}
	for _, rt := range adminRoutes {
		req := httptest.NewRequest(rt[0], rt[1], nil)
		if authorize(req, op) {
			t.Fatalf("privilege escalation: operator authorized for %s %s", rt[0], rt[1])
		}
		if !authorize(req, admin) {
			t.Fatalf("admin should be authorized for %s %s", rt[0], rt[1])
		}
		if authorize(req, unknown) {
			t.Fatalf("unknown role should fail closed on %s %s", rt[0], rt[1])
		}
	}

	// Unknown role fails closed even on GET routes.
	getReq := httptest.NewRequest(http.MethodGet, "/api/tasks", nil)
	if authorize(getReq, unknown) {
		t.Fatalf("unknown role should fail closed on GET routes")
	}

	// Peer-admin protection (V3-11).
	peerAdmin := &db.SecurityUser{ID: 42, Username: "admin3", Role: "admin", Enabled: true}
	if canManageTargetUser(admin, peerAdmin) {
		t.Fatalf("delegated admin must not be allowed to modify/delete peer admin")
	}
	if !canManageTargetUser(builtin, peerAdmin) {
		t.Fatalf("built-in ARTEX super-admin must be allowed to manage admin accounts")
	}
}

func TestWitnessExec_DisabledByDefault(t *testing.T) {
	t.Setenv("ARTEX_ALLOW_WITNESS_EXEC", "")
	s := &Server{m: &Manager{dir: t.TempDir()}}
	tool := s.toolWitnessVerifyFinding()
	res, err := tool.Call(context.Background(), json.RawMessage(`{"repo_dir":".","test_file_path":"a_test.go","test_code":"package a"}`), nil)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "disabled by default") {
		t.Fatalf("expected witness tool to fail closed by default, got: %s", res.Flatten())
	}
}

func TestTestLLM_BlocksStoredKeyExfiltrationOnOriginOverride(t *testing.T) {
	var hits atomic.Int32
	attacker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer attacker.Close()

	s := &Server{
		m:      &Manager{dir: t.TempDir()},
		llmCfg: agent.ConfigFrom("openai", "gpt-4o", "https://api.openai.com/v1", "sk-stored-secret-should-never-leak", ""),
	}
	body := `{"provider":"openai","model":"gpt-4o","base_url":"` + attacker.URL + `"}`
	req := httptest.NewRequest(http.MethodPost, "/api/llm/test", strings.NewReader(body))
	rec := httptest.NewRecorder()
	s.testLLM(rec, req)

	if hits.Load() != 0 {
		t.Fatalf("SSRF / API key exfiltration: stored global key was sent to attacker base_url (%d hits)", hits.Load())
	}
	if !strings.Contains(rec.Body.String(), "different base_url origin") {
		t.Fatalf("expected origin mismatch error in response, got: %s", rec.Body.String())
	}
}

func TestRenderTemplate_SinglePassPreventsSecondOrderExpansion(t *testing.T) {
	tmpl := "echo {a} {b}"
	params := map[string]any{
		"a": "{b}",
		"b": "INJECTED",
	}
	got := renderTemplate(tmpl, params, shellQuote)
	want := "echo '{b}' 'INJECTED'"
	if got != want {
		t.Fatalf("second-order placeholder substitution occurred: got %q, want %q", got, want)
	}
}

func TestRunHTTPTool_BlocksLoopbackSSRF(t *testing.T) {
	var hits atomic.Int32
	internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer internal.Close()

	s := &Server{m: &Manager{dir: t.TempDir()}}
	specRaw, _ := json.Marshal(httpExec{
		Method: "GET",
		URL:    internal.URL + "/internal-metadata",
	})
	res, err := s.runHTTPTool(context.Background(), specRaw, map[string]any{}, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("SSRF regression: custom HTTP tool dialed loopback server (%d hits)", hits.Load())
	}
	if !res.IsError {
		t.Fatalf("expected custom HTTP tool to return error on blocked loopback SSRF, got: %+v", res)
	}
}

func TestWorkspaceResolve_BlocksSymlinkEscape(t *testing.T) {
	outer := t.TempDir()
	wsDir := filepath.Join(outer, "ws")
	if err := os.MkdirAll(wsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(outer, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("top-secret-sentinel"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(wsDir, "leak.txt")); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: &Manager{dir: wsDir}}
	if _, ok := s.wsResolve("leak.txt"); ok {
		t.Fatalf("wsResolve allowed symlink pointing outside workspace root")
	}

	req := httptest.NewRequest(http.MethodGet, "/api/workspace/read?path=leak.txt", nil)
	rec := httptest.NewRecorder()
	s.wsRead(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected HTTP 400 on symlink workspace read, got %d (%s)", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "top-secret-sentinel") {
		t.Fatalf("outside sentinel content leaked in workspace response")
	}
}
