package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/artex/analysis/binforensics"
	"github.com/Autumn-27/artex/analysis/cache"
	"github.com/Autumn-27/artex/analysis/intelqa"
	"github.com/Autumn-27/artex/analysis/patch"
	"github.com/Autumn-27/artex/analysis/proof"
	"github.com/Autumn-27/artex/analysis/sast"
	"github.com/Autumn-27/artex/analysis/witness"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// witnessExecAllowed requires explicit operator opt-in before running
// dynamically supplied witness test code via HTTP API or agent tools.
func witnessExecAllowed() bool {
	return strings.EqualFold(strings.TrimSpace(os.Getenv("ARTEX_ALLOW_WITNESS_EXEC")), "true")
}

// analysisTools exposes the enterprise AppSec analysis modules as deterministic
// host tools bound to the specialist agents (sast_auditor, binary_triage_analyst,
// patch_engineer, intel_analyst) and gated by ARTEX-Ultra's guard/intercept layer.
func (s *Server) analysisTools() []actool.CoreTool {
	return []actool.CoreTool{
		// SAST & CWE tools
		s.toolSASTDetectAnalyzers(),
		s.toolSASTRunScan(),
		s.toolSASTListIssues(),
		s.toolSASTSliceCode(),
		s.toolSASTRecordTriage(),
		s.toolSASTPromoteFinding(),
		// Defensive Binary Hardening & Forensics tools
		s.toolBinInspectArtifact(),
		s.toolBinListArtifacts(),
		// Defensive Patch & Regression Verification tools
		s.toolPatchCreateCandidate(),
		s.toolPatchVerifyCandidate(),
		s.toolPatchApplyBranch(),
		s.toolPatchListCandidates(),
		s.toolPatchListRuns(),
		// Threat-Intel Multi-Hop QA & Timeline tools
		s.toolIntelIngestDocument(),
		s.toolIntelSearchChunks(),
		s.toolIntelReadChunk(),
		s.toolIntelExtractToQuarantine(),
		s.toolIntelSaveTimeline(),
		// Tamper-Evident Audit Execution Proof tool
		s.toolProofGenerateReport(),
		// Incremental Cache, 3-Trial Benchmarks, Defensive Witness & Full-Repo Orchestration tools
		s.toolCachePlanDelta(),
		s.toolBenchmarkAggregateTrials(),
		s.toolWitnessVerifyFinding(),
		s.toolOrchestrateFullRepoAudit(),
	}
}

func analysisToolBindings() map[string][]string {
	return map[string][]string{
		"sast_detect_analyzers":       {"sast_auditor", "auto"},
		"sast_run_scan":               {"sast_auditor"},
		"sast_list_issues":            {"sast_auditor", "patch_engineer"},
		"sast_slice_code":             {"sast_auditor", "patch_engineer"},
		"sast_record_triage":          {"sast_auditor"},
		"sast_promote_finding":        {"sast_auditor"},
		"bin_inspect_artifact":        {"binary_triage_analyst"},
		"bin_list_artifacts":          {"binary_triage_analyst", "intel_analyst"},
		"patch_create_candidate":      {"patch_engineer"},
		"patch_verify_candidate":      {"patch_engineer"},
		"patch_apply_branch":          {"patch_engineer"},
		"patch_list_candidates":       {"patch_engineer", "auto"},
		"patch_list_runs":             {"patch_engineer"},
		"intel_ingest_document":       {"intel_analyst"},
		"intel_search_chunks":         {"intel_analyst"},
		"intel_read_chunk":            {"intel_analyst"},
		"intel_extract_to_quarantine": {"intel_analyst"},
		"intel_save_timeline":         {"intel_analyst"},
		"proof_generate_report":       {"auto", "sast_auditor", "patch_engineer"},
		"cache_plan_delta":            {"auto", "sast_auditor", "patch_engineer"},
		"benchmark_aggregate_trials":  {"auto", "sast_auditor"},
		"witness_verify_finding":      {"sast_auditor", "patch_engineer"},
		"orchestrate_full_repo_audit": {"auto", "sast_auditor"},
	}
}

func (s *Server) seedAnalysisTools() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	binds := analysisToolBindings()
	for _, t := range s.analysisTools() {
		schema, _ := json.Marshal(t.InputSchema())
		agents := binds[t.Name()]
		if agents == nil {
			agents = []string{}
		}
		bJSON, _ := json.Marshal(agents)
		_ = s.m.pg.SeedTool(t.Name(), t.Description(), schema, bJSON)
	}
}

// resolveAnalysisPath resolves a relative or absolute path strictly inside
// the configured workspace root (s.m.dir), enforcing canonical EvalSymlinks
// containment so analysis tools and APIs can never read or traverse arbitrary
// host files outside the workspace jail. Returns "" when rejected.
func (s *Server) resolveAnalysisPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	if s.m == nil || strings.TrimSpace(s.m.dir) == "" {
		return ""
	}
	base, err := filepath.Abs(filepath.Clean(s.m.dir))
	if err != nil {
		return ""
	}
	realBase, err := filepath.EvalSymlinks(base)
	if err != nil {
		realBase = base
	}
	var candidate string
	if filepath.IsAbs(p) {
		candidate = filepath.Clean(p)
	} else {
		candidate = filepath.Clean(filepath.Join(realBase, p))
	}
	if !isWithinRoot(realBase, candidate) {
		return ""
	}
	resolved, ok := resolveExistingOrParent(realBase, candidate)
	if !ok {
		return ""
	}
	return resolved
}

// ---- SAST tools ----

func (s *Server) toolSASTDetectAnalyzers() actool.CoreTool {
	return roTool("sast_detect_analyzers",
		"Probe installed enterprise SAST analyzers (Semgrep, CodeQL, gosec, Bandit, Cppcheck, clang-tidy, Trivy) and report versions.",
		objSchema(map[string]any{}),
		func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
			return jsonResult(map[string]any{"analyzers": sast.DetectAnalyzers(ctx)})
		})
}

func (s *Server) toolSASTRunScan() actool.CoreTool {
	return wrTool("sast_run_scan",
		"Run installed static analyzers against an authorized repository directory, normalize results into CWE-tagged SARIF findings, and persist the scan.",
		objSchema(map[string]any{
			"target_dir": strParam("Directory path to analyze (absolute or relative to workspace)"),
			"analyzers":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional list of analyzer IDs (semgrep, gosec, bandit, cppcheck, clang-tidy, trivy, codeql)"},
			"codeql_db":  strParam("Optional prebuilt CodeQL database path when running codeql"),
		}, "target_dir"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TargetDir string   `json:"target_dir"`
				Analyzers []string `json:"analyzers"`
				CodeQLDB  string   `json:"codeql_db"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			res, err := sast.RunScan(ctx, sast.ScanOptions{
				TargetDir: s.resolveAnalysisPath(a.TargetDir),
				Analyzers: a.Analyzers,
				CodeQLDB:  s.resolveAnalysisPath(a.CodeQLDB),
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if s.m != nil && s.m.pg != nil {
				scan, err := s.m.pg.SaveSASTScan(nil, res.TargetDir, "local_scan", a.Analyzers, res.AnalyzerRuns, res.Issues, "agent:sast_auditor")
				if err != nil {
					return actool.Errorf("save scan: " + err.Error()), nil
				}
				return jsonResult(map[string]any{"scan": scan, "issue_count": len(res.Issues)})
			}
			return jsonResult(res)
		})
}

func (s *Server) toolSASTListIssues() actool.CoreTool {
	return roTool("sast_list_issues",
		"List normalized SAST issues filtered by scan_id, severity, CWE, or triage_status.",
		objSchema(map[string]any{
			"scan_id":       map[string]any{"type": "integer", "description": "Optional SAST scan ID"},
			"severity":      strParam("Optional severity filter: critical|high|medium|low|info"),
			"cwe":           strParam("Optional CWE filter, e.g. CWE-89"),
			"triage_status": strParam("Optional status: open|confirmed|false_positive|needs_verification|patched"),
			"limit":         map[string]any{"type": "integer", "description": "Max issues to return (default 50)"},
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if s.m == nil || s.m.pg == nil {
				return actool.Errorf("database not initialized"), nil
			}
			var a struct {
				ScanID       int64  `json:"scan_id"`
				Severity     string `json:"severity"`
				CWE          string `json:"cwe"`
				TriageStatus string `json:"triage_status"`
				Limit        int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			if a.Limit <= 0 {
				a.Limit = 50
			}
			items, err := s.m.pg.ListSASTIssues(a.ScanID, a.Severity, a.CWE, a.TriageStatus, a.Limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"issues": items, "count": len(items)})
		})
}

func (s *Server) toolSASTSliceCode() actool.CoreTool {
	return roTool("sast_slice_code",
		"Extract a bounded, path-jailed source code window around a finding line along with the enclosing function name, cross-file callers, and prompt-injection taint check.",
		objSchema(map[string]any{
			"repo_root":       strParam("Repository root directory"),
			"file_path":       strParam("Relative path to source file inside repo_root"),
			"focus_line":      map[string]any{"type": "integer", "description": "1-indexed line number to center the slice on"},
			"before_lines":    map[string]any{"type": "integer", "description": "Lines before focus_line (default 25, max 120)"},
			"after_lines":     map[string]any{"type": "integer", "description": "Lines after focus_line (default 25, max 120)"},
			"include_callers": map[string]any{"type": "boolean", "description": "Include cross-file caller references for the enclosing function"},
		}, "repo_root", "file_path", "focus_line"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				RepoRoot       string `json:"repo_root"`
				FilePath       string `json:"file_path"`
				FocusLine      int    `json:"focus_line"`
				BeforeLines    int    `json:"before_lines"`
				AfterLines     int    `json:"after_lines"`
				IncludeCallers *bool  `json:"include_callers"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			inc := true
			if a.IncludeCallers != nil {
				inc = *a.IncludeCallers
			}
			slice, err := sast.SliceCodeContext(s.resolveAnalysisPath(a.RepoRoot), a.FilePath, a.FocusLine, a.BeforeLines, a.AfterLines, inc)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(slice)
		})
}

func (s *Server) toolSASTRecordTriage() actool.CoreTool {
	return wrTool("sast_record_triage",
		"Record a triage verdict (confirmed, false_positive, needs_verification, patched) and CWE rationale for a SAST issue.",
		objSchema(map[string]any{
			"issue_id":      map[string]any{"type": "integer", "description": "SAST issue ID"},
			"triage_status": map[string]any{"type": "string", "enum": []string{"open", "confirmed", "false_positive", "needs_verification", "patched"}},
			"triage_note":   strParam("Evidence-backed reasoning explaining the verdict"),
			"cwe":           strParam("Optional canonical CWE override, e.g. CWE-79"),
		}, "issue_id", "triage_status", "triage_note"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if s.m == nil || s.m.pg == nil {
				return actool.Errorf("database not initialized"), nil
			}
			var a struct {
				IssueID      int64  `json:"issue_id"`
				TriageStatus string `json:"triage_status"`
				TriageNote   string `json:"triage_note"`
				CWE          string `json:"cwe"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			rec, err := s.m.pg.UpdateSASTIssueTriage(a.IssueID, a.TriageStatus, a.TriageNote, "agent:sast_auditor", a.CWE)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(rec)
		})
}

func (s *Server) toolSASTPromoteFinding() actool.CoreTool {
	return wrTool("sast_promote_finding",
		"Promote a confirmed SAST issue into the global findings table so remediation, patching, and reporting track it.",
		objSchema(map[string]any{
			"issue_id": map[string]any{"type": "integer", "description": "Confirmed SAST issue ID"},
		}, "issue_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if s.m == nil || s.m.pg == nil {
				return actool.Errorf("database not initialized"), nil
			}
			var a struct {
				IssueID int64 `json:"issue_id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			fid, err := s.m.pg.PromoteSASTIssueToFinding(a.IssueID, "agent:sast_auditor")
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"issue_id": a.IssueID, "finding_id": fid})
		})
}

// ---- Defensive Binary Hardening & Forensics tools ----

func (s *Server) toolBinInspectArtifact() actool.CoreTool {
	return roTool("bin_inspect_artifact",
		"Statically inspect an ELF, PE, or Mach-O binary (read-only, never executes it) for hashes, section entropy, compiler mitigations (PIE/NX/RELRO/Canary/CFG/signing), imports, and IOC candidates.",
		objSchema(map[string]any{
			"file_path": strParam("Path to the binary artifact inside workspace or allowed root"),
		}, "file_path"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				FilePath string `json:"file_path"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			root := ""
			if s.m != nil {
				root = s.m.dir
			}
			rep, err := binforensics.InspectFile(s.resolveAnalysisPath(a.FilePath), root, binforensics.DefaultMaxFileBytes)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if s.m != nil && s.m.pg != nil {
				rec, err := s.m.pg.UpsertBinArtifact(nil, rep, "agent:binary_triage_analyst")
				if err != nil {
					return actool.Errorf("save artifact: " + err.Error()), nil
				}
				return jsonResult(rec)
			}
			return jsonResult(rep)
		})
}

func (s *Server) toolBinListArtifacts() actool.CoreTool {
	return roTool("bin_list_artifacts",
		"List previously inspected binary forensics artifacts with their SHA-256 hashes, hardening grades, and packing status.",
		objSchema(map[string]any{
			"limit": map[string]any{"type": "integer", "description": "Max records (default 30)"},
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if s.m == nil || s.m.pg == nil {
				return actool.Errorf("database not initialized"), nil
			}
			var a struct {
				Limit int `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			if a.Limit <= 0 {
				a.Limit = 30
			}
			items, err := s.m.pg.ListBinArtifacts(a.Limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"artifacts": items, "count": len(items)})
		})
}

// ---- Defensive Patch & Regression Verification tools ----

func (s *Server) toolPatchCreateCandidate() actool.CoreTool {
	return wrTool("patch_create_candidate",
		"Create and validate a minimal unified diff security patch candidate linked to a finding or SAST issue (does not modify the live repo).",
		objSchema(map[string]any{
			"title":         strParam("Concise patch title"),
			"rationale":     strParam("Root-cause explanation and why this fix prevents the flaw"),
			"repo_dir":      strParam("Target repository directory"),
			"unified_diff":  strParam("Standard unified diff (--- a/... +++ b/... @@ ... @@)"),
			"finding_id":    map[string]any{"type": "integer", "description": "Optional linked finding ID"},
			"sast_issue_id": map[string]any{"type": "integer", "description": "Optional linked SAST issue ID"},
			"test_command":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional allowlisted test argv, e.g. [\"go\",\"test\",\"./...\"]"},
		}, "title", "repo_dir", "unified_diff"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if s.m == nil || s.m.pg == nil {
				return actool.Errorf("database not initialized"), nil
			}
			var a struct {
				Title       string   `json:"title"`
				Rationale   string   `json:"rationale"`
				RepoDir     string   `json:"repo_dir"`
				UnifiedDiff string   `json:"unified_diff"`
				FindingID   *int64   `json:"finding_id"`
				SASTIssueID *int64   `json:"sast_issue_id"`
				TestCommand []string `json:"test_command"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			cand, err := s.m.pg.CreatePatchCandidate(db.PatchCandidateInput{
				FindingID:   a.FindingID,
				SASTIssueID: a.SASTIssueID,
				Title:       a.Title,
				Rationale:   a.Rationale,
				RepoDir:     s.resolveAnalysisPath(a.RepoDir),
				UnifiedDiff: a.UnifiedDiff,
				TestCommand: a.TestCommand,
				CreatedBy:   "agent:patch_engineer",
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(cand)
		})
}

func (s *Server) toolPatchVerifyCandidate() actool.CoreTool {
	return wrTool("patch_verify_candidate",
		"Apply a patch candidate inside an isolated git worktree (never mutating the live repo), execute allowlisted regression tests, and record pass@1 / regression-free status.",
		objSchema(map[string]any{
			"candidate_id": map[string]any{"type": "integer", "description": "Patch candidate ID"},
			"test_command": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional allowlisted test argv override"},
		}, "candidate_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if s.m == nil || s.m.pg == nil {
				return actool.Errorf("database not initialized"), nil
			}
			var a struct {
				CandidateID int64    `json:"candidate_id"`
				TestCommand []string `json:"test_command"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			cand, err := s.m.pg.GetPatchCandidate(a.CandidateID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			cmd := a.TestCommand
			if len(cmd) == 0 {
				cmd = cand.TestCommand
			}
			res, err := patch.VerifyPatch(ctx, patch.VerifyRequest{
				RepoDir:     cand.RepoDir,
				UnifiedDiff: cand.UnifiedDiff,
				TestArgv:    cmd,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			run, updated, err := s.m.pg.RecordPatchRun(cand.ID, res, "agent:patch_engineer")
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"run": run, "candidate": updated})
		})
}

func (s *Server) toolPatchApplyBranch() actool.CoreTool {
	return wrTool("patch_apply_branch",
		"Export an approved security patch candidate onto a brand-new local Git branch using an isolated worktree without modifying main or the live working tree.",
		objSchema(map[string]any{
			"candidate_id":   map[string]any{"type": "integer", "description": "Approved patch candidate ID"},
			"branch_name":    strParam("Optional new branch name (never main/master); auto-generated when omitted"),
			"base_ref":       strParam("Optional base Git ref to branch from (default: HEAD)"),
			"model_label":    strParam("Optional model label (e.g. gemini-helium or gemini-4-neon) included in auto-generated branch names"),
			"commit_message": strParam("Optional English commit message"),
		}, "candidate_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if s.m == nil || s.m.pg == nil {
				return actool.Errorf("database not initialized"), nil
			}
			var a struct {
				CandidateID   int64  `json:"candidate_id"`
				BranchName    string `json:"branch_name"`
				BaseRef       string `json:"base_ref"`
				ModelLabel    string `json:"model_label"`
				CommitMessage string `json:"commit_message"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			cand, err := s.m.pg.GetPatchCandidate(a.CandidateID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if cand.Status != "approved" {
				return actool.Errorf("patch candidate must be approved before exporting to a Git branch (current status: " + cand.Status + ")"), nil
			}
			branchName := buildPatchBranchName(cand, a.BranchName, a.ModelLabel)
			commitMsg := strings.TrimSpace(a.CommitMessage)
			if commitMsg == "" {
				commitMsg = "fix(security): " + cand.Title
			}
			res, err := patch.ApplyPatchToNewBranch(ctx, patch.ApplyBranchRequest{
				RepoDir:       cand.RepoDir,
				UnifiedDiff:   cand.UnifiedDiff,
				BaseRef:       a.BaseRef,
				BranchName:    branchName,
				CommitMessage: commitMsg,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			updated, err := s.m.pg.RecordPatchBranchExport(cand.ID, res)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"export": res, "candidate": updated})
		})
}

func (s *Server) toolPatchListCandidates() actool.CoreTool {
	return roTool("patch_list_candidates",
		"List defensive security patch candidates and their verification/approval states.",
		objSchema(map[string]any{
			"limit": map[string]any{"type": "integer", "description": "Max records (default 30)"},
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if s.m == nil || s.m.pg == nil {
				return actool.Errorf("database not initialized"), nil
			}
			var a struct {
				Limit int `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			items, err := s.m.pg.ListPatchCandidates(a.Limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"candidates": items, "count": len(items)})
		})
}

func (s *Server) toolPatchListRuns() actool.CoreTool {
	return roTool("patch_list_runs",
		"List historical isolated test/regression runs for a patch candidate.",
		objSchema(map[string]any{
			"candidate_id": map[string]any{"type": "integer", "description": "Patch candidate ID"},
		}, "candidate_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if s.m == nil || s.m.pg == nil {
				return actool.Errorf("database not initialized"), nil
			}
			var a struct {
				CandidateID int64 `json:"candidate_id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			runs, err := s.m.pg.ListPatchRuns(a.CandidateID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"runs": runs, "count": len(runs)})
		})
}

// ---- Threat-Intel Multi-Hop QA & Timeline tools ----

func (s *Server) toolIntelIngestDocument() actool.CoreTool {
	return wrTool("intel_ingest_document",
		"Ingest a long-form threat-intelligence advisory (Markdown, text, HTML, or JSON), split it into provenance-tracked chunks indexed for PostgreSQL full-text search, screen for prompt injection, and extract indicators.",
		objSchema(map[string]any{
			"title":      strParam("Document title"),
			"format":     map[string]any{"type": "string", "enum": []string{"markdown", "text", "html", "json"}},
			"source_uri": strParam("Optional source URL or reference identifier"),
			"content":    strParam("Full advisory text"),
		}, "title", "content"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if s.m == nil || s.m.pg == nil {
				return actool.Errorf("database not initialized"), nil
			}
			var a struct {
				Title     string `json:"title"`
				Format    string `json:"format"`
				SourceURI string `json:"source_uri"`
				Content   string `json:"content"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			ing, err := intelqa.IngestDocument(a.Title, a.Format, a.Content, intelqa.ChunkOptions{})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			rec, err := s.m.pg.SaveIntelDocument(ing, a.SourceURI, "agent:intel_analyst")
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(rec)
		})
}

func (s *Server) toolIntelSearchChunks() actool.CoreTool {
	return roTool("intel_search_chunks",
		"Search indexed threat-intel advisory chunks using PostgreSQL full-text search and return ranked evidence with exact [doc:X#chunk:Y] citations.",
		objSchema(map[string]any{
			"query":       strParam("Search query (keywords, CVE, actor, technique, or IOC)"),
			"document_id": map[string]any{"type": "integer", "description": "Optional document ID filter"},
			"limit":       map[string]any{"type": "integer", "description": "Max chunks to return (default 10)"},
		}, "query"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if s.m == nil || s.m.pg == nil {
				return actool.Errorf("database not initialized"), nil
			}
			var a struct {
				Query      string `json:"query"`
				DocumentID int64  `json:"document_id"`
				Limit      int    `json:"limit"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			chunks, err := s.m.pg.SearchIntelChunks(a.Query, a.DocumentID, a.Limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"chunks": chunks, "count": len(chunks)})
		})
}

func (s *Server) toolIntelReadChunk() actool.CoreTool {
	return roTool("intel_read_chunk",
		"Read one specific chunk by document_id and seq to verify exact provenance before citing [doc:X#chunk:Y].",
		objSchema(map[string]any{
			"document_id": map[string]any{"type": "integer", "description": "Document ID"},
			"seq":         map[string]any{"type": "integer", "description": "1-based chunk sequence number"},
		}, "document_id", "seq"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if s.m == nil || s.m.pg == nil {
				return actool.Errorf("database not initialized"), nil
			}
			var a struct {
				DocumentID int64 `json:"document_id"`
				Seq        int   `json:"seq"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			ch, err := s.m.pg.GetIntelChunk(a.DocumentID, a.Seq)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(ch)
		})
}

func (s *Server) toolIntelExtractToQuarantine() actool.CoreTool {
	return wrTool("intel_extract_to_quarantine",
		"Route extracted network/file IOCs (IP, domain, URL, hash) from an indexed advisory into ARTEX-Ultra's Threat Intelligence Hub indicator table under a registered source.",
		objSchema(map[string]any{
			"document_id": map[string]any{"type": "integer", "description": "Indexed threat-intel document ID"},
			"source_id":   map[string]any{"type": "integer", "description": "Registered security source ID in Threat Intel Hub"},
			"confidence":  map[string]any{"type": "number", "description": "Confidence score 0.1-1.0 (default 0.6)"},
		}, "document_id", "source_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if s.m == nil || s.m.pg == nil {
				return actool.Errorf("database not initialized"), nil
			}
			var a struct {
				DocumentID int64   `json:"document_id"`
				SourceID   int64   `json:"source_id"`
				Confidence float64 `json:"confidence"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			imported, skipped, err := importDocumentIOCsToHub(s.m.pg, a.DocumentID, a.SourceID, a.Confidence, "agent:intel_analyst")
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"imported": imported, "skipped": skipped})
		})
}

func (s *Server) toolIntelSaveTimeline() actool.CoreTool {
	return wrTool("intel_save_timeline",
		"Persist a chronologically sorted, source-cited threat timeline synthesized from indexed advisories.",
		objSchema(map[string]any{
			"title":        strParam("Timeline title"),
			"description":  strParam("Optional executive summary"),
			"document_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
			"events":       map[string]any{"type": "array", "description": "Chronological events with timestamp, summary, actors, techniques, and citations ([doc:X#chunk:Y])"},
		}, "title", "events"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if s.m == nil || s.m.pg == nil {
				return actool.Errorf("database not initialized"), nil
			}
			var a struct {
				Title       string                  `json:"title"`
				Description string                  `json:"description"`
				DocumentIDs []int64                 `json:"document_ids"`
				Events      []intelqa.TimelineEvent `json:"events"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			rec, err := s.m.pg.SaveIntelTimeline(a.Title, a.Description, a.DocumentIDs, a.Events, "agent:intel_analyst")
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(rec)
		})
}

// importDocumentIOCsToHub maps extracted advisory indicators into db.IndicatorInput
// records and imports them through the existing Threat Intelligence Hub pipeline.
func importDocumentIOCsToHub(pg *db.DB, docID, sourceID int64, confidence float64, actor string) (imported, skipped int, err error) {
	doc, err := pg.GetIntelDocument(docID)
	if err != nil {
		return 0, 0, err
	}
	if confidence <= 0 || confidence > 1 {
		confidence = 0.6
	}
	now := time.Now().UTC()
	var batch []db.IndicatorInput
	for _, ind := range doc.Indicators {
		var kind string
		switch ind.Type {
		case "ip":
			kind = db.IndicatorIPv4
		case "domain":
			kind = db.IndicatorDomain
		case "url":
			kind = db.IndicatorURL
		case "sha256", "sha1", "md5":
			kind = db.IndicatorHash
		default:
			skipped++
			continue
		}
		item := db.IndicatorInput{
			Type:       kind,
			Value:      ind.Value,
			Confidence: confidence,
			ValidFrom:  now,
			Tags:       []string{"intel-qa", "doc:" + strings.TrimSpace(doc.Title)},
		}
		if _, _, _, nerr := db.NormalizeIndicator(item); nerr != nil {
			skipped++
			continue
		}
		batch = append(batch, item)
	}
	if len(batch) == 0 {
		return 0, skipped, nil
	}
	n, err := pg.ImportIndicators(sourceID, batch, actor)
	return n, skipped, err
}

func (s *Server) toolProofGenerateReport() actool.CoreTool {
	return wrTool("proof_generate_report",
		"Build and persist a tamper-evident Audit Execution Proof and Capability Coverage certificate (SHA-256 signed) showing which framework modules executed, were skipped, or were not applicable, plus on-disk finding grounding and audit-chain verification.",
		objSchema(map[string]any{
			"project_name":         strParam("Human-readable project name for the execution proof certificate"),
			"repo_dir":             strParam("Optional repository path to verify Git commit SHA, clean working tree, binary count, and finding grounding"),
			"source_files_audited": map[string]any{"type": "integer", "description": "Optional count of production source files covered in this audit"},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if s.m == nil || s.m.pg == nil {
				return actool.Errorf("database not initialized"), nil
			}
			var a struct {
				ProjectName        string                 `json:"project_name"`
				RepoDir            string                 `json:"repo_dir"`
				SourceFilesAudited int                    `json:"source_files_audited"`
				Models             []proof.ModelTelemetry `json:"models"`
			}
			_ = json.Unmarshal(in, &a)
			rep, err := s.buildExecutionProofFromDB(ctx, s.m.pg, a.ProjectName, a.RepoDir, a.SourceFilesAudited, a.Models)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			rec, err := s.m.pg.SaveExecutionProof(rep, "agent:proof")
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{
				"record":          rec,
				"digest_verified": proof.VerifyProofDigest(rep),
			})
		})
}

func (s *Server) toolCachePlanDelta() actool.CoreTool {
	return wrTool("cache_plan_delta",
		"Plan an incremental content-hash delta audit (0 LLM calls on unchanged files) or an isolated 1..3 trial benchmark pass for any local repository without polluting the production incremental cache.",
		objSchema(map[string]any{
			"repo_dir":         strParam("Local repository directory path to hash and plan"),
			"mode":             strParam("Cache mode: incremental (default) or benchmark"),
			"trial_index":      map[string]any{"type": "integer", "description": "0 for incremental mode; 1..3 for benchmark mode"},
			"model":            strParam("Target model identifier (e.g. deepseek-flash, gemini-helium)"),
			"reasoning_effort": strParam("Optional reasoning effort (low, medium, high)"),
		}, "repo_dir", "model"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if s.m == nil || s.m.pg == nil {
				return actool.Errorf("database not initialized"), nil
			}
			var a cache.DeltaPlanRequest
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			a.RepoDir = s.resolveAnalysisPath(a.RepoDir)
			plan, err := cache.PlanDeltaAudit(ctx, a, func(_ context.Context, keys []string) (map[string]cache.CachedFileRecord, error) {
				return s.m.pg.LookupAuditFileCache(keys)
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(plan)
		})
}

func (s *Server) toolBenchmarkAggregateTrials() actool.CoreTool {
	return wrTool("benchmark_aggregate_trials",
		"List recorded benchmark trials (1..3 runs) and compute mean, standard deviation, min, and max metrics per (project, model) for public reporting.",
		objSchema(map[string]any{
			"project_name": strParam("Optional project name filter"),
			"model":        strParam("Optional model identifier filter"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if s.m == nil || s.m.pg == nil {
				return actool.Errorf("database not initialized"), nil
			}
			var a struct {
				ProjectName string `json:"project_name"`
				Model       string `json:"model"`
			}
			_ = json.Unmarshal(in, &a)
			recs, err := s.m.pg.ListBenchmarkTrials(a.ProjectName, a.Model, 100)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			type gk struct{ proj, sha, model, effort string }
			grouped := map[gk][]cache.BenchmarkTrialMetrics{}
			var order []gk
			for _, rec := range recs {
				k := gk{rec.Metrics.ProjectName, rec.Metrics.RepoCommitSHA, rec.Metrics.Model, rec.Metrics.ReasoningEffort}
				if _, ok := grouped[k]; !ok {
					order = append(order, k)
				}
				grouped[k] = append(grouped[k], rec.Metrics)
			}
			aggs := make([]*cache.BenchmarkAggregate, 0, len(order))
			for _, k := range order {
				if agg, aerr := cache.AggregateBenchmarkTrials(grouped[k]); aerr == nil {
					aggs = append(aggs, agg)
				}
			}
			return jsonResult(map[string]any{"trials": recs, "aggregates": aggs, "max_benchmark_trials": cache.MaxBenchmarkTrials})
		})
}

func (s *Server) toolWitnessVerifyFinding() actool.CoreTool {
	return wrTool("witness_verify_finding",
		"Safely verify a static security finding in an isolated temporary Git worktree by running a defensive security assertion test (Red -> Green verification) without mutating the base repository or contacting live targets.",
		objSchema(map[string]any{
			"repo_dir":         strParam("Local repository directory path"),
			"finding_ref":      strParam("Finding identifier (e.g. D1-01)"),
			"finding_title":    strParam("Plain-English finding summary"),
			"target_file_path": strParam("Optional relative path of the vulnerable source file"),
			"test_file_path":   strParam("Relative test filename to create inside the temporary worktree (e.g. auth_witness_test.go or auth.test.ts)"),
			"test_code":        strParam("Self-contained defensive unit test source code asserting the expected security invariant"),
			"unified_diff":     strParam("Optional candidate fix unified diff for full Red -> Green VERIFIED_FIXED proof"),
		}, "repo_dir", "test_file_path", "test_code"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if !witnessExecAllowed() {
				return actool.Errorf("witness code execution is disabled by default; set ARTEX_ALLOW_WITNESS_EXEC=true inside a sandboxed deployment to enable"), nil
			}
			var a struct {
				SASTIssueID    *int64   `json:"sast_issue_id"`
				RepoDir        string   `json:"repo_dir"`
				FindingRef     string   `json:"finding_ref"`
				FindingTitle   string   `json:"finding_title"`
				TargetFilePath string   `json:"target_file_path"`
				TestFilePath   string   `json:"test_file_path"`
				TestCode       string   `json:"test_code"`
				UnifiedDiff    string   `json:"unified_diff"`
				TestArgv       []string `json:"test_argv"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			resolvedRepo := s.resolveAnalysisPath(a.RepoDir)
			if resolvedRepo == "" {
				return actool.Errorf("repo_dir is outside the configured workspace jail"), nil
			}
			res, err := witness.RunWitness(ctx, witness.WitnessRequest{
				RepoDir:        resolvedRepo,
				FindingRef:     a.FindingRef,
				FindingTitle:   a.FindingTitle,
				TargetFilePath: a.TargetFilePath,
				TestFilePath:   a.TestFilePath,
				TestCode:       a.TestCode,
				UnifiedDiff:    a.UnifiedDiff,
				TestArgv:       a.TestArgv,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if s.m != nil && s.m.pg != nil {
				_, _ = s.m.pg.SaveWitnessRun(a.SASTIssueID, res, "agent:witness")
			}
			return jsonResult(res)
		})
}

