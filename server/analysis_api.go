package server

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/analysis/binforensics"
	"github.com/Autumn-27/artex/analysis/cache"
	"github.com/Autumn-27/artex/analysis/compliance"
	"github.com/Autumn-27/artex/analysis/intelqa"
	"github.com/Autumn-27/artex/analysis/patch"
	"github.com/Autumn-27/artex/analysis/proof"
	"github.com/Autumn-27/artex/analysis/sast"
	"github.com/Autumn-27/artex/analysis/witness"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/security/audit"
)

// registerAnalysisRoutes mounts the enterprise AppSec analysis module APIs
// under /api/v1/security/analysis/* so server/rbac.go automatically enforces:
//   - GET -> permRead
//   - POST/PUT/PATCH -> permSecurityWrite
//   - .../approve and .../reject -> permSecurityApprove
func (s *Server) registerAnalysisRoutes(mux *http.ServeMux) {
	// SAST & CWE
	mux.HandleFunc("GET /api/v1/security/analysis/sast/analyzers", s.analysisDetectAnalyzers)
	mux.HandleFunc("GET /api/v1/security/analysis/sast/scans", s.analysisListSASTScans)
	mux.HandleFunc("POST /api/v1/security/analysis/sast/scans", s.analysisRunSASTScan)
	mux.HandleFunc("POST /api/v1/security/analysis/sast/sarif", s.analysisImportSARIF)
	mux.HandleFunc("GET /api/v1/security/analysis/sast/issues", s.analysisListSASTIssues)
	mux.HandleFunc("POST /api/v1/security/analysis/sast/slice", s.analysisSliceCode)
	mux.HandleFunc("PATCH /api/v1/security/analysis/sast/issues/{id}/triage", s.analysisTriageSASTIssue)
	mux.HandleFunc("POST /api/v1/security/analysis/sast/issues/{id}/promote", s.analysisPromoteSASTIssue)

	// Defensive Binary Hardening & Forensics
	mux.HandleFunc("GET /api/v1/security/analysis/bin/artifacts", s.analysisListBinArtifacts)
	mux.HandleFunc("POST /api/v1/security/analysis/bin/inspect", s.analysisInspectBinary)

	// Defensive Patch Generation & Regression Verification
	mux.HandleFunc("GET /api/v1/security/analysis/patches", s.analysisListPatches)
	mux.HandleFunc("POST /api/v1/security/analysis/patches", s.analysisCreatePatch)
	mux.HandleFunc("POST /api/v1/security/analysis/patches/{id}/verify", s.analysisVerifyPatch)
	mux.HandleFunc("GET /api/v1/security/analysis/patches/{id}/runs", s.analysisListPatchRuns)
	mux.HandleFunc("POST /api/v1/security/analysis/patches/{id}/approve", s.analysisApprovePatch)
	mux.HandleFunc("POST /api/v1/security/analysis/patches/{id}/reject", s.analysisRejectPatch)
	mux.HandleFunc("POST /api/v1/security/analysis/patches/{id}/apply-branch", s.analysisApplyPatchBranch)

	// Long-Form Threat-Intel Multi-Hop QA & Timelines
	mux.HandleFunc("GET /api/v1/security/analysis/intel/documents", s.analysisListIntelDocs)
	mux.HandleFunc("POST /api/v1/security/analysis/intel/documents", s.analysisIngestIntelDoc)
	mux.HandleFunc("GET /api/v1/security/analysis/intel/search", s.analysisSearchIntelChunks)
	mux.HandleFunc("GET /api/v1/security/analysis/intel/documents/{id}/chunks/{seq}", s.analysisReadIntelChunk)
	mux.HandleFunc("POST /api/v1/security/analysis/intel/documents/{id}/extract-iocs", s.analysisExtractIntelIOCs)
	mux.HandleFunc("GET /api/v1/security/analysis/intel/timelines", s.analysisListIntelTimelines)
	mux.HandleFunc("POST /api/v1/security/analysis/intel/timelines", s.analysisCreateIntelTimeline)
	mux.HandleFunc("POST /api/v1/security/analysis/intel/verify-citations", s.analysisVerifyCitations)

	// Compliance, OWASP ASVS / CWE Top 25 Posture & CycloneDX 1.5 SBOM
	mux.HandleFunc("GET /api/v1/security/analysis/compliance/posture", s.analysisCompliancePosture)
	mux.HandleFunc("GET /api/v1/security/analysis/compliance/sboms", s.analysisListSBOMs)
	mux.HandleFunc("POST /api/v1/security/analysis/compliance/sboms/generate", s.analysisGenerateSBOM)
	mux.HandleFunc("POST /api/v1/security/analysis/compliance/sboms/import", s.analysisImportSBOM)

	// Tamper-Evident Audit Execution Proofs & Capability Coverage
	mux.HandleFunc("GET /api/v1/security/analysis/proofs", s.analysisListExecutionProofs)
	mux.HandleFunc("POST /api/v1/security/analysis/proofs/generate", s.analysisGenerateExecutionProof)
	mux.HandleFunc("GET /api/v1/security/analysis/proofs/{id}", s.analysisGetExecutionProof)

	// Incremental Content-Hash Audit Cache & Multi-Trial Benchmarks (1..3 runs)
	mux.HandleFunc("GET /api/v1/security/analysis/cache/stats", s.analysisCacheStats)
	mux.HandleFunc("POST /api/v1/security/analysis/cache/plan", s.analysisCachePlanDelta)
	mux.HandleFunc("GET /api/v1/security/analysis/benchmarks", s.analysisListBenchmarks)
	mux.HandleFunc("POST /api/v1/security/analysis/benchmarks", s.analysisSaveBenchmarkTrial)

	// Safe Defensive Witness Test Verification (Red -> Green False-Positive Filter)
	mux.HandleFunc("GET /api/v1/security/analysis/witness", s.analysisListWitnessRuns)
	mux.HandleFunc("POST /api/v1/security/analysis/witness/run", s.analysisRunWitness)

	// Native End-to-End Repository Audit Orchestrator
	s.registerOrchestrationRoutes(mux)
}

func (s *Server) auditAnalysisEvent(r *http.Request, module, action string, attrs map[string]any) {
	rec := s.auditFor()
	if rec == nil {
		return
	}
	if attrs == nil {
		attrs = map[string]any{}
	}
	attrs["module"] = module
	attrs["action"] = action
	attrs["actor"] = securityActor(r)
	rec.Emit(r.Context(), &audit.Event{
		TraceID:    audit.TraceFrom(r.Context()),
		Agent:      "analysis:" + module,
		Type:       audit.TypeToolCompleted,
		Severity:   audit.SeverityInfo,
		Attributes: attrs,
	})
}

// ---- SAST handlers ----

func (s *Server) analysisDetectAnalyzers(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"analyzers": sast.DetectAnalyzers(r.Context())})
}

func (s *Server) analysisListSASTScans(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	scans, err := pg.ListSASTScans(limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"scans": scans})
}

func (s *Server) analysisRunSASTScan(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		TaskID    *int64   `json:"task_id"`
		TargetDir string   `json:"target_dir"`
		Analyzers []string `json:"analyzers"`
		CodeQLDB  string   `json:"codeql_db"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	res, err := sast.RunScan(r.Context(), sast.ScanOptions{
		TargetDir: s.resolveAnalysisPath(req.TargetDir),
		Analyzers: req.Analyzers,
		CodeQLDB:  s.resolveAnalysisPath(req.CodeQLDB),
	})
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	scan, err := pg.SaveSASTScan(req.TaskID, res.TargetDir, "local_scan", req.Analyzers, res.AnalyzerRuns, res.Issues, securityActor(r))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.auditAnalysisEvent(r, "sast", "run_scan", map[string]any{"scan_id": scan.ID, "issues": len(res.Issues)})
	writeJSON(w, 201, map[string]any{"scan": scan, "issues": res.Issues})
}

func (s *Server) analysisImportSARIF(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		TaskID    *int64 `json:"task_id"`
		TargetDir string `json:"target_dir"`
		ToolName  string `json:"tool_name"`
		SARIF     string `json:"sarif"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	issues, err := sast.ParseSARIF([]byte(req.SARIF), req.ToolName)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	tool := strings.TrimSpace(req.ToolName)
	if tool == "" && len(issues) > 0 {
		tool = issues[0].Tool
	}
	if tool == "" {
		tool = "sarif"
	}
	runs := []sast.AnalyzerRun{{Analyzer: tool, Status: "succeeded", IssueCount: len(issues)}}
	scan, err := pg.SaveSASTScan(req.TaskID, strings.TrimSpace(req.TargetDir), "sarif_import", []string{tool}, runs, issues, securityActor(r))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.auditAnalysisEvent(r, "sast", "import_sarif", map[string]any{"scan_id": scan.ID, "issues": len(issues)})
	writeJSON(w, 201, map[string]any{"scan": scan, "issues": issues})
}

func (s *Server) analysisListSASTIssues(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	q := r.URL.Query()
	scanID, _ := strconv.ParseInt(q.Get("scan_id"), 10, 64)
	limit, _ := strconv.Atoi(q.Get("limit"))
	issues, err := pg.ListSASTIssues(scanID, q.Get("severity"), q.Get("cwe"), q.Get("triage_status"), limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"issues": issues})
}

func (s *Server) analysisSliceCode(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RepoRoot       string `json:"repo_root"`
		FilePath       string `json:"file_path"`
		FocusLine      int    `json:"focus_line"`
		BeforeLines    int    `json:"before_lines"`
		AfterLines     int    `json:"after_lines"`
		IncludeCallers *bool  `json:"include_callers"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	inc := true
	if req.IncludeCallers != nil {
		inc = *req.IncludeCallers
	}
	slice, err := sast.SliceCodeContext(s.resolveAnalysisPath(req.RepoRoot), req.FilePath, req.FocusLine, req.BeforeLines, req.AfterLines, inc)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, slice)
}

func (s *Server) analysisTriageSASTIssue(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad issue id")
		return
	}
	var req struct {
		TriageStatus string `json:"triage_status"`
		TriageNote   string `json:"triage_note"`
		CWE          string `json:"cwe"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	rec, err := pg.UpdateSASTIssueTriage(id, req.TriageStatus, req.TriageNote, securityActor(r), req.CWE)
	switch {
	case errors.Is(err, db.ErrAnalysisNotFound):
		writeErr(w, 404, "sast issue not found")
		return
	case errors.Is(err, db.ErrAnalysisInvalidState):
		writeErr(w, 400, err.Error())
		return
	case err != nil:
		writeErr(w, 500, err.Error())
		return
	}
	s.auditAnalysisEvent(r, "sast", "triage_issue", map[string]any{"issue_id": id, "status": rec.TriageStatus})
	writeJSON(w, 200, rec)
}

func (s *Server) analysisPromoteSASTIssue(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad issue id")
		return
	}
	fid, err := pg.PromoteSASTIssueToFinding(id, securityActor(r))
	if errors.Is(err, db.ErrAnalysisNotFound) {
		writeErr(w, 404, "sast issue not found")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.auditAnalysisEvent(r, "sast", "promote_finding", map[string]any{"issue_id": id, "finding_id": fid})
	writeJSON(w, 200, map[string]any{"issue_id": id, "finding_id": fid})
}

// ---- Binary Forensics handlers ----

func (s *Server) analysisListBinArtifacts(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	items, err := pg.ListBinArtifacts(limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"artifacts": items})
}

func (s *Server) analysisInspectBinary(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		TaskID        *int64 `json:"task_id"`
		FilePath      string `json:"file_path"`
		FileName      string `json:"file_name"`
		ContentBase64 string `json:"content_base64"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	var rep *binforensics.ArtifactReport
	var err error
	if strings.TrimSpace(req.ContentBase64) != "" {
		raw, derr := base64.StdEncoding.DecodeString(strings.TrimSpace(req.ContentBase64))
		if derr != nil {
			writeErr(w, 400, "invalid base64 payload: "+derr.Error())
			return
		}
		rep, err = binforensics.InspectBytes(req.FileName, raw)
	} else {
		root := ""
		if s.m != nil {
			root = s.m.dir
		}
		rep, err = binforensics.InspectFile(s.resolveAnalysisPath(req.FilePath), root, binforensics.DefaultMaxFileBytes)
	}
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	rec, err := pg.UpsertBinArtifact(req.TaskID, rep, securityActor(r))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.auditAnalysisEvent(r, "binforensics", "inspect_artifact", map[string]any{"artifact_id": rec.ID, "sha256": rec.SHA256, "grade": rec.HardeningGrade})
	writeJSON(w, 201, rec)
}

// ---- Patch & Regression handlers ----

func (s *Server) analysisListPatches(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	items, err := pg.ListPatchCandidates(limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"candidates": items})
}

func (s *Server) analysisCreatePatch(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		FindingID   *int64   `json:"finding_id"`
		SASTIssueID *int64   `json:"sast_issue_id"`
		Title       string   `json:"title"`
		Rationale   string   `json:"rationale"`
		RepoDir     string   `json:"repo_dir"`
		UnifiedDiff string   `json:"unified_diff"`
		TestCommand []string `json:"test_command"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	cand, err := pg.CreatePatchCandidate(db.PatchCandidateInput{
		FindingID:   req.FindingID,
		SASTIssueID: req.SASTIssueID,
		Title:       req.Title,
		Rationale:   req.Rationale,
		RepoDir:     s.resolveAnalysisPath(req.RepoDir),
		UnifiedDiff: req.UnifiedDiff,
		TestCommand: req.TestCommand,
		CreatedBy:   securityActor(r),
	})
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	s.auditAnalysisEvent(r, "patch", "create_candidate", map[string]any{"candidate_id": cand.ID, "diff_hash": cand.DiffHash})
	writeJSON(w, 201, cand)
}

func (s *Server) analysisVerifyPatch(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad patch id")
		return
	}
	cand, err := pg.GetPatchCandidate(id)
	if errors.Is(err, db.ErrAnalysisNotFound) {
		writeErr(w, 404, "patch candidate not found")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	var req struct {
		TestCommand []string `json:"test_command"`
	}
	_ = decode(r, &req)
	cmd := req.TestCommand
	if len(cmd) == 0 {
		cmd = cand.TestCommand
	}
	res, err := patch.VerifyPatch(r.Context(), patch.VerifyRequest{
		RepoDir:     cand.RepoDir,
		UnifiedDiff: cand.UnifiedDiff,
		TestArgv:    cmd,
	})
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	run, updated, err := pg.RecordPatchRun(cand.ID, res, securityActor(r))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.auditAnalysisEvent(r, "patch", "verify_candidate", map[string]any{
		"candidate_id": cand.ID, "applied": res.Applied, "tests_passed": res.TestsPassed, "regression_free": res.RegressionFree,
	})
	writeJSON(w, 200, map[string]any{"run": run, "candidate": updated})
}

func (s *Server) analysisListPatchRuns(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad patch id")
		return
	}
	runs, err := pg.ListPatchRuns(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"runs": runs})
}

func (s *Server) analysisApprovePatch(w http.ResponseWriter, r *http.Request) {
	s.decidePatchHTTP(w, r, true)
}

func (s *Server) analysisRejectPatch(w http.ResponseWriter, r *http.Request) {
	s.decidePatchHTTP(w, r, false)
}

func (s *Server) decidePatchHTTP(w http.ResponseWriter, r *http.Request, approve bool) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad patch id")
		return
	}
	var req struct {
		Note string `json:"note"`
	}
	_ = decode(r, &req)
	cand, err := pg.DecidePatchCandidate(id, approve, req.Note, securityActor(r))
	if errors.Is(err, db.ErrAnalysisNotFound) {
		writeErr(w, 404, "patch candidate not found")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	action := "reject_candidate"
	if approve {
		action = "approve_candidate"
	}
	s.auditAnalysisEvent(r, "patch", action, map[string]any{"candidate_id": id, "status": cand.Status})
	writeJSON(w, 200, cand)
}

func buildPatchBranchName(cand *db.PatchCandidate, requested, modelLabel string) string {
	if s := strings.TrimSpace(requested); s != "" {
		return s
	}
	idStr := strconv.FormatInt(cand.ID, 10)
	if m := strings.TrimSpace(modelLabel); m != "" {
		return "artex/patch/" + patch.SanitizeBranchSlug(m) + "/patch-" + idStr
	}
	return "artex/patch/patch-" + idStr + "-" + patch.SanitizeBranchSlug(cand.Title)
}

func (s *Server) analysisApplyPatchBranch(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad patch id")
		return
	}
	cand, err := pg.GetPatchCandidate(id)
	if errors.Is(err, db.ErrAnalysisNotFound) {
		writeErr(w, 404, "patch candidate not found")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if cand.Status != "approved" {
		writeErr(w, 409, "patch candidate must be approved before exporting to a Git branch")
		return
	}
	var req struct {
		BranchName    string `json:"branch_name"`
		BaseRef       string `json:"base_ref"`
		ModelLabel    string `json:"model_label"`
		CommitMessage string `json:"commit_message"`
	}
	_ = decode(r, &req)
	branchName := buildPatchBranchName(cand, req.BranchName, req.ModelLabel)
	commitMsg := strings.TrimSpace(req.CommitMessage)
	if commitMsg == "" {
		commitMsg = "fix(security): " + cand.Title
	}
	res, err := patch.ApplyPatchToNewBranch(r.Context(), patch.ApplyBranchRequest{
		RepoDir:       cand.RepoDir,
		UnifiedDiff:   cand.UnifiedDiff,
		BaseRef:       req.BaseRef,
		BranchName:    branchName,
		CommitMessage: commitMsg,
	})
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	updated, err := pg.RecordPatchBranchExport(cand.ID, res)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.auditAnalysisEvent(r, "patch", "apply_branch", map[string]any{
		"candidate_id": cand.ID,
		"branch_name":  res.BranchName,
		"base_ref":     res.BaseRef,
		"commit_sha":   res.CommitSHA,
	})
	writeJSON(w, 200, map[string]any{"export": res, "candidate": updated})
}

// ---- Threat-Intel Multi-Hop QA & Timelines handlers ----

func (s *Server) analysisListIntelDocs(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	docs, err := pg.ListIntelDocuments(limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"documents": docs})
}

func (s *Server) analysisIngestIntelDoc(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Title        string `json:"title"`
		Format       string `json:"format"`
		SourceURI    string `json:"source_uri"`
		Content      string `json:"content"`
		TargetChars  int    `json:"target_chars"`
		OverlapChars int    `json:"overlap_chars"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	ing, err := intelqa.IngestDocument(req.Title, req.Format, req.Content, intelqa.ChunkOptions{
		TargetChars:  req.TargetChars,
		OverlapChars: req.OverlapChars,
	})
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	doc, err := pg.SaveIntelDocument(ing, req.SourceURI, securityActor(r))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.auditAnalysisEvent(r, "intelqa", "ingest_document", map[string]any{"document_id": doc.ID, "chunks": doc.ChunkCount, "tainted": doc.TaintedChunks})
	writeJSON(w, 201, doc)
}

func (s *Server) analysisSearchIntelChunks(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	q := r.URL.Query()
	query := strings.TrimSpace(q.Get("q"))
	if query == "" {
		writeErr(w, 400, "query parameter q is required")
		return
	}
	docID, _ := strconv.ParseInt(q.Get("document_id"), 10, 64)
	limit, _ := strconv.Atoi(q.Get("limit"))
	chunks, err := pg.SearchIntelChunks(query, docID, limit)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"chunks": chunks})
}

func (s *Server) analysisReadIntelChunk(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	docID, ok := pathInt(r, "id")
	if !ok || docID <= 0 {
		writeErr(w, 400, "bad document id")
		return
	}
	seq64, ok := pathInt(r, "seq")
	if !ok || seq64 <= 0 {
		writeErr(w, 400, "bad chunk seq")
		return
	}
	ch, err := pg.GetIntelChunk(docID, int(seq64))
	if errors.Is(err, db.ErrAnalysisNotFound) {
		writeErr(w, 404, "chunk not found")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, ch)
}

func (s *Server) analysisExtractIntelIOCs(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	docID, ok := pathInt(r, "id")
	if !ok || docID <= 0 {
		writeErr(w, 400, "bad document id")
		return
	}
	var req struct {
		SourceID   int64   `json:"source_id"`
		Confidence float64 `json:"confidence"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if req.SourceID <= 0 {
		writeErr(w, 400, "source_id is required")
		return
	}
	imported, skipped, err := importDocumentIOCsToHub(pg, docID, req.SourceID, req.Confidence, securityActor(r))
	if errors.Is(err, db.ErrAnalysisNotFound) {
		writeErr(w, 404, "document not found")
		return
	}
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	s.auditAnalysisEvent(r, "intelqa", "extract_iocs", map[string]any{"document_id": docID, "source_id": req.SourceID, "imported": imported})
	writeJSON(w, 200, map[string]any{"imported": imported, "skipped": skipped})
}

func (s *Server) analysisListIntelTimelines(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	items, err := pg.ListIntelTimelines(limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"timelines": items})
}

func (s *Server) analysisCreateIntelTimeline(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Title       string                  `json:"title"`
		Description string                  `json:"description"`
		DocumentIDs []int64                 `json:"document_ids"`
		Events      []intelqa.TimelineEvent `json:"events"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	rec, err := pg.SaveIntelTimeline(req.Title, req.Description, req.DocumentIDs, req.Events, securityActor(r))
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	s.auditAnalysisEvent(r, "intelqa", "create_timeline", map[string]any{"timeline_id": rec.ID, "events": len(rec.Events)})
	writeJSON(w, 201, rec)
}

func (s *Server) analysisVerifyCitations(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Answer string `json:"answer"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	refs, err := pg.ExistingIntelChunkRefs()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	auditRes := intelqa.VerifyCitations(req.Answer, refs)
	writeJSON(w, 200, auditRes)
}

// ---- Compliance, OWASP ASVS & CycloneDX SBOM handlers ----

func (s *Server) analysisCompliancePosture(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	issues, err := pg.ListSASTIssues(0, "", "", "", 500)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	artifacts, err := pg.ListBinArtifacts(100)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	patches, err := pg.ListPatchCandidates(100)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	sboms, _ := pg.ListSBOMs(1)

	in := compliance.PostureInput{
		ProjectName: strings.TrimSpace(r.URL.Query().Get("project")),
	}
	for _, iss := range issues {
		in.Issues = append(in.Issues, compliance.IssueInput{
			CWE: iss.CWE, Severity: iss.Severity, TriageStatus: iss.TriageStatus,
		})
	}
	for _, art := range artifacts {
		in.Artifacts = append(in.Artifacts, compliance.ArtifactInput{
			FileName: art.FileName, HardeningScore: art.HardeningScore,
			HardeningGrade: art.HardeningGrade, PackedSuspected: art.PackedSuspected,
		})
	}
	for _, p := range patches {
		in.Patches = append(in.Patches, compliance.PatchInput{
			Status: p.Status, FirstAttemptPass: p.FirstAttemptPass, RegressionFree: p.RegressionFree,
		})
	}
	if len(sboms) > 0 {
		sum := sboms[0].Summary
		in.SBOM = &sum
	}

	rep := compliance.EvaluatePosture(in)
	if strings.EqualFold(r.URL.Query().Get("format"), "markdown") {
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="artex-appsec-posture.md"`)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(compliance.RenderMarkdownReport(rep)))
		return
	}
	writeJSON(w, 200, map[string]any{
		"report":   rep,
		"markdown": compliance.RenderMarkdownReport(rep),
	})
}

func (s *Server) analysisListSBOMs(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	items, err := pg.ListSBOMs(limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"sboms": items})
}

func (s *Server) analysisGenerateSBOM(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		RepoDir     string `json:"repo_dir"`
		ProjectName string `json:"project_name"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	resolved := s.resolveAnalysisPath(req.RepoDir)
	bom, sum, err := compliance.GenerateCycloneDX(resolved, req.ProjectName)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	rec, err := pg.SaveSBOM("generated", resolved, bom, sum, securityActor(r))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.auditAnalysisEvent(r, "compliance", "generate_sbom", map[string]any{"sbom_id": rec.ID, "components": rec.ComponentCount})
	writeJSON(w, 201, rec)
}

func (s *Server) analysisImportSBOM(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		SBOM string `json:"sbom"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	bom, sum, err := compliance.ParseCycloneDX([]byte(req.SBOM))
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	rec, err := pg.SaveSBOM("imported", "", bom, sum, securityActor(r))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.auditAnalysisEvent(r, "compliance", "import_sbom", map[string]any{"sbom_id": rec.ID, "components": rec.ComponentCount})
	writeJSON(w, 201, rec)
}

// ---- Tamper-Evident Audit Execution Proof handlers ----

func (s *Server) buildExecutionProofFromDB(ctx context.Context, pg *db.DB, projectName, repoDir string, filesAudited int, models []proof.ModelTelemetry) (*proof.ExecutionProofReport, error) {
	scans, err := pg.ListSASTScans(100)
	if err != nil {
		return nil, err
	}
	issues, err := pg.ListSASTIssues(0, "", "", "", 500)
	if err != nil {
		return nil, err
	}
	artifacts, err := pg.ListBinArtifacts(100)
	if err != nil {
		return nil, err
	}
	patches, err := pg.ListPatchCandidates(100)
	if err != nil {
		return nil, err
	}
	patchRuns, _ := pg.CountPatchRuns()
	intelDocs, _ := pg.ListIntelDocuments(100)
	intelTimelines, _ := pg.ListIntelTimelines(100)
	sboms, _ := pg.ListSBOMs(10)

	// Probe installed SAST analyzers and collect analyzers that actually ran.
	var installedAnalyzers []string
	for _, a := range sast.DetectAnalyzers(ctx) {
		if a.Installed {
			installedAnalyzers = append(installedAnalyzers, a.ID)
		}
	}
	execSet := map[string]bool{}
	var executedAnalyzers []string
	for _, sc := range scans {
		for _, a := range sc.Analyzers {
			if !execSet[a] {
				execSet[a] = true
				executedAnalyzers = append(executedAnalyzers, a)
			}
		}
	}

	// Evaluate compliance posture snapshot from the same records.
	pin := compliance.PostureInput{ProjectName: projectName}
	var claims []proof.FindingClaim
	for _, iss := range issues {
		pin.Issues = append(pin.Issues, compliance.IssueInput{
			CWE: iss.CWE, Severity: iss.Severity, TriageStatus: iss.TriageStatus,
		})
		claims = append(claims, proof.FindingClaim{
			ID:        strconv.FormatInt(iss.ID, 10),
			Title:     iss.Message,
			FilePath:  iss.FilePath,
			StartLine: iss.StartLine,
		})
	}
	for _, art := range artifacts {
		pin.Artifacts = append(pin.Artifacts, compliance.ArtifactInput{
			FileName: art.FileName, HardeningScore: art.HardeningScore,
			HardeningGrade: art.HardeningGrade, PackedSuspected: art.PackedSuspected,
		})
	}
	var patchProofs []proof.PatchBranchProof
	for _, p := range patches {
		pin.Patches = append(pin.Patches, compliance.PatchInput{
			Status: p.Status, FirstAttemptPass: p.FirstAttemptPass, RegressionFree: p.RegressionFree,
		})
		patchProofs = append(patchProofs, proof.PatchBranchProof{
			CandidateID:    p.ID,
			Title:          p.Title,
			Status:         p.Status,
			FirstPass:      p.FirstAttemptPass,
			RegressionFree: p.RegressionFree,
			AppliedBranch:  p.AppliedBranch,
			CommitSHA:      p.AppliedCommitSHA,
			BaseRef:        p.AppliedBaseRef,
		})
	}
	sbomCompCount := 0
	if len(sboms) > 0 {
		sum := sboms[0].Summary
		pin.SBOM = &sum
		sbomCompCount = sboms[0].ComponentCount
	}
	posture := compliance.EvaluatePosture(pin)

	// Verify immutable security audit hash-chain directly from PostgreSQL.
	chainVerified := false
	chainCount := 0
	if ver, verr := pg.VerifySecurityChain(100000); verr == nil {
		chainVerified = ver.Valid
		chainCount = ver.Checked
	}

	// Summarize recorded defensive witness runs so Execution Proofs show true-positive rates.
	witnessRecs, _ := pg.ListWitnessRuns(200)
	witnessRaw := make([]witness.WitnessResult, 0, len(witnessRecs))
	for _, wr := range witnessRecs {
		witnessRaw = append(witnessRaw, wr.Result)
	}
	wSum := witness.SummarizeWitnessResults(witnessRaw)

	resolvedDir := s.resolveAnalysisPath(repoDir)
	return proof.BuildExecutionProof(ctx, proof.ProofInput{
		ProjectName:            projectName,
		RepoDir:                resolvedDir,
		SourceFilesAudited:     filesAudited,
		InstalledAnalyzers:     installedAnalyzers,
		ExecutedAnalyzers:      executedAnalyzers,
		SASTScanCount:          len(scans),
		SASTIssueCount:         len(issues),
		BinArtifactCount:       len(artifacts),
		PatchCandidates:        patchProofs,
		PatchRunCount:          patchRuns,
		IntelDocCount:          len(intelDocs),
		IntelTimelineCount:     len(intelTimelines),
		SBOMCount:              len(sboms),
		SBOMComponentCount:     sbomCompCount,
		ComplianceScore:        posture.OverallScore,
		ComplianceGate:         posture.Gate.Verdict,
		ComplianceReportHash:   posture.ReportSHA256,
		AuditChainEventCount:   chainCount,
		AuditChainVerified:     chainVerified,
		WitnessEvaluated:       wSum.TotalEvaluated,
		WitnessConfirmed:       wSum.ConfirmedCount,
		WitnessVerifiedFixed:   wSum.VerifiedFixedCount,
		WitnessDismissed:       wSum.DismissedCount,
		WitnessTruePositivePct: wSum.TruePositiveRatePct,
		Findings:               claims,
		Models:                 models,
	}), nil
}

func (s *Server) analysisListExecutionProofs(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	items, err := pg.ListExecutionProofs(limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"proofs": items})
}

func (s *Server) analysisGenerateExecutionProof(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		ProjectName        string                 `json:"project_name"`
		RepoDir            string                 `json:"repo_dir"`
		SourceFilesAudited int                    `json:"source_files_audited"`
		Models             []proof.ModelTelemetry `json:"models"`
	}
	_ = decode(r, &req)

	rep, err := s.buildExecutionProofFromDB(r.Context(), pg, req.ProjectName, req.RepoDir, req.SourceFilesAudited, req.Models)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	rec, err := pg.SaveExecutionProof(rep, securityActor(r))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.auditAnalysisEvent(r, "proof", "generate_execution_proof", map[string]any{
		"proof_id":      rec.ID,
		"proof_sha256":  rec.ProofSHA256,
		"executed":      rec.ExecutedCount,
		"applicable":    rec.ApplicableCount,
		"grounding_pct": rec.GroundingPct,
	})
	writeJSON(w, 201, map[string]any{
		"record":          rec,
		"markdown":        proof.RenderProofMarkdown(rep),
		"digest_verified": proof.VerifyProofDigest(rep),
	})
}

func (s *Server) analysisGetExecutionProof(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad proof id")
		return
	}
	rec, err := pg.GetExecutionProof(id)
	if errors.Is(err, db.ErrAnalysisNotFound) {
		writeErr(w, 404, "execution proof not found")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if strings.EqualFold(r.URL.Query().Get("format"), "markdown") {
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="artex-execution-proof.md"`)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(proof.RenderProofMarkdown(&rec.Report)))
		return
	}
	writeJSON(w, 200, map[string]any{
		"record":          rec,
		"markdown":        proof.RenderProofMarkdown(&rec.Report),
		"digest_verified": proof.VerifyProofDigest(&rec.Report),
	})
}

// ---- Incremental Cache & 1..3 Trial Benchmark handlers ----

func (s *Server) analysisCacheStats(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	st, err := pg.GetAuditCacheStats()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"stats": st, "max_benchmark_trials": cache.MaxBenchmarkTrials})
}

func (s *Server) analysisCachePlanDelta(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req cache.DeltaPlanRequest
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	req.RepoDir = s.resolveAnalysisPath(req.RepoDir)
	plan, err := cache.PlanDeltaAudit(r.Context(), req, func(_ context.Context, keys []string) (map[string]cache.CachedFileRecord, error) {
		return pg.LookupAuditFileCache(keys)
	})
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	s.auditAnalysisEvent(r, "cache", "plan_delta", map[string]any{
		"mode":        plan.Mode,
		"trial_index": plan.TrialIndex,
		"model":       plan.Model,
		"total_files": plan.TotalFiles,
		"cache_hits":  plan.HitCount,
		"misses":      plan.MissCount,
	})
	writeJSON(w, 200, plan)
}

func (s *Server) analysisListBenchmarks(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	recs, err := pg.ListBenchmarkTrials(q.Get("project_name"), q.Get("model"), limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// Group trials by (project_name, repo_commit_sha, model, reasoning_effort) for 1..3 trial averages.
	type groupKey struct{ proj, sha, model, effort string }
	grouped := map[groupKey][]cache.BenchmarkTrialMetrics{}
	var order []groupKey
	for _, rec := range recs {
		k := groupKey{rec.Metrics.ProjectName, rec.Metrics.RepoCommitSHA, rec.Metrics.Model, rec.Metrics.ReasoningEffort}
		if _, ok := grouped[k]; !ok {
			order = append(order, k)
		}
		grouped[k] = append(grouped[k], rec.Metrics)
	}
	aggregates := make([]*cache.BenchmarkAggregate, 0, len(order))
	for _, k := range order {
		if agg, aerr := cache.AggregateBenchmarkTrials(grouped[k]); aerr == nil {
			aggregates = append(aggregates, agg)
		}
	}
	writeJSON(w, 200, map[string]any{
		"trials":               recs,
		"aggregates":           aggregates,
		"max_benchmark_trials": cache.MaxBenchmarkTrials,
	})
}

func (s *Server) analysisSaveBenchmarkTrial(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var tr cache.BenchmarkTrialMetrics
	if err := decode(r, &tr); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	rec, err := pg.SaveBenchmarkTrial(tr, securityActor(r))
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	s.auditAnalysisEvent(r, "benchmark", "save_trial", map[string]any{
		"project":     tr.ProjectName,
		"model":       tr.Model,
		"trial_index": tr.TrialIndex,
		"findings":    tr.FindingsCount,
		"cost_usd":    tr.CostUSD,
	})
	writeJSON(w, 201, rec)
}

// ---- Safe Defensive Witness Verification handlers ----

func (s *Server) analysisListWitnessRuns(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	recs, err := pg.ListWitnessRuns(limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	raw := make([]witness.WitnessResult, 0, len(recs))
	for _, rec := range recs {
		raw = append(raw, rec.Result)
	}
	writeJSON(w, 200, map[string]any{
		"runs":    recs,
		"summary": witness.SummarizeWitnessResults(raw),
	})
}

func (s *Server) analysisRunWitness(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	if !witnessExecAllowed() {
		writeErr(w, http.StatusForbidden, "witness code execution is disabled by default; set ARTEX_ALLOW_WITNESS_EXEC=true inside a sandboxed deployment to enable")
		return
	}
	var req struct {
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
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	resolvedRepo := s.resolveAnalysisPath(req.RepoDir)
	if resolvedRepo == "" {
		writeErr(w, 400, "repo_dir is outside the configured workspace jail")
		return
	}
	res, err := witness.RunWitness(r.Context(), witness.WitnessRequest{
		RepoDir:        resolvedRepo,
		FindingRef:     req.FindingRef,
		FindingTitle:   req.FindingTitle,
		TargetFilePath: req.TargetFilePath,
		TestFilePath:   req.TestFilePath,
		TestCode:       req.TestCode,
		UnifiedDiff:    req.UnifiedDiff,
		TestArgv:       req.TestArgv,
	})
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	actor := securityActor(r)
	rec, err := pg.SaveWitnessRun(req.SASTIssueID, res, actor)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// Automatically sync linked SAST issue triage only when the witness request
	// explicitly names the target file and finding reference to prevent unbound
	// triage mutations across unrelated issues.
	if req.SASTIssueID != nil && *req.SASTIssueID > 0 && strings.TrimSpace(req.TargetFilePath) != "" && strings.TrimSpace(req.FindingRef) != "" {
		switch res.Verdict {
		case witness.VerdictConfirmed, witness.VerdictPatchIneffective:
			_, _ = pg.UpdateSASTIssueTriage(*req.SASTIssueID, "confirmed", "Witness confirmed ("+res.WitnessSHA256[:12]+"): "+res.VerdictReason, actor, "")
		case witness.VerdictDismissedMitigated:
			_, _ = pg.UpdateSASTIssueTriage(*req.SASTIssueID, "false_positive", "Witness dismissed ("+res.WitnessSHA256[:12]+"): "+res.VerdictReason, actor, "")
		case witness.VerdictVerifiedFixed:
			_, _ = pg.UpdateSASTIssueTriage(*req.SASTIssueID, "patched", "Witness verified fixed ("+res.WitnessSHA256[:12]+"): "+res.VerdictReason, actor, "")
		}
	}
	s.auditAnalysisEvent(r, "witness", "run_witness", map[string]any{
		"witness_id":     rec.ID,
		"verdict":        res.Verdict,
		"witness_sha256": res.WitnessSHA256,
		"ecosystem":      res.Ecosystem,
	})
	writeJSON(w, 201, rec)
}

