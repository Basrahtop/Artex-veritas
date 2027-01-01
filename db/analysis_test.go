package db

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/analysis/binforensics"
	"github.com/Autumn-27/artex/analysis/compliance"
	"github.com/Autumn-27/artex/analysis/intelqa"
	"github.com/Autumn-27/artex/analysis/patch"
	"github.com/Autumn-27/artex/analysis/sast"
)

// TestAnalysisSchemaDDLContainsAllTables verifies the embedded schema.sql
// contains all additive enterprise AppSec analysis tables and indexes even when
// Postgres is not running in unit-test environments.
func TestAnalysisSchemaDDLContainsAllTables(t *testing.T) {
	required := []string{
		"CREATE TABLE IF NOT EXISTS sast_scans",
		"CREATE TABLE IF NOT EXISTS sast_issues",
		"CREATE TABLE IF NOT EXISTS bin_artifacts",
		"CREATE TABLE IF NOT EXISTS patch_candidates",
		"CREATE TABLE IF NOT EXISTS patch_runs",
		"CREATE TABLE IF NOT EXISTS intel_documents",
		"CREATE TABLE IF NOT EXISTS intel_chunks",
		"CREATE INDEX IF NOT EXISTS idx_intel_chunks_fts ON intel_chunks USING GIN (fts)",
		"CREATE TABLE IF NOT EXISTS intel_timelines",
		"CREATE TABLE IF NOT EXISTS compliance_sboms",
		"CREATE TABLE IF NOT EXISTS audit_execution_proofs",
		"CREATE TABLE IF NOT EXISTS audit_file_cache",
		"CREATE TABLE IF NOT EXISTS audit_benchmark_runs",
		"CREATE TABLE IF NOT EXISTS audit_witness_runs",
		"ALTER TABLE patch_candidates ADD COLUMN IF NOT EXISTS applied_branch",
		"ALTER TABLE findings ADD COLUMN IF NOT EXISTS advisory_id",
	}
	for _, needle := range required {
		if !strings.Contains(schemaSQL, needle) {
			t.Errorf("schema.sql missing required DDL: %q", needle)
		}
	}
}

// TestAnalysisPersistenceEndToEnd exercises all five enterprise analysis tables
// against a real PostgreSQL instance (skips cleanly if ARTEX_TEST_PG_DSN is unset).
func TestAnalysisPersistenceEndToEnd(t *testing.T) {
	d := openSecurityTestDB(t)
	defer d.Close()

	// 1. SAST scan, triage, and atomic promotion to findings
	issues := []sast.Issue{{
		Fingerprint: sast.ComputeFingerprint("semgrep", "go.sqli", "db/q.go", 42, "CWE-89"),
		Tool:        "semgrep",
		RuleID:      "go.sqli",
		CWE:         "CWE-89",
		CWEList:     []string{"CWE-89"},
		Severity:    "critical",
		FilePath:    "db/q.go",
		StartLine:   42,
		Message:     "Unparameterized SQL query",
	}}
	scan, err := d.SaveSASTScan(nil, "/tmp/repo", "local_scan", []string{"semgrep"},
		[]sast.AnalyzerRun{{Analyzer: "semgrep", Status: "succeeded", IssueCount: 1}}, issues, "tester")
	if err != nil {
		t.Fatalf("SaveSASTScan: %v", err)
	}
	listed, err := d.ListSASTIssues(scan.ID, "critical", "CWE-89", "open", 20)
	if err != nil || len(listed) != 1 {
		t.Fatalf("ListSASTIssues: err=%v len=%d", err, len(listed))
	}
	triaged, err := d.UpdateSASTIssueTriage(listed[0].ID, "confirmed", "Verified source-to-sink", "tester", "")
	if err != nil || triaged.TriageStatus != "confirmed" {
		t.Fatalf("UpdateSASTIssueTriage: err=%v rec=%+v", err, triaged)
	}
	findingID, err := d.PromoteSASTIssueToFinding(listed[0].ID, "tester")
	if err != nil || findingID <= 0 {
		t.Fatalf("PromoteSASTIssueToFinding: err=%v id=%d", err, findingID)
	}

	// 2. Defensive binary artifact upsert & list
	rep, err := binforensics.InspectBytes("test.bin", []byte("plain defensive sample artifact payload 1234567890"))
	if err != nil {
		t.Fatalf("InspectBytes: %v", err)
	}
	art, err := d.UpsertBinArtifact(nil, rep, "tester")
	if err != nil || art.SHA256 != rep.SHA256 {
		t.Fatalf("UpsertBinArtifact: err=%v art=%+v", err, art)
	}

	// 3. Patch candidate, isolated verification run record, and approval transition
	diff := "--- a/db/q.go\n+++ b/db/q.go\n@@ -41,2 +41,2 @@\n-db.Query(q + id)\n+db.Query(q, id)\n"
	cand, err := d.CreatePatchCandidate(PatchCandidateInput{
		FindingID:   &findingID,
		SASTIssueID: &listed[0].ID,
		Title:       "Parameterize SQL query",
		RepoDir:     "/tmp/repo",
		UnifiedDiff: diff,
		TestCommand: []string{"go", "test", "./..."},
		CreatedBy:   "tester",
	})
	if err != nil {
		t.Fatalf("CreatePatchCandidate: %v", err)
	}
	run, updated, err := d.RecordPatchRun(cand.ID, &patch.VerifyResult{
		WorkspaceMode:  "git-worktree",
		Applied:        true,
		TestsRan:       true,
		TestsPassed:    true,
		RegressionFree: true,
		DurationMs:     120,
		TestCommand:    []string{"go", "test", "./..."},
		TestOutput:     "PASS",
	}, "tester")
	if err != nil || run.AttemptNumber != 1 || !updated.FirstAttemptPass || !updated.RegressionFree {
		t.Fatalf("RecordPatchRun: err=%v run=%+v cand=%+v", err, run, updated)
	}
	approved, err := d.DecidePatchCandidate(cand.ID, true, "LGTM", "approver1")
	if err != nil || approved.Status != "approved" || approved.ApprovedBy != "approver1" {
		t.Fatalf("DecidePatchCandidate: err=%v cand=%+v", err, approved)
	}
	exported, err := d.RecordPatchBranchExport(cand.ID, &patch.ApplyBranchResult{
		BranchName: "artex/patch/gemini-helium/patch-1",
		BaseRef:    "main",
		CommitSHA:  "abc123def456",
	})
	if err != nil || exported.AppliedBranch != "artex/patch/gemini-helium/patch-1" || exported.AppliedCommitSHA != "abc123def456" {
		t.Fatalf("RecordPatchBranchExport: err=%v cand=%+v", err, exported)
	}

	// 4. Threat-intel document ingestion, PostgreSQL GIN FTS search, citation refs & timeline
	ing, err := intelqa.IngestDocument("Advisory Alpha", "markdown", "# Summary\nCVE-2026-99102 exploited via OAuth callback.\n", intelqa.ChunkOptions{})
	if err != nil {
		t.Fatalf("IngestDocument: %v", err)
	}
	doc, err := d.SaveIntelDocument(ing, "https://advisory.example/alpha", "tester")
	if err != nil || doc.ChunkCount == 0 {
		t.Fatalf("SaveIntelDocument: err=%v doc=%+v", err, doc)
	}
	chunks, err := d.SearchIntelChunks("CVE-2026-99102", doc.ID, 5)
	if err != nil || len(chunks) == 0 {
		t.Fatalf("SearchIntelChunks: err=%v len=%d", err, len(chunks))
	}
	refs, err := d.ExistingIntelChunkRefs()
	if err != nil || !refs[intelqa.FormatCitation(doc.ID, 1)] {
		t.Fatalf("ExistingIntelChunkRefs: err=%v missing expected citation", err)
	}
	tl, err := d.SaveIntelTimeline("Alpha Timeline", "Summary", []int64{doc.ID}, []intelqa.TimelineEvent{
		{Timestamp: "2026-10-12", Summary: "Initial exploit", Citations: []string{intelqa.FormatCitation(doc.ID, 1)}},
	}, "tester")
	if err != nil || len(tl.Events) != 1 {
		t.Fatalf("SaveIntelTimeline: err=%v tl=%+v", err, tl)
	}

	// 5. Compliance CycloneDX SBOM persistence
	bom := &compliance.CycloneDXBOM{
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.5",
		Metadata:    compliance.CycloneDXMetadata{Component: &compliance.CycloneDXComponent{Type: "application", Name: "svc"}},
		Components:  []compliance.CycloneDXComponent{{Type: "library", Name: "uuid", Version: "1.6.0", PURL: "pkg:golang/github.com/google/uuid@v1.6.0"}},
	}
	sbomRec, err := d.SaveSBOM("generated", "/tmp/repo", bom, compliance.SummarizeCycloneDX(bom), "tester")
	if err != nil || sbomRec.ComponentCount != 1 {
		t.Fatalf("SaveSBOM: err=%v rec=%+v", err, sbomRec)
	}
}
