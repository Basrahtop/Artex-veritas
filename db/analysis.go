package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/artex/analysis/binforensics"
	"github.com/Autumn-27/artex/analysis/cache"
	"github.com/Autumn-27/artex/analysis/compliance"
	"github.com/Autumn-27/artex/analysis/intelqa"
	"github.com/Autumn-27/artex/analysis/patch"
	"github.com/Autumn-27/artex/analysis/proof"
	"github.com/Autumn-27/artex/analysis/sast"
	"github.com/Autumn-27/artex/analysis/witness"
)

var (
	ErrAnalysisNotFound     = errors.New("analysis record not found")
	ErrAnalysisInvalidState = errors.New("invalid analysis state")
)

// ---- U.1 SAST & CWE Persistence ----

type SASTScan struct {
	ID           int64              `json:"id"`
	TaskID       *int64             `json:"task_id,omitempty"`
	TargetDir    string             `json:"target_dir"`
	SourceKind   string             `json:"source_kind"`
	Analyzers    []string           `json:"analyzers"`
	AnalyzerRuns []sast.AnalyzerRun `json:"analyzer_runs"`
	Summary      sast.ScanSummary   `json:"summary"`
	Status       string             `json:"status"`
	CreatedBy    string             `json:"created_by"`
	CreatedAt    time.Time          `json:"created_at"`
	CompletedAt  *time.Time         `json:"completed_at,omitempty"`
}

type SASTIssueRecord struct {
	ID           int64           `json:"id"`
	ScanID       int64           `json:"scan_id"`
	Fingerprint  string          `json:"fingerprint"`
	Tool         string          `json:"tool"`
	RuleID       string          `json:"rule_id"`
	RuleName     string          `json:"rule_name,omitempty"`
	CWE          string          `json:"cwe,omitempty"`
	CWEList      []string        `json:"cwe_list,omitempty"`
	Severity     string          `json:"severity"`
	Confidence   string          `json:"confidence,omitempty"`
	FilePath     string          `json:"file_path"`
	StartLine    int             `json:"start_line"`
	EndLine      int             `json:"end_line,omitempty"`
	Message      string          `json:"message"`
	Snippet      string          `json:"snippet,omitempty"`
	DataFlow     []sast.FlowStep `json:"data_flow,omitempty"`
	Tags         []string        `json:"tags,omitempty"`
	HelpURI      string          `json:"help_uri,omitempty"`
	Tainted      bool            `json:"tainted"`
	TaintReason  string          `json:"taint_reason,omitempty"`
	TriageStatus string          `json:"triage_status"`
	TriageNote   string          `json:"triage_note,omitempty"`
	TriagedBy    string          `json:"triaged_by,omitempty"`
	TriagedAt    *time.Time      `json:"triaged_at,omitempty"`
	FindingID    *int64          `json:"finding_id,omitempty"`
	CreatedAt    time.Time       `json:"created_at"`
}

func (d *DB) SaveSASTScan(taskID *int64, targetDir, sourceKind string, analyzers []string, runs []sast.AnalyzerRun, issues []sast.Issue, createdBy string) (*SASTScan, error) {
	if sourceKind != "sarif_import" {
		sourceKind = "local_scan"
	}
	summary := sast.BuildSummary(issues)
	anJSON, _ := json.Marshal(nonNilStrings(analyzers))
	runsJSON, _ := json.Marshal(runs)
	if len(runs) == 0 {
		runsJSON = []byte("[]")
	}
	sumJSON, _ := json.Marshal(summary)

	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	now := time.Now().UTC()
	var scanID int64
	var createdAt time.Time
	err = tx.QueryRow(`
INSERT INTO sast_scans(tenant_id, task_id, target_dir, source_kind, analyzers, analyzer_runs, summary, status, created_by, completed_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, 'completed', $8, $9)
RETURNING id, created_at`,
		DefaultTenant, taskID, targetDir, sourceKind, anJSON, runsJSON, sumJSON, createdBy, now,
	).Scan(&scanID, &createdAt)
	if err != nil {
		return nil, err
	}

	for _, iss := range issues {
		cweJSON := jsonbStrings(iss.CWEList)
		tagsJSON := jsonbStrings(iss.Tags)
		flowJSON, _ := json.Marshal(iss.DataFlow)
		if len(iss.DataFlow) == 0 {
			flowJSON = []byte("[]")
		}
		if _, err := tx.Exec(`
INSERT INTO sast_issues(
  tenant_id, scan_id, fingerprint, tool, rule_id, rule_name, cwe, cwe_list,
  severity, confidence, file_path, start_line, end_line, message, snippet,
  data_flow, tags, help_uri, tainted, taint_reason
) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20)
ON CONFLICT (scan_id, fingerprint) DO NOTHING`,
			DefaultTenant, scanID, iss.Fingerprint, iss.Tool, iss.RuleID, iss.RuleName,
			iss.CWE, cweJSON, iss.Severity, iss.Confidence, iss.FilePath, iss.StartLine,
			iss.EndLine, iss.Message, iss.Snippet, flowJSON, tagsJSON, iss.HelpURI,
			iss.Tainted, iss.TaintReason,
		); err != nil {
			return nil, err
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &SASTScan{
		ID:           scanID,
		TaskID:       taskID,
		TargetDir:    targetDir,
		SourceKind:   sourceKind,
		Analyzers:    nonNilStrings(analyzers),
		AnalyzerRuns: runs,
		Summary:      summary,
		Status:       "completed",
		CreatedBy:    createdBy,
		CreatedAt:    createdAt,
		CompletedAt:  &now,
	}, nil
}

func (d *DB) ListSASTScans(limit int) ([]SASTScan, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := d.Query(`
SELECT id, task_id, target_dir, source_kind, analyzers, analyzer_runs, summary, status, created_by, created_at, completed_at
FROM sast_scans
WHERE tenant_id = $1
ORDER BY id DESC
LIMIT $2`, DefaultTenant, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SASTScan{}
	for rows.Next() {
		var s SASTScan
		var taskID sql.NullInt64
		var anRaw, runsRaw, sumRaw []byte
		var completed sql.NullTime
		if err := rows.Scan(&s.ID, &taskID, &s.TargetDir, &s.SourceKind, &anRaw, &runsRaw, &sumRaw, &s.Status, &s.CreatedBy, &s.CreatedAt, &completed); err != nil {
			return nil, err
		}
		if taskID.Valid {
			v := taskID.Int64
			s.TaskID = &v
		}
		if completed.Valid {
			t := completed.Time
			s.CompletedAt = &t
		}
		s.Analyzers = decodeStringSlice(anRaw)
		_ = json.Unmarshal(runsRaw, &s.AnalyzerRuns)
		_ = json.Unmarshal(sumRaw, &s.Summary)
		out = append(out, s)
	}
	return out, rows.Err()
}

func (d *DB) ListSASTIssues(scanID int64, severity, cwe, triageStatus string, limit int) ([]SASTIssueRecord, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	query := `
SELECT id, scan_id, fingerprint, tool, rule_id, rule_name, cwe, cwe_list,
       severity, confidence, file_path, start_line, end_line, message, snippet,
       data_flow, tags, help_uri, tainted, taint_reason, triage_status,
       triage_note, triaged_by, triaged_at, finding_id, created_at
FROM sast_issues
WHERE tenant_id = $1`
	args := []any{DefaultTenant}
	idx := 2
	if scanID > 0 {
		query += fmt.Sprintf(" AND scan_id = $%d", idx)
		args = append(args, scanID)
		idx++
	}
	if s := strings.TrimSpace(severity); s != "" {
		query += fmt.Sprintf(" AND severity = $%d", idx)
		args = append(args, strings.ToLower(s))
		idx++
	}
	if c := strings.TrimSpace(cwe); c != "" {
		query += fmt.Sprintf(" AND UPPER(cwe) = UPPER($%d)", idx)
		args = append(args, c)
		idx++
	}
	if ts := strings.TrimSpace(triageStatus); ts != "" {
		query += fmt.Sprintf(" AND triage_status = $%d", idx)
		args = append(args, strings.ToLower(ts))
		idx++
	}
	query += fmt.Sprintf(" ORDER BY CASE severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END DESC, id DESC LIMIT $%d", idx)
	args = append(args, limit)

	rows, err := d.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SASTIssueRecord{}
	for rows.Next() {
		r, err := scanSASTIssueRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (d *DB) GetSASTIssue(id int64) (*SASTIssueRecord, error) {
	row := d.QueryRow(`
SELECT id, scan_id, fingerprint, tool, rule_id, rule_name, cwe, cwe_list,
       severity, confidence, file_path, start_line, end_line, message, snippet,
       data_flow, tags, help_uri, tainted, taint_reason, triage_status,
       triage_note, triaged_by, triaged_at, finding_id, created_at
FROM sast_issues
WHERE tenant_id = $1 AND id = $2`, DefaultTenant, id)
	r, err := scanSASTIssueRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrAnalysisNotFound
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanSASTIssueRow(sc rowScanner) (SASTIssueRecord, error) {
	var r SASTIssueRecord
	var cweRaw, flowRaw, tagsRaw []byte
	var triagedAt sql.NullTime
	var findingID sql.NullInt64
	if err := sc.Scan(
		&r.ID, &r.ScanID, &r.Fingerprint, &r.Tool, &r.RuleID, &r.RuleName,
		&r.CWE, &cweRaw, &r.Severity, &r.Confidence, &r.FilePath, &r.StartLine,
		&r.EndLine, &r.Message, &r.Snippet, &flowRaw, &tagsRaw, &r.HelpURI,
		&r.Tainted, &r.TaintReason, &r.TriageStatus, &r.TriageNote, &r.TriagedBy,
		&triagedAt, &findingID, &r.CreatedAt,
	); err != nil {
		return r, err
	}
	r.CWEList = decodeStringSlice(cweRaw)
	r.Tags = decodeStringSlice(tagsRaw)
	_ = json.Unmarshal(flowRaw, &r.DataFlow)
	if triagedAt.Valid {
		t := triagedAt.Time
		r.TriagedAt = &t
	}
	if findingID.Valid {
		v := findingID.Int64
		r.FindingID = &v
	}
	return r, nil
}

func (d *DB) UpdateSASTIssueTriage(id int64, status, note, actor string, cweOverride string) (*SASTIssueRecord, error) {
	status = strings.ToLower(strings.TrimSpace(status))
	switch status {
	case "open", "confirmed", "false_positive", "needs_verification", "patched":
	default:
		return nil, fmt.Errorf("%w: unknown triage_status %q", ErrAnalysisInvalidState, status)
	}
	now := time.Now().UTC()
	var res sql.Result
	var err error
	if strings.TrimSpace(cweOverride) != "" {
		res, err = d.Exec(`
UPDATE sast_issues
SET triage_status = $1, triage_note = $2, triaged_by = $3, triaged_at = $4, cwe = $5
WHERE tenant_id = $6 AND id = $7`,
			status, strings.TrimSpace(note), actor, now, strings.ToUpper(strings.TrimSpace(cweOverride)), DefaultTenant, id)
	} else {
		res, err = d.Exec(`
UPDATE sast_issues
SET triage_status = $1, triage_note = $2, triaged_by = $3, triaged_at = $4
WHERE tenant_id = $5 AND id = $6`,
			status, strings.TrimSpace(note), actor, now, DefaultTenant, id)
	}
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, ErrAnalysisNotFound
	}
	return d.GetSASTIssue(id)
}

// PromoteSASTIssueToFinding creates a durable finding row linked to a confirmed
// SAST issue inside one transaction.
func (d *DB) PromoteSASTIssueToFinding(issueID int64, actor string) (int64, error) {
	iss, err := d.GetSASTIssue(issueID)
	if err != nil {
		return 0, err
	}
	if iss.FindingID != nil && *iss.FindingID > 0 {
		return *iss.FindingID, nil
	}
	tx, err := d.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	vulnClass := iss.CWE
	if vulnClass == "" {
		vulnClass = iss.RuleID
	}
	name := fmt.Sprintf("[SAST] %s in %s:%d", vulnClass, iss.FilePath, iss.StartLine)
	evidence := fmt.Sprintf("Tool: %s\nRule: %s\nLocation: %s:%d\n\n%s\n\n```\n%s\n```",
		iss.Tool, iss.RuleID, iss.FilePath, iss.StartLine, iss.Message, iss.Snippet)
	var findingID int64
	err = tx.QueryRow(`
INSERT INTO findings(vulnclass, name, severity, summary, evidence, worker, status, advisory_id)
VALUES ($1, $2, $3, $4, $5, $6, 'confirmed', $7)
RETURNING id`,
		vulnClass, name, iss.Severity, iss.Message, evidence, "sast_auditor:"+actor, iss.CWE,
	).Scan(&findingID)
	if err != nil {
		return 0, err
	}
	if _, err := tx.Exec(`
UPDATE sast_issues SET finding_id = $1, triage_status = 'confirmed', triaged_by = $2, triaged_at = now()
WHERE tenant_id = $3 AND id = $4`,
		findingID, actor, DefaultTenant, issueID,
	); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return findingID, nil
}

// ---- U.2 Binary Forensics Persistence ----

type BinArtifactRecord struct {
	ID              int64                       `json:"id"`
	TaskID          *int64                      `json:"task_id,omitempty"`
	FileName        string                      `json:"file_name"`
	SizeBytes       int64                       `json:"size_bytes"`
	SHA256          string                      `json:"sha256"`
	SHA1            string                      `json:"sha1"`
	MD5             string                      `json:"md5"`
	Format          string                      `json:"format"`
	Architecture    string                      `json:"architecture"`
	Bits            int                         `json:"bits"`
	Endianness      string                      `json:"endianness"`
	Stripped        bool                        `json:"stripped"`
	HasDebugInfo    bool                        `json:"has_debug_info"`
	OverallEntropy  float64                     `json:"overall_entropy"`
	PackedSuspected bool                        `json:"packed_suspected"`
	HardeningScore  int                         `json:"hardening_score"`
	HardeningGrade  string                      `json:"hardening_grade"`
	Report          binforensics.ArtifactReport `json:"report"`
	Tainted         bool                        `json:"tainted"`
	TaintReason     string                      `json:"taint_reason,omitempty"`
	CreatedBy       string                      `json:"created_by"`
	CreatedAt       time.Time                   `json:"created_at"`
}

func (d *DB) UpsertBinArtifact(taskID *int64, rep *binforensics.ArtifactReport, createdBy string) (*BinArtifactRecord, error) {
	if rep == nil || rep.SHA256 == "" {
		return nil, errors.New("valid artifact report with sha256 is required")
	}
	repJSON, err := json.Marshal(rep)
	if err != nil {
		return nil, err
	}
	var id int64
	var createdAt time.Time
	err = d.QueryRow(`
INSERT INTO bin_artifacts(
  tenant_id, task_id, file_name, size_bytes, sha256, sha1, md5, format,
  architecture, bits, endianness, stripped, has_debug_info, overall_entropy,
  packed_suspected, hardening_score, hardening_grade, report, tainted,
  taint_reason, created_by
) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21)
ON CONFLICT (tenant_id, sha256) DO UPDATE SET
  file_name = EXCLUDED.file_name,
  hardening_score = EXCLUDED.hardening_score,
  hardening_grade = EXCLUDED.hardening_grade,
  report = EXCLUDED.report,
  tainted = EXCLUDED.tainted,
  taint_reason = EXCLUDED.taint_reason
RETURNING id, created_at`,
		DefaultTenant, taskID, rep.FileName, rep.SizeBytes, rep.SHA256, rep.SHA1, rep.MD5,
		rep.Format, rep.Architecture, rep.Bits, rep.Endianness, rep.Stripped, rep.HasDebugInfo,
		rep.OverallEntropy, rep.PackedSuspected, rep.Hardening.Score, rep.Hardening.Grade,
		repJSON, rep.Tainted, rep.TaintReason, createdBy,
	).Scan(&id, &createdAt)
	if err != nil {
		return nil, err
	}
	return &BinArtifactRecord{
		ID: id, TaskID: taskID, FileName: rep.FileName, SizeBytes: rep.SizeBytes,
		SHA256: rep.SHA256, SHA1: rep.SHA1, MD5: rep.MD5, Format: rep.Format,
		Architecture: rep.Architecture, Bits: rep.Bits, Endianness: rep.Endianness,
		Stripped: rep.Stripped, HasDebugInfo: rep.HasDebugInfo,
		OverallEntropy: rep.OverallEntropy, PackedSuspected: rep.PackedSuspected,
		HardeningScore: rep.Hardening.Score, HardeningGrade: rep.Hardening.Grade,
		Report: *rep, Tainted: rep.Tainted, TaintReason: rep.TaintReason,
		CreatedBy: createdBy, CreatedAt: createdAt,
	}, nil
}

func (d *DB) ListBinArtifacts(limit int) ([]BinArtifactRecord, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := d.Query(`
SELECT id, task_id, file_name, size_bytes, sha256, sha1, md5, format,
       architecture, bits, endianness, stripped, has_debug_info, overall_entropy,
       packed_suspected, hardening_score, hardening_grade, report, tainted,
       taint_reason, created_by, created_at
FROM bin_artifacts
WHERE tenant_id = $1
ORDER BY id DESC
LIMIT $2`, DefaultTenant, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []BinArtifactRecord{}
	for rows.Next() {
		var r BinArtifactRecord
		var taskID sql.NullInt64
		var repRaw []byte
		if err := rows.Scan(
			&r.ID, &taskID, &r.FileName, &r.SizeBytes, &r.SHA256, &r.SHA1, &r.MD5,
			&r.Format, &r.Architecture, &r.Bits, &r.Endianness, &r.Stripped,
			&r.HasDebugInfo, &r.OverallEntropy, &r.PackedSuspected,
			&r.HardeningScore, &r.HardeningGrade, &repRaw, &r.Tainted,
			&r.TaintReason, &r.CreatedBy, &r.CreatedAt,
		); err != nil {
			return nil, err
		}
		if taskID.Valid {
			v := taskID.Int64
			r.TaskID = &v
		}
		_ = json.Unmarshal(repRaw, &r.Report)
		out = append(out, r)
	}
	return out, rows.Err()
}

// ---- U.3 Defensive Patch Candidates & Runs ----

type PatchCandidate struct {
	ID               int64      `json:"id"`
	FindingID        *int64     `json:"finding_id,omitempty"`
	SASTIssueID      *int64     `json:"sast_issue_id,omitempty"`
	Title            string     `json:"title"`
	Rationale        string     `json:"rationale"`
	RepoDir          string     `json:"repo_dir"`
	UnifiedDiff      string     `json:"unified_diff"`
	DiffHash         string     `json:"diff_hash"`
	Files            []string   `json:"files"`
	TestCommand      []string   `json:"test_command"`
	Status           string     `json:"status"`
	FirstAttemptPass bool       `json:"first_attempt_pass"`
	RegressionFree   bool       `json:"regression_free"`
	RetestVerdict    string     `json:"retest_verdict,omitempty"`
	CreatedBy        string     `json:"created_by"`
	ApprovedBy       string     `json:"approved_by,omitempty"`
	ApprovalNote     string     `json:"approval_note,omitempty"`
	ApprovedAt       *time.Time `json:"approved_at,omitempty"`
	AppliedBranch    string     `json:"applied_branch,omitempty"`
	AppliedCommitSHA string     `json:"applied_commit_sha,omitempty"`
	AppliedBaseRef   string     `json:"applied_base_ref,omitempty"`
	AppliedAt        *time.Time `json:"applied_at,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
	UpdatedAt        time.Time  `json:"updated_at"`
}

type PatchRun struct {
	ID             int64     `json:"id"`
	CandidateID    int64     `json:"candidate_id"`
	AttemptNumber  int       `json:"attempt_number"`
	WorkspaceMode  string    `json:"workspace_mode"`
	Applied        bool      `json:"applied"`
	TestsRan       bool      `json:"tests_ran"`
	TestsPassed    bool      `json:"tests_passed"`
	RegressionFree bool      `json:"regression_free"`
	DurationMs     int64     `json:"duration_ms"`
	TestCommand    []string  `json:"test_command"`
	ApplyOutput    string    `json:"apply_output,omitempty"`
	TestOutput     string    `json:"test_output,omitempty"`
	Error          string    `json:"error,omitempty"`
	TriggeredBy    string    `json:"triggered_by"`
	CreatedAt      time.Time `json:"created_at"`
}

type PatchCandidateInput struct {
	FindingID   *int64
	SASTIssueID *int64
	Title       string
	Rationale   string
	RepoDir     string
	UnifiedDiff string
	TestCommand []string
	CreatedBy   string
}

func (d *DB) CreatePatchCandidate(in PatchCandidateInput) (*PatchCandidate, error) {
	sum, err := patch.ValidateUnifiedDiff(in.UnifiedDiff)
	if err != nil {
		return nil, err
	}
	if len(in.TestCommand) > 0 {
		if err := patch.ValidateTestCommand(in.TestCommand); err != nil {
			return nil, err
		}
	}
	title := strings.TrimSpace(in.Title)
	if title == "" {
		title = "Security patch (" + strings.Join(sum.Files, ", ") + ")"
	}
	filesJSON := jsonbStrings(sum.Files)
	cmdJSON := jsonbStrings(in.TestCommand)
	var id int64
	var createdAt, updatedAt time.Time
	err = d.QueryRow(`
INSERT INTO patch_candidates(
  tenant_id, finding_id, sast_issue_id, title, rationale, repo_dir,
  unified_diff, diff_hash, files, test_command, status, created_by
) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'draft',$11)
RETURNING id, created_at, updated_at`,
		DefaultTenant, in.FindingID, in.SASTIssueID, title, strings.TrimSpace(in.Rationale),
		strings.TrimSpace(in.RepoDir), in.UnifiedDiff, sum.DiffHash, filesJSON, cmdJSON, in.CreatedBy,
	).Scan(&id, &createdAt, &updatedAt)
	if err != nil {
		return nil, err
	}
	return d.GetPatchCandidate(id)
}

func (d *DB) GetPatchCandidate(id int64) (*PatchCandidate, error) {
	row := d.QueryRow(`
SELECT id, finding_id, sast_issue_id, title, rationale, repo_dir, unified_diff,
       diff_hash, files, test_command, status, first_attempt_pass, regression_free,
       retest_verdict, created_by, approved_by, approval_note, approved_at,
       applied_branch, applied_commit_sha, applied_base_ref, applied_at,
       created_at, updated_at
FROM patch_candidates
WHERE tenant_id = $1 AND id = $2`, DefaultTenant, id)
	c, err := scanPatchCandidate(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrAnalysisNotFound
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func (d *DB) ListPatchCandidates(limit int) ([]PatchCandidate, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := d.Query(`
SELECT id, finding_id, sast_issue_id, title, rationale, repo_dir, unified_diff,
       diff_hash, files, test_command, status, first_attempt_pass, regression_free,
       retest_verdict, created_by, approved_by, approval_note, approved_at,
       applied_branch, applied_commit_sha, applied_base_ref, applied_at,
       created_at, updated_at
FROM patch_candidates
WHERE tenant_id = $1
ORDER BY id DESC
LIMIT $2`, DefaultTenant, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PatchCandidate{}
	for rows.Next() {
		c, err := scanPatchCandidate(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func scanPatchCandidate(sc rowScanner) (PatchCandidate, error) {
	var c PatchCandidate
	var findingID, sastID sql.NullInt64
	var filesRaw, cmdRaw []byte
	var approvedAt, appliedAt sql.NullTime
	if err := sc.Scan(
		&c.ID, &findingID, &sastID, &c.Title, &c.Rationale, &c.RepoDir,
		&c.UnifiedDiff, &c.DiffHash, &filesRaw, &cmdRaw, &c.Status,
		&c.FirstAttemptPass, &c.RegressionFree, &c.RetestVerdict,
		&c.CreatedBy, &c.ApprovedBy, &c.ApprovalNote, &approvedAt,
		&c.AppliedBranch, &c.AppliedCommitSHA, &c.AppliedBaseRef, &appliedAt,
		&c.CreatedAt, &c.UpdatedAt,
	); err != nil {
		return c, err
	}
	if findingID.Valid {
		v := findingID.Int64
		c.FindingID = &v
	}
	if sastID.Valid {
		v := sastID.Int64
		c.SASTIssueID = &v
	}
	if approvedAt.Valid {
		t := approvedAt.Time
		c.ApprovedAt = &t
	}
	if appliedAt.Valid {
		t := appliedAt.Time
		c.AppliedAt = &t
	}
	c.Files = decodeStringSlice(filesRaw)
	c.TestCommand = decodeStringSlice(cmdRaw)
	return c, nil
}

func (d *DB) RecordPatchRun(candidateID int64, res *patch.VerifyResult, actor string) (*PatchRun, *PatchCandidate, error) {
	tx, err := d.Begin()
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback()

	var attempt int
	if err := tx.QueryRow(`SELECT COALESCE(MAX(attempt_number), 0) + 1 FROM patch_runs WHERE candidate_id = $1`, candidateID).Scan(&attempt); err != nil {
		return nil, nil, err
	}
	cmdJSON := jsonbStrings(res.TestCommand)
	var runID int64
	var createdAt time.Time
	err = tx.QueryRow(`
INSERT INTO patch_runs(
  tenant_id, candidate_id, attempt_number, workspace_mode, applied, tests_ran,
  tests_passed, regression_free, duration_ms, test_command, apply_output,
  test_output, error, triggered_by
) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
RETURNING id, created_at`,
		DefaultTenant, candidateID, attempt, res.WorkspaceMode, res.Applied, res.TestsRan,
		res.TestsPassed, res.RegressionFree, res.DurationMs, cmdJSON, res.ApplyOutput,
		res.TestOutput, res.Error, actor,
	).Scan(&runID, &createdAt)
	if err != nil {
		return nil, nil, err
	}

	nextStatus := "failed"
	if res.Applied && (!res.TestsRan || res.TestsPassed) {
		if res.TestsRan && res.TestsPassed {
			nextStatus = "verified"
		} else {
			nextStatus = "applied"
		}
	}
	firstPass := attempt == 1 && res.Applied && res.TestsRan && res.TestsPassed
	if _, err := tx.Exec(`
UPDATE patch_candidates
SET status = $1,
    first_attempt_pass = CASE WHEN $2 THEN true ELSE first_attempt_pass END,
    regression_free = $3,
    updated_at = now()
WHERE tenant_id = $4 AND id = $5`,
		nextStatus, firstPass, res.RegressionFree, DefaultTenant, candidateID,
	); err != nil {
		return nil, nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, nil, err
	}
	cand, err := d.GetPatchCandidate(candidateID)
	if err != nil {
		return nil, nil, err
	}
	return &PatchRun{
		ID: runID, CandidateID: candidateID, AttemptNumber: attempt,
		WorkspaceMode: res.WorkspaceMode, Applied: res.Applied, TestsRan: res.TestsRan,
		TestsPassed: res.TestsPassed, RegressionFree: res.RegressionFree,
		DurationMs: res.DurationMs, TestCommand: res.TestCommand,
		ApplyOutput: res.ApplyOutput, TestOutput: res.TestOutput,
		Error: res.Error, TriggeredBy: actor, CreatedAt: createdAt,
	}, cand, nil
}

func (d *DB) ListPatchRuns(candidateID int64) ([]PatchRun, error) {
	rows, err := d.Query(`
SELECT id, candidate_id, attempt_number, workspace_mode, applied, tests_ran,
       tests_passed, regression_free, duration_ms, test_command, apply_output,
       test_output, error, triggered_by, created_at
FROM patch_runs
WHERE tenant_id = $1 AND candidate_id = $2
ORDER BY id DESC LIMIT 50`, DefaultTenant, candidateID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PatchRun{}
	for rows.Next() {
		var r PatchRun
		var cmdRaw []byte
		if err := rows.Scan(
			&r.ID, &r.CandidateID, &r.AttemptNumber, &r.WorkspaceMode, &r.Applied,
			&r.TestsRan, &r.TestsPassed, &r.RegressionFree, &r.DurationMs, &cmdRaw,
			&r.ApplyOutput, &r.TestOutput, &r.Error, &r.TriggeredBy, &r.CreatedAt,
		); err != nil {
			return nil, err
		}
		r.TestCommand = decodeStringSlice(cmdRaw)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (d *DB) DecidePatchCandidate(id int64, approve bool, note, actor string) (*PatchCandidate, error) {
	status := "rejected"
	if approve {
		status = "approved"
	}
	res, err := d.Exec(`
UPDATE patch_candidates
SET status = $1, approved_by = $2, approval_note = $3, approved_at = now(), updated_at = now()
WHERE tenant_id = $4 AND id = $5`,
		status, actor, strings.TrimSpace(note), DefaultTenant, id)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, ErrAnalysisNotFound
	}
	return d.GetPatchCandidate(id)
}

// RecordPatchBranchExport stores the newly created branch name, base ref, and
// commit SHA after an approved patch is exported to a dedicated local branch.
func (d *DB) RecordPatchBranchExport(id int64, out *patch.ApplyBranchResult) (*PatchCandidate, error) {
	if out == nil {
		return nil, errors.New("branch export result is nil")
	}
	res, err := d.Exec(`
UPDATE patch_candidates
SET applied_branch = $1,
    applied_commit_sha = $2,
    applied_base_ref = $3,
    applied_at = now(),
    updated_at = now()
WHERE tenant_id = $4 AND id = $5`,
		strings.TrimSpace(out.BranchName),
		strings.TrimSpace(out.CommitSHA),
		strings.TrimSpace(out.BaseRef),
		DefaultTenant, id,
	)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, ErrAnalysisNotFound
	}
	return d.GetPatchCandidate(id)
}

// ---- U.4 Long-Form Threat-Intel Multi-Hop QA & Timelines ----

type IntelDocumentRecord struct {
	ID            int64                  `json:"id"`
	Title         string                 `json:"title"`
	SourceURI     string                 `json:"source_uri,omitempty"`
	Format        string                 `json:"format"`
	ContentSHA256 string                 `json:"content_sha256"`
	CharCount     int                    `json:"char_count"`
	TokenEstimate int                    `json:"token_estimate"`
	ChunkCount    int                    `json:"chunk_count"`
	TaintedChunks int                    `json:"tainted_chunks"`
	Indicators    []intelqa.ExtractedIOC `json:"indicators"`
	CreatedBy     string                 `json:"created_by"`
	CreatedAt     time.Time              `json:"created_at"`
}

type IntelChunkRecord struct {
	ID            int64   `json:"id"`
	DocumentID    int64   `json:"document_id"`
	DocumentTitle string  `json:"document_title,omitempty"`
	Seq           int     `json:"seq"`
	Citation      string  `json:"citation"`
	SectionTitle  string  `json:"section_title"`
	StartLine     int     `json:"start_line"`
	EndLine       int     `json:"end_line"`
	TokenEstimate int     `json:"token_estimate"`
	Content       string  `json:"content"`
	Tainted       bool    `json:"tainted"`
	TaintReason   string  `json:"taint_reason,omitempty"`
	Rank          float64 `json:"rank,omitempty"`
}

type IntelTimelineRecord struct {
	ID          int64                   `json:"id"`
	Title       string                  `json:"title"`
	Description string                  `json:"description,omitempty"`
	DocumentIDs []int64                 `json:"document_ids"`
	Events      []intelqa.TimelineEvent `json:"events"`
	CreatedBy   string                  `json:"created_by"`
	CreatedAt   time.Time               `json:"created_at"`
}

func (d *DB) SaveIntelDocument(doc *intelqa.IngestedDocument, sourceURI, createdBy string) (*IntelDocumentRecord, error) {
	if doc == nil {
		return nil, errors.New("ingested document is nil")
	}
	indJSON, _ := json.Marshal(doc.Indicators)
	if len(doc.Indicators) == 0 {
		indJSON = []byte("[]")
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	var docID int64
	var createdAt time.Time
	err = tx.QueryRow(`
INSERT INTO intel_documents(
  tenant_id, title, source_uri, format, content_sha256, char_count,
  token_estimate, chunk_count, tainted_chunks, indicators, created_by
) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
ON CONFLICT (tenant_id, content_sha256) DO UPDATE SET
  title = EXCLUDED.title,
  source_uri = CASE WHEN EXCLUDED.source_uri <> '' THEN EXCLUDED.source_uri ELSE intel_documents.source_uri END,
  indicators = EXCLUDED.indicators
RETURNING id, created_at`,
		DefaultTenant, doc.Title, strings.TrimSpace(sourceURI), doc.Format, doc.ContentSHA256,
		doc.CharCount, doc.TokenEstimate, doc.ChunkCount, doc.TaintedChunks, indJSON, createdBy,
	).Scan(&docID, &createdAt)
	if err != nil {
		return nil, err
	}

	if _, err := tx.Exec(`DELETE FROM intel_chunks WHERE document_id = $1`, docID); err != nil {
		return nil, err
	}
	for _, ch := range doc.Chunks {
		if _, err := tx.Exec(`
INSERT INTO intel_chunks(
  tenant_id, document_id, seq, section_title, start_offset, end_offset,
  start_line, end_line, token_estimate, content, tainted, taint_reason
) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
			DefaultTenant, docID, ch.Seq, ch.SectionTitle, ch.StartOffset, ch.EndOffset,
			ch.StartLine, ch.EndLine, ch.TokenEstimate, ch.Content, ch.Tainted, ch.TaintReason,
		); err != nil {
			return nil, err
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &IntelDocumentRecord{
		ID: docID, Title: doc.Title, SourceURI: strings.TrimSpace(sourceURI),
		Format: doc.Format, ContentSHA256: doc.ContentSHA256, CharCount: doc.CharCount,
		TokenEstimate: doc.TokenEstimate, ChunkCount: doc.ChunkCount,
		TaintedChunks: doc.TaintedChunks, Indicators: doc.Indicators,
		CreatedBy: createdBy, CreatedAt: createdAt,
	}, nil
}

func (d *DB) ListIntelDocuments(limit int) ([]IntelDocumentRecord, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := d.Query(`
SELECT id, title, source_uri, format, content_sha256, char_count,
       token_estimate, chunk_count, tainted_chunks, indicators, created_by, created_at
FROM intel_documents
WHERE tenant_id = $1
ORDER BY id DESC
LIMIT $2`, DefaultTenant, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []IntelDocumentRecord{}
	for rows.Next() {
		var r IntelDocumentRecord
		var indRaw []byte
		if err := rows.Scan(
			&r.ID, &r.Title, &r.SourceURI, &r.Format, &r.ContentSHA256, &r.CharCount,
			&r.TokenEstimate, &r.ChunkCount, &r.TaintedChunks, &indRaw, &r.CreatedBy, &r.CreatedAt,
		); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(indRaw, &r.Indicators)
		if r.Indicators == nil {
			r.Indicators = []intelqa.ExtractedIOC{}
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (d *DB) GetIntelDocument(id int64) (*IntelDocumentRecord, error) {
	var r IntelDocumentRecord
	var indRaw []byte
	err := d.QueryRow(`
SELECT id, title, source_uri, format, content_sha256, char_count,
       token_estimate, chunk_count, tainted_chunks, indicators, created_by, created_at
FROM intel_documents
WHERE tenant_id = $1 AND id = $2`, DefaultTenant, id).Scan(
		&r.ID, &r.Title, &r.SourceURI, &r.Format, &r.ContentSHA256, &r.CharCount,
		&r.TokenEstimate, &r.ChunkCount, &r.TaintedChunks, &indRaw, &r.CreatedBy, &r.CreatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrAnalysisNotFound
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal(indRaw, &r.Indicators)
	return &r, nil
}

// SearchIntelChunks performs PostgreSQL GIN full-text search (websearch_to_tsquery
// + ts_rank_cd) across indexed advisory chunks, with automatic ILIKE fallback for
// exact IOC/CVE/hex queries that stemmers might split.
func (d *DB) SearchIntelChunks(query string, docID int64, limit int) ([]IntelChunkRecord, error) {
	q := strings.TrimSpace(query)
	if q == "" {
		return nil, errors.New("search query is required")
	}
	if limit <= 0 || limit > 50 {
		limit = 12
	}

	sqlStr := `
SELECT c.id, c.document_id, d.title, c.seq, c.section_title, c.start_line, c.end_line,
       c.token_estimate, c.content, c.tainted, c.taint_reason,
       ts_rank_cd(c.fts, websearch_to_tsquery('english', $2)) AS rank
FROM intel_chunks c
JOIN intel_documents d ON d.id = c.document_id
WHERE c.tenant_id = $1
  AND (c.fts @@ websearch_to_tsquery('english', $2) OR c.content ILIKE '%' || $2 || '%')`
	args := []any{DefaultTenant, q}
	if docID > 0 {
		sqlStr += " AND c.document_id = $3 ORDER BY rank DESC, c.document_id DESC, c.seq ASC LIMIT $4"
		args = append(args, docID, limit)
	} else {
		sqlStr += " ORDER BY rank DESC, c.document_id DESC, c.seq ASC LIMIT $3"
		args = append(args, limit)
	}

	rows, err := d.Query(sqlStr, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []IntelChunkRecord{}
	for rows.Next() {
		var r IntelChunkRecord
		if err := rows.Scan(
			&r.ID, &r.DocumentID, &r.DocumentTitle, &r.Seq, &r.SectionTitle,
			&r.StartLine, &r.EndLine, &r.TokenEstimate, &r.Content,
			&r.Tainted, &r.TaintReason, &r.Rank,
		); err != nil {
			return nil, err
		}
		r.Citation = intelqa.FormatCitation(r.DocumentID, r.Seq)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (d *DB) GetIntelChunk(docID int64, seq int) (*IntelChunkRecord, error) {
	var r IntelChunkRecord
	err := d.QueryRow(`
SELECT c.id, c.document_id, d.title, c.seq, c.section_title, c.start_line, c.end_line,
       c.token_estimate, c.content, c.tainted, c.taint_reason
FROM intel_chunks c
JOIN intel_documents d ON d.id = c.document_id
WHERE c.tenant_id = $1 AND c.document_id = $2 AND c.seq = $3`,
		DefaultTenant, docID, seq,
	).Scan(
		&r.ID, &r.DocumentID, &r.DocumentTitle, &r.Seq, &r.SectionTitle,
		&r.StartLine, &r.EndLine, &r.TokenEstimate, &r.Content,
		&r.Tainted, &r.TaintReason,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrAnalysisNotFound
	}
	if err != nil {
		return nil, err
	}
	r.Citation = intelqa.FormatCitation(r.DocumentID, r.Seq)
	return &r, nil
}

func (d *DB) SaveIntelTimeline(title, desc string, docIDs []int64, events []intelqa.TimelineEvent, actor string) (*IntelTimelineRecord, error) {
	normEvents, err := intelqa.NormalizeTimeline(events)
	if err != nil {
		return nil, err
	}
	title = strings.TrimSpace(title)
	if title == "" {
		return nil, errors.New("timeline title is required")
	}
	if docIDs == nil {
		docIDs = []int64{}
	}
	docJSON, _ := json.Marshal(docIDs)
	evJSON, _ := json.Marshal(normEvents)
	var id int64
	var createdAt time.Time
	err = d.QueryRow(`
INSERT INTO intel_timelines(tenant_id, title, description, document_ids, events, created_by)
VALUES ($1,$2,$3,$4,$5,$6)
RETURNING id, created_at`,
		DefaultTenant, title, strings.TrimSpace(desc), docJSON, evJSON, actor,
	).Scan(&id, &createdAt)
	if err != nil {
		return nil, err
	}
	return &IntelTimelineRecord{
		ID: id, Title: title, Description: strings.TrimSpace(desc),
		DocumentIDs: docIDs, Events: normEvents, CreatedBy: actor, CreatedAt: createdAt,
	}, nil
}

func (d *DB) ListIntelTimelines(limit int) ([]IntelTimelineRecord, error) {
	if limit <= 0 || limit > 100 {
		limit = 30
	}
	rows, err := d.Query(`
SELECT id, title, description, document_ids, events, created_by, created_at
FROM intel_timelines
WHERE tenant_id = $1
ORDER BY id DESC
LIMIT $2`, DefaultTenant, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []IntelTimelineRecord{}
	for rows.Next() {
		var r IntelTimelineRecord
		var docRaw, evRaw []byte
		if err := rows.Scan(&r.ID, &r.Title, &r.Description, &docRaw, &evRaw, &r.CreatedBy, &r.CreatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(docRaw, &r.DocumentIDs)
		_ = json.Unmarshal(evRaw, &r.Events)
		if r.DocumentIDs == nil {
			r.DocumentIDs = []int64{}
		}
		if r.Events == nil {
			r.Events = []intelqa.TimelineEvent{}
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ---- U.5 Compliance & CycloneDX SBOM Persistence ----

type SBOMRecord struct {
	ID                 int64                   `json:"id"`
	ProjectName        string                  `json:"project_name"`
	SourceKind         string                  `json:"source_kind"`
	RepoDir            string                  `json:"repo_dir,omitempty"`
	BOMFormat          string                  `json:"bom_format"`
	SpecVersion        string                  `json:"spec_version"`
	ComponentCount     int                     `json:"component_count"`
	VulnerabilityCount int                     `json:"vulnerability_count"`
	Summary            compliance.SBOMSummary  `json:"summary"`
	BOM                compliance.CycloneDXBOM `json:"bom,omitempty"`
	CreatedBy          string                  `json:"created_by"`
	CreatedAt          time.Time               `json:"created_at"`
}

func (d *DB) SaveSBOM(sourceKind, repoDir string, bom *compliance.CycloneDXBOM, sum *compliance.SBOMSummary, actor string) (*SBOMRecord, error) {
	if bom == nil || sum == nil {
		return nil, errors.New("valid CycloneDX BOM and summary are required")
	}
	if sourceKind != "imported" {
		sourceKind = "generated"
	}
	projectName := strings.TrimSpace(sum.ProjectName)
	if projectName == "" {
		projectName = "ARTEX-Ultra Project"
	}
	sumJSON, _ := json.Marshal(sum)
	bomJSON, _ := json.Marshal(bom)
	var id int64
	var createdAt time.Time
	err := d.QueryRow(`
INSERT INTO compliance_sboms(
  tenant_id, project_name, source_kind, repo_dir, bom_format, spec_version,
  component_count, vulnerability_count, summary, bom, created_by
) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
RETURNING id, created_at`,
		DefaultTenant, projectName, sourceKind, strings.TrimSpace(repoDir), sum.BOMFormat,
		sum.SpecVersion, sum.ComponentCount, sum.VulnerabilityCount, sumJSON, bomJSON, actor,
	).Scan(&id, &createdAt)
	if err != nil {
		return nil, err
	}
	return &SBOMRecord{
		ID: id, ProjectName: projectName, SourceKind: sourceKind, RepoDir: strings.TrimSpace(repoDir),
		BOMFormat: sum.BOMFormat, SpecVersion: sum.SpecVersion, ComponentCount: sum.ComponentCount,
		VulnerabilityCount: sum.VulnerabilityCount, Summary: *sum, BOM: *bom,
		CreatedBy: actor, CreatedAt: createdAt,
	}, nil
}

func (d *DB) ListSBOMs(limit int) ([]SBOMRecord, error) {
	if limit <= 0 || limit > 100 {
		limit = 30
	}
	rows, err := d.Query(`
SELECT id, project_name, source_kind, repo_dir, bom_format, spec_version,
       component_count, vulnerability_count, summary, created_by, created_at
FROM compliance_sboms
WHERE tenant_id = $1
ORDER BY id DESC
LIMIT $2`, DefaultTenant, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SBOMRecord{}
	for rows.Next() {
		var r SBOMRecord
		var sumRaw []byte
		if err := rows.Scan(
			&r.ID, &r.ProjectName, &r.SourceKind, &r.RepoDir, &r.BOMFormat, &r.SpecVersion,
			&r.ComponentCount, &r.VulnerabilityCount, &sumRaw, &r.CreatedBy, &r.CreatedAt,
		); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(sumRaw, &r.Summary)
		out = append(out, r)
	}
	return out, rows.Err()
}

// ExistingIntelChunkRefs returns the set of all valid [doc:X#chunk:Y] handles
// currently indexed for this tenant so citation audits can ground answers.
func (d *DB) ExistingIntelChunkRefs() (map[string]bool, error) {
	rows, err := d.Query(`SELECT document_id, seq FROM intel_chunks WHERE tenant_id = $1`, DefaultTenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	refs := map[string]bool{}
	for rows.Next() {
		var docID int64
		var seq int
		if err := rows.Scan(&docID, &seq); err != nil {
			return nil, err
		}
		refs[intelqa.FormatCitation(docID, seq)] = true
	}
	return refs, rows.Err()
}

func nonNilStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

// ---- U.6 Audit Execution Proofs ----

type ExecutionProofRecord struct {
	ID                    int64                      `json:"id"`
	ProjectName           string                     `json:"project_name"`
	RepoDir               string                     `json:"repo_dir,omitempty"`
	GitCommitSHA          string                     `json:"git_commit_sha,omitempty"`
	ExecutedCount         int                        `json:"executed_count"`
	ApplicableCount       int                        `json:"applicable_count"`
	CapabilityCoveragePct float64                    `json:"capability_coverage_pct"`
	GroundingPct          float64                    `json:"grounding_pct"`
	AuditChainVerified    bool                       `json:"audit_chain_verified"`
	ProofSHA256           string                     `json:"proof_sha256"`
	Report                proof.ExecutionProofReport `json:"report"`
	CreatedBy             string                     `json:"created_by"`
	CreatedAt             time.Time                  `json:"created_at"`
}

func (d *DB) SaveExecutionProof(rep *proof.ExecutionProofReport, actor string) (*ExecutionProofRecord, error) {
	if rep == nil {
		return nil, errors.New("execution proof report is nil")
	}
	raw, err := json.Marshal(rep)
	if err != nil {
		return nil, err
	}
	var id int64
	var createdAt time.Time
	err = d.QueryRow(`
INSERT INTO audit_execution_proofs(
  tenant_id, project_name, repo_dir, git_commit_sha, executed_count, applicable_count,
  capability_coverage_pct, grounding_pct, audit_chain_verified, proof_sha256, report, created_by
) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
RETURNING id, created_at`,
		DefaultTenant, rep.ProjectName, rep.RepoScope.RepoDir, rep.RepoScope.GitCommitSHA,
		rep.ExecutedCount, rep.ApplicableCount, rep.CapabilityCoveragePc, rep.Grounding.GroundingPct,
		rep.AuditChainVerified, rep.ProofSHA256, raw, actor,
	).Scan(&id, &createdAt)
	if err != nil {
		return nil, err
	}
	return &ExecutionProofRecord{
		ID: id, ProjectName: rep.ProjectName, RepoDir: rep.RepoScope.RepoDir,
		GitCommitSHA: rep.RepoScope.GitCommitSHA, ExecutedCount: rep.ExecutedCount,
		ApplicableCount: rep.ApplicableCount, CapabilityCoveragePct: rep.CapabilityCoveragePc,
		GroundingPct: rep.Grounding.GroundingPct, AuditChainVerified: rep.AuditChainVerified,
		ProofSHA256: rep.ProofSHA256, Report: *rep, CreatedBy: actor, CreatedAt: createdAt,
	}, nil
}

func (d *DB) GetExecutionProof(id int64) (*ExecutionProofRecord, error) {
	var r ExecutionProofRecord
	var raw []byte
	err := d.QueryRow(`
SELECT id, project_name, repo_dir, git_commit_sha, executed_count, applicable_count,
       capability_coverage_pct, grounding_pct, audit_chain_verified, proof_sha256,
       report, created_by, created_at
FROM audit_execution_proofs
WHERE tenant_id = $1 AND id = $2`, DefaultTenant, id).Scan(
		&r.ID, &r.ProjectName, &r.RepoDir, &r.GitCommitSHA, &r.ExecutedCount,
		&r.ApplicableCount, &r.CapabilityCoveragePct, &r.GroundingPct,
		&r.AuditChainVerified, &r.ProofSHA256, &raw, &r.CreatedBy, &r.CreatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrAnalysisNotFound
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal(raw, &r.Report)
	return &r, nil
}

func (d *DB) ListExecutionProofs(limit int) ([]ExecutionProofRecord, error) {
	if limit <= 0 || limit > 100 {
		limit = 30
	}
	rows, err := d.Query(`
SELECT id, project_name, repo_dir, git_commit_sha, executed_count, applicable_count,
       capability_coverage_pct, grounding_pct, audit_chain_verified, proof_sha256,
       report, created_by, created_at
FROM audit_execution_proofs
WHERE tenant_id = $1
ORDER BY id DESC
LIMIT $2`, DefaultTenant, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ExecutionProofRecord{}
	for rows.Next() {
		var r ExecutionProofRecord
		var raw []byte
		if err := rows.Scan(
			&r.ID, &r.ProjectName, &r.RepoDir, &r.GitCommitSHA, &r.ExecutedCount,
			&r.ApplicableCount, &r.CapabilityCoveragePct, &r.GroundingPct,
			&r.AuditChainVerified, &r.ProofSHA256, &raw, &r.CreatedBy, &r.CreatedAt,
		); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(raw, &r.Report)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (d *DB) CountPatchRuns() (int, error) {
	var n int
	if err := d.QueryRow(`SELECT COUNT(*) FROM patch_runs WHERE tenant_id = $1`, DefaultTenant).Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
}

// ---- U.7 Incremental Audit Cache & Multi-Trial Benchmark Persistence ----

type AuditCacheStats struct {
	IncrementalEntries int     `json:"incremental_entries"`
	BenchmarkEntries   int     `json:"benchmark_entries"`
	DistinctModels     int     `json:"distinct_models"`
	TotalCachedCostUSD float64 `json:"total_cached_cost_usd"`
}

type BenchmarkTrialRecord struct {
	ID        int64                       `json:"id"`
	Metrics   cache.BenchmarkTrialMetrics `json:"metrics"`
	CreatedBy string                      `json:"created_by"`
}

// LookupAuditFileCache resolves a batch of SHA-256 cache keys from audit_file_cache
// in chunks so incremental delta planning stays fast and driver-agnostic.
func (d *DB) LookupAuditFileCache(cacheKeys []string) (map[string]cache.CachedFileRecord, error) {
	out := make(map[string]cache.CachedFileRecord, len(cacheKeys))
	if len(cacheKeys) == 0 {
		return out, nil
	}
	const chunkSize = 400
	for start := 0; start < len(cacheKeys); start += chunkSize {
		end := start + chunkSize
		if end > len(cacheKeys) {
			end = len(cacheKeys)
		}
		chunk := cacheKeys[start:end]
		placeholders := make([]string, len(chunk))
		args := make([]any, 0, len(chunk)+1)
		args = append(args, DefaultTenant)
		for i, k := range chunk {
			placeholders[i] = fmt.Sprintf("$%d", i+2)
			args = append(args, k)
		}
		q := fmt.Sprintf(`
SELECT cache_key, namespace, mode, trial_index, repo_fingerprint, rel_path, file_sha256,
       model, reasoning_effort, prompt_version, findings_json, findings_count,
       high_count, medium_count, low_count, prompt_tokens, output_tokens, cost_usd, audited_at
FROM audit_file_cache
WHERE tenant_id = $1 AND cache_key IN (%s)`, strings.Join(placeholders, ","))
		rows, err := d.Query(q, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var r cache.CachedFileRecord
			var modeStr string
			var rawFindings []byte
			if err := rows.Scan(
				&r.CacheKey, &r.Namespace, &modeStr, &r.TrialIndex, &r.RepoFingerprint, &r.RelPath,
				&r.FileSHA256, &r.Model, &r.ReasoningEffort, &r.PromptVersion, &rawFindings,
				&r.FindingsCount, &r.HighCount, &r.MediumCount, &r.LowCount,
				&r.PromptTokens, &r.OutputTokens, &r.CostUSD, &r.AuditedAt,
			); err != nil {
				rows.Close()
				return nil, err
			}
			r.Mode = cache.CacheMode(modeStr)
			r.FindingsJSON = json.RawMessage(rawFindings)
			out[r.CacheKey] = r
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, err
		}
		rows.Close()
	}
	return out, nil
}

// UpsertAuditFileCache records or refreshes a single file's content-addressed
// audit cache entry in its isolated mode/trial namespace.
func (d *DB) UpsertAuditFileCache(rec cache.CachedFileRecord, actor string) error {
	mode := rec.Mode
	if mode == "" {
		mode = cache.ModeIncremental
	}
	key, ns, err := cache.BuildCacheKey(cache.KeyInput{
		Mode:            mode,
		TrialIndex:      rec.TrialIndex,
		RelPath:         rec.RelPath,
		FileSHA256:      rec.FileSHA256,
		Model:           rec.Model,
		ReasoningEffort: rec.ReasoningEffort,
		PromptVersion:   rec.PromptVersion,
	})
	if err != nil {
		return err
	}
	if rec.CacheKey == "" {
		rec.CacheKey = key
	}
	if rec.Namespace == "" {
		rec.Namespace = ns
	}
	findings := rec.FindingsJSON
	if len(findings) == 0 {
		findings = json.RawMessage(`[]`)
	}
	effort := strings.TrimSpace(rec.ReasoningEffort)
	if effort == "" {
		effort = "default"
	}
	pver := strings.TrimSpace(rec.PromptVersion)
	if pver == "" {
		pver = cache.DefaultPromptVersion
	}
	_, err = d.Exec(`
INSERT INTO audit_file_cache(
  tenant_id, cache_key, namespace, mode, trial_index, repo_fingerprint, rel_path,
  file_sha256, model, reasoning_effort, prompt_version, findings_json,
  findings_count, high_count, medium_count, low_count, prompt_tokens, output_tokens,
  cost_usd, created_by, audited_at
) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,now())
ON CONFLICT (tenant_id, cache_key) DO UPDATE SET
  findings_json  = EXCLUDED.findings_json,
  findings_count = EXCLUDED.findings_count,
  high_count     = EXCLUDED.high_count,
  medium_count   = EXCLUDED.medium_count,
  low_count      = EXCLUDED.low_count,
  prompt_tokens  = EXCLUDED.prompt_tokens,
  output_tokens  = EXCLUDED.output_tokens,
  cost_usd       = EXCLUDED.cost_usd,
  audited_at     = now()`,
		DefaultTenant, rec.CacheKey, rec.Namespace, string(mode), rec.TrialIndex,
		strings.TrimSpace(rec.RepoFingerprint), rec.RelPath, rec.FileSHA256, rec.Model,
		effort, pver, findings, rec.FindingsCount, rec.HighCount, rec.MediumCount,
		rec.LowCount, rec.PromptTokens, rec.OutputTokens, rec.CostUSD, actor,
	)
	return err
}

func (d *DB) GetAuditCacheStats() (AuditCacheStats, error) {
	var st AuditCacheStats
	err := d.QueryRow(`
SELECT
  COALESCE(SUM(CASE WHEN mode = 'incremental' THEN 1 ELSE 0 END), 0),
  COALESCE(SUM(CASE WHEN mode = 'benchmark' THEN 1 ELSE 0 END), 0),
  COUNT(DISTINCT model),
  COALESCE(SUM(cost_usd), 0)
FROM audit_file_cache
WHERE tenant_id = $1`, DefaultTenant).Scan(
		&st.IncrementalEntries, &st.BenchmarkEntries, &st.DistinctModels, &st.TotalCachedCostUSD,
	)
	return st, err
}

// SaveBenchmarkTrial persists one verified benchmark trial (trial_index 1..3).
func (d *DB) SaveBenchmarkTrial(tr cache.BenchmarkTrialMetrics, actor string) (*BenchmarkTrialRecord, error) {
	if strings.TrimSpace(tr.ProjectName) == "" || strings.TrimSpace(tr.Model) == "" {
		return nil, errors.New("project_name and model are required")
	}
	if tr.TrialIndex < 1 || tr.TrialIndex > cache.MaxBenchmarkTrials {
		return nil, fmt.Errorf("trial_index must be in [1, %d]", cache.MaxBenchmarkTrials)
	}
	effort := strings.TrimSpace(tr.ReasoningEffort)
	if effort == "" {
		effort = "default"
	}
	var id int64
	var recordedAt time.Time
	err := d.QueryRow(`
INSERT INTO audit_benchmark_runs(
  tenant_id, project_name, repo_commit_sha, provider, model, reasoning_effort,
  trial_index, files_audited, findings_count, high_findings_count, grounded_pct,
  witness_confirmed_pct, patch_pass_rate_pct, latency_ms, prompt_tokens,
  billed_output_tokens, thinking_tokens, cost_usd, proof_sha256, created_by
) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20)
ON CONFLICT (tenant_id, project_name, repo_commit_sha, model, reasoning_effort, trial_index) DO UPDATE SET
  files_audited         = EXCLUDED.files_audited,
  findings_count        = EXCLUDED.findings_count,
  high_findings_count   = EXCLUDED.high_findings_count,
  grounded_pct          = EXCLUDED.grounded_pct,
  witness_confirmed_pct = EXCLUDED.witness_confirmed_pct,
  patch_pass_rate_pct   = EXCLUDED.patch_pass_rate_pct,
  latency_ms            = EXCLUDED.latency_ms,
  prompt_tokens         = EXCLUDED.prompt_tokens,
  billed_output_tokens  = EXCLUDED.billed_output_tokens,
  thinking_tokens       = EXCLUDED.thinking_tokens,
  cost_usd              = EXCLUDED.cost_usd,
  proof_sha256          = EXCLUDED.proof_sha256,
  recorded_at           = now()
RETURNING id, recorded_at`,
		DefaultTenant, strings.TrimSpace(tr.ProjectName), strings.TrimSpace(tr.RepoCommitSHA),
		strings.TrimSpace(tr.Provider), strings.TrimSpace(tr.Model), effort,
		tr.TrialIndex, tr.FilesAudited, tr.FindingsCount, tr.HighFindingsCount,
		tr.GroundedPct, tr.WitnessConfirmedPct, tr.PatchPassRatePct, tr.LatencyMs,
		tr.PromptTokens, tr.BilledOutputTokens, tr.ThinkingTokens, tr.CostUSD,
		strings.TrimSpace(tr.ProofSHA256), actor,
	).Scan(&id, &recordedAt)
	if err != nil {
		return nil, err
	}
	tr.ReasoningEffort = effort
	tr.RecordedAt = recordedAt
	return &BenchmarkTrialRecord{ID: id, Metrics: tr, CreatedBy: actor}, nil
}

func (d *DB) ListBenchmarkTrials(projectName, model string, limit int) ([]BenchmarkTrialRecord, error) {
	if limit <= 0 || limit > 200 {
		limit = 60
	}
	var conds []string
	args := []any{DefaultTenant}
	conds = append(conds, "tenant_id = $1")
	if p := strings.TrimSpace(projectName); p != "" {
		args = append(args, p)
		conds = append(conds, fmt.Sprintf("project_name = $%d", len(args)))
	}
	if m := strings.TrimSpace(model); m != "" {
		args = append(args, m)
		conds = append(conds, fmt.Sprintf("model = $%d", len(args)))
	}
	args = append(args, limit)
	q := fmt.Sprintf(`
SELECT id, project_name, repo_commit_sha, provider, model, reasoning_effort,
       trial_index, files_audited, findings_count, high_findings_count, grounded_pct,
       witness_confirmed_pct, patch_pass_rate_pct, latency_ms, prompt_tokens,
       billed_output_tokens, thinking_tokens, cost_usd, proof_sha256, created_by, recorded_at
FROM audit_benchmark_runs
WHERE %s
ORDER BY project_name ASC, model ASC, trial_index ASC
LIMIT $%d`, strings.Join(conds, " AND "), len(args))
	rows, err := d.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []BenchmarkTrialRecord{}
	for rows.Next() {
		var r BenchmarkTrialRecord
		if err := rows.Scan(
			&r.ID, &r.Metrics.ProjectName, &r.Metrics.RepoCommitSHA, &r.Metrics.Provider,
			&r.Metrics.Model, &r.Metrics.ReasoningEffort, &r.Metrics.TrialIndex,
			&r.Metrics.FilesAudited, &r.Metrics.FindingsCount, &r.Metrics.HighFindingsCount,
			&r.Metrics.GroundedPct, &r.Metrics.WitnessConfirmedPct, &r.Metrics.PatchPassRatePct,
			&r.Metrics.LatencyMs, &r.Metrics.PromptTokens, &r.Metrics.BilledOutputTokens,
			&r.Metrics.ThinkingTokens, &r.Metrics.CostUSD, &r.Metrics.ProofSHA256,
			&r.CreatedBy, &r.Metrics.RecordedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ---- U.8 Defensive Witness Verification Persistence ----

type WitnessRunRecord struct {
	ID          int64                 `json:"id"`
	SASTIssueID *int64                `json:"sast_issue_id,omitempty"`
	Result      witness.WitnessResult `json:"result"`
	CreatedBy   string                `json:"created_by"`
	CreatedAt   time.Time             `json:"created_at"`
}

func (d *DB) SaveWitnessRun(sastIssueID *int64, res *witness.WitnessResult, actor string) (*WitnessRunRecord, error) {
	if res == nil || strings.TrimSpace(res.WitnessSHA256) == "" {
		return nil, errors.New("witness result with digest is required")
	}
	raw, err := json.Marshal(res)
	if err != nil {
		return nil, err
	}
	var id int64
	var createdAt time.Time
	err = d.QueryRow(`
INSERT INTO audit_witness_runs(
  tenant_id, sast_issue_id, finding_ref, finding_title, target_file_path,
  test_file_path, ecosystem, git_commit_sha, verdict, verdict_reason,
  base_passed, patch_applied, patched_passed, duration_ms, witness_sha256,
  result, created_by
) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)
RETURNING id, created_at`,
		DefaultTenant, sastIssueID, res.FindingRef, res.FindingTitle, res.TargetFilePath,
		res.TestFilePath, res.Ecosystem, res.GitCommitSHA, string(res.Verdict), res.VerdictReason,
		res.BasePassed, res.PatchApplied, res.PatchedPassed, res.DurationMs, res.WitnessSHA256,
		raw, actor,
	).Scan(&id, &createdAt)
	if err != nil {
		return nil, err
	}
	return &WitnessRunRecord{
		ID:          id,
		SASTIssueID: sastIssueID,
		Result:      *res,
		CreatedBy:   actor,
		CreatedAt:   createdAt,
	}, nil
}

func (d *DB) ListWitnessRuns(limit int) ([]WitnessRunRecord, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := d.Query(`
SELECT id, sast_issue_id, result, created_by, created_at
FROM audit_witness_runs
WHERE tenant_id = $1
ORDER BY id DESC
LIMIT $2`, DefaultTenant, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []WitnessRunRecord{}
	for rows.Next() {
		var r WitnessRunRecord
		var issueID sql.NullInt64
		var raw []byte
		if err := rows.Scan(&r.ID, &issueID, &raw, &r.CreatedBy, &r.CreatedAt); err != nil {
			return nil, err
		}
		if issueID.Valid {
			v := issueID.Int64
			r.SASTIssueID = &v
		}
		_ = json.Unmarshal(raw, &r.Result)
		out = append(out, r)
	}
	return out, rows.Err()
}

// ---- U.9 End-to-End Audit Orchestration Run Persistence ----

type OrchestrationRunRecord struct {
	ID                 int64           `json:"id"`
	RunID              string          `json:"run_id"`
	ProjectName        string          `json:"project_name"`
	RepoSource         string          `json:"repo_source"`
	SourceType         string          `json:"source_type"`
	RepoDir            string          `json:"repo_dir,omitempty"`
	GitRef             string          `json:"git_ref,omitempty"`
	CommitSHA          string          `json:"commit_sha,omitempty"`
	Mode               string          `json:"mode"`
	TrialCount         int             `json:"trial_count"`
	WitnessAll         bool            `json:"witness_all"`
	Models             []string        `json:"models"`
	Status             string          `json:"status"`
	ErrorText          string          `json:"error_text,omitempty"`
	CheckpointDir      string          `json:"checkpoint_dir,omitempty"`
	ProgressJSON       json.RawMessage `json:"progress_json"`
	ConsensusJSON      json.RawMessage `json:"consensus_json"`
	WitnessSummaryJSON json.RawMessage `json:"witness_summary_json"`
	PostureJSON        json.RawMessage `json:"posture_json"`
	ProofSHA256        string          `json:"proof_sha256,omitempty"`
	TotalCostUSD       float64         `json:"total_cost_usd"`
	CreatedBy          string          `json:"created_by"`
	CreatedAt          time.Time       `json:"created_at"`
	UpdatedAt          time.Time       `json:"updated_at"`
	CompletedAt        *time.Time      `json:"completed_at,omitempty"`
}

func (d *DB) CreateOrchestrationRun(rec *OrchestrationRunRecord) (*OrchestrationRunRecord, error) {
	if rec == nil || strings.TrimSpace(rec.RunID) == "" || strings.TrimSpace(rec.RepoSource) == "" {
		return nil, errors.New("run_id and repo_source are required")
	}
	mode := rec.Mode
	if mode != "benchmark" {
		mode = "incremental"
	}
	trials := rec.TrialCount
	if trials < 1 {
		trials = 1
	}
	if trials > 3 {
		trials = 3
	}
	srcType := rec.SourceType
	if srcType != "git" {
		srcType = "local"
	}
	status := rec.Status
	if status == "" {
		status = "queued"
	}
	modelsJSON, _ := json.Marshal(nonNilStrings(rec.Models))
	progressJSON := defaultJSONObj(rec.ProgressJSON)
	consensusJSON := defaultJSONObj(rec.ConsensusJSON)
	witnessJSON := defaultJSONObj(rec.WitnessSummaryJSON)
	postureJSON := defaultJSONObj(rec.PostureJSON)

	err := d.QueryRow(`
INSERT INTO audit_orchestration_runs(
  tenant_id, run_id, project_name, repo_source, source_type, repo_dir, git_ref,
  commit_sha, mode, trial_count, witness_all, models_json, status, error_text,
  checkpoint_dir, progress_json, consensus_json, witness_summary_json, posture_json,
  proof_sha256, total_cost_usd, created_by
) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22)
RETURNING id, created_at, updated_at`,
		DefaultTenant, rec.RunID, rec.ProjectName, rec.RepoSource, srcType, rec.RepoDir, rec.GitRef,
		rec.CommitSHA, mode, trials, rec.WitnessAll, modelsJSON, status, rec.ErrorText,
		rec.CheckpointDir, progressJSON, consensusJSON, witnessJSON, postureJSON,
		rec.ProofSHA256, rec.TotalCostUSD, rec.CreatedBy,
	).Scan(&rec.ID, &rec.CreatedAt, &rec.UpdatedAt)
	if err != nil {
		return nil, err
	}
	rec.Mode = mode
	rec.TrialCount = trials
	rec.SourceType = srcType
	rec.Status = status
	rec.ProgressJSON = progressJSON
	rec.ConsensusJSON = consensusJSON
	rec.WitnessSummaryJSON = witnessJSON
	rec.PostureJSON = postureJSON
	return rec, nil
}

func (d *DB) UpdateOrchestrationRun(rec *OrchestrationRunRecord) error {
	if rec == nil || strings.TrimSpace(rec.RunID) == "" {
		return errors.New("run_id is required")
	}
	_, err := d.Exec(`
UPDATE audit_orchestration_runs
SET project_name = $3,
    repo_dir = $4,
    commit_sha = $5,
    status = $6,
    error_text = $7,
    progress_json = $8,
    consensus_json = $9,
    witness_summary_json = $10,
    posture_json = $11,
    proof_sha256 = $12,
    total_cost_usd = $13,
    completed_at = $14
WHERE tenant_id = $1 AND run_id = $2`,
		DefaultTenant, rec.RunID, rec.ProjectName, rec.RepoDir, rec.CommitSHA,
		rec.Status, rec.ErrorText,
		defaultJSONObj(rec.ProgressJSON),
		defaultJSONObj(rec.ConsensusJSON),
		defaultJSONObj(rec.WitnessSummaryJSON),
		defaultJSONObj(rec.PostureJSON),
		rec.ProofSHA256, rec.TotalCostUSD, rec.CompletedAt,
	)
	return err
}

func (d *DB) GetOrchestrationRun(runID string) (*OrchestrationRunRecord, error) {
	var r OrchestrationRunRecord
	var modelsRaw, progRaw, consRaw, witRaw, posRaw []byte
	var completed sql.NullTime
	err := d.QueryRow(`
SELECT id, run_id, project_name, repo_source, source_type, repo_dir, git_ref,
       commit_sha, mode, trial_count, witness_all, models_json, status, error_text,
       checkpoint_dir, progress_json, consensus_json, witness_summary_json, posture_json,
       proof_sha256, total_cost_usd, created_by, created_at, updated_at, completed_at
FROM audit_orchestration_runs
WHERE tenant_id = $1 AND run_id = $2`, DefaultTenant, strings.TrimSpace(runID)).Scan(
		&r.ID, &r.RunID, &r.ProjectName, &r.RepoSource, &r.SourceType, &r.RepoDir, &r.GitRef,
		&r.CommitSHA, &r.Mode, &r.TrialCount, &r.WitnessAll, &modelsRaw, &r.Status, &r.ErrorText,
		&r.CheckpointDir, &progRaw, &consRaw, &witRaw, &posRaw,
		&r.ProofSHA256, &r.TotalCostUSD, &r.CreatedBy, &r.CreatedAt, &r.UpdatedAt, &completed,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrAnalysisNotFound
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal(modelsRaw, &r.Models)
	if r.Models == nil {
		r.Models = []string{}
	}
	r.ProgressJSON = defaultJSONObj(progRaw)
	r.ConsensusJSON = defaultJSONObj(consRaw)
	r.WitnessSummaryJSON = defaultJSONObj(witRaw)
	r.PostureJSON = defaultJSONObj(posRaw)
	if completed.Valid {
		t := completed.Time
		r.CompletedAt = &t
	}
	return &r, nil
}

func (d *DB) ListOrchestrationRuns(limit int) ([]OrchestrationRunRecord, error) {
	if limit <= 0 || limit > 100 {
		limit = 30
	}
	rows, err := d.Query(`
SELECT id, run_id, project_name, repo_source, source_type, repo_dir, git_ref,
       commit_sha, mode, trial_count, witness_all, models_json, status, error_text,
       checkpoint_dir, progress_json, consensus_json, witness_summary_json, posture_json,
       proof_sha256, total_cost_usd, created_by, created_at, updated_at, completed_at
FROM audit_orchestration_runs
WHERE tenant_id = $1
ORDER BY id DESC
LIMIT $2`, DefaultTenant, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []OrchestrationRunRecord{}
	for rows.Next() {
		var r OrchestrationRunRecord
		var modelsRaw, progRaw, consRaw, witRaw, posRaw []byte
		var completed sql.NullTime
		if err := rows.Scan(
			&r.ID, &r.RunID, &r.ProjectName, &r.RepoSource, &r.SourceType, &r.RepoDir, &r.GitRef,
			&r.CommitSHA, &r.Mode, &r.TrialCount, &r.WitnessAll, &modelsRaw, &r.Status, &r.ErrorText,
			&r.CheckpointDir, &progRaw, &consRaw, &witRaw, &posRaw,
			&r.ProofSHA256, &r.TotalCostUSD, &r.CreatedBy, &r.CreatedAt, &r.UpdatedAt, &completed,
		); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(modelsRaw, &r.Models)
		if r.Models == nil {
			r.Models = []string{}
		}
		r.ProgressJSON = defaultJSONObj(progRaw)
		r.ConsensusJSON = defaultJSONObj(consRaw)
		r.WitnessSummaryJSON = defaultJSONObj(witRaw)
		r.PostureJSON = defaultJSONObj(posRaw)
		if completed.Valid {
			t := completed.Time
			r.CompletedAt = &t
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func defaultJSONObj(raw json.RawMessage) json.RawMessage {
	if len(strings.TrimSpace(string(raw))) == 0 {
		return json.RawMessage(`{}`)
	}
	return raw
}



