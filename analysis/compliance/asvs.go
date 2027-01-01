// Package compliance implements enterprise AppSec posture evaluation, OWASP
// ASVS v4.0.3 and CWE Top 25 mapping, CycloneDX 1.5 SBOM generation/ingestion,
// deterministic release-gate checks, and auditable Markdown/JSON executive
// posture reports.
package compliance

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
)

// ASVSChapter maps one OWASP ASVS v4.0.3 control chapter.
type ASVSChapter struct {
	ID    string `json:"id"`
	Title string `json:"title"`
}

// CWEEntry links a canonical CWE identifier to its name, CWE Top 25 flag, and
// primary OWASP ASVS v4.0.3 chapter.
type CWEEntry struct {
	CWE     string
	Name    string
	Top25   bool
	Rank    int
	Chapter string
}

var asvsChapters = []ASVSChapter{
	{ID: "V2", Title: "Authentication"},
	{ID: "V3", Title: "Session Management"},
	{ID: "V4", Title: "Access Control"},
	{ID: "V5", Title: "Validation, Sanitization and Encoding"},
	{ID: "V6", Title: "Stored Cryptography"},
	{ID: "V7", Title: "Error Handling and Logging"},
	{ID: "V8", Title: "Data Protection"},
	{ID: "V9", Title: "Communication"},
	{ID: "V10", Title: "Malicious Code"},
	{ID: "V12", Title: "Files and Resources"},
	{ID: "V13", Title: "API and Web Service"},
	{ID: "V14", Title: "Configuration"},
}

var cweCatalog = map[string]CWEEntry{
	"CWE-79":  {CWE: "CWE-79", Name: "Cross-site Scripting (XSS)", Top25: true, Rank: 1, Chapter: "V5"},
	"CWE-787": {CWE: "CWE-787", Name: "Out-of-bounds Write", Top25: true, Rank: 2, Chapter: "V5"},
	"CWE-89":  {CWE: "CWE-89", Name: "SQL Injection", Top25: true, Rank: 3, Chapter: "V5"},
	"CWE-352": {CWE: "CWE-352", Name: "Cross-Site Request Forgery (CSRF)", Top25: true, Rank: 4, Chapter: "V4"},
	"CWE-22":  {CWE: "CWE-22", Name: "Path Traversal", Top25: true, Rank: 5, Chapter: "V12"},
	"CWE-125": {CWE: "CWE-125", Name: "Out-of-bounds Read", Top25: true, Rank: 6, Chapter: "V5"},
	"CWE-78":  {CWE: "CWE-78", Name: "OS Command Injection", Top25: true, Rank: 7, Chapter: "V5"},
	"CWE-416": {CWE: "CWE-416", Name: "Use After Free", Top25: true, Rank: 8, Chapter: "V5"},
	"CWE-862": {CWE: "CWE-862", Name: "Missing Authorization", Top25: true, Rank: 9, Chapter: "V4"},
	"CWE-434": {CWE: "CWE-434", Name: "Unrestricted Upload of File with Dangerous Type", Top25: true, Rank: 10, Chapter: "V12"},
	"CWE-94":  {CWE: "CWE-94", Name: "Code Injection", Top25: true, Rank: 11, Chapter: "V5"},
	"CWE-20":  {CWE: "CWE-20", Name: "Improper Input Validation", Top25: true, Rank: 12, Chapter: "V5"},
	"CWE-77":  {CWE: "CWE-77", Name: "Command Injection", Top25: true, Rank: 13, Chapter: "V5"},
	"CWE-287": {CWE: "CWE-287", Name: "Improper Authentication", Top25: true, Rank: 14, Chapter: "V2"},
	"CWE-269": {CWE: "CWE-269", Name: "Improper Privilege Management", Top25: true, Rank: 15, Chapter: "V4"},
	"CWE-502": {CWE: "CWE-502", Name: "Deserialization of Untrusted Data", Top25: true, Rank: 16, Chapter: "V5"},
	"CWE-200": {CWE: "CWE-200", Name: "Exposure of Sensitive Information", Top25: true, Rank: 17, Chapter: "V8"},
	"CWE-863": {CWE: "CWE-863", Name: "Incorrect Authorization", Top25: true, Rank: 18, Chapter: "V4"},
	"CWE-918": {CWE: "CWE-918", Name: "Server-Side Request Forgery (SSRF)", Top25: true, Rank: 19, Chapter: "V13"},
	"CWE-119": {CWE: "CWE-119", Name: "Improper Restriction of Operations within Memory Buffer", Top25: true, Rank: 20, Chapter: "V5"},
	"CWE-476": {CWE: "CWE-476", Name: "NULL Pointer Dereference", Top25: true, Rank: 21, Chapter: "V7"},
	"CWE-798": {CWE: "CWE-798", Name: "Use of Hard-coded Credentials", Top25: true, Rank: 22, Chapter: "V2"},
	"CWE-190": {CWE: "CWE-190", Name: "Integer Overflow or Wraparound", Top25: true, Rank: 23, Chapter: "V5"},
	"CWE-400": {CWE: "CWE-400", Name: "Uncontrolled Resource Consumption", Top25: true, Rank: 24, Chapter: "V13"},
	"CWE-306": {CWE: "CWE-306", Name: "Missing Authentication for Critical Function", Top25: true, Rank: 25, Chapter: "V2"},
	// Additional high-frequency enterprise CWEs
	"CWE-327": {CWE: "CWE-327", Name: "Use of a Broken or Risky Cryptographic Algorithm", Chapter: "V6"},
	"CWE-328": {CWE: "CWE-328", Name: "Use of Weak Hash", Chapter: "V6"},
	"CWE-330": {CWE: "CWE-330", Name: "Use of Insufficiently Random Values", Chapter: "V6"},
	"CWE-295": {CWE: "CWE-295", Name: "Improper Certificate Validation", Chapter: "V9"},
	"CWE-319": {CWE: "CWE-319", Name: "Cleartext Transmission of Sensitive Information", Chapter: "V9"},
	"CWE-384": {CWE: "CWE-384", Name: "Session Fixation", Chapter: "V3"},
	"CWE-613": {CWE: "CWE-613", Name: "Insufficient Session Expiration", Chapter: "V3"},
	"CWE-601": {CWE: "CWE-601", Name: "URL Redirection to Untrusted Site", Chapter: "V5"},
	"CWE-611": {CWE: "CWE-611", Name: "Improper Restriction of XML External Entity Reference", Chapter: "V5"},
	"CWE-732": {CWE: "CWE-732", Name: "Incorrect Permission Assignment for Critical Resource", Chapter: "V14"},
	"CWE-532": {CWE: "CWE-532", Name: "Insertion of Sensitive Information into Log File", Chapter: "V7"},
	"CWE-788": {CWE: "CWE-788", Name: "Access of Memory Location After End of Buffer", Chapter: "V5"},
}

// IssueInput is the minimal normalized finding view evaluated for compliance.
type IssueInput struct {
	CWE            string
	Severity       string
	TriageStatus   string
	WitnessVerdict string // optional: CONFIRMED | VERIFIED_FIXED | DISMISSED_MITIGATED | NEEDS_REVIEW
}

// ArtifactInput is the minimal binary hardening snapshot for compliance.
type ArtifactInput struct {
	FileName        string
	HardeningScore  int
	HardeningGrade  string
	PackedSuspected bool
}

// PatchInput is the minimal patch remediation snapshot for compliance.
type PatchInput struct {
	Status           string
	FirstAttemptPass bool
	RegressionFree   bool
}

// GatePolicy configures deterministic release-gate thresholds.
type GatePolicy struct {
	MaxCritical       int `json:"max_critical"`
	MaxHigh           int `json:"max_high"`
	MinHardeningScore int `json:"min_hardening_score"`
}

// DefaultGatePolicy returns strict enterprise defaults (zero critical/high,
// >=70 average binary hardening score when artifacts exist).
func DefaultGatePolicy() GatePolicy {
	return GatePolicy{
		MaxCritical:       0,
		MaxHigh:           0,
		MinHardeningScore: 70,
	}
}

// PostureInput aggregates all defensive evidence for a compliance snapshot.
type PostureInput struct {
	ProjectName string
	Issues      []IssueInput
	Artifacts   []ArtifactInput
	Patches     []PatchInput
	SBOM        *SBOMSummary
	Policy      *GatePolicy
}

// ASVSChapterResult summarizes findings mapped to one OWASP ASVS chapter.
type ASVSChapterResult struct {
	ChapterID  string   `json:"chapter_id"`
	Title      string   `json:"title"`
	Status     string   `json:"status"` // pass | warning | fail
	IssueCount int      `json:"issue_count"`
	HighPlus   int      `json:"high_plus"`
	CWEs       []string `json:"cwes"`
}

// CWETop25Hit records occurrences of one CWE Top 25 weakness.
type CWETop25Hit struct {
	CWE   string `json:"cwe"`
	Name  string `json:"name"`
	Rank  int    `json:"rank"`
	Count int    `json:"count"`
}

// PatchMetrics summarizes defensive remediation quality.
type PatchMetrics struct {
	Total            int     `json:"total"`
	Verified         int     `json:"verified"`
	Approved         int     `json:"approved"`
	FirstAttemptRate float64 `json:"first_attempt_rate"`
	RegressionFree   int     `json:"regression_free"`
}

// GateEvaluation records the deterministic pass/warn/block release gate result.
type GateEvaluation struct {
	Verdict string   `json:"verdict"` // pass | warn | block
	Reasons []string `json:"reasons"`
}

// PostureReport is the complete enterprise compliance and audit posture snapshot.
type PostureReport struct {
	ProjectName          string              `json:"project_name"`
	GeneratedAt          time.Time           `json:"generated_at"`
	OverallScore         int                 `json:"overall_score"`
	Grade                string              `json:"grade"`
	ActiveIssues         int                 `json:"active_issues"`
	BySeverity           map[string]int      `json:"by_severity"`
	CWETop25Hits         []CWETop25Hit       `json:"cwe_top25_hits"`
	ASVSChapters         []ASVSChapterResult `json:"asvs_chapters"`
	ArtifactCount        int                 `json:"artifact_count"`
	AverageHardening     int                 `json:"average_hardening"`
	PackedArtifactCount  int                 `json:"packed_artifact_count"`
	PatchMetrics         PatchMetrics        `json:"patch_metrics"`
	SBOM                 *SBOMSummary        `json:"sbom,omitempty"`
	Gate                 GateEvaluation      `json:"gate"`
	ReportSHA256         string              `json:"report_sha256"`
}

// LookupCWE returns catalog metadata for a canonical CWE ID (e.g. "CWE-89").
func LookupCWE(cwe string) (CWEEntry, bool) {
	e, ok := cweCatalog[strings.ToUpper(strings.TrimSpace(cwe))]
	return e, ok
}

// EvaluatePosture computes the OWASP ASVS / CWE Top 25 posture, binary
// hardening average, patch verification metrics, and release gate verdict.
func EvaluatePosture(in PostureInput) *PostureReport {
	pol := DefaultGatePolicy()
	if in.Policy != nil {
		pol = *in.Policy
	}

	name := strings.TrimSpace(in.ProjectName)
	if name == "" {
		name = "ARTEX-Ultra Workspace"
	}

	bySev := map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
	chapterIssues := map[string]int{}
	chapterHigh := map[string]int{}
	chapterCWEs := map[string]map[string]bool{}
	top25Counts := map[string]int{}
	activeIssues := 0

	for _, iss := range in.Issues {
		st := strings.ToLower(strings.TrimSpace(iss.TriageStatus))
		wv := strings.ToUpper(strings.TrimSpace(iss.WitnessVerdict))
		if st == "false_positive" || st == "patched" || wv == "DISMISSED_MITIGATED" || wv == "VERIFIED_FIXED" {
			continue
		}
		activeIssues++
		sev := strings.ToLower(strings.TrimSpace(iss.Severity))
		if _, ok := bySev[sev]; !ok {
			sev = "info"
		}
		bySev[sev]++
		cwe := strings.ToUpper(strings.TrimSpace(iss.CWE))
		if cwe == "" {
			continue
		}
		entry, ok := cweCatalog[cwe]
		chap := "V14"
		if ok {
			chap = entry.Chapter
			if entry.Top25 {
				top25Counts[cwe]++
			}
		}
		chapterIssues[chap]++
		if sev == "critical" || sev == "high" {
			chapterHigh[chap]++
		}
		if chapterCWEs[chap] == nil {
			chapterCWEs[chap] = map[string]bool{}
		}
		chapterCWEs[chap][cwe] = true
	}

	var top25 []CWETop25Hit
	for cwe, cnt := range top25Counts {
		e := cweCatalog[cwe]
		top25 = append(top25, CWETop25Hit{CWE: cwe, Name: e.Name, Rank: e.Rank, Count: cnt})
	}
	sort.Slice(top25, func(i, j int) bool {
		if top25[i].Count != top25[j].Count {
			return top25[i].Count > top25[j].Count
		}
		return top25[i].Rank < top25[j].Rank
	})

	chapters := make([]ASVSChapterResult, 0, len(asvsChapters))
	for _, ch := range asvsChapters {
		cnt := chapterIssues[ch.ID]
		hi := chapterHigh[ch.ID]
		status := "pass"
		if hi > 0 {
			status = "fail"
		} else if cnt > 0 {
			status = "warning"
		}
		var cwes []string
		for c := range chapterCWEs[ch.ID] {
			cwes = append(cwes, c)
		}
		sort.Strings(cwes)
		if cwes == nil {
			cwes = []string{}
		}
		chapters = append(chapters, ASVSChapterResult{
			ChapterID:  ch.ID,
			Title:      ch.Title,
			Status:     status,
			IssueCount: cnt,
			HighPlus:   hi,
			CWEs:       cwes,
		})
	}

	// Binary hardening averages
	hardSum := 0
	packed := 0
	for _, a := range in.Artifacts {
		hardSum += a.HardeningScore
		if a.PackedSuspected {
			packed++
		}
	}
	avgHard := 0
	if len(in.Artifacts) > 0 {
		avgHard = int(math.Round(float64(hardSum) / float64(len(in.Artifacts))))
	}

	// Patch verification metrics
	pm := PatchMetrics{Total: len(in.Patches)}
	firstPass := 0
	for _, p := range in.Patches {
		if p.Status == "verified" || p.Status == "approved" {
			pm.Verified++
		}
		if p.Status == "approved" {
			pm.Approved++
		}
		if p.FirstAttemptPass {
			firstPass++
		}
		if p.RegressionFree {
			pm.RegressionFree++
		}
	}
	if pm.Total > 0 {
		pm.FirstAttemptRate = math.Round((float64(firstPass)/float64(pm.Total))*1000) / 10
	}

	// Composite enterprise posture score (0–100)
	score := 100
	score -= min(bySev["critical"]*25, 60)
	score -= min(bySev["high"]*12, 36)
	score -= min(bySev["medium"]*4, 20)
	score -= min(bySev["low"]*1, 10)
	if len(in.Artifacts) > 0 && avgHard < 80 {
		score -= (80 - avgHard) / 4
	}
	if packed > 0 {
		score -= min(packed*5, 15)
	}
	if score < 0 {
		score = 0
	}
	grade := scoreToGrade(score)

	// Deterministic Release Gate
	gate := GateEvaluation{Verdict: "pass", Reasons: []string{}}
	if bySev["critical"] > pol.MaxCritical {
		gate.Verdict = "block"
		gate.Reasons = append(gate.Reasons, fmt.Sprintf("%d critical SAST issue(s) exceed limit %d", bySev["critical"], pol.MaxCritical))
	}
	if bySev["high"] > pol.MaxHigh {
		gate.Verdict = "block"
		gate.Reasons = append(gate.Reasons, fmt.Sprintf("%d high SAST issue(s) exceed limit %d", bySev["high"], pol.MaxHigh))
	}
	if len(in.Artifacts) > 0 && avgHard < pol.MinHardeningScore {
		if gate.Verdict != "block" {
			gate.Verdict = "warn"
		}
		gate.Reasons = append(gate.Reasons, fmt.Sprintf("average binary hardening score %d is below threshold %d", avgHard, pol.MinHardeningScore))
	}
	if packed > 0 {
		if gate.Verdict == "pass" {
			gate.Verdict = "warn"
		}
		gate.Reasons = append(gate.Reasons, fmt.Sprintf("%d binary artifact(s) exhibit high entropy (suspected packing)", packed))
	}
	if len(gate.Reasons) == 0 {
		gate.Reasons = append(gate.Reasons, "All configured AppSec compliance gate checks passed.")
	}

	rep := &PostureReport{
		ProjectName:         name,
		GeneratedAt:         time.Now().UTC(),
		OverallScore:        score,
		Grade:               grade,
		ActiveIssues:        activeIssues,
		BySeverity:          bySev,
		CWETop25Hits:        top25,
		ASVSChapters:        chapters,
		ArtifactCount:       len(in.Artifacts),
		AverageHardening:    avgHard,
		PackedArtifactCount: packed,
		PatchMetrics:        pm,
		SBOM:                in.SBOM,
		Gate:                gate,
	}
	md := RenderMarkdownReport(rep)
	sum := sha256.Sum256([]byte(md))
	rep.ReportSHA256 = hex.EncodeToString(sum[:])
	return rep
}

func scoreToGrade(score int) string {
	switch {
	case score >= 90:
		return "A"
	case score >= 75:
		return "B"
	case score >= 60:
		return "C"
	case score >= 45:
		return "D"
	default:
		return "F"
	}
}

// RenderMarkdownReport produces an auditable executive Markdown posture report.
func RenderMarkdownReport(rep *PostureReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Enterprise AppSec Posture Report — %s\n\n", rep.ProjectName)
	fmt.Fprintf(&b, "- **Generated At:** %s\n", rep.GeneratedAt.Format(time.RFC3339))
	fmt.Fprintf(&b, "- **Overall Score:** %d / 100 (Grade **%s**)\n", rep.OverallScore, rep.Grade)
	fmt.Fprintf(&b, "- **Release Gate:** **%s**\n", strings.ToUpper(rep.Gate.Verdict))
	for _, r := range rep.Gate.Reasons {
		fmt.Fprintf(&b, "  - %s\n", r)
	}
	b.WriteString("\n## 1. Static Vulnerability Summary (SAST)\n\n")
	fmt.Fprintf(&b, "| Critical | High | Medium | Low | Info | Total Active |\n|---:|---:|---:|---:|---:|---:|\n| %d | %d | %d | %d | %d | %d |\n\n",
		rep.BySeverity["critical"], rep.BySeverity["high"], rep.BySeverity["medium"], rep.BySeverity["low"], rep.BySeverity["info"], rep.ActiveIssues)

	if len(rep.CWETop25Hits) > 0 {
		b.WriteString("### CWE Top 25 Weaknesses Observed\n\n| Rank | CWE | Weakness | Count |\n|---:|---|---|---:|\n")
		for _, h := range rep.CWETop25Hits {
			fmt.Fprintf(&b, "| #%d | %s | %s | %d |\n", h.Rank, h.CWE, h.Name, h.Count)
		}
		b.WriteByte('\n')
	}

	b.WriteString("## 2. OWASP ASVS v4.0.3 Control Matrix\n\n| Chapter | Control Area | Status | Issues | High+ | CWEs |\n|---|---|---|---:|---:|---|\n")
	for _, ch := range rep.ASVSChapters {
		fmt.Fprintf(&b, "| %s | %s | %s | %d | %d | %s |\n",
			ch.ChapterID, ch.Title, strings.ToUpper(ch.Status), ch.IssueCount, ch.HighPlus, strings.Join(ch.CWEs, ", "))
	}

	b.WriteString("\n## 3. Binary Hardening & Patch Remediation\n\n")
	fmt.Fprintf(&b, "- **Inspected Binaries:** %d (Average Hardening Score: **%d/100**, Suspected Packed: %d)\n",
		rep.ArtifactCount, rep.AverageHardening, rep.PackedArtifactCount)
	fmt.Fprintf(&b, "- **Patch Candidates:** %d total · %d verified · %d approved · %.1f%% pass@1 · %d regression-free\n",
		rep.PatchMetrics.Total, rep.PatchMetrics.Verified, rep.PatchMetrics.Approved, rep.PatchMetrics.FirstAttemptRate, rep.PatchMetrics.RegressionFree)

	if rep.SBOM != nil {
		b.WriteString("\n## 4. Software Bill of Materials (CycloneDX)\n\n")
		fmt.Fprintf(&b, "- **Spec:** %s %s · **Components:** %d · **Vulnerabilities:** %d\n",
			rep.SBOM.BOMFormat, rep.SBOM.SpecVersion, rep.SBOM.ComponentCount, rep.SBOM.VulnerabilityCount)
	}
	return b.String()
}
