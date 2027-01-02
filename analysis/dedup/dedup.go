// Package dedup implements deterministic cross-model security finding
// deduplication, root-cause clustering, and consensus-matrix analytics across
// 1..N auditing models. It computes both full-repository metrics and
// apples-to-apples non-filtered shard overlap metrics when any provider applies
// upstream content filtering to a shard.
package dedup

import (
	"fmt"
	"math"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/analysis/orchestrator"
)

const (
	// DefaultLineProximity is the ±line window within which two findings in the
	// same file are considered candidates for root-cause merging.
	DefaultLineProximity = 25

	// DefaultJaccardThreshold is the minimum token Jaccard similarity between
	// title/root-cause terms required to merge two nearby findings when CWEs
	// differ or are absent.
	DefaultJaccardThreshold = 0.35
)

// ClusterOptions tunes deterministic deduplication thresholds and metadata.
type ClusterOptions struct {
	Models                []string            `json:"models,omitempty"`
	ModelCostsUSD         map[string]float64  `json:"model_costs_usd,omitempty"`
	FilteredShardsByModel map[string][]string `json:"filtered_shards_by_model,omitempty"`
	LineProximity         int                 `json:"line_proximity,omitempty"`
	JaccardThreshold      float64             `json:"jaccard_threshold,omitempty"`
	OnlyGrounded          bool                `json:"only_grounded,omitempty"`
}

// Cluster represents one deduplicated root-cause vulnerability supported by
// one or more model findings.
type Cluster struct {
	ClusterID       string                      `json:"cluster_id"`
	FilePath        string                      `json:"file_path"`
	CompanionFiles  []string                    `json:"companion_files,omitempty"`
	ShardID         string                      `json:"shard_id,omitempty"`
	StartLine       int                         `json:"start_line"`
	EndLine         int                         `json:"end_line"`
	Severity        string                      `json:"severity"` // canonical highest severity
	CWE             string                      `json:"cwe,omitempty"`
	Title           string                      `json:"title"`
	RootCause       string                      `json:"root_cause"`
	Impact          string                      `json:"impact,omitempty"`
	CodeEvidence    string                      `json:"code_evidence,omitempty"`
	Remediation     string                      `json:"remediation,omitempty"`
	ModelsFound     []string                    `json:"models_found"`
	ConsensusCount  int                         `json:"consensus_count"`
	TotalModels     int                         `json:"total_models"`
	IsUnanimous     bool                        `json:"is_unanimous"`
	IsExclusive     bool                        `json:"is_exclusive"`
	ExclusiveModel  string                      `json:"exclusive_model,omitempty"`
	GroundedSnippet bool                        `json:"grounded_snippet"`
	Members         []orchestrator.AuditFinding `json:"members"`
}

// ModelConsensusMetrics summarizes one model's recall, exclusives, misses by
// severity, and unit economics over a cluster set.
type ModelConsensusMetrics struct {
	Model                string         `json:"model"`
	UniqueCaught         int            `json:"unique_caught"`
	RecallPct            float64        `json:"recall_pct"`
	UnanimousCaught      int            `json:"unanimous_caught"`
	ExclusiveCount       int            `json:"exclusive_count"`
	ExclusiveBySeverity  map[string]int `json:"exclusive_by_severity"`
	MissedCount          int            `json:"missed_count"`
	MissedBySeverity     map[string]int `json:"missed_by_severity"`
	TotalCostUSD         float64        `json:"total_cost_usd"`
	CostPerUniqueCluster float64        `json:"cost_per_unique_cluster_usd"`
}

// ConsensusMatrix captures complete cross-model deduplication analytics over
// both the full repository and the apples-to-apples non-filtered shard overlap.
type ConsensusMatrix struct {
	Models                []string                `json:"models"`
	TotalModels           int                     `json:"total_models"`
	TotalRaw              int                     `json:"total_raw"`
	TotalUnique           int                     `json:"total_unique"`
	UnanimousCount        int                     `json:"unanimous_count"`
	StrongConsensusCount  int                     `json:"strong_consensus_count"`
	ExclusiveTotal        int                     `json:"exclusive_total"`
	SeverityCounts        map[string]int          `json:"severity_counts"`
	FilteredShardsByModel map[string][]string     `json:"filtered_shards_by_model,omitempty"`
	FullRepoMetrics       []ModelConsensusMetrics `json:"full_repo_metrics"`
	OverlapTotalUnique    int                     `json:"overlap_total_unique"`
	OverlapShardMetrics   []ModelConsensusMetrics `json:"overlap_shard_metrics"`
}

// DeduplicateResult combines the deduplicated clusters with the full ConsensusMatrix.
type DeduplicateResult struct {
	Clusters []Cluster       `json:"clusters"`
	Matrix   ConsensusMatrix `json:"matrix"`
}

var (
	routeSymbolPattern = regexp.MustCompile(`(/api/[A-Za-z0-9_./{}:-]+)`)
	funcSymbolPattern  = regexp.MustCompile(`\b([A-Za-z_][A-Za-z0-9_]{4,})\s*\(`)
	tokenSplitPattern  = regexp.MustCompile(`[^a-z0-9]+`)
)

var stopWords = map[string]bool{
	"the": true, "and": true, "for": true, "with": true, "that": true, "this": true,
	"from": true, "into": true, "when": true, "where": true, "without": true, "using": true,
	"allows": true, "allow": true, "could": true, "would": true, "should": true, "can": true,
	"via": true, "not": true, "are": true, "was": true, "were": true, "been": true,
	"have": true, "has": true, "had": true, "does": true, "did": true, "its": true,
	"vulnerability": true, "issue": true, "security": true, "bug": true, "flaw": true,
	"code": true, "file": true, "line": true, "function": true, "method": true, "endpoint": true,
}

// Deduplicate deterministically clusters raw findings from 1..N models into
// unique root-cause Clusters and computes full-repo + non-filtered overlap
// ConsensusMatrix statistics.
func Deduplicate(findings []orchestrator.AuditFinding, opts ClusterOptions) *DeduplicateResult {
	prox := opts.LineProximity
	if prox <= 0 {
		prox = DefaultLineProximity
	}
	jaccardMin := opts.JaccardThreshold
	if jaccardMin <= 0 {
		jaccardMin = DefaultJaccardThreshold
	}

	// Build sorted unique model roster from opts.Models and finding records.
	modelSet := make(map[string]bool)
	for _, m := range opts.Models {
		if m = strings.TrimSpace(m); m != "" {
			modelSet[m] = true
		}
	}

	filtered := make([]orchestrator.AuditFinding, 0, len(findings))
	for _, f := range findings {
		if opts.OnlyGrounded && !f.Grounded {
			continue
		}
		f.FilePath = canonicalRelPath(f.FilePath)
		if f.FilePath == "" {
			continue
		}
		f.Severity = normalizeSeverity(f.Severity)
		f.CWE = normalizeCWE(f.CWE)
		if f.EndLine < f.StartLine {
			f.EndLine = f.StartLine
		}
		if m := strings.TrimSpace(f.Model); m != "" {
			modelSet[m] = true
		}
		filtered = append(filtered, f)
	}

	models := make([]string, 0, len(modelSet))
	for m := range modelSet {
		models = append(models, m)
	}
	sort.Strings(models)

	// Sort findings deterministically before clustering so cluster assignment
	// never depends on goroutine completion order.
	sort.Slice(filtered, func(i, j int) bool {
		a, b := filtered[i], filtered[j]
		if a.FilePath != b.FilePath {
			return a.FilePath < b.FilePath
		}
		if a.StartLine != b.StartLine {
			return a.StartLine < b.StartLine
		}
		if severityRank(a.Severity) != severityRank(b.Severity) {
			return severityRank(a.Severity) > severityRank(b.Severity)
		}
		if a.Model != b.Model {
			return a.Model < b.Model
		}
		return a.Title < b.Title
	})

	type mutableCluster struct {
		members []orchestrator.AuditFinding
		files   map[string]bool
		tokens  map[string]bool
		symbols map[string]bool
		cwes    map[string]bool
		minLine int
		maxLine int
		primary string
	}

	var groups []*mutableCluster

	for _, f := range filtered {
		fTokens := tokenize(f.Title + " " + f.RootCause)
		fSymbols := extractSymbols(f.Title + " " + f.RootCause + " " + f.CodeEvidence)
		fCWEFamily := cweFamily(f.CWE)

		bestIdx := -1
		bestScore := -1.0

		for idx, g := range groups {
			score, match := matchFindingToCluster(f, fTokens, fSymbols, fCWEFamily, g.primary, g.minLine, g.maxLine, g.cwes, g.tokens, g.symbols, prox, jaccardMin)
			if match && score > bestScore {
				bestScore = score
				bestIdx = idx
			}
		}

		if bestIdx == -1 {
			c := &mutableCluster{
				members: []orchestrator.AuditFinding{f},
				files:   map[string]bool{f.FilePath: true},
				tokens:  fTokens,
				symbols: fSymbols,
				cwes:    map[string]bool{},
				minLine: f.StartLine,
				maxLine: f.EndLine,
				primary: f.FilePath,
			}
			if fCWEFamily != "" {
				c.cwes[fCWEFamily] = true
			}
			groups = append(groups, c)
		} else {
			g := groups[bestIdx]
			g.members = append(g.members, f)
			g.files[f.FilePath] = true
			if f.FilePath == g.primary {
				if f.StartLine > 0 && (g.minLine == 0 || f.StartLine < g.minLine) {
					g.minLine = f.StartLine
				}
				if f.EndLine > g.maxLine {
					g.maxLine = f.EndLine
				}
			}
			for tok := range fTokens {
				g.tokens[tok] = true
			}
			for sym := range fSymbols {
				g.symbols[sym] = true
			}
			if fCWEFamily != "" {
				g.cwes[fCWEFamily] = true
			}
		}
	}

	totalModels := len(models)
	clusters := make([]Cluster, 0, len(groups))
	for _, g := range groups {
		clusters = append(clusters, buildCluster(g.members, totalModels))
	}

	// Sort clusters deterministically: highest severity -> highest consensus ->
	// file path -> start line.
	sort.Slice(clusters, func(i, j int) bool {
		a, b := clusters[i], clusters[j]
		if severityRank(a.Severity) != severityRank(b.Severity) {
			return severityRank(a.Severity) > severityRank(b.Severity)
		}
		if a.ConsensusCount != b.ConsensusCount {
			return a.ConsensusCount > b.ConsensusCount
		}
		if a.FilePath != b.FilePath {
			return a.FilePath < b.FilePath
		}
		return a.StartLine < b.StartLine
	})

	for i := range clusters {
		clusters[i].ClusterID = fmt.Sprintf("CL-%03d", i+1)
	}

	matrix := buildConsensusMatrix(models, len(filtered), clusters, opts.ModelCostsUSD, opts.FilteredShardsByModel)
	return &DeduplicateResult{
		Clusters: clusters,
		Matrix:   matrix,
	}
}

func matchFindingToCluster(
	f orchestrator.AuditFinding,
	fTokens map[string]bool,
	fSymbols map[string]bool,
	fCWEFamily string,
	primaryFile string,
	minLine, maxLine int,
	clusterCWEs map[string]bool,
	clusterTokens map[string]bool,
	clusterSymbols map[string]bool,
	prox int,
	jaccardMin float64,
) (float64, bool) {
	sim := jaccard(fTokens, clusterTokens)
	cweMatch := fCWEFamily != "" && clusterCWEs[fCWEFamily]
	sharedSym := hasSharedSymbol(fSymbols, clusterSymbols)

	if f.FilePath == primaryFile {
		withinWindow := linesNearby(f.StartLine, f.EndLine, minLine, maxLine, prox)
		if withinWindow && (cweMatch || sim >= jaccardMin || (sharedSym && sim >= 0.20)) {
			score := sim
			if cweMatch {
				score += 0.5
			}
			if sharedSym {
				score += 0.3
			}
			return score, true
		}
		// Same file, slightly farther apart, but exact same CWE + strong lexical match.
		if cweMatch && sim >= 0.55 && linesNearby(f.StartLine, f.EndLine, minLine, maxLine, prox*2) {
			return sim + 0.4, true
		}
		return 0, false
	}

	// Cross-file companion merging: both findings cite the exact same route or
	// concrete symbol AND share either the same CWE family or high title/root-cause similarity.
	if sharedSym && (cweMatch && sim >= 0.25 || sim >= 0.55) {
		score := sim + 0.25
		if cweMatch {
			score += 0.35
		}
		return score, true
	}
	return 0, false
}

func buildCluster(members []orchestrator.AuditFinding, totalModels int) Cluster {
	// Pick best representative member: grounded first, highest severity, richest remediation/evidence.
	best := members[0]
	bestRank := memberQualityScore(best)
	modelSet := make(map[string]bool)
	fileSet := make(map[string]bool)
	groundedAny := false

	highestSev := best.Severity
	startLine := best.StartLine
	endLine := best.EndLine
	chosenCWE := best.CWE
	shardID := best.ShardID

	for _, m := range members {
		if m.Model != "" {
			modelSet[m.Model] = true
		}
		fileSet[m.FilePath] = true
		if m.Grounded {
			groundedAny = true
		}
		if severityRank(m.Severity) > severityRank(highestSev) {
			highestSev = m.Severity
		}
		if chosenCWE == "" && m.CWE != "" {
			chosenCWE = m.CWE
		}
		if shardID == "" && m.ShardID != "" {
			shardID = m.ShardID
		}
		if s := memberQualityScore(m); s > bestRank {
			bestRank = s
			best = m
		}
	}

	// Refine line span across members referencing the primary file.
	startLine = best.StartLine
	endLine = best.EndLine
	for _, m := range members {
		if m.FilePath == best.FilePath {
			if m.StartLine > 0 && (startLine == 0 || m.StartLine < startLine) {
				startLine = m.StartLine
			}
			if m.EndLine > endLine {
				endLine = m.EndLine
			}
		}
	}

	modelsFound := make([]string, 0, len(modelSet))
	for m := range modelSet {
		modelsFound = append(modelsFound, m)
	}
	sort.Strings(modelsFound)

	var companions []string
	for fp := range fileSet {
		if fp != best.FilePath {
			companions = append(companions, fp)
		}
	}
	sort.Strings(companions)

	isUnanimous := totalModels > 0 && len(modelsFound) == totalModels
	isExclusive := totalModels > 1 && len(modelsFound) == 1
	exclusiveModel := ""
	if isExclusive {
		exclusiveModel = modelsFound[0]
	}

	return Cluster{
		FilePath:        best.FilePath,
		CompanionFiles:  companions,
		ShardID:         shardID,
		StartLine:       startLine,
		EndLine:         endLine,
		Severity:        highestSev,
		CWE:             chosenCWE,
		Title:           best.Title,
		RootCause:       best.RootCause,
		Impact:          best.Impact,
		CodeEvidence:    best.CodeEvidence,
		Remediation:     best.Remediation,
		ModelsFound:     modelsFound,
		ConsensusCount:  len(modelsFound),
		TotalModels:     totalModels,
		IsUnanimous:     isUnanimous,
		IsExclusive:     isExclusive,
		ExclusiveModel:  exclusiveModel,
		GroundedSnippet: groundedAny,
		Members:         members,
	}
}

func buildConsensusMatrix(
	models []string,
	totalRaw int,
	clusters []Cluster,
	costs map[string]float64,
	filteredByModel map[string][]string,
) ConsensusMatrix {
	totalModels := len(models)
	strongThreshold := totalModels - 1
	if strongThreshold < 2 {
		strongThreshold = totalModels
	}

	sevCounts := map[string]int{
		"CRITICAL": 0,
		"HIGH":     0,
		"MEDIUM":   0,
		"LOW":      0,
		"INFO":     0,
	}
	unanimous := 0
	strong := 0
	exclusives := 0

	// Determine shards that were provider-filtered for ANY model so we can
	// compute an exact apples-to-apples non-filtered shard overlap matrix.
	anyFilteredShard := make(map[string]bool)
	for _, shards := range filteredByModel {
		for _, sh := range shards {
			anyFilteredShard[sh] = true
		}
	}

	overlapClusters := make([]Cluster, 0, len(clusters))
	for _, c := range clusters {
		sevCounts[c.Severity]++
		if c.IsUnanimous {
			unanimous++
		}
		if totalModels > 1 && c.ConsensusCount >= strongThreshold {
			strong++
		}
		if c.IsExclusive {
			exclusives++
		}
		if c.ShardID == "" || !anyFilteredShard[c.ShardID] {
			overlapClusters = append(overlapClusters, c)
		}
	}

	return ConsensusMatrix{
		Models:                models,
		TotalModels:           totalModels,
		TotalRaw:              totalRaw,
		TotalUnique:           len(clusters),
		UnanimousCount:        unanimous,
		StrongConsensusCount:  strong,
		ExclusiveTotal:        exclusives,
		SeverityCounts:        sevCounts,
		FilteredShardsByModel: filteredByModel,
		FullRepoMetrics:       computeModelMetrics(models, clusters, costs),
		OverlapTotalUnique:    len(overlapClusters),
		OverlapShardMetrics:   computeModelMetrics(models, overlapClusters, costs),
	}
}

func computeModelMetrics(models []string, clusters []Cluster, costs map[string]float64) []ModelConsensusMetrics {
	out := make([]ModelConsensusMetrics, 0, len(models))
	total := len(clusters)

	for _, m := range models {
		caught := 0
		unanimous := 0
		exclusive := 0
		missed := 0
		exclSev := map[string]int{"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
		missSev := map[string]int{"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}

		for _, c := range clusters {
			found := containsString(c.ModelsFound, m)
			if found {
				caught++
				if c.IsUnanimous {
					unanimous++
				}
				if c.IsExclusive && c.ExclusiveModel == m {
					exclusive++
					exclSev[c.Severity]++
				}
			} else {
				missed++
				missSev[c.Severity]++
			}
		}

		recall := 0.0
		if total > 0 {
			recall = math.Round(float64(caught)*1000.0/float64(total)) / 10.0
		}
		cost := 0.0
		if costs != nil {
			cost = costs[m]
		}
		costPerCluster := 0.0
		if caught > 0 && cost > 0 {
			costPerCluster = math.Round((cost/float64(caught))*1_000_000) / 1_000_000
		}

		out = append(out, ModelConsensusMetrics{
			Model:                m,
			UniqueCaught:         caught,
			RecallPct:            recall,
			UnanimousCaught:      unanimous,
			ExclusiveCount:       exclusive,
			ExclusiveBySeverity:  exclSev,
			MissedCount:          missed,
			MissedBySeverity:     missSev,
			TotalCostUSD:         cost,
			CostPerUniqueCluster: costPerCluster,
		})
	}
	return out
}

func memberQualityScore(m orchestrator.AuditFinding) int {
	score := severityRank(m.Severity) * 100
	if m.Grounded {
		score += 500
	}
	if strings.TrimSpace(m.CodeEvidence) != "" {
		score += 50
	}
	if strings.TrimSpace(m.Remediation) != "" {
		score += 30
	}
	if strings.TrimSpace(m.CWE) != "" {
		score += 20
	}
	return score
}

func linesNearby(s1, e1, s2, e2, prox int) bool {
	if s1 <= 0 || s2 <= 0 {
		return true
	}
	if e1 < s1 {
		e1 = s1
	}
	if e2 < s2 {
		e2 = s2
	}
	return s1 <= e2+prox && s2 <= e1+prox
}

func tokenize(s string) map[string]bool {
	parts := tokenSplitPattern.Split(strings.ToLower(s), -1)
	out := make(map[string]bool, len(parts))
	for _, p := range parts {
		if len(p) < 3 || stopWords[p] {
			continue
		}
		out[p] = true
	}
	return out
}

func extractSymbols(s string) map[string]bool {
	out := make(map[string]bool)
	for _, m := range routeSymbolPattern.FindAllString(s, -1) {
		out[strings.ToLower(strings.TrimRight(m, ".,;:\"'`"))] = true
	}
	for _, sub := range funcSymbolPattern.FindAllStringSubmatch(s, -1) {
		if len(sub) > 1 {
			sym := strings.ToLower(sub[1])
			if !isGenericFuncName(sym) {
				out[sym] = true
			}
		}
	}
	return out
}

func isGenericFuncName(sym string) bool {
	switch sym {
	case "error", "errorf", "sprintf", "printf", "println", "string", "append", "delete", "close", "write", "return", "handle", "servehttp", "marshal", "unmarshal":
		return true
	default:
		return false
	}
}

func hasSharedSymbol(a, b map[string]bool) bool {
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	for k := range a {
		if b[k] {
			return true
		}
	}
	return false
}

func jaccard(a, b map[string]bool) float64 {
	if len(a) == 0 || len(b) == 0 {
		return 0
	}
	inter := 0
	for k := range a {
		if b[k] {
			inter++
		}
	}
	union := len(a) + len(b) - inter
	if union == 0 {
		return 0
	}
	return float64(inter) / float64(union)
}

func cweFamily(cwe string) string {
	c := normalizeCWE(cwe)
	if c == "" {
		return ""
	}
	// Group closely related CWE IDs into canonical vulnerability families.
	families := map[string]string{
		"CWE-22":  "PATH_TRAVERSAL",
		"CWE-23":  "PATH_TRAVERSAL",
		"CWE-36":  "PATH_TRAVERSAL",
		"CWE-59":  "PATH_TRAVERSAL",
		"CWE-78":  "CMD_INJECTION",
		"CWE-77":  "CMD_INJECTION",
		"CWE-88":  "CMD_INJECTION",
		"CWE-89":  "SQL_INJECTION",
		"CWE-79":  "XSS",
		"CWE-918": "SSRF",
		"CWE-285": "AUTHZ_RBAC",
		"CWE-287": "AUTHN",
		"CWE-306": "AUTHZ_RBAC",
		"CWE-862": "AUTHZ_RBAC",
		"CWE-863": "AUTHZ_RBAC",
		"CWE-352": "CSRF",
		"CWE-190": "INT_OVERFLOW",
		"CWE-191": "INT_OVERFLOW",
		"CWE-798": "HARDCODED_SECRET",
		"CWE-312": "SECRET_EXPOSURE",
		"CWE-522": "SECRET_EXPOSURE",
		"CWE-598": "SECRET_EXPOSURE",
	}
	if fam, ok := families[c]; ok {
		return fam
	}
	return c
}

func canonicalRelPath(p string) string {
	s := filepath.ToSlash(filepath.Clean(strings.TrimSpace(p)))
	s = strings.TrimPrefix(s, "./")
	if s == "." || s == "" {
		return ""
	}
	return s
}

func normalizeSeverity(sev string) string {
	switch strings.ToUpper(strings.TrimSpace(sev)) {
	case "CRITICAL", "CRIT":
		return "CRITICAL"
	case "HIGH":
		return "HIGH"
	case "MEDIUM", "MED", "MODERATE":
		return "MEDIUM"
	case "LOW":
		return "LOW"
	case "INFO", "INFORMATIONAL":
		return "INFO"
	default:
		return "MEDIUM"
	}
}

func severityRank(sev string) int {
	switch normalizeSeverity(sev) {
	case "CRITICAL":
		return 5
	case "HIGH":
		return 4
	case "MEDIUM":
		return 3
	case "LOW":
		return 2
	case "INFO":
		return 1
	default:
		return 0
	}
}

func normalizeCWE(cwe string) string {
	s := strings.ToUpper(strings.TrimSpace(cwe))
	if idx := strings.Index(s, "CWE-"); idx >= 0 {
		rest := s[idx+4:]
		var digits strings.Builder
		for _, ch := range rest {
			if ch >= '0' && ch <= '9' {
				digits.WriteRune(ch)
			} else {
				break
			}
		}
		if digits.Len() > 0 {
			return "CWE-" + digits.String()
		}
	}
	return s
}

func containsString(slice []string, target string) bool {
	for _, s := range slice {
		if s == target {
			return true
		}
	}
	return false
}
