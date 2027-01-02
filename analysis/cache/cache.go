// Package cache implements a repository-agnostic, content-addressed audit cache
// and multi-trial benchmark aggregator for Artex-veritas.
//
// It enforces strict separation between two execution modes:
//   - "incremental" (default): Production auditing, patch re-verification, and
//     OWASP ASVS release-gate re-scoring. Unchanged files produce instant cache
//     hits (zero LLM calls); only modified or previously unaudited files are
//     sent to the model.
//   - "benchmark" (1..3 trials): Isolated multi-run evaluation mode for public
//     benchmarking. Each trial runs in its own trial-scoped namespace
//     ("benchmark:trial:<n>") so up to 3 independent full passes can be averaged
//     (mean, standard deviation, min, max) without ever overwriting, clearing,
//     or bypassing the production incremental cache.
package cache

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// CacheMode separates production incremental caching from multi-trial benchmarks.
type CacheMode string

const (
	ModeIncremental CacheMode = "incremental"
	ModeBenchmark   CacheMode = "benchmark"

	// MaxBenchmarkTrials caps independent full benchmark passes per
	// (repo, commit, model) to 3 trials for cost-bounded statistical averaging.
	MaxBenchmarkTrials = 3

	// DefaultPromptVersion versions the audit prompt contract so prompt changes
	// cleanly invalidate stale cache entries.
	DefaultPromptVersion = "v1"

	maxHashableFileBytes = 32 << 20 // 32 MiB safety ceiling per source file
)

// KeyInput holds all deterministic dimensions that uniquely identify a cached
// file audit result. Changing any field produces a distinct cache key.
type KeyInput struct {
	Mode            CacheMode `json:"mode"`
	TrialIndex      int       `json:"trial_index,omitempty"` // 0 for incremental; 1..3 for benchmark
	RelPath         string    `json:"rel_path"`
	FileSHA256      string    `json:"file_sha256"`
	Model           string    `json:"model"`
	ReasoningEffort string    `json:"reasoning_effort,omitempty"`
	PromptVersion   string    `json:"prompt_version,omitempty"`
	DepContextHash  string    `json:"dep_context_hash,omitempty"`
}

// Namespace returns the canonical isolation namespace for a mode and trial index.
func Namespace(mode CacheMode, trialIndex int) (string, error) {
	switch mode {
	case "", ModeIncremental:
		if trialIndex != 0 {
			return "", fmt.Errorf("incremental mode must use trial_index=0, got %d", trialIndex)
		}
		return "incremental", nil
	case ModeBenchmark:
		if trialIndex < 1 || trialIndex > MaxBenchmarkTrials {
			return "", fmt.Errorf("benchmark mode requires trial_index in [1, %d], got %d", MaxBenchmarkTrials, trialIndex)
		}
		return fmt.Sprintf("benchmark:trial:%d", trialIndex), nil
	default:
		return "", fmt.Errorf("unsupported cache mode %q (expected %q or %q)", mode, ModeIncremental, ModeBenchmark)
	}
}

// BuildCacheKey returns a deterministic SHA-256 hex digest for KeyInput.
func BuildCacheKey(in KeyInput) (string, string, error) {
	ns, err := Namespace(in.Mode, in.TrialIndex)
	if err != nil {
		return "", "", err
	}
	rel := normalizeRelPath(in.RelPath)
	if rel == "" {
		return "", "", errors.New("rel_path is required")
	}
	fileHash := strings.ToLower(strings.TrimSpace(in.FileSHA256))
	if fileHash == "" {
		return "", "", errors.New("file_sha256 is required")
	}
	model := strings.TrimSpace(in.Model)
	if model == "" {
		return "", "", errors.New("model is required")
	}
	effort := strings.ToLower(strings.TrimSpace(in.ReasoningEffort))
	if effort == "" {
		effort = "default"
	}
	promptVer := strings.TrimSpace(in.PromptVersion)
	if promptVer == "" {
		promptVer = DefaultPromptVersion
	}
	depHash := strings.ToLower(strings.TrimSpace(in.DepContextHash))

	payload := strings.Join([]string{
		ns,
		rel,
		fileHash,
		model,
		effort,
		promptVer,
		depHash,
	}, "\x00")
	sum := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(sum[:]), ns, nil
}

// FileFingerprint describes a single source file discovered in a target repo.
type FileFingerprint struct {
	RelPath    string `json:"rel_path"`
	FileSHA256 string `json:"file_sha256"`
	SizeBytes  int64  `json:"size_bytes"`
	CacheKey   string `json:"cache_key,omitempty"`
}

// CachedFileRecord stores a previously audited file's findings and telemetry.
type CachedFileRecord struct {
	CacheKey        string          `json:"cache_key"`
	Namespace       string          `json:"namespace"`
	Mode            CacheMode       `json:"mode"`
	TrialIndex      int             `json:"trial_index"`
	RepoFingerprint string          `json:"repo_fingerprint,omitempty"`
	RelPath         string          `json:"rel_path"`
	FileSHA256      string          `json:"file_sha256"`
	Model           string          `json:"model"`
	ReasoningEffort string          `json:"reasoning_effort"`
	PromptVersion   string          `json:"prompt_version"`
	FindingsJSON    json.RawMessage `json:"findings_json"`
	FindingsCount   int             `json:"findings_count"`
	HighCount       int             `json:"high_count"`
	MediumCount     int             `json:"medium_count"`
	LowCount        int             `json:"low_count"`
	PromptTokens    int64           `json:"prompt_tokens,omitempty"`
	OutputTokens    int64           `json:"output_tokens,omitempty"`
	CostUSD         float64         `json:"cost_usd,omitempty"`
	AuditedAt       time.Time       `json:"audited_at"`
}

// CacheLookupFunc resolves a batch of cache keys against any backing store
// (PostgreSQL, local JSON file, or in-memory map).
type CacheLookupFunc func(ctx context.Context, cacheKeys []string) (map[string]CachedFileRecord, error)

// DeltaPlanRequest configures an incremental or benchmark delta plan for any
// local repository directory.
type DeltaPlanRequest struct {
	RepoDir         string    `json:"repo_dir"`
	Mode            CacheMode `json:"mode,omitempty"`
	TrialIndex      int       `json:"trial_index,omitempty"`
	Model           string    `json:"model"`
	ReasoningEffort string    `json:"reasoning_effort,omitempty"`
	PromptVersion   string    `json:"prompt_version,omitempty"`
	IncludePaths    []string  `json:"include_paths,omitempty"` // optional subset of relative paths or directories
	ForcePaths      []string  `json:"force_paths,omitempty"`   // optional relative paths to force re-audit even on hit
}

// DeltaPlan partitions a repository's source files into zero-cost cache hits
// and cache misses that require fresh LLM analysis.
type DeltaPlan struct {
	RepoDir         string             `json:"repo_dir"`
	GitBranch       string             `json:"git_branch,omitempty"`
	GitCommitSHA    string             `json:"git_commit_sha,omitempty"`
	Mode            CacheMode          `json:"mode"`
	Namespace       string             `json:"namespace"`
	TrialIndex      int                `json:"trial_index"`
	Model           string             `json:"model"`
	ReasoningEffort string             `json:"reasoning_effort"`
	PromptVersion   string             `json:"prompt_version"`
	TotalFiles      int                `json:"total_files"`
	HitCount        int                `json:"hit_count"`
	MissCount       int                `json:"miss_count"`
	CacheHitRatePct float64            `json:"cache_hit_rate_pct"`
	LLMCallsAvoided int                `json:"llm_calls_avoided"`
	Hits            []CachedFileRecord `json:"hits"`
	Misses          []FileFingerprint  `json:"misses"`
	PlannedAt       time.Time          `json:"planned_at"`
}

// PlanDeltaAudit walks repoDir (or the requested include subset), hashes every
// candidate source file, computes mode/trial-isolated cache keys, and splits
// files into reusable cache hits vs. files requiring fresh model calls.
func PlanDeltaAudit(ctx context.Context, req DeltaPlanRequest, lookup CacheLookupFunc) (*DeltaPlan, error) {
	mode := req.Mode
	if mode == "" {
		mode = ModeIncremental
	}
	ns, err := Namespace(mode, req.TrialIndex)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.RepoDir) == "" {
		return nil, errors.New("repo_dir is required")
	}
	if strings.TrimSpace(req.Model) == "" {
		return nil, errors.New("model is required")
	}
	effort := strings.ToLower(strings.TrimSpace(req.ReasoningEffort))
	if effort == "" {
		effort = "default"
	}
	promptVer := strings.TrimSpace(req.PromptVersion)
	if promptVer == "" {
		promptVer = DefaultPromptVersion
	}

	files, err := DiscoverSourceFiles(req.RepoDir, req.IncludePaths)
	if err != nil {
		return nil, err
	}

	forced := make(map[string]bool, len(req.ForcePaths))
	for _, fp := range req.ForcePaths {
		if norm := normalizeRelPath(fp); norm != "" {
			forced[norm] = true
		}
	}

	keys := make([]string, 0, len(files))
	for i := range files {
		key, _, kerr := BuildCacheKey(KeyInput{
			Mode:            mode,
			TrialIndex:      req.TrialIndex,
			RelPath:         files[i].RelPath,
			FileSHA256:      files[i].FileSHA256,
			Model:           req.Model,
			ReasoningEffort: effort,
			PromptVersion:   promptVer,
		})
		if kerr != nil {
			return nil, kerr
		}
		files[i].CacheKey = key
		if !forced[files[i].RelPath] {
			keys = append(keys, key)
		}
	}

	var found map[string]CachedFileRecord
	if lookup != nil && len(keys) > 0 {
		found, err = lookup(ctx, keys)
		if err != nil {
			return nil, fmt.Errorf("cache lookup: %w", err)
		}
	}

	plan := &DeltaPlan{
		RepoDir:         req.RepoDir,
		Mode:            mode,
		Namespace:       ns,
		TrialIndex:      req.TrialIndex,
		Model:           req.Model,
		ReasoningEffort: effort,
		PromptVersion:   promptVer,
		TotalFiles:      len(files),
		Hits:            []CachedFileRecord{},
		Misses:          []FileFingerprint{},
		PlannedAt:       time.Now().UTC(),
	}
	plan.GitBranch, plan.GitCommitSHA = inspectGitHead(ctx, req.RepoDir)

	for _, f := range files {
		if !forced[f.RelPath] {
			if rec, ok := found[f.CacheKey]; ok && rec.Namespace == ns && rec.FileSHA256 == f.FileSHA256 {
				plan.Hits = append(plan.Hits, rec)
				continue
			}
		}
		plan.Misses = append(plan.Misses, f)
	}
	plan.HitCount = len(plan.Hits)
	plan.MissCount = len(plan.Misses)
	plan.LLMCallsAvoided = plan.HitCount
	if plan.TotalFiles > 0 {
		plan.CacheHitRatePct = round1(float64(plan.HitCount) * 100.0 / float64(plan.TotalFiles))
	}
	return plan, nil
}

// ComputeFileSHA256 hashes a single file up to maxHashableFileBytes.
func ComputeFileSHA256(absPath string) (string, int64, error) {
	info, err := os.Stat(absPath)
	if err != nil {
		return "", 0, err
	}
	if !info.Mode().IsRegular() {
		return "", 0, fmt.Errorf("%s is not a regular file", absPath)
	}
	if info.Size() > maxHashableFileBytes {
		return "", info.Size(), fmt.Errorf("%s exceeds max hashable size (%d bytes)", absPath, maxHashableFileBytes)
	}
	f, err := os.Open(absPath)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxHashableFileBytes+1))
	if err != nil {
		return "", 0, err
	}
	if n > maxHashableFileBytes {
		return "", n, fmt.Errorf("%s exceeded max hashable size", absPath)
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

var skippedDirs = map[string]bool{
	".git":         true,
	".hg":          true,
	".svn":         true,
	"node_modules": true,
	"dist":         true,
	"build":        true,
	".next":        true,
	".nuxt":        true,
	".turbo":       true,
	"target":       true,
	"vendor":       true,
	".venv":        true,
	"venv":         true,
	"__pycache__":  true,
	"coverage":     true,
	".pytest_cache": true,
	".mypy_cache":  true,
	".gradle":      true,
}

var sourceExtensions = map[string]bool{
	".ts": true, ".tsx": true, ".js": true, ".jsx": true, ".mjs": true, ".cjs": true,
	".go": true, ".py": true, ".rs": true, ".java": true, ".kt": true, ".scala": true,
	".cs": true, ".rb": true, ".php": true, ".c": true, ".cc": true, ".cpp": true, ".h": true, ".hpp": true,
	".sql": true, ".graphql": true, ".gql": true, ".proto": true,
	".yaml": true, ".yml": true, ".toml": true, ".tf": true, ".hcl": true, ".sh": true,
	".swift": true, ".dart": true, ".sol": true,
}

// DiscoverSourceFiles walks any repository directory, skipping vendor/build
// trees and non-source binaries, and returns sorted SHA-256 file fingerprints.
func DiscoverSourceFiles(repoDir string, includePaths []string) ([]FileFingerprint, error) {
	absRoot, err := filepath.Abs(strings.TrimSpace(repoDir))
	if err != nil {
		return nil, err
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return nil, fmt.Errorf("repo_dir inaccessible: %w", err)
	}
	st, err := os.Stat(realRoot)
	if err != nil || !st.IsDir() {
		return nil, errors.New("repo_dir must be an existing directory")
	}

	var normIncludes []string
	for _, p := range includePaths {
		if n := normalizeRelPath(p); n != "" {
			normIncludes = append(normIncludes, n)
		}
	}

	var out []FileFingerprint
	err = filepath.WalkDir(realRoot, func(path string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return nil
		}
		rel, err := filepath.Rel(realRoot, path)
		if err != nil {
			return nil
		}
		if rel == "." {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if skippedDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if len(normIncludes) > 0 && !matchesAnyInclude(rel, normIncludes) {
			return nil
		}
		if !isAuditableSourceFile(rel) {
			return nil
		}
		sum, sz, herr := ComputeFileSHA256(path)
		if herr != nil {
			return nil
		}
		out = append(out, FileFingerprint{
			RelPath:    rel,
			FileSHA256: sum,
			SizeBytes:  sz,
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RelPath < out[j].RelPath })
	return out, nil
}

func isAuditableSourceFile(rel string) bool {
	base := strings.ToLower(filepath.Base(rel))
	if base == "dockerfile" || strings.HasPrefix(base, "dockerfile.") || base == "makefile" {
		return true
	}
	ext := strings.ToLower(filepath.Ext(base))
	return sourceExtensions[ext]
}

func matchesAnyInclude(rel string, includes []string) bool {
	for _, inc := range includes {
		if rel == inc || strings.HasPrefix(rel, inc+"/") {
			return true
		}
	}
	return false
}

func normalizeRelPath(p string) string {
	cleaned := filepath.ToSlash(filepath.Clean(strings.TrimSpace(p)))
	cleaned = strings.TrimPrefix(cleaned, "./")
	if cleaned == "." || cleaned == "" || strings.HasPrefix(cleaned, "/") || strings.HasPrefix(cleaned, "../") || cleaned == ".." {
		return ""
	}
	return cleaned
}

func inspectGitHead(ctx context.Context, repoDir string) (branch, sha string) {
	gitBin, err := exec.LookPath("git")
	if err != nil {
		return "", ""
	}
	tctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(tctx, gitBin, "-C", repoDir, "rev-parse", "--abbrev-ref", "HEAD").Output(); err == nil {
		branch = strings.TrimSpace(string(out))
	}
	if out, err := exec.CommandContext(tctx, gitBin, "-C", repoDir, "rev-parse", "HEAD").Output(); err == nil {
		sha = strings.TrimSpace(string(out))
	}
	return branch, sha
}

// MetricStats holds mean, sample standard deviation, min, and max across
// 1..3 independent benchmark trials for transparent public reporting.
type MetricStats struct {
	Mean   float64 `json:"mean"`
	StdDev float64 `json:"std_dev"`
	Min    float64 `json:"min"`
	Max    float64 `json:"max"`
}

// BenchmarkTrialMetrics records the verified outcome of one complete trial
// (trial_index in 1..3) for a given (repo, commit, model).
type BenchmarkTrialMetrics struct {
	ProjectName         string    `json:"project_name"`
	RepoCommitSHA       string    `json:"repo_commit_sha,omitempty"`
	Provider            string    `json:"provider"`
	Model               string    `json:"model"`
	ReasoningEffort     string    `json:"reasoning_effort,omitempty"`
	TrialIndex          int       `json:"trial_index"`
	FilesAudited        int       `json:"files_audited"`
	FindingsCount       int       `json:"findings_count"`
	HighFindingsCount   int       `json:"high_findings_count"`
	GroundedPct         float64   `json:"grounded_pct"`
	WitnessConfirmedPct float64   `json:"witness_confirmed_pct"`
	PatchPassRatePct    float64   `json:"patch_pass_rate_pct"`
	LatencyMs           int64     `json:"latency_ms"`
	PromptTokens        int64     `json:"prompt_tokens"`
	BilledOutputTokens  int64     `json:"billed_output_tokens"`
	ThinkingTokens      int64     `json:"thinking_tokens"`
	CostUSD             float64   `json:"cost_usd"`
	ProofSHA256         string    `json:"proof_sha256,omitempty"`
	RecordedAt          time.Time `json:"recorded_at"`
}

// BenchmarkAggregate summarizes 1..3 independent trials for public reporting.
type BenchmarkAggregate struct {
	ProjectName         string                  `json:"project_name"`
	RepoCommitSHA       string                  `json:"repo_commit_sha,omitempty"`
	Provider            string                  `json:"provider"`
	Model               string                  `json:"model"`
	ReasoningEffort     string                  `json:"reasoning_effort,omitempty"`
	TrialCount          int                     `json:"trial_count"`
	MaxTrialsAllowed    int                     `json:"max_trials_allowed"`
	Findings            MetricStats             `json:"findings"`
	HighFindings        MetricStats             `json:"high_findings"`
	GroundedPct         MetricStats             `json:"grounded_pct"`
	WitnessConfirmedPct MetricStats             `json:"witness_confirmed_pct"`
	PatchPassRatePct    MetricStats             `json:"patch_pass_rate_pct"`
	LatencyMs           MetricStats             `json:"latency_ms"`
	PromptTokens        MetricStats             `json:"prompt_tokens"`
	BilledOutputTokens  MetricStats             `json:"billed_output_tokens"`
	ThinkingTokens      MetricStats             `json:"thinking_tokens"`
	CostUSD             MetricStats             `json:"cost_usd"`
	CostPerFindingUSD   MetricStats             `json:"cost_per_finding_usd"`
	Trials              []BenchmarkTrialMetrics `json:"trials"`
	AggregateSHA256     string                  `json:"aggregate_sha256"`
}

// AggregateBenchmarkTrials validates 1..MaxBenchmarkTrials unique trials and
// computes mean, sample standard deviation, min, and max for every KPI.
func AggregateBenchmarkTrials(trials []BenchmarkTrialMetrics) (*BenchmarkAggregate, error) {
	if len(trials) == 0 {
		return nil, errors.New("at least 1 benchmark trial is required")
	}
	if len(trials) > MaxBenchmarkTrials {
		return nil, fmt.Errorf("benchmark trial count %d exceeds hard cap of %d trials", len(trials), MaxBenchmarkTrials)
	}
	sorted := make([]BenchmarkTrialMetrics, len(trials))
	copy(sorted, trials)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].TrialIndex < sorted[j].TrialIndex })

	seenIdx := map[int]bool{}
	first := sorted[0]
	for _, tr := range sorted {
		if tr.TrialIndex < 1 || tr.TrialIndex > MaxBenchmarkTrials {
			return nil, fmt.Errorf("invalid trial_index %d (must be in [1, %d])", tr.TrialIndex, MaxBenchmarkTrials)
		}
		if seenIdx[tr.TrialIndex] {
			return nil, fmt.Errorf("duplicate trial_index %d", tr.TrialIndex)
		}
		seenIdx[tr.TrialIndex] = true
		if tr.Model != first.Model {
			return nil, fmt.Errorf("cannot aggregate mixed models %q and %q", first.Model, tr.Model)
		}
	}

	extract := func(fn func(BenchmarkTrialMetrics) float64) MetricStats {
		vals := make([]float64, len(sorted))
		for i, tr := range sorted {
			vals[i] = fn(tr)
		}
		return computeStats(vals)
	}

	agg := &BenchmarkAggregate{
		ProjectName:         first.ProjectName,
		RepoCommitSHA:       first.RepoCommitSHA,
		Provider:            first.Provider,
		Model:               first.Model,
		ReasoningEffort:     first.ReasoningEffort,
		TrialCount:          len(sorted),
		MaxTrialsAllowed:    MaxBenchmarkTrials,
		Findings:            extract(func(t BenchmarkTrialMetrics) float64 { return float64(t.FindingsCount) }),
		HighFindings:        extract(func(t BenchmarkTrialMetrics) float64 { return float64(t.HighFindingsCount) }),
		GroundedPct:         extract(func(t BenchmarkTrialMetrics) float64 { return t.GroundedPct }),
		WitnessConfirmedPct: extract(func(t BenchmarkTrialMetrics) float64 { return t.WitnessConfirmedPct }),
		PatchPassRatePct:    extract(func(t BenchmarkTrialMetrics) float64 { return t.PatchPassRatePct }),
		LatencyMs:           extract(func(t BenchmarkTrialMetrics) float64 { return float64(t.LatencyMs) }),
		PromptTokens:        extract(func(t BenchmarkTrialMetrics) float64 { return float64(t.PromptTokens) }),
		BilledOutputTokens:  extract(func(t BenchmarkTrialMetrics) float64 { return float64(t.BilledOutputTokens) }),
		ThinkingTokens:      extract(func(t BenchmarkTrialMetrics) float64 { return float64(t.ThinkingTokens) }),
		CostUSD:             extract(func(t BenchmarkTrialMetrics) float64 { return t.CostUSD }),
		CostPerFindingUSD: extract(func(t BenchmarkTrialMetrics) float64 {
			if t.FindingsCount <= 0 {
				return 0
			}
			return t.CostUSD / float64(t.FindingsCount)
		}),
		Trials: sorted,
	}
	raw, _ := json.Marshal(agg)
	sum := sha256.Sum256(raw)
	agg.AggregateSHA256 = hex.EncodeToString(sum[:])
	return agg, nil
}

func computeStats(vals []float64) MetricStats {
	if len(vals) == 0 {
		return MetricStats{}
	}
	minV, maxV := vals[0], vals[0]
	var sum float64
	for _, v := range vals {
		sum += v
		if v < minV {
			minV = v
		}
		if v > maxV {
			maxV = v
		}
	}
	mean := sum / float64(len(vals))
	var sq float64
	if len(vals) > 1 {
		for _, v := range vals {
			d := v - mean
			sq += d * d
		}
		sq = math.Sqrt(sq / float64(len(vals)-1))
	}
	return MetricStats{
		Mean:   round4(mean),
		StdDev: round4(sq),
		Min:    round4(minV),
		Max:    round4(maxV),
	}
}

// JSONFileStore is a thread-safe, atomic local file cache store enabling zero-DB
// incremental delta re-audits and isolated 1..3 trial benchmark checkpoints.
type JSONFileStore struct {
	mu      sync.RWMutex
	path    string
	records map[string]CachedFileRecord
}

// OpenJSONFileStore loads an existing JSON cache file or initializes a new one.
func OpenJSONFileStore(path string) (*JSONFileStore, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("cache file path is required")
	}
	s := &JSONFileStore{
		path:    path,
		records: make(map[string]CachedFileRecord),
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return s, nil
		}
		return nil, err
	}
	if len(raw) == 0 {
		return s, nil
	}
	if err := json.Unmarshal(raw, &s.records); err != nil {
		return nil, fmt.Errorf("parse cache store %s: %w", path, err)
	}
	return s, nil
}

// Lookup implements CacheLookupFunc for PlanDeltaAudit.
func (s *JSONFileStore) Lookup(_ context.Context, cacheKeys []string) (map[string]CachedFileRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]CachedFileRecord, len(cacheKeys))
	for _, k := range cacheKeys {
		if rec, ok := s.records[k]; ok {
			out[k] = rec
		}
	}
	return out, nil
}

// Put stores or updates a cached file audit record in memory.
func (s *JSONFileStore) Put(rec CachedFileRecord) error {
	if strings.TrimSpace(rec.CacheKey) == "" {
		return errors.New("cache_key is required")
	}
	if rec.AuditedAt.IsZero() {
		rec.AuditedAt = time.Now().UTC()
	}
	s.mu.Lock()
	s.records[rec.CacheKey] = rec
	s.mu.Unlock()
	return nil
}

// Save atomically persists the store to disk via unique temp file + rename.
func (s *JSONFileStore) Save() error {
	s.mu.RLock()
	raw, err := json.MarshalIndent(s.records, "", "  ")
	s.mu.RUnlock()
	if err != nil {
		return err
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".artex-cache-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, s.path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func round1(v float64) float64 { return math.Round(v*10) / 10 }
func round4(v float64) float64 { return math.Round(v*10000) / 10000 }
