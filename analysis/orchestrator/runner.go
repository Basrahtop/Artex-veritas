package orchestrator

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/analysis/cache"
	"github.com/Autumn-27/artex/analysis/shard"
)

// ShardStatus records the final execution state of a single shard for a model.
type ShardStatus string

const (
	ShardCompleted        ShardStatus = "completed"
	ShardCached           ShardStatus = "cached"
	ShardProviderFiltered ShardStatus = "provider_filtered"
	ShardFailed           ShardStatus = "failed"
)

// AuditFinding represents one structured defensive security finding emitted by
// a model (or restored from the incremental audit cache) and verified against
// actual files on disk.
type AuditFinding struct {
	ID            string `json:"id"`
	Model         string `json:"model"`
	Provider      string `json:"provider,omitempty"`
	ShardID       string `json:"shard_id"`
	TrialIndex    int    `json:"trial_index"`
	FilePath      string `json:"file_path"`
	StartLine     int    `json:"start_line"`
	EndLine       int    `json:"end_line"`
	Severity      string `json:"severity"` // CRITICAL | HIGH | MEDIUM | LOW | INFO
	CWE           string `json:"cwe,omitempty"`
	Title         string `json:"title"`
	RootCause     string `json:"root_cause"`
	Impact        string `json:"impact,omitempty"`
	CodeEvidence  string `json:"code_evidence,omitempty"`
	Remediation   string `json:"remediation,omitempty"`
	Confidence    string `json:"confidence,omitempty"`
	FromCache     bool   `json:"from_cache,omitempty"`
	Grounded      bool   `json:"grounded"`
	GroundingNote string `json:"grounding_note,omitempty"`
}

// ShardRunRecord is checkpointed atomically after every shard so interrupted
// runs resume cleanly with zero wasted LLM spend.
type ShardRunRecord struct {
	Model          string         `json:"model"`
	Provider       string         `json:"provider"`
	TrialIndex     int            `json:"trial_index"`
	ShardID        string         `json:"shard_id"`
	ShardHash      string         `json:"shard_hash"`
	FileCount      int            `json:"file_count"`
	Status         ShardStatus    `json:"status"`
	FinishReason   string         `json:"finish_reason,omitempty"`
	Error          string         `json:"error,omitempty"`
	PromptTokens   int64          `json:"prompt_tokens"`
	OutputTokens   int64          `json:"output_tokens"`
	ThinkingTokens int64          `json:"thinking_tokens"`
	CostUSD        float64        `json:"cost_usd"`
	LatencyMs      int64          `json:"latency_ms"`
	FindingsCount  int            `json:"findings_count"`
	GroundedCount  int            `json:"grounded_count"`
	Findings       []AuditFinding `json:"findings"`
	CompletedAt    time.Time      `json:"completed_at"`
}

// ModelTrialSummary summarizes one model's execution across one trial (or the
// single incremental pass).
type ModelTrialSummary struct {
	Model               string           `json:"model"`
	Provider            string           `json:"provider"`
	ReasoningEffort     string           `json:"reasoning_effort"`
	Mode                cache.CacheMode  `json:"mode"`
	TrialIndex          int              `json:"trial_index"`
	TotalAuditableFiles int              `json:"total_auditable_files"`
	CachedHitFiles      int              `json:"cached_hit_files"`
	DirtyFiles          int              `json:"dirty_files"`
	CacheHitRatePct     float64          `json:"cache_hit_rate_pct"`
	ShardsTotal         int              `json:"shards_total"`
	ShardsCompleted     int              `json:"shards_completed"`
	ShardsResumed       int              `json:"shards_resumed"`
	ShardsFiltered      int              `json:"shards_filtered"`
	ShardsFailed        int              `json:"shards_failed"`
	FilteredShardIDs    []string         `json:"filtered_shard_ids,omitempty"`
	RawFindings         int              `json:"raw_findings"`
	GroundedFindings    int              `json:"grounded_findings"`
	GroundedPct         float64          `json:"grounded_pct"`
	CriticalCount       int              `json:"critical_count"`
	HighCount           int              `json:"high_count"`
	MediumCount         int              `json:"medium_count"`
	LowCount            int              `json:"low_count"`
	PromptTokens        int64            `json:"prompt_tokens"`
	BilledOutputTokens  int64            `json:"billed_output_tokens"`
	ThinkingTokens      int64            `json:"thinking_tokens"`
	CostUSD             float64          `json:"cost_usd"`
	LatencyMs           int64            `json:"latency_ms"`
	Shards              []ShardRunRecord `json:"shards"`
}

// ProgressEvent reports live shard/model completion to API/CLI/UI callers.
type ProgressEvent struct {
	Stage      string      `json:"stage"`
	Model      string      `json:"model"`
	TrialIndex int         `json:"trial_index"`
	ShardID    string      `json:"shard_id,omitempty"`
	Status     ShardStatus `json:"status,omitempty"`
	Completed  int         `json:"completed"`
	Total      int         `json:"total"`
	CostUSD    float64     `json:"cost_usd"`
	Message    string      `json:"message,omitempty"`
}

// AuditRunConfig controls a multi-model repository audit run.
type AuditRunConfig struct {
	ProjectName      string               `json:"project_name,omitempty"`
	RepoDir          string               `json:"repo_dir"`
	Models           []ModelSpec          `json:"models"`
	Mode             cache.CacheMode      `json:"mode,omitempty"`
	TrialCount       int                  `json:"trial_count,omitempty"`
	PromptVersion    string               `json:"prompt_version,omitempty"`
	MaxCharsPerBatch int                  `json:"max_chars_per_batch,omitempty"`
	Concurrency      int                  `json:"concurrency,omitempty"`
	CheckpointDir    string               `json:"checkpoint_dir,omitempty"`
	Resume           bool                 `json:"resume,omitempty"`
	IncludePaths     []string             `json:"include_paths,omitempty"`
	ForcePaths       []string             `json:"force_paths,omitempty"`
	IncludeTests     bool                 `json:"include_tests,omitempty"`
	CacheStore       *cache.JSONFileStore `json:"-"`
	CacheLookup      cache.CacheLookupFunc `json:"-"`
	CacheWrite       func(ctx context.Context, rec cache.CachedFileRecord) error `json:"-"`
	OnProgress       func(ev ProgressEvent) `json:"-"`
}

// AuditRunResult captures all findings, per-model summaries, provider-refusal
// transparency, and multi-trial benchmark aggregates from RunAudit.
type AuditRunResult struct {
	ProjectName           string                      `json:"project_name"`
	RepoDir               string                      `json:"repo_dir"`
	GitBranch             string                      `json:"git_branch,omitempty"`
	GitCommitSHA          string                      `json:"git_commit_sha,omitempty"`
	Mode                  cache.CacheMode             `json:"mode"`
	TrialCount            int                         `json:"trial_count"`
	TotalAuditableFiles   int                         `json:"total_auditable_files"`
	ModelSummaries        []ModelTrialSummary         `json:"model_summaries"`
	BenchmarkAggregates   []*cache.BenchmarkAggregate `json:"benchmark_aggregates,omitempty"`
	FilteredShardsByModel map[string][]string         `json:"filtered_shards_by_model,omitempty"`
	Findings              []AuditFinding              `json:"findings"`
	TotalRawFindings      int                         `json:"total_raw_findings"`
	TotalGroundedFindings int                         `json:"total_grounded_findings"`
	TotalCostUSD          float64                     `json:"total_cost_usd"`
	StartedAt             time.Time                   `json:"started_at"`
	CompletedAt           time.Time                   `json:"completed_at"`
	DurationMs            int64                       `json:"duration_ms"`
}

// Runner executes multi-model security audits against any repository.
type Runner struct {
	Client ChatCompleter
}

// NewRunner creates a Runner backed by the given ChatCompleter (defaulting to
// OpenAICompatClient when nil).
func NewRunner(client ChatCompleter) *Runner {
	if client == nil {
		client = NewOpenAICompatClient()
	}
	return &Runner{Client: client}
}

const defensiveAuditSystemPrompt = `You are a senior defensive Application Security auditor performing an authorized static source-code security audit for Artex-veritas.

Analyze ONLY the source files provided in this shard and identify real, concrete, exploitable or high-impact security flaws (authorization/RBAC bypass, injection, SSRF, path traversal/symlink escape, cryptographic weakness, secret leakage, fail-open security controls, integer overflow/DoS, CSRF/auth token exposure, unsafe command/template construction).

STRICT RULES:
1. Ground EVERY finding strictly in the exact provided code. Quote a short verbatim line or expression from the provided file in "code_evidence" and report accurate 1-based "start_line" and "end_line" matching the L<n>: prefixes.
2. Do NOT fabricate files, line numbers, or hypothetical issues without concrete evidence in the provided code.
3. Do NOT output offensive exploit payloads. Provide defensive root-cause analysis and concrete remediation.
4. Return ONLY valid JSON matching this exact schema:
{
  "findings": [
    {
      "file_path": "relative/path/from/header.go",
      "start_line": 42,
      "end_line": 55,
      "severity": "CRITICAL|HIGH|MEDIUM|LOW",
      "cwe": "CWE-22",
      "title": "Short specific title",
      "root_cause": "Precise technical explanation of the defect in the code",
      "impact": "Concrete security impact",
      "code_evidence": "Exact verbatim snippet from the file",
      "remediation": "Concrete defensive code fix",
      "confidence": "HIGH|MEDIUM|LOW"
    }
  ]
}
If there are no real security defects in this shard, return {"findings": []}.`

// RunAudit executes a full multi-model audit over 100% of non-test files in
// cfg.RepoDir with incremental caching (or isolated 1..3 trial benchmarking),
// bounded concurrency, per-shard checkpointing/resume, on-disk grounding, and
// automatic cache writeback.
func (r *Runner) RunAudit(ctx context.Context, cfg AuditRunConfig) (*AuditRunResult, error) {
	if strings.TrimSpace(cfg.RepoDir) == "" {
		return nil, errors.New("repo_dir is required")
	}
	if len(cfg.Models) == 0 {
		return nil, errors.New("at least one model is required")
	}
	mode := cfg.Mode
	if mode == "" {
		mode = cache.ModeIncremental
	}
	trials := cfg.TrialCount
	if mode == cache.ModeIncremental {
		trials = 1
	} else if mode == cache.ModeBenchmark {
		if trials <= 0 {
			trials = 1
		}
		if trials > cache.MaxBenchmarkTrials {
			return nil, fmt.Errorf("benchmark trial_count %d exceeds hard cap of %d", trials, cache.MaxBenchmarkTrials)
		}
	} else {
		return nil, fmt.Errorf("unsupported audit mode %q", mode)
	}

	absRepo, err := filepath.Abs(strings.TrimSpace(cfg.RepoDir))
	if err != nil {
		return nil, err
	}
	realRepo, err := filepath.EvalSymlinks(absRepo)
	if err != nil {
		return nil, fmt.Errorf("repo_dir inaccessible: %w", err)
	}

	promptVer := strings.TrimSpace(cfg.PromptVersion)
	if promptVer == "" {
		promptVer = cache.DefaultPromptVersion
	}
	concurrency := cfg.Concurrency
	if concurrency <= 0 {
		concurrency = 4
	}
	if concurrency > 16 {
		concurrency = 16
	}

	lookupFn := cfg.CacheLookup
	if lookupFn == nil && cfg.CacheStore != nil {
		lookupFn = cfg.CacheStore.Lookup
	}
	writeFn := cfg.CacheWrite
	if writeFn == nil && cfg.CacheStore != nil {
		writeFn = func(_ context.Context, rec cache.CachedFileRecord) error {
			return cfg.CacheStore.Put(rec)
		}
	}

	if cfg.CheckpointDir != "" {
		if err := os.MkdirAll(cfg.CheckpointDir, 0o750); err != nil {
			return nil, fmt.Errorf("create checkpoint_dir: %w", err)
		}
	}

	projectName := strings.TrimSpace(cfg.ProjectName)
	if projectName == "" {
		projectName = filepath.Base(realRepo)
	}

	started := time.Now().UTC()
	res := &AuditRunResult{
		ProjectName:           projectName,
		RepoDir:               realRepo,
		Mode:                  mode,
		TrialCount:            trials,
		FilteredShardsByModel: make(map[string][]string),
		StartedAt:             started,
	}

	// Build all (model, trial) execution plans up front so total progress is known.
	type modelTrialPlan struct {
		spec       ModelSpec
		trialIndex int
		plan       *shard.ShardPlan
	}
	plans := make([]modelTrialPlan, 0, len(cfg.Models)*trials)
	totalShardJobs := 0

	for _, spec := range cfg.Models {
		if spec.Name == "" {
			spec.Name = spec.ModelID
		}
		for tIdx := 1; tIdx <= trials; tIdx++ {
			planTrial := 0
			if mode == cache.ModeBenchmark {
				planTrial = tIdx
			}
			sp, err := shard.BuildShardPlan(ctx, shard.PlanRequest{
				RepoDir:          realRepo,
				Mode:             mode,
				TrialIndex:       planTrial,
				Model:            spec.Name,
				ReasoningEffort:  spec.ReasoningEffort,
				PromptVersion:    promptVer,
				IncludePaths:     cfg.IncludePaths,
				ForcePaths:       cfg.ForcePaths,
				IncludeTests:     cfg.IncludeTests,
				MaxCharsPerBatch: cfg.MaxCharsPerBatch,
			}, lookupFn)
			if err != nil {
				return nil, fmt.Errorf("plan shards for model %s trial %d: %w", spec.Name, tIdx, err)
			}
			if res.GitCommitSHA == "" {
				res.GitCommitSHA = sp.GitCommitSHA
				res.GitBranch = sp.GitBranch
			}
			if sp.TotalAuditableFiles > res.TotalAuditableFiles {
				res.TotalAuditableFiles = sp.TotalAuditableFiles
			}
			plans = append(plans, modelTrialPlan{
				spec:       spec,
				trialIndex: planTrial,
				plan:       sp,
			})
			totalShardJobs += len(sp.Shards)
		}
	}

	// Bounded worker pool across all (model, trial, shard) jobs.
	type shardJob struct {
		planIdx  int
		shardIdx int
		spec     ModelSpec
		plan     *shard.ShardPlan
		sh       shard.Shard
		trial    int
	}
	jobs := make([]shardJob, 0, totalShardJobs)
	for pi, mtp := range plans {
		for si, sh := range mtp.plan.Shards {
			jobs = append(jobs, shardJob{
				planIdx:  pi,
				shardIdx: si,
				spec:     mtp.spec,
				plan:     mtp.plan,
				sh:       sh,
				trial:    mtp.trialIndex,
			})
		}
	}

	shardResults := make([][]ShardRunRecord, len(plans))
	resumedFlags := make([][]bool, len(plans))
	for pi, mtp := range plans {
		shardResults[pi] = make([]ShardRunRecord, len(mtp.plan.Shards))
		resumedFlags[pi] = make([]bool, len(mtp.plan.Shards))
	}

	var (
		wg             sync.WaitGroup
		mu             sync.Mutex
		completedCount int
		runningCost    float64
	)
	jobCh := make(chan shardJob, len(jobs))
	for _, j := range jobs {
		jobCh <- j
	}
	close(jobCh)

	fileCache := newDiskLineCache(realRepo)

	workerCount := concurrency
	if len(jobs) < workerCount {
		workerCount = len(jobs)
	}
	if workerCount < 1 {
		workerCount = 1
	}

	for w := 0; w < workerCount; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for job := range jobCh {
				rec, wasResumed := r.executeShardJob(ctx, realRepo, cfg, job.spec, job.trial, job.sh, fileCache)
				mu.Lock()
				shardResults[job.planIdx][job.shardIdx] = rec
				resumedFlags[job.planIdx][job.shardIdx] = wasResumed
				completedCount++
				runningCost += rec.CostUSD
				curCompleted := completedCount
				curCost := runningCost
				mu.Unlock()

				if cfg.OnProgress != nil {
					cfg.OnProgress(ProgressEvent{
						Stage:      "audit_shard",
						Model:      job.spec.Name,
						TrialIndex: job.trial,
						ShardID:    job.sh.ID,
						Status:     rec.Status,
						Completed:  curCompleted,
						Total:      totalShardJobs,
						CostUSD:    round6(curCost),
						Message:    fmt.Sprintf("%s %s -> %s (%d findings)", job.spec.Name, job.sh.ID, rec.Status, len(rec.Findings)),
					})
				}
			}
		}()
	}
	wg.Wait()

	// Assemble per-model summaries, write clean/dirty file records to cache, and
	// compute benchmark aggregates when in benchmark mode.
	trialsByModel := make(map[string][]cache.BenchmarkTrialMetrics)
	filteredSetByModel := make(map[string]map[string]bool)

	for pi, mtp := range plans {
		sp := mtp.plan
		spec := mtp.spec
		summary := ModelTrialSummary{
			Model:               spec.Name,
			Provider:            spec.Provider,
			ReasoningEffort:     sp.ReasoningEffort,
			Mode:                mode,
			TrialIndex:          mtp.trialIndex,
			TotalAuditableFiles: sp.TotalAuditableFiles,
			CachedHitFiles:      sp.CachedHitCount,
			DirtyFiles:          sp.DirtyFileCount,
			CacheHitRatePct:     sp.CacheHitRatePct,
			ShardsTotal:         len(sp.Shards),
			Shards:              shardResults[pi],
		}

		// 1. Restore cached findings for unchanged files (0 LLM calls).
		modelFindings := make([]AuditFinding, 0)
		for _, hit := range sp.CachedHits {
			var cached []AuditFinding
			if len(hit.FindingsJSON) > 0 {
				_ = json.Unmarshal(hit.FindingsJSON, &cached)
			}
			for i := range cached {
				cached[i].FromCache = true
				cached[i].Model = spec.Name
				cached[i].Provider = spec.Provider
				cached[i].TrialIndex = mtp.trialIndex
				VerifyFindingOnDisk(fileCache, &cached[i])
				modelFindings = append(modelFindings, cached[i])
			}
		}

		// 2. Collect fresh shard findings & track per-file completeness for cache writeback.
		dirtyFindingsByFile := make(map[string][]AuditFinding)
		fileMeta := make(map[string]shard.ShardFile)
		fileHadIncompleteShard := make(map[string]bool)

		for si, sh := range sp.Shards {
			rec := shardResults[pi][si]
			if resumedFlags[pi][si] {
				summary.ShardsResumed++
			}
			summary.PromptTokens += rec.PromptTokens
			summary.BilledOutputTokens += rec.OutputTokens
			summary.ThinkingTokens += rec.ThinkingTokens
			summary.CostUSD = round6(summary.CostUSD + rec.CostUSD)
			summary.LatencyMs += rec.LatencyMs

			switch rec.Status {
			case ShardCompleted:
				summary.ShardsCompleted++
			case ShardProviderFiltered:
				summary.ShardsFiltered++
				summary.FilteredShardIDs = append(summary.FilteredShardIDs, rec.ShardID)
				if filteredSetByModel[spec.Name] == nil {
					filteredSetByModel[spec.Name] = make(map[string]bool)
				}
				filteredSetByModel[spec.Name][rec.ShardID] = true
			default:
				summary.ShardsFailed++
			}

			for _, f := range sh.Files {
				fileMeta[f.RelPath] = f
				if rec.Status != ShardCompleted {
					fileHadIncompleteShard[f.RelPath] = true
				}
			}
			for _, finding := range rec.Findings {
				modelFindings = append(modelFindings, finding)
				dirtyFindingsByFile[finding.FilePath] = append(dirtyFindingsByFile[finding.FilePath], finding)
			}
		}

		// 3. Write verified per-file results back into cache store (only for
		// files whose shards all completed cleanly — never cache failed or
		// provider-filtered shards).
		if writeFn != nil {
			for relPath, meta := range fileMeta {
				if fileHadIncompleteShard[relPath] {
					continue
				}
				ff := dirtyFindingsByFile[relPath]
				if ff == nil {
					ff = []AuditFinding{}
				}
				rawJSON, _ := json.Marshal(ff)
				hc, mc, lc := countSeverities(ff)
				_ = writeFn(ctx, cache.CachedFileRecord{
					CacheKey:        meta.CacheKey,
					Namespace:       sp.Namespace,
					Mode:            mode,
					TrialIndex:      mtp.trialIndex,
					RepoFingerprint: res.GitCommitSHA,
					RelPath:         relPath,
					FileSHA256:      meta.FileSHA256,
					Model:           spec.Name,
					ReasoningEffort: sp.ReasoningEffort,
					PromptVersion:   sp.PromptVersion,
					FindingsJSON:    rawJSON,
					FindingsCount:   len(ff),
					HighCount:       hc,
					MediumCount:     mc,
					LowCount:        lc,
					AuditedAt:       time.Now().UTC(),
				})
			}
		}

		// Tally summary metrics.
		for _, f := range modelFindings {
			summary.RawFindings++
			if f.Grounded {
				summary.GroundedFindings++
			}
			switch strings.ToUpper(f.Severity) {
			case "CRITICAL":
				summary.CriticalCount++
			case "HIGH":
				summary.HighCount++
			case "MEDIUM":
				summary.MediumCount++
			case "LOW":
				summary.LowCount++
			}
		}
		if summary.RawFindings > 0 {
			summary.GroundedPct = math.Round(float64(summary.GroundedFindings)*1000.0/float64(summary.RawFindings)) / 10.0
		} else {
			summary.GroundedPct = 100.0
		}

		res.ModelSummaries = append(res.ModelSummaries, summary)
		res.Findings = append(res.Findings, modelFindings...)
		res.TotalRawFindings += summary.RawFindings
		res.TotalGroundedFindings += summary.GroundedFindings
		res.TotalCostUSD = round6(res.TotalCostUSD + summary.CostUSD)

		if mode == cache.ModeBenchmark {
			trialsByModel[spec.Name] = append(trialsByModel[spec.Name], cache.BenchmarkTrialMetrics{
				ProjectName:        projectName,
				RepoCommitSHA:      res.GitCommitSHA,
				Provider:           spec.Provider,
				Model:              spec.Name,
				ReasoningEffort:    sp.ReasoningEffort,
				TrialIndex:         mtp.trialIndex,
				FilesAudited:       summary.TotalAuditableFiles,
				FindingsCount:      summary.RawFindings,
				HighFindingsCount:  summary.CriticalCount + summary.HighCount,
				GroundedPct:        summary.GroundedPct,
				LatencyMs:          summary.LatencyMs,
				PromptTokens:       summary.PromptTokens,
				BilledOutputTokens: summary.BilledOutputTokens,
				ThinkingTokens:     summary.ThinkingTokens,
				CostUSD:            summary.CostUSD,
				RecordedAt:         time.Now().UTC(),
			})
		}
	}

	if cfg.CacheStore != nil {
		_ = cfg.CacheStore.Save()
	}

	for modelName, set := range filteredSetByModel {
		ids := make([]string, 0, len(set))
		for id := range set {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		res.FilteredShardsByModel[modelName] = ids
	}

	if mode == cache.ModeBenchmark {
		modelNames := make([]string, 0, len(trialsByModel))
		for m := range trialsByModel {
			modelNames = append(modelNames, m)
		}
		sort.Strings(modelNames)
		for _, m := range modelNames {
			if agg, err := cache.AggregateBenchmarkTrials(trialsByModel[m]); err == nil {
				res.BenchmarkAggregates = append(res.BenchmarkAggregates, agg)
			}
		}
	}

	res.CompletedAt = time.Now().UTC()
	res.DurationMs = res.CompletedAt.Sub(started).Milliseconds()
	return res, nil
}

func (r *Runner) executeShardJob(
	ctx context.Context,
	repoDir string,
	cfg AuditRunConfig,
	spec ModelSpec,
	trialIdx int,
	sh shard.Shard,
	fileCache *diskLineCache,
) (ShardRunRecord, bool) {
	cpPath := checkpointPath(cfg.CheckpointDir, spec.Name, trialIdx, sh)
	if cfg.Resume && cpPath != "" {
		if existing, ok := loadCheckpoint(cpPath); ok &&
			(existing.Status == ShardCompleted || existing.Status == ShardProviderFiltered) {
			// Re-verify grounding against current disk state.
			grounded := 0
			for i := range existing.Findings {
				VerifyFindingOnDisk(fileCache, &existing.Findings[i])
				if existing.Findings[i].Grounded {
					grounded++
				}
			}
			existing.GroundedCount = grounded
			return existing, true
		}
	}

	rec := ShardRunRecord{
		Model:      spec.Name,
		Provider:   spec.Provider,
		TrialIndex: trialIdx,
		ShardID:    sh.ID,
		ShardHash:  sh.ShardHash,
		FileCount:  sh.FileCount,
	}

	userPrompt := fmt.Sprintf(
		"Repository shard %q (%d files, %d lines).\nAudit all provided files and return structured JSON findings grounded strictly in exact file paths, L<n>: line numbers, and verbatim code_evidence.\n\n%s",
		sh.ID, sh.FileCount, sh.TotalLines, sh.RenderPayload(),
	)

	resp, err := r.Client.Complete(ctx, ChatRequest{
		Model: spec,
		Messages: []ChatMessage{
			{Role: "system", Content: defensiveAuditSystemPrompt},
			{Role: "user", Content: userPrompt},
		},
		MaxTokens:       spec.MaxTokens,
		ReasoningEffort: spec.ReasoningEffort,
		JSONMode:        true,
	})
	rec.CompletedAt = time.Now().UTC()
	if err != nil {
		rec.Status = ShardFailed
		rec.Error = err.Error()
		saveCheckpoint(cpPath, rec)
		return rec, false
	}

	rec.FinishReason = resp.FinishReason
	rec.LatencyMs = resp.LatencyMs
	if resp.ProviderFiltered {
		rec.Status = ShardProviderFiltered
		rec.CostUSD = 0
		rec.Findings = []AuditFinding{}
		saveCheckpoint(cpPath, rec)
		return rec, false
	}

	rec.PromptTokens = resp.Usage.PromptTokens
	rec.OutputTokens = resp.Usage.BilledOutputTokens
	rec.ThinkingTokens = resp.Usage.ThinkingTokens
	rec.CostUSD = resp.CostUSD

	findings, parseErr := parseModelFindings(resp.Content, spec, trialIdx, sh)
	if parseErr != nil {
		rec.Status = ShardFailed
		rec.Error = fmt.Sprintf("parse findings JSON: %v", parseErr)
		saveCheckpoint(cpPath, rec)
		return rec, false
	}

	grounded := 0
	for i := range findings {
		VerifyFindingOnDisk(fileCache, &findings[i])
		if findings[i].Grounded {
			grounded++
		}
	}
	rec.Status = ShardCompleted
	rec.Findings = findings
	rec.FindingsCount = len(findings)
	rec.GroundedCount = grounded
	saveCheckpoint(cpPath, rec)
	return rec, false
}

type rawFindingsEnvelope struct {
	Findings []AuditFinding `json:"findings"`
}

func parseModelFindings(raw string, spec ModelSpec, trialIdx int, sh shard.Shard) ([]AuditFinding, error) {
	cleaned := extractJSONPayload(raw)
	if cleaned == "" {
		return []AuditFinding{}, nil
	}
	var env rawFindingsEnvelope
	if err := json.Unmarshal([]byte(cleaned), &env); err != nil {
		// Fallback: some models return a top-level JSON array directly.
		var arr []AuditFinding
		if arrErr := json.Unmarshal([]byte(cleaned), &arr); arrErr != nil {
			return nil, err
		}
		env.Findings = arr
	}

	// Build map of shard files to normalize relative paths cleanly.
	knownFiles := make(map[string]bool, len(sh.Files))
	for _, f := range sh.Files {
		knownFiles[f.RelPath] = true
	}

	out := make([]AuditFinding, 0, len(env.Findings))
	for idx, f := range env.Findings {
		f.FilePath = normalizeFindingPath(f.FilePath)
		if f.FilePath == "" || strings.TrimSpace(f.Title) == "" {
			continue
		}
		f.Severity = normalizeSeverity(f.Severity)
		f.CWE = normalizeCWE(f.CWE)
		f.Model = spec.Name
		f.Provider = spec.Provider
		f.ShardID = sh.ID
		f.TrialIndex = trialIdx
		if f.EndLine < f.StartLine {
			f.EndLine = f.StartLine
		}
		f.ID = buildFindingID(spec.Name, trialIdx, sh.ID, idx+1, f.FilePath, f.StartLine)
		out = append(out, f)
	}
	return out, nil
}

func extractJSONPayload(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, "```") {
		if idx := strings.Index(s, "\n"); idx >= 0 {
			s = s[idx+1:]
		}
		if end := strings.LastIndex(s, "```"); end >= 0 {
			s = s[:end]
		}
		s = strings.TrimSpace(s)
	}
	if strings.HasPrefix(s, "{") || strings.HasPrefix(s, "[") {
		return s
	}
	firstObj := strings.Index(s, "{")
	lastObj := strings.LastIndex(s, "}")
	if firstObj >= 0 && lastObj > firstObj {
		return s[firstObj : lastObj+1]
	}
	return s
}

func normalizeFindingPath(p string) string {
	s := filepath.ToSlash(filepath.Clean(strings.TrimSpace(p)))
	s = strings.TrimPrefix(s, "./")
	if s == "." || s == "" || strings.HasPrefix(s, "/") || strings.HasPrefix(s, "../") || s == ".." {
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

func normalizeCWE(cwe string) string {
	s := strings.ToUpper(strings.TrimSpace(cwe))
	if s == "" {
		return ""
	}
	if idx := strings.Index(s, "CWE-"); idx >= 0 {
		rest := s[idx+4:]
		digits := strings.Builder{}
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

func buildFindingID(model string, trial int, shardID string, seq int, path string, line int) string {
	raw := fmt.Sprintf("%s|%d|%s|%d|%s|%d", model, trial, shardID, seq, path, line)
	sum := sha256.Sum256([]byte(raw))
	return "F-" + hex.EncodeToString(sum[:5])
}

func countSeverities(findings []AuditFinding) (high, medium, low int) {
	for _, f := range findings {
		switch strings.ToUpper(f.Severity) {
		case "CRITICAL", "HIGH":
			high++
		case "MEDIUM":
			medium++
		default:
			low++
		}
	}
	return high, medium, low
}

// diskLineCache caches canonical repo file lines in memory for fast, thread-safe
// on-disk grounding checks without re-reading the same file repeatedly.
type diskLineCache struct {
	repoRoot string
	mu       sync.RWMutex
	files    map[string][]string
	missing  map[string]bool
}

func newDiskLineCache(canonRepoRoot string) *diskLineCache {
	return &diskLineCache{
		repoRoot: canonRepoRoot,
		files:    make(map[string][]string),
		missing:  make(map[string]bool),
	}
}

func (c *diskLineCache) getLines(relPath string) ([]string, bool) {
	c.mu.RLock()
	if lines, ok := c.files[relPath]; ok {
		c.mu.RUnlock()
		return lines, true
	}
	if c.missing[relPath] {
		c.mu.RUnlock()
		return nil, false
	}
	c.mu.RUnlock()

	full := filepath.Join(c.repoRoot, filepath.FromSlash(relPath))
	resolved, err := filepath.EvalSymlinks(full)
	if err != nil {
		c.mu.Lock()
		c.missing[relPath] = true
		c.mu.Unlock()
		return nil, false
	}
	rel, err := filepath.Rel(c.repoRoot, resolved)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		c.mu.Lock()
		c.missing[relPath] = true
		c.mu.Unlock()
		return nil, false
	}
	data, err := os.ReadFile(resolved)
	if err != nil {
		c.mu.Lock()
		c.missing[relPath] = true
		c.mu.Unlock()
		return nil, false
	}
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	c.mu.Lock()
	c.files[relPath] = lines
	c.mu.Unlock()
	return lines, true
}

// VerifyFindingOnDisk checks that f.FilePath exists inside repoRoot, its line
// range is within bounds, and any cited code_evidence appears verbatim on disk.
func VerifyFindingOnDisk(fc *diskLineCache, f *AuditFinding) {
	lines, ok := fc.getLines(f.FilePath)
	if !ok {
		f.Grounded = false
		f.GroundingNote = "file not found on disk"
		return
	}
	if f.StartLine < 1 || f.StartLine > len(lines) {
		f.Grounded = false
		f.GroundingNote = fmt.Sprintf("start_line %d out of bounds (file has %d lines)", f.StartLine, len(lines))
		return
	}
	if f.EndLine < f.StartLine {
		f.EndLine = f.StartLine
	}
	if f.EndLine > len(lines) {
		f.EndLine = len(lines)
	}

	ev := strings.TrimSpace(f.CodeEvidence)
	if ev == "" {
		f.Grounded = true
		f.GroundingNote = "file and line range verified on disk"
		return
	}

	// Build a local window around [StartLine-15, EndLine+15] first.
	winStart := f.StartLine - 16
	if winStart < 0 {
		winStart = 0
	}
	winEnd := f.EndLine + 15
	if winEnd > len(lines) {
		winEnd = len(lines)
	}
	windowNorm := collapseWhitespace(strings.Join(lines[winStart:winEnd], "\n"))
	evNorm := collapseWhitespace(stripLinePrefixes(ev))

	if evNorm != "" && strings.Contains(windowNorm, evNorm) {
		f.Grounded = true
		f.GroundingNote = "verbatim code_evidence verified in line window"
		return
	}

	// Fallback: check individual significant lines of code_evidence against window or full file.
	fullNorm := collapseWhitespace(strings.Join(lines, "\n"))
	if evNorm != "" && strings.Contains(fullNorm, evNorm) {
		f.Grounded = true
		f.GroundingNote = "verbatim code_evidence verified in file (minor line offset)"
		return
	}

	for _, evLine := range strings.Split(stripLinePrefixes(ev), "\n") {
		tok := collapseWhitespace(evLine)
		if len(tok) >= 12 && strings.Contains(windowNorm, tok) {
			f.Grounded = true
			f.GroundingNote = "verbatim snippet line verified in line window"
			return
		}
	}

	f.Grounded = false
	f.GroundingNote = "code_evidence did not match file content on disk"
}

func stripLinePrefixes(s string) string {
	rawLines := strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
	out := make([]string, 0, len(rawLines))
	for _, ln := range rawLines {
		trimmed := strings.TrimSpace(ln)
		if strings.HasPrefix(trimmed, "L") {
			if colon := strings.Index(trimmed, ":"); colon > 1 && colon <= 8 {
				allDigits := true
				for _, ch := range trimmed[1:colon] {
					if ch < '0' || ch > '9' {
						allDigits = false
						break
					}
				}
				if allDigits {
					trimmed = strings.TrimSpace(trimmed[colon+1:])
				}
			}
		}
		out = append(out, trimmed)
	}
	return strings.Join(out, "\n")
}

func collapseWhitespace(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func checkpointPath(dir, model string, trial int, sh shard.Shard) string {
	if strings.TrimSpace(dir) == "" {
		return ""
	}
	safeModel := strings.NewReplacer("/", "_", ":", "_", " ", "_").Replace(model)
	shortHash := sh.ShardHash
	if len(shortHash) > 12 {
		shortHash = shortHash[:12]
	}
	return filepath.Join(dir, fmt.Sprintf("cp_%s_t%d_%03d_%s.json", safeModel, trial, sh.Index, shortHash))
}

func loadCheckpoint(path string) (ShardRunRecord, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ShardRunRecord{}, false
	}
	var rec ShardRunRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return ShardRunRecord{}, false
	}
	return rec, true
}

func saveCheckpoint(path string, rec ShardRunRecord) {
	if path == "" {
		return
	}
	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return
	}
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".artex-cp-*.tmp")
	if err != nil {
		return
	}
	tmp := f.Name()
	if _, err := f.Write(raw); err != nil {
		f.Close()
		_ = os.Remove(tmp)
		return
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return
	}
	_ = os.Chmod(tmp, 0o600)
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
	}
}
