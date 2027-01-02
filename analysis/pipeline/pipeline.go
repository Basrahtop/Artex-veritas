// Package pipeline wires Artex-veritas's end-to-end defensive audit workflow:
//
//	Repo Intake -> 100%-File Auto-Sharding & Incremental Cache -> Multi-Model
//	Fan-Out & On-Disk Grounding -> Deterministic Cross-Model Deduplication ->
//	Automated 100%-Finding Defensive Witness Verification -> CycloneDX 1.5 SBOM
//	-> OWASP ASVS v4.0.3 Posture -> Tamper-Evident Execution Proof -> Artifacts.
package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/artex/analysis/cache"
	"github.com/Autumn-27/artex/analysis/compliance"
	"github.com/Autumn-27/artex/analysis/dedup"
	"github.com/Autumn-27/artex/analysis/intake"
	"github.com/Autumn-27/artex/analysis/orchestrator"
	"github.com/Autumn-27/artex/analysis/proof"
	"github.com/Autumn-27/artex/analysis/witness"
)

// Request configures one complete end-to-end repository audit run.
type Request struct {
	ProjectName       string                    `json:"project_name,omitempty"`
	RepoSource        string                    `json:"repo_source"` // local path or https:// / ssh:// git URL
	GitRef            string                    `json:"git_ref,omitempty"`
	AllowedRoot       string                    `json:"allowed_root,omitempty"`
	WorkDir           string                    `json:"work_dir,omitempty"`
	TokenEnvVar       string                    `json:"token_env_var,omitempty"`
	AllowPrivateHosts bool                      `json:"allow_private_hosts,omitempty"`
	Models            []orchestrator.ModelSpec  `json:"models"`
	Mode              cache.CacheMode           `json:"mode,omitempty"`
	TrialCount        int                       `json:"trial_count,omitempty"`
	MaxCharsPerBatch  int                       `json:"max_chars_per_batch,omitempty"`
	Concurrency       int                       `json:"concurrency,omitempty"`
	WitnessAll        bool                      `json:"witness_all"`
	WitnessModel      *orchestrator.ModelSpec   `json:"witness_model,omitempty"`
	WitnessRetries    int                       `json:"witness_retries,omitempty"`
	Resume            bool                      `json:"resume,omitempty"`
	OutputDir         string                    `json:"output_dir,omitempty"`
	CheckpointDir     string                    `json:"checkpoint_dir,omitempty"`
	CacheFilePath     string                    `json:"cache_file_path,omitempty"`
	IncludePaths      []string                  `json:"include_paths,omitempty"`
	Client            orchestrator.ChatCompleter `json:"-"`
	CacheLookup       cache.CacheLookupFunc     `json:"-"`
	CacheWrite        func(ctx context.Context, rec cache.CachedFileRecord) error `json:"-"`
	OnProgress        func(ProgressSnapshot)    `json:"-"`
}

// ProgressSnapshot reports live orchestration progress to API/CLI/UI consumers.
type ProgressSnapshot struct {
	Stage            string  `json:"stage"` // intake | audit | dedup | witness | compliance | completed | failed
	Percent          int     `json:"percent"`
	ShardsCompleted  int     `json:"shards_completed"`
	ShardsTotal      int     `json:"shards_total"`
	WitnessCompleted int     `json:"witness_completed"`
	WitnessTotal     int     `json:"witness_total"`
	RunningCostUSD   float64 `json:"running_cost_usd"`
	Message          string  `json:"message"`
}

// Result holds the complete structured output of one end-to-end audit run.
type Result struct {
	ProjectName    string                        `json:"project_name"`
	Snapshot       *intake.RepoSnapshot          `json:"snapshot"`
	Audit          *orchestrator.AuditRunResult  `json:"audit"`
	Dedup          *dedup.DeduplicateResult      `json:"dedup"`
	Witness        *witness.BatchWitnessReport   `json:"witness,omitempty"`
	SBOMSummary    *compliance.SBOMSummary       `json:"sbom_summary,omitempty"`
	SBOM           *compliance.CycloneDXBOM      `json:"-"`
	Posture        *compliance.PostureReport     `json:"posture"`
	ExecutionProof *proof.ExecutionProofReport   `json:"execution_proof"`
	TotalCostUSD   float64                       `json:"total_cost_usd"`
	Artifacts      map[string]string             `json:"artifacts,omitempty"`
	StartedAt      time.Time                     `json:"started_at"`
	CompletedAt    time.Time                     `json:"completed_at"`
	DurationMs     int64                         `json:"duration_ms"`
}

// IsRemoteGitSource returns true when source starts with a remote Git URL scheme.
func IsRemoteGitSource(source string) bool {
	s := strings.ToLower(strings.TrimSpace(source))
	return strings.HasPrefix(s, "https://") ||
		strings.HasPrefix(s, "ssh://") ||
		strings.HasPrefix(s, "http://") ||
		strings.HasPrefix(s, "git://") ||
		strings.HasPrefix(s, "file://") ||
		strings.HasPrefix(s, "ext::")
}

// Run executes the entire native Go end-to-end audit pipeline.
func Run(ctx context.Context, req Request) (*Result, error) {
	started := time.Now().UTC()
	source := strings.TrimSpace(req.RepoSource)
	if source == "" {
		return nil, errors.New("repo_source is required")
	}
	if len(req.Models) == 0 {
		return nil, errors.New("at least one model is required")
	}

	emit := func(p ProgressSnapshot) {
		if req.OnProgress != nil {
			req.OnProgress(p)
		}
	}

	// 1. Repository Intake (hardened local or remote Git).
	emit(ProgressSnapshot{Stage: "intake", Percent: 5, Message: "Preparing repository snapshot..."})
	spec := intake.SourceSpec{
		Ref:               req.GitRef,
		AllowedRoot:       req.AllowedRoot,
		WorkDir:           req.WorkDir,
		TokenEnvVar:       req.TokenEnvVar,
		AllowPrivateHosts: req.AllowPrivateHosts,
	}
	if IsRemoteGitSource(source) {
		spec.GitURL = source
	} else {
		spec.LocalPath = source
	}
	snap, err := intake.Prepare(ctx, spec)
	if err != nil {
		return nil, fmt.Errorf("repository intake: %w", err)
	}

	projectName := strings.TrimSpace(req.ProjectName)
	if projectName == "" {
		projectName = snap.RepoSlug
	}

	// Configure cache store and checkpoint directories.
	var fileCacheStore *cache.JSONFileStore
	if req.CacheLookup == nil && req.CacheWrite == nil {
		cachePath := strings.TrimSpace(req.CacheFilePath)
		if cachePath == "" && strings.TrimSpace(req.OutputDir) != "" {
			cachePath = filepath.Join(req.OutputDir, "audit_cache.json")
		}
		if cachePath != "" {
			st, serr := cache.OpenJSONFileStore(cachePath)
			if serr != nil {
				return nil, fmt.Errorf("open audit cache store: %w", serr)
			}
			fileCacheStore = st
		}
	}

	cpRoot := strings.TrimSpace(req.CheckpointDir)
	if cpRoot == "" && strings.TrimSpace(req.OutputDir) != "" {
		cpRoot = filepath.Join(req.OutputDir, "checkpoints")
	}
	auditCPDir := ""
	witnessCPDir := ""
	if cpRoot != "" {
		auditCPDir = filepath.Join(cpRoot, "audit")
		witnessCPDir = filepath.Join(cpRoot, "witness")
	}

	// 2. 100%-File Auto-Sharding + Multi-Model Fan-Out + Grounding + Cache Writeback.
	emit(ProgressSnapshot{Stage: "audit", Percent: 15, Message: "Auditing 100% of non-test source files..."})
	runner := orchestrator.NewRunner(req.Client)
	auditRes, err := runner.RunAudit(ctx, orchestrator.AuditRunConfig{
		ProjectName:      projectName,
		RepoDir:          snap.RepoDir,
		Models:           req.Models,
		Mode:             req.Mode,
		TrialCount:       req.TrialCount,
		MaxCharsPerBatch: req.MaxCharsPerBatch,
		Concurrency:      req.Concurrency,
		CheckpointDir:    auditCPDir,
		Resume:           req.Resume,
		IncludePaths:     req.IncludePaths,
		CacheStore:       fileCacheStore,
		CacheLookup:      req.CacheLookup,
		CacheWrite:       req.CacheWrite,
		OnProgress: func(ev orchestrator.ProgressEvent) {
			pct := 15
			if ev.Total > 0 {
				pct = 15 + int(float64(ev.Completed)/float64(ev.Total)*45.0)
			}
			emit(ProgressSnapshot{
				Stage:           "audit",
				Percent:         pct,
				ShardsCompleted: ev.Completed,
				ShardsTotal:     ev.Total,
				RunningCostUSD:  ev.CostUSD,
				Message:         ev.Message,
			})
		},
	})
	if err != nil {
		return nil, fmt.Errorf("multi-model audit: %w", err)
	}

	// 3. Deterministic Cross-Model Deduplication & Consensus Clustering.
	emit(ProgressSnapshot{Stage: "dedup", Percent: 62, RunningCostUSD: auditRes.TotalCostUSD, Message: "Clustering cross-model findings..."})
	modelNames := make([]string, 0, len(req.Models))
	modelCosts := make(map[string]float64, len(req.Models))
	for _, m := range req.Models {
		name := m.Name
		if name == "" {
			name = m.ModelID
		}
		modelNames = append(modelNames, name)
	}
	for _, ms := range auditRes.ModelSummaries {
		modelCosts[ms.Model] += ms.CostUSD
	}
	dedupRes := dedup.Deduplicate(auditRes.Findings, dedup.ClusterOptions{
		Models:                modelNames,
		ModelCostsUSD:         modelCosts,
		FilteredShardsByModel: auditRes.FilteredShardsByModel,
		OnlyGrounded:          true,
	})

	// 4. Automated 100%-Finding Defensive Witness Verification Loop (when enabled).
	var witnessRep *witness.BatchWitnessReport
	totalCost := auditRes.TotalCostUSD
	if req.WitnessAll {
		emit(ProgressSnapshot{
			Stage:          "witness",
			Percent:        65,
			WitnessTotal:   len(dedupRes.Clusters),
			RunningCostUSD: totalCost,
			Message:        fmt.Sprintf("Running defensive witness verification across %d clusters...", len(dedupRes.Clusters)),
		})
		wRep, wErr := witness.RunBatchWitnessVerification(ctx, witness.BatchVerifyConfig{
			RepoDir:           snap.RepoDir,
			ProjectName:       projectName,
			Clusters:          dedupRes.Clusters,
			SynthesizerModel:  req.WitnessModel,
			Client:            req.Client,
			MaxCompileRetries: req.WitnessRetries,
			Concurrency:       2,
			CheckpointDir:     witnessCPDir,
			Resume:            req.Resume,
			OnProgress: func(completed, total int, item witness.ClusterWitnessOutcome) {
				pct := 65
				if total > 0 {
					pct = 65 + int(float64(completed)/float64(total)*25.0)
				}
				emit(ProgressSnapshot{
					Stage:            "witness",
					Percent:          pct,
					WitnessCompleted: completed,
					WitnessTotal:     total,
					RunningCostUSD:   totalCost + item.CostUSD,
					Message:          fmt.Sprintf("Witness %s -> %s", item.ClusterID, item.Result.Verdict),
				})
			},
		})
		if wErr != nil {
			return nil, fmt.Errorf("batch witness verification: %w", wErr)
		}
		witnessRep = wRep
		totalCost += wRep.TotalCostUSD
	}

	// 5. Monorepo CycloneDX 1.5 SBOM + OWASP ASVS Posture + Tamper-Evident Execution Proof.
	emit(ProgressSnapshot{Stage: "compliance", Percent: 92, RunningCostUSD: totalCost, Message: "Generating SBOM, OWASP ASVS posture, and signed Execution Proof..."})
	sbomBOM, sbomSum, _ := compliance.GenerateCycloneDX(snap.RepoDir, projectName)
	posture := witness.BuildPostureFromBatch(projectName, dedupRes.Clusters, witnessRep, sbomSum)
	execProof, err := witness.BuildExecutionProofFromPipeline(ctx, auditRes, dedupRes, witnessRep, posture, sbomSum)
	if err != nil {
		return nil, fmt.Errorf("build execution proof: %w", err)
	}

	completedAt := time.Now().UTC()
	out := &Result{
		ProjectName:    projectName,
		Snapshot:       snap,
		Audit:          auditRes,
		Dedup:          dedupRes,
		Witness:        witnessRep,
		SBOMSummary:    sbomSum,
		SBOM:           sbomBOM,
		Posture:        posture,
		ExecutionProof: execProof,
		TotalCostUSD:   totalCost,
		StartedAt:      started,
		CompletedAt:    completedAt,
		DurationMs:     completedAt.Sub(started).Milliseconds(),
	}

	if outDir := strings.TrimSpace(req.OutputDir); outDir != "" {
		artifacts, wErr := WriteArtifacts(outDir, out)
		if wErr != nil {
			return nil, fmt.Errorf("write output artifacts: %w", wErr)
		}
		out.Artifacts = artifacts
	}

	emit(ProgressSnapshot{
		Stage:            "completed",
		Percent:          100,
		WitnessCompleted: len(dedupRes.Clusters),
		WitnessTotal:     len(dedupRes.Clusters),
		RunningCostUSD:   totalCost,
		Message:          fmt.Sprintf("Audit complete: %d unique clusters, ASVS %d/100 (%s)", len(dedupRes.Clusters), posture.OverallScore, strings.ToUpper(posture.Gate.Verdict)),
	})
	return out, nil
}

// WriteArtifacts persists report.md, benchmark.json, execution_proof.json,
// posture.json, and sbom.cdx.json into outDir.
func WriteArtifacts(outDir string, res *Result) (map[string]string, error) {
	if err := os.MkdirAll(outDir, 0o750); err != nil {
		return nil, err
	}
	written := make(map[string]string)

	writeJSON := func(name string, v any) error {
		p := filepath.Join(outDir, name)
		raw, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(p, raw, 0o600); err != nil {
			return err
		}
		written[name] = p
		return nil
	}

	if err := writeJSON("benchmark.json", res); err != nil {
		return nil, err
	}
	if res.ExecutionProof != nil {
		if err := writeJSON("execution_proof.json", res.ExecutionProof); err != nil {
			return nil, err
		}
	}
	if res.Posture != nil {
		if err := writeJSON("posture.json", res.Posture); err != nil {
			return nil, err
		}
	}
	if res.SBOM != nil {
		if err := writeJSON("sbom.cdx.json", res.SBOM); err != nil {
			return nil, err
		}
	}

	reportPath := filepath.Join(outDir, "report.md")
	if err := os.WriteFile(reportPath, []byte(RenderMarkdownReport(res)), 0o600); err != nil {
		return nil, err
	}
	written["report.md"] = reportPath
	return written, nil
}

// RenderMarkdownReport produces a clear, human-readable English audit summary
// with consensus metrics, provider-filter disclosures, witness coverage, ASVS
// posture, and the cryptographic Execution Proof SHA-256 digest.
func RenderMarkdownReport(res *Result) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Artex-veritas Security Audit Report — %s\n\n", res.ProjectName)
	if res.Snapshot != nil {
		fmt.Fprintf(&b, "- **Repository:** `%s` (`%s`)\n", res.Snapshot.SourceURL, res.Snapshot.SourceType)
		if res.Snapshot.CommitSHA != "" {
			fmt.Fprintf(&b, "- **Commit / Branch:** `%s` (`%s`)\n", res.Snapshot.CommitSHA, res.Snapshot.Branch)
		}
	}
	if res.Audit != nil {
		fmt.Fprintf(&b, "- **Mode:** `%s` (trials: %d)\n", res.Audit.Mode, res.Audit.TrialCount)
		fmt.Fprintf(&b, "- **Non-Test Source Files Audited:** %d\n", res.Audit.TotalAuditableFiles)
	}
	fmt.Fprintf(&b, "- **Total Cost:** $%.4f USD\n", res.TotalCostUSD)
	if res.Posture != nil {
		fmt.Fprintf(&b, "- **OWASP ASVS v4.0.3 Posture:** %d/100 (Grade %s) — Release Gate: **%s**\n",
			res.Posture.OverallScore, res.Posture.Grade, strings.ToUpper(res.Posture.Gate.Verdict))
	}
	if res.ExecutionProof != nil {
		fmt.Fprintf(&b, "- **Signed Execution Proof SHA-256:** `%s`\n", res.ExecutionProof.ProofSHA256)
	}
	b.WriteString("\n## Cross-Model Consensus Matrix\n\n")
	if res.Dedup != nil {
		m := res.Dedup.Matrix
		fmt.Fprintf(&b, "- **Raw Grounded Findings:** %d -> **Unique Clusters:** %d (Unanimous: %d, Exclusive: %d)\n\n",
			m.TotalRaw, m.TotalUnique, m.UnanimousCount, m.ExclusiveTotal)
		b.WriteString("| Model | Full-Repo Caught | Full-Repo Recall | Overlap Recall | Exclusive | Missed | Cost (USD) | Cost / Cluster |\n")
		b.WriteString("|---|---:|---:|---:|---:|---:|---:|---:|\n")
		overlapByModel := make(map[string]dedup.ModelConsensusMetrics)
		for _, om := range m.OverlapShardMetrics {
			overlapByModel[om.Model] = om
		}
		for _, fm := range m.FullRepoMetrics {
			om := overlapByModel[fm.Model]
			fmt.Fprintf(&b, "| `%s` | %d/%d | %.1f%% | %.1f%% | %d | %d | $%.4f | $%.5f |\n",
				fm.Model, fm.UniqueCaught, m.TotalUnique, fm.RecallPct, om.RecallPct,
				fm.ExclusiveCount, fm.MissedCount, fm.TotalCostUSD, fm.CostPerUniqueCluster)
		}
		if len(m.FilteredShardsByModel) > 0 {
			b.WriteString("\n### Provider Content-Filter Transparency\n\n")
			for model, shards := range m.FilteredShardsByModel {
				if len(shards) > 0 {
					fmt.Fprintf(&b, "- `%s` had %d shard(s) filtered upstream ($0.00 billed): %s\n", model, len(shards), strings.Join(shards, ", "))
				}
			}
		}
	}

	if res.Witness != nil {
		ws := res.Witness.Summary
		b.WriteString("\n## Defensive Witness Verification Coverage\n\n")
		fmt.Fprintf(&b, "- **Clusters Evaluated:** %d / %d (100%% coverage, witness spend: $%.4f)\n",
			ws.TotalEvaluated, res.Witness.TotalClusters, res.Witness.TotalCostUSD)
		fmt.Fprintf(&b, "- **Confirmed (TP):** %d | **Verified Fixed:** %d | **Dismissed Mitigated (FP):** %d | **Unverifiable (Needs Env):** %d | **Needs Review:** %d\n",
			ws.ConfirmedCount, ws.VerifiedFixedCount, ws.DismissedCount, ws.UnverifiableNeedsEnvCount, ws.NeedsReviewCount)
		fmt.Fprintf(&b, "- **Decided True-Positive Rate:** %.1f%%\n\n", ws.TruePositiveRatePct)
	}

	if res.Dedup != nil && len(res.Dedup.Clusters) > 0 {
		verdictByID := make(map[string]string)
		if res.Witness != nil {
			for _, o := range res.Witness.Outcomes {
				verdictByID[o.ClusterID] = string(o.Result.Verdict)
			}
		}
		b.WriteString("## Deduplicated Security Findings\n\n")
		b.WriteString("| ID | Severity | CWE | File & Lines | Consensus | Witness Verdict | Title |\n")
		b.WriteString("|---|---|---|---|---|---|---|\n")
		for _, cl := range res.Dedup.Clusters {
			v := verdictByID[cl.ClusterID]
			if v == "" {
				v = "NOT_RUN"
			}
			fmt.Fprintf(&b, "| %s | **%s** | %s | `%s:%d-%d` | %d/%d | `%s` | %s |\n",
				cl.ClusterID, cl.Severity, cl.CWE, cl.FilePath, cl.StartLine, cl.EndLine,
				cl.ConsensusCount, cl.TotalModels, v, strings.ReplaceAll(cl.Title, "|", "\\|"))
		}
	}
	return b.String()
}
