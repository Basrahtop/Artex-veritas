// Command artex-audit runs Artex-veritas's native end-to-end defensive source
// security audit pipeline from a single command:
//
//	artex-audit --repo <local-path-or-git-url> \
//	  --models gemini-helium,deepseek-flash \
//	  --mode incremental \
//	  --witness-all \
//	  --out ./audit-report/
//
// Output artifacts emitted automatically in --out:
//   - report.md
//   - benchmark.json
//   - execution_proof.json
//   - posture.json
//   - sbom.cdx.json
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/Autumn-27/artex/analysis/cache"
	"github.com/Autumn-27/artex/analysis/orchestrator"
	"github.com/Autumn-27/artex/analysis/pipeline"
)

func main() {
	var (
		repoFlag         = flag.String("repo", "", "Local repository path or remote https:// / ssh:// Git URL (required)")
		refFlag          = flag.String("ref", "", "Optional Git branch, tag, or commit SHA for remote repositories")
		projectFlag      = flag.String("project", "", "Optional project display name (defaults to repo slug)")
		modelsFlag       = flag.String("models", "deepseek-flash", "Comma-separated model presets (e.g. gemini-helium,gemini-4-neon,deepseek-flash,deepseek-v4-pro)")
		modeFlag         = flag.String("mode", "incremental", "Execution mode: incremental (default) or benchmark")
		trialsFlag       = flag.Int("trials", 1, "Benchmark trial count (1..3 when --mode=benchmark)")
		witnessAllFlag   = flag.Bool("witness-all", true, "Run automated defensive witness verification on 100% of deduplicated findings")
		witnessModelFlag = flag.String("witness-model", "deepseek-flash", "Model preset for defensive witness test synthesis")
		witnessRetries   = flag.Int("witness-retries", 2, "Max compile-fix retries per witness test")
		resumeFlag       = flag.Bool("resume", false, "Resume interrupted run from per-shard and per-witness checkpoints")
		outFlag          = flag.String("out", "./audit-report", "Output directory for report.md, benchmark.json, execution_proof.json, posture.json, sbom.cdx.json")
		cacheFileFlag    = flag.String("cache-file", "", "Optional path to persistent JSON incremental cache file (defaults to <out>/audit_cache.json)")
		workDirFlag      = flag.String("work-dir", "", "Optional managed directory for remote Git clones")
		tokenEnvFlag     = flag.String("token-env", "", "Optional environment variable name holding an HTTPS Git token")
		includeFlag      = flag.String("include", "", "Optional comma-separated relative paths/directories to scope")
		concurrencyFlag  = flag.Int("concurrency", 4, "Bounded worker concurrency for shard fan-out")
		maxCharsFlag     = flag.Int("max-chars", 380000, "Max characters per token-budgeted shard batch")
	)
	flag.Parse()

	if strings.TrimSpace(*repoFlag) == "" {
		fmt.Fprintln(os.Stderr, "error: --repo is required (provide a local path or https:// / ssh:// Git URL)")
		flag.Usage()
		os.Exit(2)
	}

	var mode cache.CacheMode
	switch strings.ToLower(strings.TrimSpace(*modeFlag)) {
	case "", "incremental":
		mode = cache.ModeIncremental
	case "benchmark":
		mode = cache.ModeBenchmark
	default:
		fmt.Fprintf(os.Stderr, "error: unsupported --mode %q (expected incremental or benchmark)\n", *modeFlag)
		os.Exit(2)
	}

	rawModels := strings.Split(*modelsFlag, ",")
	specs := make([]orchestrator.ModelSpec, 0, len(rawModels))
	for _, m := range rawModels {
		m = strings.TrimSpace(m)
		if m == "" {
			continue
		}
		spec, err := orchestrator.ResolveModelSpec(m)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(2)
		}
		specs = append(specs, spec)
	}
	if len(specs) == 0 {
		fmt.Fprintln(os.Stderr, "error: at least one model must be supplied via --models")
		os.Exit(2)
	}

	var witnessModel *orchestrator.ModelSpec
	if *witnessAllFlag && strings.TrimSpace(*witnessModelFlag) != "" {
		ws, err := orchestrator.ResolveModelSpec(*witnessModelFlag)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: invalid --witness-model: %v\n", err)
			os.Exit(2)
		}
		ws.MaxTokens = 32768
		witnessModel = &ws
	}

	var includes []string
	if strings.TrimSpace(*includeFlag) != "" {
		for _, p := range strings.Split(*includeFlag, ",") {
			if p = strings.TrimSpace(p); p != "" {
				includes = append(includes, p)
			}
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	res, err := pipeline.Run(ctx, pipeline.Request{
		ProjectName:      strings.TrimSpace(*projectFlag),
		RepoSource:       strings.TrimSpace(*repoFlag),
		GitRef:           strings.TrimSpace(*refFlag),
		WorkDir:          strings.TrimSpace(*workDirFlag),
		TokenEnvVar:      strings.TrimSpace(*tokenEnvFlag),
		Models:           specs,
		Mode:             mode,
		TrialCount:       *trialsFlag,
		MaxCharsPerBatch: *maxCharsFlag,
		Concurrency:      *concurrencyFlag,
		WitnessAll:       *witnessAllFlag,
		WitnessModel:     witnessModel,
		WitnessRetries:   *witnessRetries,
		Resume:           *resumeFlag,
		OutputDir:        strings.TrimSpace(*outFlag),
		CacheFilePath:    strings.TrimSpace(*cacheFileFlag),
		IncludePaths:     includes,
		OnProgress: func(p pipeline.ProgressSnapshot) {
			fmt.Fprintf(os.Stderr, "[%3d%%] %-10s | %s (cost=$%.4f)\n", p.Percent, p.Stage, p.Message, p.RunningCostUSD)
		},
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "audit failed: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("Artex-veritas audit completed for %s\n", res.ProjectName)
	fmt.Printf("  Files audited:   %d\n", res.Audit.TotalAuditableFiles)
	fmt.Printf("  Unique clusters: %d (raw grounded: %d)\n", res.Dedup.Matrix.TotalUnique, res.Dedup.Matrix.TotalRaw)
	if res.Witness != nil {
		ws := res.Witness.Summary
		fmt.Printf("  Witness verdicts: %d confirmed, %d dismissed, %d verified_fixed, %d unverifiable_needs_env, %d needs_review (TP=%.1f%%)\n",
			ws.ConfirmedCount, ws.DismissedCount, ws.VerifiedFixedCount, ws.UnverifiableNeedsEnvCount, ws.NeedsReviewCount, ws.TruePositiveRatePct)
	}
	if res.Posture != nil {
		fmt.Printf("  ASVS Posture:    %d/100 (Grade %s, Gate=%s)\n", res.Posture.OverallScore, res.Posture.Grade, strings.ToUpper(res.Posture.Gate.Verdict))
	}
	if res.ExecutionProof != nil {
		fmt.Printf("  Proof SHA-256:   %s\n", res.ExecutionProof.ProofSHA256)
	}
	fmt.Printf("  Total cost:      $%.4f USD (%.1fs)\n", res.TotalCostUSD, float64(res.DurationMs)/1000.0)
	fmt.Printf("  Output dir:      %s\n", *outFlag)
}
