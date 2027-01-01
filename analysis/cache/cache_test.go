package cache

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestNamespaceAndModeIsolation(t *testing.T) {
	incKey, incNS, err := BuildCacheKey(KeyInput{
		Mode:            ModeIncremental,
		TrialIndex:      0,
		RelPath:         "src/auth.ts",
		FileSHA256:      "abcd1234",
		Model:           "deepseek-flash",
		ReasoningEffort: "high",
		PromptVersion:   "v1",
	})
	if err != nil {
		t.Fatalf("incremental key error: %v", err)
	}
	if incNS != "incremental" {
		t.Fatalf("got namespace %q, want incremental", incNS)
	}

	b1Key, b1NS, err := BuildCacheKey(KeyInput{
		Mode:            ModeBenchmark,
		TrialIndex:      1,
		RelPath:         "src/auth.ts",
		FileSHA256:      "abcd1234",
		Model:           "deepseek-flash",
		ReasoningEffort: "high",
		PromptVersion:   "v1",
	})
	if err != nil {
		t.Fatalf("benchmark trial 1 key error: %v", err)
	}
	b2Key, b2NS, err := BuildCacheKey(KeyInput{
		Mode:            ModeBenchmark,
		TrialIndex:      2,
		RelPath:         "src/auth.ts",
		FileSHA256:      "abcd1234",
		Model:           "deepseek-flash",
		ReasoningEffort: "high",
		PromptVersion:   "v1",
	})
	if err != nil {
		t.Fatalf("benchmark trial 2 key error: %v", err)
	}

	if incKey == b1Key || b1Key == b2Key || incKey == b2Key {
		t.Fatalf("expected strictly distinct keys across incremental and benchmark trials")
	}
	if b1NS != "benchmark:trial:1" || b2NS != "benchmark:trial:2" {
		t.Fatalf("unexpected benchmark namespaces: %q, %q", b1NS, b2NS)
	}

	// Enforce hard cap of 3 trials.
	if _, _, err := BuildCacheKey(KeyInput{
		Mode:       ModeBenchmark,
		TrialIndex: 4,
		RelPath:    "src/auth.ts",
		FileSHA256: "abcd1234",
		Model:      "deepseek-flash",
	}); err == nil {
		t.Fatalf("expected error for trial_index=4 exceeding MaxBenchmarkTrials=3")
	}
	if _, _, err := BuildCacheKey(KeyInput{
		Mode:       ModeIncremental,
		TrialIndex: 1,
		RelPath:    "src/auth.ts",
		FileSHA256: "abcd1234",
		Model:      "deepseek-flash",
	}); err == nil {
		t.Fatalf("expected error for incremental mode with non-zero trial_index")
	}
}

func TestPlanDeltaAuditZeroCallsForUnchangedAndIsolationFromBenchmark(t *testing.T) {
	repo := t.TempDir()
	mustWrite := func(rel, body string) {
		full := filepath.Join(repo, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite("src/auth.ts", "export function login() { return true; }\n")
	mustWrite("src/billing.ts", "export function charge(n: number) { return n; }\n")
	mustWrite("node_modules/ignored/index.js", "ignored\n")

	storePath := filepath.Join(t.TempDir(), "cache.json")
	store, err := OpenJSONFileStore(storePath)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Initial incremental plan: both files miss.
	plan1, err := PlanDeltaAudit(context.Background(), DeltaPlanRequest{
		RepoDir:         repo,
		Mode:            ModeIncremental,
		Model:           "deepseek-flash",
		ReasoningEffort: "high",
	}, store.Lookup)
	if err != nil {
		t.Fatal(err)
	}
	if plan1.TotalFiles != 2 || plan1.HitCount != 0 || plan1.MissCount != 2 {
		t.Fatalf("unexpected initial plan: %+v", plan1)
	}

	// Record cached results for both files in incremental mode.
	for _, f := range plan1.Misses {
		if err := store.Put(CachedFileRecord{
			CacheKey:        f.CacheKey,
			Namespace:       plan1.Namespace,
			Mode:            ModeIncremental,
			RelPath:         f.RelPath,
			FileSHA256:      f.FileSHA256,
			Model:           "deepseek-flash",
			ReasoningEffort: "high",
			PromptVersion:   DefaultPromptVersion,
			FindingsJSON:    json.RawMessage(`[]`),
			AuditedAt:       time.Now().UTC(),
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Save(); err != nil {
		t.Fatal(err)
	}

	// 2. Re-open store and plan again without file edits: 100% cache hit, 0 LLM calls.
	store2, err := OpenJSONFileStore(storePath)
	if err != nil {
		t.Fatal(err)
	}
	plan2, err := PlanDeltaAudit(context.Background(), DeltaPlanRequest{
		RepoDir:         repo,
		Mode:            ModeIncremental,
		Model:           "deepseek-flash",
		ReasoningEffort: "high",
	}, store2.Lookup)
	if err != nil {
		t.Fatal(err)
	}
	if plan2.HitCount != 2 || plan2.MissCount != 0 || plan2.CacheHitRatePct != 100.0 {
		t.Fatalf("expected 100%% cache hit on unchanged repo, got %+v", plan2)
	}

	// 3. Running benchmark trial 1 MUST NOT hit the incremental cache (fresh pass).
	benchPlan, err := PlanDeltaAudit(context.Background(), DeltaPlanRequest{
		RepoDir:         repo,
		Mode:            ModeBenchmark,
		TrialIndex:      1,
		Model:           "deepseek-flash",
		ReasoningEffort: "high",
	}, store2.Lookup)
	if err != nil {
		t.Fatal(err)
	}
	if benchPlan.HitCount != 0 || benchPlan.MissCount != 2 {
		t.Fatalf("benchmark trial 1 should bypass incremental cache, got hits=%d misses=%d", benchPlan.HitCount, benchPlan.MissCount)
	}

	// 4. Patch ONLY src/auth.ts -> incremental re-verification must audit ONLY src/auth.ts (1 hit, 1 miss).
	mustWrite("src/auth.ts", "export function login(origin: string) { return origin === 'https://app.example'; }\n")
	plan3, err := PlanDeltaAudit(context.Background(), DeltaPlanRequest{
		RepoDir:         repo,
		Mode:            ModeIncremental,
		Model:           "deepseek-flash",
		ReasoningEffort: "high",
	}, store2.Lookup)
	if err != nil {
		t.Fatal(err)
	}
	if plan3.HitCount != 1 || plan3.MissCount != 1 || plan3.Misses[0].RelPath != "src/auth.ts" {
		t.Fatalf("expected delta miss only for patched src/auth.ts, got hits=%d misses=%+v", plan3.HitCount, plan3.Misses)
	}
}

func TestAggregateBenchmarkTrialsMeanAndStdDev(t *testing.T) {
	trials := []BenchmarkTrialMetrics{
		{
			ProjectName:         "sample-fintech",
			Provider:            "DeepSeek Official API",
			Model:               "deepseek-flash",
			TrialIndex:          1,
			FindingsCount:       26,
			HighFindingsCount:   8,
			GroundedPct:         100,
			WitnessConfirmedPct: 80,
			PatchPassRatePct:    75,
			LatencyMs:           600000,
			CostUSD:             0.15,
		},
		{
			ProjectName:         "sample-fintech",
			Provider:            "DeepSeek Official API",
			Model:               "deepseek-flash",
			TrialIndex:          2,
			FindingsCount:       28,
			HighFindingsCount:   8,
			GroundedPct:         100,
			WitnessConfirmedPct: 85,
			PatchPassRatePct:    100,
			LatencyMs:           620000,
			CostUSD:             0.17,
		},
		{
			ProjectName:         "sample-fintech",
			Provider:            "DeepSeek Official API",
			Model:               "deepseek-flash",
			TrialIndex:          3,
			FindingsCount:       27,
			HighFindingsCount:   9,
			GroundedPct:         100,
			WitnessConfirmedPct: 82,
			PatchPassRatePct:    75,
			LatencyMs:           610000,
			CostUSD:             0.16,
		},
	}

	agg, err := AggregateBenchmarkTrials(trials)
	if err != nil {
		t.Fatalf("aggregate error: %v", err)
	}
	if agg.TrialCount != 3 || agg.Findings.Mean != 27 || agg.Findings.StdDev != 1 {
		t.Fatalf("unexpected findings stats: %+v", agg.Findings)
	}
	if agg.CostUSD.Mean != 0.16 || agg.AggregateSHA256 == "" {
		t.Fatalf("unexpected cost/digest: %+v", agg)
	}

	// 4 trials must be rejected.
	four := append(trials, BenchmarkTrialMetrics{Model: "deepseek-flash", TrialIndex: 4})
	if _, err := AggregateBenchmarkTrials(four); err == nil {
		t.Fatalf("expected error for >3 benchmark trials")
	}
}
