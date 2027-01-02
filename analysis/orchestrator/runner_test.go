package orchestrator

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/analysis/cache"
)

func TestOpenAICompatClientSuccessFilterAndCost(t *testing.T) {
	t.Setenv("ARTEX_ALLOW_PRIVATE_EGRESS", "true")

	var mode atomic.Value
	mode.Store("ok")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-secret" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if mode.Load().(string) == "filter" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{
					"finish_reason": "content_filter: PROHIBITED_CONTENT",
					"message":       map[string]any{"content": ""},
				}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{
				"finish_reason": "stop",
				"message":       map[string]any{"content": `{"findings":[]}`},
			}},
			"usage": map[string]any{
				"prompt_tokens":           100000,
				"prompt_cache_hit_tokens": 50000,
				"completion_tokens":       10000,
				"total_tokens":            110000,
				"completion_tokens_details": map[string]any{
					"reasoning_tokens": 6000,
				},
			},
		})
	}))
	defer srv.Close()

	client := NewOpenAICompatClient()
	// Off-peak Sunday UTC timestamp.
	client.NowFunc = func() time.Time { return time.Date(2027, 1, 3, 12, 0, 0, 0, time.UTC) }

	spec := ModelSpec{
		Name:                   "deepseek-flash",
		Provider:               "deepseek",
		BaseURL:                srv.URL + "/v1",
		ModelID:                "deepseek-flash",
		APIKey:                 "test-secret",
		InputCostPer1M:         0.15,
		CacheHitCostPer1M:      0.003,
		OutputCostPer1M:        0.60,
		SupportsPeakMultiplier: true,
		AllowPrivateEndpoint:   true,
	}

	resp, err := client.Complete(context.Background(), ChatRequest{
		Model:    spec,
		Messages: []ChatMessage{{Role: "user", Content: "audit"}},
		JSONMode: true,
	})
	if err != nil {
		t.Fatalf("Complete failed: %v", err)
	}
	if resp.ProviderFiltered {
		t.Fatalf("did not expect provider filter on ok response")
	}
	// Expected off-peak cost: (50k * 0.15 + 50k * 0.003 + 10k * 0.60) / 1M = 0.01365
	if resp.CostUSD < 0.0136 || resp.CostUSD > 0.0137 {
		t.Fatalf("unexpected cost USD: got %.6f want ~0.01365", resp.CostUSD)
	}
	if resp.Usage.ThinkingTokens != 6000 || resp.Usage.BilledOutputTokens != 10000 {
		t.Fatalf("unexpected token accounting: %+v", resp.Usage)
	}

	// Provider content filter must return ProviderFiltered=true and CostUSD=0.
	mode.Store("filter")
	fResp, err := client.Complete(context.Background(), ChatRequest{
		Model:    spec,
		Messages: []ChatMessage{{Role: "user", Content: "guard rules"}},
		JSONMode: true,
	})
	if err != nil {
		t.Fatalf("Complete filter failed: %v", err)
	}
	if !fResp.ProviderFiltered || fResp.CostUSD != 0 {
		t.Fatalf("expected ProviderFiltered=true and CostUSD=0, got %+v", fResp)
	}
}

func TestRunnerEndToEndGroundingResumeCacheAndFilter(t *testing.T) {
	t.Setenv("ARTEX_ALLOW_PRIVATE_EGRESS", "true")
	ctx := context.Background()
	repo := t.TempDir()

	writeTestFile(t, repo, "server/auth.go", "package server\nfunc CheckToken(tok string) bool {\n\treturn tok == \"hardcoded-dev-secret\"\n}\n")
	writeTestFile(t, repo, "guard/rules.go", "package guard\nvar blocked = []string{\"nc\", \"curl\"}\n")

	var callCount atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		callCount.Add(1)
		var req openAIRequestPayload
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")

		userMsg := ""
		for _, m := range req.Messages {
			if m.Role == "user" {
				userMsg = m.Content
			}
		}

		// Simulate Gemini content-filter refusal on guard/ shard while DeepSeek audits cleanly.
		if req.Model == "gemini-helium" && strings.Contains(userMsg, "guard/rules.go") {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{
					"finish_reason": "content_filter: PROHIBITED_CONTENT",
					"message":       map[string]any{"content": ""},
				}},
			})
			return
		}

		findings := []map[string]any{}
		if strings.Contains(userMsg, "server/auth.go") {
			findings = append(findings,
				map[string]any{
					"file_path":     "server/auth.go",
					"start_line":    2,
					"end_line":      4,
					"severity":      "HIGH",
					"cwe":           "CWE-798",
					"title":         "Hardcoded authentication secret",
					"root_cause":    "Static dev secret compared directly",
					"code_evidence": `return tok == "hardcoded-dev-secret"`,
					"remediation":   "Load secret from secure secret store",
				},
				map[string]any{
					"file_path":     "server/nonexistent.go",
					"start_line":    1,
					"end_line":      2,
					"severity":      "LOW",
					"title":         "Hallucinated file finding",
					"root_cause":    "Does not exist on disk",
					"code_evidence": "func phantom() {}",
				},
			)
		}
		contentBytes, _ := json.Marshal(map[string]any{"findings": findings})
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{
				"finish_reason": "stop",
				"message":       map[string]any{"content": string(contentBytes)},
			}},
			"usage": map[string]any{
				"prompt_tokens":     2000,
				"completion_tokens": 500,
				"total_tokens":      2500,
			},
		})
	}))
	defer srv.Close()

	models := []ModelSpec{
		{
			Name:                 "deepseek-flash",
			Provider:             "deepseek",
			BaseURL:              srv.URL + "/v1",
			ModelID:              "deepseek-flash",
			APIKey:               "k1",
			ReasoningEffort:      "high",
			InputCostPer1M:       0.15,
			OutputCostPer1M:      0.60,
			AllowPrivateEndpoint: true,
		},
		{
			Name:                 "gemini-helium",
			Provider:             "gemini",
			BaseURL:              srv.URL + "/v1",
			ModelID:              "gemini-helium",
			APIKey:               "k2",
			ReasoningEffort:      "high",
			InputCostPer1M:       1.50,
			OutputCostPer1M:      7.50,
			AllowPrivateEndpoint: true,
		},
	}

	cpDir := filepath.Join(t.TempDir(), "checkpoints")
	cacheStore, err := cache.OpenJSONFileStore(filepath.Join(t.TempDir(), "cache.json"))
	if err != nil {
		t.Fatal(err)
	}

	runner := NewRunner(NewOpenAICompatClient())

	// First run: disable group packing so guard/ and server/ are distinct shards.
	// Use MaxCharsPerBatch small enough or separate by verifying both files are covered.
	res1, err := runner.RunAudit(ctx, AuditRunConfig{
		RepoDir:       repo,
		Models:        models,
		Mode:          cache.ModeIncremental,
		CheckpointDir: cpDir,
		CacheStore:    cacheStore,
		Concurrency:   2,
	})
	if err != nil {
		t.Fatalf("RunAudit 1 failed: %v", err)
	}

	if res1.TotalAuditableFiles != 2 {
		t.Fatalf("expected 2 auditable files, got %d", res1.TotalAuditableFiles)
	}
	if len(res1.FilteredShardsByModel["gemini-helium"]) != 1 {
		t.Fatalf("expected gemini-helium to report 1 provider-filtered shard, got %+v", res1.FilteredShardsByModel)
	}
	if len(res1.FilteredShardsByModel["deepseek-flash"]) != 0 {
		t.Fatalf("did not expect deepseek-flash filtered shards, got %+v", res1.FilteredShardsByModel)
	}

	// Verify grounding: server/auth.go finding is Grounded=true; server/nonexistent.go is Grounded=false.
	groundedAuth := 0
	ungroundedHallucination := 0
	for _, f := range res1.Findings {
		if f.FilePath == "server/auth.go" && f.Grounded {
			groundedAuth++
		}
		if f.FilePath == "server/nonexistent.go" && !f.Grounded {
			ungroundedHallucination++
		}
	}
	if groundedAuth == 0 || ungroundedHallucination == 0 {
		t.Fatalf("expected grounded auth finding and ungrounded nonexistent finding, got groundedAuth=%d ungrounded=%d", groundedAuth, ungroundedHallucination)
	}

	// Second run for deepseek-flash with incremental cache: 0 new HTTP calls!
	beforeCalls := callCount.Load()
	res2, err := runner.RunAudit(ctx, AuditRunConfig{
		RepoDir:    repo,
		Models:     []ModelSpec{models[0]},
		Mode:       cache.ModeIncremental,
		CacheStore: cacheStore,
	})
	if err != nil {
		t.Fatalf("RunAudit 2 (cached) failed: %v", err)
	}
	if callCount.Load() != beforeCalls {
		t.Fatalf("expected 0 LLM calls on cached incremental run, got %d new calls", callCount.Load()-beforeCalls)
	}
	if res2.ModelSummaries[0].CachedHitFiles != 2 || res2.ModelSummaries[0].DirtyFiles != 0 {
		t.Fatalf("expected 2 cached hits / 0 dirty, got %+v", res2.ModelSummaries[0])
	}

	// Third run with Resume=true against checkpoints (without cacheStore): 0 new HTTP calls!
	beforeResume := callCount.Load()
	res3, err := runner.RunAudit(ctx, AuditRunConfig{
		RepoDir:       repo,
		Models:        models,
		Mode:          cache.ModeIncremental,
		CheckpointDir: cpDir,
		Resume:        true,
	})
	if err != nil {
		t.Fatalf("RunAudit 3 (resume) failed: %v", err)
	}
	if callCount.Load() != beforeResume {
		t.Fatalf("expected 0 LLM calls when resuming completed/filtered checkpoints, got %d", callCount.Load()-beforeResume)
	}
	if res3.ModelSummaries[0].ShardsResumed == 0 {
		t.Fatalf("expected ShardsResumed > 0 on checkpoint resume")
	}
}

func TestResolveModelSpecDefaultsNeonToMedium(t *testing.T) {
	neon, err := ResolveModelSpec("gemini-4-neon")
	if err != nil {
		t.Fatal(err)
	}
	if neon.ReasoningEffort != "medium" || neon.MaxTokens != 65536 {
		t.Fatalf("gemini-4-neon must default to medium effort and 65536 max_tokens, got %+v", neon)
	}
}

func writeTestFile(t *testing.T, root, rel, content string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}
