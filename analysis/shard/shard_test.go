package shard

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/analysis/cache"
)

func TestBuildShardPlanCoversAllNonTestFilesAndExcludesTestsAndOutputs(t *testing.T) {
	ctx := context.Background()
	repo := t.TempDir()

	writeFile(t, repo, "server/api.go", "package server\nfunc Handle() {}\n")
	writeFile(t, repo, "server/api_test.go", "package server\nfunc TestHandle() {}\n")
	writeFile(t, repo, "db/store.go", "package db\nfunc Query() {}\n")
	writeFile(t, repo, "apps/web/app.tsx", "export function App() { return null; }\n")
	writeFile(t, repo, "apps/web/app.test.tsx", "test('app', () => {});\n")
	writeFile(t, repo, "apps/web/bundle.min.js", "var a=1;\n")
	writeFile(t, repo, "out/generated.js", "console.log('skip out');\n")
	writeFile(t, repo, "py/app.py", "def run():\n    return True\n")
	writeFile(t, repo, "py/test_app.py", "def test_run():\n    assert True\n")
	writeFile(t, repo, "scripts/bin.sh", string([]byte{'#', '!', '/', 'b', 'i', 'n', 0, 'x'})) // binary NUL byte

	// Outside symlink must be skipped.
	outside := t.TempDir()
	writeFile(t, outside, "secret.go", "package secret\n")
	if err := os.Symlink(filepath.Join(outside, "secret.go"), filepath.Join(repo, "server", "escape.go")); err != nil {
		t.Fatal(err)
	}

	plan, err := BuildShardPlan(ctx, PlanRequest{
		RepoDir:         repo,
		Mode:            cache.ModeIncremental,
		Model:           "deepseek-flash",
		ReasoningEffort: "high",
	}, nil)
	if err != nil {
		t.Fatalf("BuildShardPlan failed: %v", err)
	}

	if plan.TotalAuditableFiles != 4 {
		t.Fatalf("expected 4 auditable non-test files, got %d (shards=%+v)", plan.TotalAuditableFiles, plan.Shards)
	}
	if plan.DirtyFileCount != 4 || plan.CachedHitCount != 0 {
		t.Fatalf("expected 4 dirty / 0 cached, got %d / %d", plan.DirtyFileCount, plan.CachedHitCount)
	}
	if plan.SkippedBinaryFiles != 1 {
		t.Fatalf("expected 1 skipped binary file, got %d", plan.SkippedBinaryFiles)
	}

	// Verify L<n>: line numbering and zero test/min/out/symlink files included.
	seen := map[string]bool{}
	for _, sh := range plan.Shards {
		payload := sh.RenderPayload()
		if !strings.Contains(payload, "L1: ") {
			t.Fatalf("expected shard %q payload to contain L1: prefixes", sh.ID)
		}
		for _, f := range sh.Files {
			seen[f.RelPath] = true
		}
	}
	for _, want := range []string{"server/api.go", "db/store.go", "apps/web/app.tsx", "py/app.py"} {
		if !seen[want] {
			t.Fatalf("missing expected non-test file %q in shards", want)
		}
	}
	for _, unwanted := range []string{"server/api_test.go", "apps/web/app.test.tsx", "apps/web/bundle.min.js", "out/generated.js", "py/test_app.py", "server/escape.go", "scripts/bin.sh"} {
		if seen[unwanted] {
			t.Fatalf("excluded file %q must not appear in shards", unwanted)
		}
	}
}

func TestBuildShardPlanIncrementalCacheSkipsUnchangedAndIsolatesBenchmark(t *testing.T) {
	ctx := context.Background()
	repo := t.TempDir()
	writeFile(t, repo, "server/a.go", "package server\nfunc A() {}\n")
	writeFile(t, repo, "server/b.go", "package server\nfunc B() {}\n")

	store, err := cache.OpenJSONFileStore(filepath.Join(t.TempDir(), "audit-cache.json"))
	if err != nil {
		t.Fatal(err)
	}

	// First incremental run: 2 misses.
	p1, err := BuildShardPlan(ctx, PlanRequest{
		RepoDir:         repo,
		Mode:            cache.ModeIncremental,
		Model:           "gemini-helium",
		ReasoningEffort: "high",
	}, store.Lookup)
	if err != nil {
		t.Fatal(err)
	}
	if p1.DirtyFileCount != 2 || p1.CachedHitCount != 0 {
		t.Fatalf("run 1 expected 2 dirty / 0 hits, got %d / %d", p1.DirtyFileCount, p1.CachedHitCount)
	}

	// Populate cache for both files.
	for _, sh := range p1.Shards {
		for _, f := range sh.Files {
			if err := store.Put(cache.CachedFileRecord{
				CacheKey:        f.CacheKey,
				Namespace:       p1.Namespace,
				Mode:            cache.ModeIncremental,
				RelPath:         f.RelPath,
				FileSHA256:      f.FileSHA256,
				Model:           p1.Model,
				ReasoningEffort: p1.ReasoningEffort,
				PromptVersion:   p1.PromptVersion,
				FindingsJSON:    json.RawMessage(`[]`),
			}); err != nil {
				t.Fatal(err)
			}
		}
	}

	// Second incremental run with zero changes: 100% cache hit, 0 shards (0 LLM calls).
	p2, err := BuildShardPlan(ctx, PlanRequest{
		RepoDir:         repo,
		Mode:            cache.ModeIncremental,
		Model:           "gemini-helium",
		ReasoningEffort: "high",
	}, store.Lookup)
	if err != nil {
		t.Fatal(err)
	}
	if p2.CachedHitCount != 2 || p2.DirtyFileCount != 0 || p2.ShardCount != 0 {
		t.Fatalf("run 2 expected 2 hits / 0 dirty / 0 shards, got %d / %d / %d", p2.CachedHitCount, p2.DirtyFileCount, p2.ShardCount)
	}

	// Modify only server/b.go -> only 1 file dirty.
	writeFile(t, repo, "server/b.go", "package server\nfunc B() { println(1) }\n")
	p3, err := BuildShardPlan(ctx, PlanRequest{
		RepoDir:         repo,
		Mode:            cache.ModeIncremental,
		Model:           "gemini-helium",
		ReasoningEffort: "high",
	}, store.Lookup)
	if err != nil {
		t.Fatal(err)
	}
	if p3.CachedHitCount != 1 || p3.DirtyFileCount != 1 {
		t.Fatalf("run 3 expected 1 hit / 1 dirty, got %d / %d", p3.CachedHitCount, p3.DirtyFileCount)
	}

	// Benchmark mode trial 1 must be isolated from incremental cache -> 2 dirty files.
	pb, err := BuildShardPlan(ctx, PlanRequest{
		RepoDir:         repo,
		Mode:            cache.ModeBenchmark,
		TrialIndex:      1,
		Model:           "gemini-helium",
		ReasoningEffort: "high",
	}, store.Lookup)
	if err != nil {
		t.Fatal(err)
	}
	if pb.Namespace != "benchmark:trial:1" || pb.DirtyFileCount != 2 || pb.CachedHitCount != 0 {
		t.Fatalf("benchmark trial 1 expected isolated namespace with 2 dirty, got ns=%q dirty=%d hits=%d", pb.Namespace, pb.DirtyFileCount, pb.CachedHitCount)
	}

	// Trial 4 exceeds hard cap of 3.
	if _, err := BuildShardPlan(ctx, PlanRequest{
		RepoDir:    repo,
		Mode:       cache.ModeBenchmark,
		TrialIndex: 4,
		Model:      "gemini-helium",
	}, store.Lookup); err == nil {
		t.Fatalf("expected trial_index=4 to fail hard cap")
	}
}

func TestBuildShardPlanSplitsOversizedDirectoryAndOversizedFileWithoutDropping(t *testing.T) {
	ctx := context.Background()
	repo := t.TempDir()

	// Create 3 files in server/ each ~2,500 chars + one oversized 9,000-char file.
	line := strings.Repeat("x", 90) + "\n"
	writeFile(t, repo, "server/f1.go", "package server\n"+strings.Repeat(line, 25))
	writeFile(t, repo, "server/f2.go", "package server\n"+strings.Repeat(line, 25))
	writeFile(t, repo, "server/f3.go", "package server\n"+strings.Repeat(line, 25))
	writeFile(t, repo, "server/huge.go", "package server\n"+strings.Repeat(line, 95))

	plan, err := BuildShardPlan(ctx, PlanRequest{
		RepoDir:          repo,
		Mode:             cache.ModeIncremental,
		Model:            "deepseek-flash",
		MaxCharsPerBatch: 4096,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}

	if plan.ShardCount < 4 {
		t.Fatalf("expected oversized server/ to split into >=4 sub-shards, got %d", plan.ShardCount)
	}

	foundSubShard := false
	hugeLineCoverage := map[int]bool{}
	seenFiles := map[string]bool{}
	for _, sh := range plan.Shards {
		if strings.HasPrefix(sh.ID, "server#") {
			foundSubShard = true
		}
		for _, f := range sh.Files {
			seenFiles[f.RelPath] = true
			if f.RelPath == "server/huge.go" {
				for ln := f.StartLine; ln <= f.EndLine; ln++ {
					hugeLineCoverage[ln] = true
				}
			}
		}
	}
	if !foundSubShard {
		t.Fatalf("expected numbered sub-shards server#1, server#2, ...")
	}
	if len(seenFiles) != 4 {
		t.Fatalf("expected all 4 files preserved with zero drops, got %d", len(seenFiles))
	}
	if len(hugeLineCoverage) != 96 {
		t.Fatalf("expected all 96 lines of server/huge.go covered continuously across slices, got %d", len(hugeLineCoverage))
	}
}

func writeFile(t *testing.T, root, rel, content string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}
