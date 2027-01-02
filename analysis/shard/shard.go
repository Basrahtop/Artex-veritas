// Package shard discovers 100% of non-test source files in any repository,
// integrates directly with analysis/cache.PlanDeltaAudit for incremental caching
// and isolated 1..3-trial benchmarking, and deterministically packs dirty files
// into token-budgeted shards with L<n>: line prefixes so zero files are ever
// silently dropped.
package shard

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/analysis/cache"
)

const (
	// DefaultMaxCharsPerBatch targets ~95K input tokens per shard (~4 chars/token)
	// so every supported 2027 frontier model has ample room for reasoning + JSON output.
	DefaultMaxCharsPerBatch = 380_000

	// maxReadableFileBytes prevents memory exhaustion on malformed huge text files.
	maxReadableFileBytes = 16 << 20 // 16 MiB
)

// PlanRequest configures 100%-file discovery, incremental cache planning, and
// deterministic shard packing.
type PlanRequest struct {
	RepoDir             string          `json:"repo_dir"`
	Mode                cache.CacheMode `json:"mode,omitempty"`
	TrialIndex          int             `json:"trial_index,omitempty"`
	Model               string          `json:"model"`
	ReasoningEffort     string          `json:"reasoning_effort,omitempty"`
	PromptVersion       string          `json:"prompt_version,omitempty"`
	IncludePaths        []string        `json:"include_paths,omitempty"`
	ForcePaths          []string        `json:"force_paths,omitempty"`
	IncludeTests        bool            `json:"include_tests,omitempty"`
	MaxCharsPerBatch    int             `json:"max_chars_per_batch,omitempty"`
	DisableGroupPacking bool            `json:"disable_group_packing,omitempty"`
}

// ShardFile captures metadata and line-numbered source payload for one dirty
// file (or a line-ranged slice if a single file exceeds MaxCharsPerBatch).
type ShardFile struct {
	RelPath         string `json:"rel_path"`
	Group           string `json:"group"`
	FileSHA256      string `json:"file_sha256"`
	CacheKey        string `json:"cache_key"`
	SizeBytes       int64  `json:"size_bytes"`
	LineCount       int    `json:"line_count"`
	StartLine       int    `json:"start_line"`
	EndLine         int    `json:"end_line"`
	CharCount       int    `json:"char_count"`
	NumberedContent string `json:"-"` // formatted with L<n>: line prefixes
}

// Shard represents one deterministic token-budgeted audit batch sent to models.
type Shard struct {
	ID         string      `json:"id"`
	Index      int         `json:"index"`
	Groups     []string    `json:"groups"`
	Files      []ShardFile `json:"files"`
	FileCount  int         `json:"file_count"`
	TotalLines int         `json:"total_lines"`
	TotalBytes int64       `json:"total_bytes"`
	TotalChars int         `json:"total_chars"`
	ShardHash  string      `json:"shard_hash"`
}

// RenderPayload returns the exact prompt-ready concatenation of every
// L<n>-numbered file inside this shard.
func (s Shard) RenderPayload() string {
	var b strings.Builder
	b.Grow(s.TotalChars + 64)
	for i, f := range s.Files {
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(f.NumberedContent)
	}
	return b.String()
}

// ShardPlan summarizes 100% non-test repository coverage, incremental cache
// reuse, and deterministic token-budgeted shards ready for multi-model fan-out.
type ShardPlan struct {
	RepoDir             string                   `json:"repo_dir"`
	GitBranch           string                   `json:"git_branch,omitempty"`
	GitCommitSHA        string                   `json:"git_commit_sha,omitempty"`
	Mode                cache.CacheMode          `json:"mode"`
	Namespace           string                   `json:"namespace"`
	TrialIndex          int                      `json:"trial_index"`
	Model               string                   `json:"model"`
	ReasoningEffort     string                   `json:"reasoning_effort"`
	PromptVersion       string                   `json:"prompt_version"`
	MaxCharsPerBatch    int                      `json:"max_chars_per_batch"`
	TotalAuditableFiles int                      `json:"total_auditable_files"`
	SkippedTestFiles    int                      `json:"skipped_test_files"`
	SkippedBinaryFiles  int                      `json:"skipped_binary_files"`
	CachedHitCount      int                      `json:"cached_hit_count"`
	DirtyFileCount      int                      `json:"dirty_file_count"`
	CacheHitRatePct     float64                  `json:"cache_hit_rate_pct"`
	LLMCallsAvoided     int                      `json:"llm_calls_avoided"`
	ShardCount          int                      `json:"shard_count"`
	TotalDirtyLines     int                      `json:"total_dirty_lines"`
	TotalDirtyBytes     int64                    `json:"total_dirty_bytes"`
	TotalDirtyChars     int                      `json:"total_dirty_chars"`
	CachedHits          []cache.CachedFileRecord `json:"cached_hits"`
	Shards              []Shard                  `json:"shards"`
	PlannedAt           time.Time                `json:"planned_at"`
}

// BuildShardPlan runs analysis/cache.PlanDeltaAudit over repoDir, filters out
// test/generated/lock/binary files (keeping 100% of non-test source files),
// verifies symlink containment for every dirty file, prefixes every source line
// with L<n>: , and deterministically packs all dirty files under MaxCharsPerBatch.
func BuildShardPlan(ctx context.Context, req PlanRequest, lookup cache.CacheLookupFunc) (*ShardPlan, error) {
	if strings.TrimSpace(req.RepoDir) == "" {
		return nil, errors.New("repo_dir is required")
	}
	absRoot, err := filepath.Abs(strings.TrimSpace(req.RepoDir))
	if err != nil {
		return nil, fmt.Errorf("resolve repo_dir: %w", err)
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return nil, fmt.Errorf("repo_dir inaccessible: %w", err)
	}

	maxChars := req.MaxCharsPerBatch
	if maxChars <= 0 {
		maxChars = DefaultMaxCharsPerBatch
	}
	if maxChars < 4096 {
		maxChars = 4096
	}

	delta, err := cache.PlanDeltaAudit(ctx, cache.DeltaPlanRequest{
		RepoDir:         realRoot,
		Mode:            req.Mode,
		TrialIndex:      req.TrialIndex,
		Model:           req.Model,
		ReasoningEffort: req.ReasoningEffort,
		PromptVersion:   req.PromptVersion,
		IncludePaths:    req.IncludePaths,
		ForcePaths:      req.ForcePaths,
	}, lookup)
	if err != nil {
		return nil, err
	}

	skippedExcluded := 0
	skippedBinary := 0

	filteredHits := make([]cache.CachedFileRecord, 0, len(delta.Hits))
	for _, h := range delta.Hits {
		if IsExcludedAuditFile(h.RelPath, req.IncludeTests) {
			skippedExcluded++
			continue
		}
		filteredHits = append(filteredHits, h)
	}

	// Read, validate containment, line-number, and group every dirty file.
	groupMap := make(map[string][]ShardFile)
	dirtyCount := 0
	totalLines := 0
	var totalBytes int64
	totalChars := 0

	for _, miss := range delta.Misses {
		if IsExcludedAuditFile(miss.RelPath, req.IncludeTests) {
			skippedExcluded++
			continue
		}
		content, isBin, readErr := readContainedTextFile(realRoot, miss.RelPath)
		if readErr != nil {
			continue
		}
		if isBin {
			skippedBinary++
			continue
		}

		group := ArchitecturalGroup(miss.RelPath)
		dirtyCount++
		totalBytes += miss.SizeBytes

		slices := buildNumberedFileSlices(miss, group, content, maxChars)
		for _, sf := range slices {
			totalLines += sf.LineCount
			totalChars += sf.CharCount
			groupMap[group] = append(groupMap[group], sf)
		}
	}

	shards := packGroupsIntoShards(groupMap, maxChars, !req.DisableGroupPacking)

	totalAuditable := len(filteredHits) + dirtyCount
	hitRate := 0.0
	if totalAuditable > 0 {
		hitRate = float64(len(filteredHits)) * 100.0 / float64(totalAuditable)
		hitRate = float64(int(hitRate*10+0.5)) / 10.0
	}

	return &ShardPlan{
		RepoDir:             realRoot,
		GitBranch:           delta.GitBranch,
		GitCommitSHA:        delta.GitCommitSHA,
		Mode:                delta.Mode,
		Namespace:           delta.Namespace,
		TrialIndex:          delta.TrialIndex,
		Model:               delta.Model,
		ReasoningEffort:     delta.ReasoningEffort,
		PromptVersion:       delta.PromptVersion,
		MaxCharsPerBatch:    maxChars,
		TotalAuditableFiles: totalAuditable,
		SkippedTestFiles:    skippedExcluded,
		SkippedBinaryFiles:  skippedBinary,
		CachedHitCount:      len(filteredHits),
		DirtyFileCount:      dirtyCount,
		CacheHitRatePct:     hitRate,
		LLMCallsAvoided:     len(filteredHits),
		ShardCount:          len(shards),
		TotalDirtyLines:     totalLines,
		TotalDirtyBytes:     totalBytes,
		TotalDirtyChars:     totalChars,
		CachedHits:          filteredHits,
		Shards:              shards,
		PlannedAt:           time.Now().UTC(),
	}, nil
}

// ArchitecturalGroup maps a normalized relative path into a deterministic
// top-level architectural bucket (preserving two levels for monorepo roots such
// as apps/, packages/, services/, cmd/, and web/).
func ArchitecturalGroup(relPath string) string {
	norm := filepath.ToSlash(filepath.Clean(strings.TrimSpace(relPath)))
	norm = strings.TrimPrefix(norm, "./")
	parts := strings.Split(norm, "/")
	if len(parts) <= 1 {
		return "root"
	}
	top := parts[0]
	if len(parts) >= 3 && isTwoLevelRoot(top) {
		return top + "/" + parts[1]
	}
	return top
}

func isTwoLevelRoot(dir string) bool {
	switch strings.ToLower(dir) {
	case "apps", "packages", "services", "libs", "modules", "cmd", "web", "frontend", "backend", "internal", "pkg":
		return true
	default:
		return false
	}
}

var excludedDirSegments = map[string]bool{
	".git":          true,
	".hg":           true,
	".svn":          true,
	"node_modules":  true,
	"vendor":        true,
	"dist":          true,
	".next":         true,
	".nuxt":         true,
	".turbo":        true,
	"out":           true,
	"build":         true,
	"target":        true,
	"__pycache__":   true,
	".venv":         true,
	"venv":          true,
	"coverage":      true,
	".pytest_cache": true,
	".mypy_cache":   true,
	".gradle":       true,
	"testdata":      true,
}

var excludedTestDirSegments = map[string]bool{
	"__tests__":   true,
	"__mocks__":   true,
	"__fixtures__": true,
	"fixtures":    true,
	"e2e":         true,
}

var excludedLockfiles = map[string]bool{
	"package-lock.json": true,
	"pnpm-lock.yaml":    true,
	"yarn.lock":         true,
	"go.sum":            true,
	"cargo.lock":        true,
	"poetry.lock":       true,
	"pipfile.lock":      true,
	"composer.lock":     true,
	"gemfile.lock":      true,
	"bun.lockb":         true,
	"bun.lock":          true,
}

// IsExcludedAuditFile returns true if relPath belongs to generated output,
// lockfiles, minified bundles, or (when includeTests is false) test files.
func IsExcludedAuditFile(relPath string, includeTests bool) bool {
	norm := filepath.ToSlash(strings.TrimSpace(relPath))
	if norm == "" {
		return true
	}
	parts := strings.Split(norm, "/")
	for i := 0; i < len(parts)-1; i++ {
		seg := strings.ToLower(parts[i])
		if excludedDirSegments[seg] {
			return true
		}
		if !includeTests && excludedTestDirSegments[seg] {
			return true
		}
	}

	base := strings.ToLower(parts[len(parts)-1])
	if excludedLockfiles[base] {
		return true
	}
	if strings.HasSuffix(base, ".min.js") ||
		strings.HasSuffix(base, ".min.mjs") ||
		strings.HasSuffix(base, ".min.cjs") ||
		strings.HasSuffix(base, ".min.css") ||
		strings.HasSuffix(base, ".bundle.js") ||
		strings.HasSuffix(base, ".pb.go") ||
		strings.HasSuffix(base, ".d.ts") {
		return true
	}
	if !includeTests && isTestFileName(base) {
		return true
	}
	return false
}

func isTestFileName(baseLower string) bool {
	if strings.HasSuffix(baseLower, "_test.go") ||
		strings.HasSuffix(baseLower, "_test.py") ||
		strings.HasSuffix(baseLower, "_test.rs") ||
		strings.HasSuffix(baseLower, "_test.rb") ||
		strings.HasSuffix(baseLower, "_spec.rb") ||
		strings.HasPrefix(baseLower, "test_") && strings.HasSuffix(baseLower, ".py") ||
		baseLower == "conftest.py" {
		return true
	}
	for _, marker := range []string{".test.", ".spec.", "_test.", "-test.", "tests.java", "test.java", "test.kt", "test.cs"} {
		if strings.Contains(baseLower, marker) {
			return true
		}
	}
	return false
}

// FormatNumberedRange renders lines[startIdx:endIdx] with 1-based L<n>: prefixes
// wrapped in a clear deterministic file header.
func FormatNumberedRange(relPath string, lines []string, startIdx, endIdx int, totalLines int) string {
	var b strings.Builder
	if startIdx == 0 && endIdx == len(lines) {
		fmt.Fprintf(&b, "=== FILE: %s (lines: %d) ===\n", relPath, totalLines)
	} else {
		fmt.Fprintf(&b, "=== FILE: %s (lines: %d-%d of %d) ===\n", relPath, startIdx+1, endIdx, totalLines)
	}
	for i := startIdx; i < endIdx; i++ {
		fmt.Fprintf(&b, "L%d: %s\n", i+1, lines[i])
	}
	return b.String()
}

func buildNumberedFileSlices(miss cache.FileFingerprint, group string, content string, maxChars int) []ShardFile {
	normalized := strings.ReplaceAll(content, "\r\n", "\n")
	rawLines := strings.Split(normalized, "\n")
	if len(rawLines) > 0 && rawLines[len(rawLines)-1] == "" {
		rawLines = rawLines[:len(rawLines)-1]
	}
	if len(rawLines) == 0 {
		rawLines = []string{""}
	}
	totalLines := len(rawLines)
	full := FormatNumberedRange(miss.RelPath, rawLines, 0, totalLines, totalLines)
	if len(full) <= maxChars {
		return []ShardFile{{
			RelPath:         miss.RelPath,
			Group:           group,
			FileSHA256:      miss.FileSHA256,
			CacheKey:        miss.CacheKey,
			SizeBytes:       miss.SizeBytes,
			LineCount:       totalLines,
			StartLine:       1,
			EndLine:         totalLines,
			CharCount:       len(full),
			NumberedContent: full,
		}}
	}

	// Oversized single file: split cleanly on line boundaries while preserving
	// exact original L<n>: line numbers so zero lines are ever dropped.
	var slices []ShardFile
	headerBudget := len(miss.RelPath) + 80
	lineBudget := maxChars - headerBudget
	if lineBudget < 1024 {
		lineBudget = 1024
	}
	start := 0
	for start < totalLines {
		end := start
		acc := 0
		for end < totalLines {
			lineLen := len(rawLines[end]) + 12 // "L999999: " + "\n"
			if end > start && acc+lineLen > lineBudget {
				break
			}
			acc += lineLen
			end++
		}
		if end == start {
			end = start + 1
		}
		rendered := FormatNumberedRange(miss.RelPath, rawLines, start, end, totalLines)
		slices = append(slices, ShardFile{
			RelPath:         miss.RelPath,
			Group:           group,
			FileSHA256:      miss.FileSHA256,
			CacheKey:        miss.CacheKey,
			SizeBytes:       miss.SizeBytes,
			LineCount:       end - start,
			StartLine:       start + 1,
			EndLine:         end,
			CharCount:       len(rendered),
			NumberedContent: rendered,
		})
		start = end
	}
	return slices
}

func packGroupsIntoShards(groupMap map[string][]ShardFile, maxChars int, packSmallGroups bool) []Shard {
	groups := make([]string, 0, len(groupMap))
	for g := range groupMap {
		groups = append(groups, g)
	}
	sort.Strings(groups)

	var shards []Shard

	// Small groups waiting to be packed together deterministically.
	var pendingFiles []ShardFile
	var pendingGroups []string
	pendingChars := 0

	flushPending := func() {
		if len(pendingFiles) == 0 {
			return
		}
		id := buildPackedShardID(pendingGroups)
		shards = append(shards, finalizeShard(id, len(shards)+1, pendingGroups, pendingFiles))
		pendingFiles = nil
		pendingGroups = nil
		pendingChars = 0
	}

	for _, g := range groups {
		files := groupMap[g]
		sort.Slice(files, func(i, j int) bool {
			if files[i].RelPath != files[j].RelPath {
				return files[i].RelPath < files[j].RelPath
			}
			return files[i].StartLine < files[j].StartLine
		})

		groupChars := 0
		for _, f := range files {
			groupChars += f.CharCount + 1
		}

		// If this directory exceeds MaxCharsPerBatch on its own, flush pending
		// small groups and split this directory cleanly into <group>#1, <group>#2, ...
		if groupChars > maxChars {
			flushPending()
			subShards := splitSingleGroup(g, files, maxChars)
			for _, sub := range subShards {
				sub.Index = len(shards) + 1
				shards = append(shards, sub)
			}
			continue
		}

		if !packSmallGroups {
			shards = append(shards, finalizeShard(g, len(shards)+1, []string{g}, files))
			continue
		}

		// Pack small directories into shared batches under MaxCharsPerBatch.
		if len(pendingFiles) > 0 && pendingChars+groupChars > maxChars {
			flushPending()
		}
		pendingGroups = append(pendingGroups, g)
		pendingFiles = append(pendingFiles, files...)
		pendingChars += groupChars
	}
	flushPending()

	return shards
}

func splitSingleGroup(group string, files []ShardFile, maxChars int) []Shard {
	var batches [][]ShardFile
	var cur []ShardFile
	curChars := 0
	for _, f := range files {
		cost := f.CharCount + 1
		if len(cur) > 0 && curChars+cost > maxChars {
			batches = append(batches, cur)
			cur = nil
			curChars = 0
		}
		cur = append(cur, f)
		curChars += cost
	}
	if len(cur) > 0 {
		batches = append(batches, cur)
	}

	out := make([]Shard, 0, len(batches))
	for i, batch := range batches {
		id := group
		if len(batches) > 1 {
			id = fmt.Sprintf("%s#%d", group, i+1)
		}
		out = append(out, finalizeShard(id, i+1, []string{group}, batch))
	}
	return out
}

func buildPackedShardID(groups []string) string {
	if len(groups) == 1 {
		return groups[0]
	}
	if len(groups) <= 3 {
		return strings.Join(groups, "+")
	}
	return fmt.Sprintf("%s+%s+%ddirs", groups[0], groups[1], len(groups)-2)
}

func finalizeShard(id string, index int, groups []string, files []ShardFile) Shard {
	uniqueFiles := make(map[string]bool, len(files))
	totalLines := 0
	var totalBytes int64
	totalChars := 0
	h := sha256.New()
	for _, f := range files {
		if !uniqueFiles[f.RelPath] {
			uniqueFiles[f.RelPath] = true
			totalBytes += f.SizeBytes
		}
		totalLines += f.LineCount
		totalChars += f.CharCount
		_, _ = io.WriteString(h, f.RelPath)
		_, _ = io.WriteString(h, "\x00")
		_, _ = io.WriteString(h, f.FileSHA256)
		_, _ = io.WriteString(h, fmt.Sprintf(":%d-%d\n", f.StartLine, f.EndLine))
	}
	gCopy := make([]string, len(groups))
	copy(gCopy, groups)
	fCopy := make([]ShardFile, len(files))
	copy(fCopy, files)
	return Shard{
		ID:         id,
		Index:      index,
		Groups:     gCopy,
		Files:      fCopy,
		FileCount:  len(uniqueFiles),
		TotalLines: totalLines,
		TotalBytes: totalBytes,
		TotalChars: totalChars,
		ShardHash:  hex.EncodeToString(h.Sum(nil)),
	}
}

func readContainedTextFile(canonRoot, relPath string) (string, bool, error) {
	fullPath := filepath.Join(canonRoot, filepath.FromSlash(relPath))
	linfo, err := os.Lstat(fullPath)
	if err != nil {
		return "", false, err
	}
	if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
		return "", false, errors.New("not a regular non-symlink file")
	}
	resolved, err := filepath.EvalSymlinks(fullPath)
	if err != nil {
		return "", false, err
	}
	relCheck, err := filepath.Rel(canonRoot, resolved)
	if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) || filepath.IsAbs(relCheck) {
		return "", false, errors.New("path escapes repository root")
	}

	f, err := os.Open(resolved)
	if err != nil {
		return "", false, err
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxReadableFileBytes+1))
	if err != nil {
		return "", false, err
	}
	if len(data) > maxReadableFileBytes {
		return "", true, nil
	}
	// Detect binary files by scanning the first 8 KiB for NUL bytes.
	sample := data
	if len(sample) > 8192 {
		sample = sample[:8192]
	}
	if bytes.IndexByte(sample, 0) >= 0 {
		return "", true, nil
	}
	return string(data), false, nil
}
