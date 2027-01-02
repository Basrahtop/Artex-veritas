// Package witness implements Artex-veritas's strictly defensive, repo-agnostic
// Witness Test Verification Engine (Red -> Green vulnerability confirmation).
//
// Rather than generating offensive exploits or touching live hosts, this engine
// runs a small, local defensive security assertion test inside an isolated
// temporary Git worktree (never mutating the base repository, stripping all
// secret environment variables, and executing only allowlisted test runners):
//
//   1. Baseline (unpatched) run:
//      - RED  (assertion fails cleanly as predicted) -> CONFIRMED (true positive)
//      - GREEN (assertion already passes unpatched)  -> DISMISSED_MITIGATED (false positive / noise)
//      - Harness/compile/timeout error               -> NEEDS_REVIEW
//   2. Optional patched run (when a unified diff is supplied):
//      - RED -> GREEN (patched tests pass)           -> VERIFIED_FIXED (proven real + proven fixed)
//      - RED -> RED   (patch does not close bug)     -> PATCH_INEFFECTIVE
package witness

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
	"strings"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/analysis/patch"
	"github.com/Autumn-27/artex/security/policy"
	"github.com/Autumn-27/artex/security/sandbox"
)

const (
	MaxTestCodeBytes   = 256 << 10 // 256 KiB ceiling for a witness test file
	MaxOutputBytes     = 64 << 10
	DefaultTestTimeout = 3 * time.Minute
)

// Verdict is the deterministic machine-evaluated outcome of a witness test run.
type Verdict string

const (
	VerdictConfirmed            Verdict = "CONFIRMED"
	VerdictDismissedMitigated   Verdict = "DISMISSED_MITIGATED"
	VerdictVerifiedFixed        Verdict = "VERIFIED_FIXED"
	VerdictPatchIneffective     Verdict = "PATCH_INEFFECTIVE"
	VerdictUnverifiableNeedsEnv Verdict = "UNVERIFIABLE_NEEDS_ENV"
	VerdictNeedsReview          Verdict = "NEEDS_REVIEW"
)

// WitnessRequest defines a safe, repository-scoped defensive witness verification.
type WitnessRequest struct {
	RepoDir        string        `json:"repo_dir"`
	FindingRef     string        `json:"finding_ref,omitempty"`
	FindingTitle   string        `json:"finding_title,omitempty"`
	TargetFilePath string        `json:"target_file_path,omitempty"`
	TestFilePath   string        `json:"test_file_path"`
	TestCode       string        `json:"test_code"`
	UnifiedDiff    string        `json:"unified_diff,omitempty"` // optional candidate fix for Red -> Green check
	TestArgv       []string      `json:"test_argv,omitempty"`    // optional override; auto-detected if omitted
	Timeout        time.Duration `json:"-"`
}

// WitnessResult is the tamper-evident verification artifact produced by RunWitness.
type WitnessResult struct {
	FindingRef       string   `json:"finding_ref,omitempty"`
	FindingTitle     string   `json:"finding_title,omitempty"`
	TargetFilePath   string   `json:"target_file_path,omitempty"`
	TestFilePath     string   `json:"test_file_path"`
	TestCodeSHA256   string   `json:"test_code_sha256"`
	Ecosystem        string   `json:"ecosystem"`
	TestCommand      []string `json:"test_command"`
	WorkspaceMode    string   `json:"workspace_mode"`
	GitCommitSHA     string   `json:"git_commit_sha,omitempty"`
	Verdict          Verdict  `json:"verdict"`
	VerdictReason    string   `json:"verdict_reason"`
	BaseRan          bool     `json:"base_ran"`
	BasePassed       bool     `json:"base_passed"`
	BaseHarnessError bool     `json:"base_harness_error"`
	BaseOutput       string   `json:"base_output,omitempty"`
	PatchAttempted   bool     `json:"patch_attempted"`
	PatchApplied     bool     `json:"patch_applied"`
	PatchedPassed    bool     `json:"patched_passed"`
	PatchedOutput    string   `json:"patched_output,omitempty"`
	DurationMs       int64    `json:"duration_ms"`
	WitnessSHA256    string   `json:"witness_sha256"`
}

// WitnessSummary aggregates deterministic witness outcomes across an audit.
type WitnessSummary struct {
	TotalEvaluated            int     `json:"total_evaluated"`
	ConfirmedCount            int     `json:"confirmed_count"`
	VerifiedFixedCount        int     `json:"verified_fixed_count"`
	PatchIneffective          int     `json:"patch_ineffective_count"`
	DismissedCount            int     `json:"dismissed_count"`
	UnverifiableNeedsEnvCount int     `json:"unverifiable_needs_env_count"`
	NeedsReviewCount          int     `json:"needs_review_count"`
	TruePositiveRatePct       float64 `json:"true_positive_rate_pct"`
}

// SummarizeWitnessResults computes true-positive and false-positive dismissal
// rates across any set of witness verification results.
func SummarizeWitnessResults(results []WitnessResult) WitnessSummary {
	var s WitnessSummary
	s.TotalEvaluated = len(results)
	for _, r := range results {
		switch r.Verdict {
		case VerdictConfirmed:
			s.ConfirmedCount++
		case VerdictVerifiedFixed:
			s.VerifiedFixedCount++
		case VerdictPatchIneffective:
			s.PatchIneffective++
		case VerdictDismissedMitigated:
			s.DismissedCount++
		case VerdictUnverifiableNeedsEnv:
			s.UnverifiableNeedsEnvCount++
		default:
			s.NeedsReviewCount++
		}
	}
	tp := s.ConfirmedCount + s.VerifiedFixedCount + s.PatchIneffective
	decided := tp + s.DismissedCount
	if decided > 0 {
		s.TruePositiveRatePct = math.Round(float64(tp)*1000.0/float64(decided)) / 10.0
	}
	return s
}

// ValidateTestFilePath ensures the witness test file is a safe relative test
// filename inside the target repository and cannot touch VCS, CI, or source files.
func ValidateTestFilePath(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "", errors.New("test_file_path is required")
	}
	if strings.HasPrefix(p, "/") || strings.HasPrefix(p, "\\") || (len(p) >= 2 && p[1] == ':') {
		return "", fmt.Errorf("absolute path forbidden for witness test: %q", raw)
	}
	slashed := strings.ReplaceAll(p, "\\", "/")
	for _, seg := range strings.Split(slashed, "/") {
		if seg == ".." {
			return "", fmt.Errorf("path traversal forbidden in test_file_path: %q", raw)
		}
	}
	cleaned := filepath.ToSlash(filepath.Clean(slashed))
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", fmt.Errorf("invalid test_file_path: %q", raw)
	}
	lower := strings.ToLower(cleaned)
	if lower == ".git" || strings.HasPrefix(lower, ".git/") || strings.HasPrefix(lower, ".github/workflows/") {
		return "", fmt.Errorf("modifying VCS or CI path is forbidden: %q", cleaned)
	}
	base := strings.ToLower(filepath.Base(cleaned))
	isTestName := strings.HasSuffix(base, "_test.go") ||
		strings.HasSuffix(base, ".test.ts") || strings.HasSuffix(base, ".spec.ts") ||
		strings.HasSuffix(base, ".test.tsx") || strings.HasSuffix(base, ".spec.tsx") ||
		strings.HasSuffix(base, ".test.js") || strings.HasSuffix(base, ".spec.js") ||
		strings.HasSuffix(base, ".test.mjs") || strings.HasSuffix(base, ".spec.mjs") ||
		(strings.HasPrefix(base, "test_") && strings.HasSuffix(base, ".py")) ||
		strings.HasSuffix(base, "_test.py") ||
		strings.HasSuffix(base, "_test.rs") ||
		strings.HasSuffix(base, "test.java") ||
		strings.HasSuffix(base, "_spec.rb")
	if !isTestName {
		return "", fmt.Errorf("witness file %q must use a standard test filename (e.g. *_test.go, *.test.ts, test_*.py)", cleaned)
	}
	return cleaned, nil
}

// DetectTestRunner inspects any repository directory and optional target/test
// relative path to infer an allowlisted test command without repo hardcoding.
func DetectTestRunner(repoDir, testFilePath string) (ecosystem string, argv []string, err error) {
	realRoot, err := resolveDir(repoDir)
	if err != nil {
		return "", nil, err
	}
	lowerTest := strings.ToLower(testFilePath)
	fileExists := func(rel string) bool {
		_, serr := os.Stat(filepath.Join(realRoot, rel))
		return serr == nil
	}

	// Go
	if strings.HasSuffix(lowerTest, "_test.go") || fileExists("go.mod") {
		pkg := "./..."
		if dir := filepath.ToSlash(filepath.Dir(testFilePath)); dir != "" && dir != "." {
			pkg = "./" + dir
		}
		return "go", []string{"go", "test", "-v", pkg}, nil
	}

	// JS / TS (single-package or pnpm/npm/yarn monorepo)
	if fileExists("pnpm-workspace.yaml") || fileExists("pnpm-lock.yaml") {
		if pkgName := nearestPackageName(realRoot, testFilePath); pkgName != "" {
			return "pnpm-monorepo", []string{"pnpm", "--filter", pkgName, "test"}, nil
		}
		return "pnpm", []string{"pnpm", "test"}, nil
	}
	if fileExists("yarn.lock") {
		if pkgName := nearestPackageName(realRoot, testFilePath); pkgName != "" && fileExists("package.json") {
			return "yarn-monorepo", []string{"yarn", "workspace", pkgName, "test"}, nil
		}
		return "yarn", []string{"yarn", "test"}, nil
	}
	if fileExists("package.json") {
		if pkgName := nearestPackageName(realRoot, testFilePath); pkgName != "" && hasWorkspacesField(realRoot) {
			return "npm-monorepo", []string{"npm", "--workspace", pkgName, "test"}, nil
		}
		return "npm", []string{"npm", "test"}, nil
	}

	// Python
	if strings.HasSuffix(lowerTest, ".py") || fileExists("pyproject.toml") || fileExists("pytest.ini") || fileExists("requirements.txt") {
		args := []string{"python3", "-m", "pytest", "-q"}
		if testFilePath != "" {
			args = append(args, testFilePath)
		}
		return "python", args, nil
	}

	// Rust
	if fileExists("Cargo.toml") {
		return "rust", []string{"cargo", "test"}, nil
	}

	// Java
	if fileExists("pom.xml") {
		return "maven", []string{"mvn", "test"}, nil
	}
	if fileExists("build.gradle") || fileExists("build.gradle.kts") {
		return "gradle", []string{"gradle", "test"}, nil
	}

	return "", nil, errors.New("could not auto-detect test runner; provide an explicit allowlisted test_argv")
}

// RunWitness executes a safe, isolated Red -> Green defensive witness test
// without mutating repoDir or accessing live hosts/credentials.
func RunWitness(ctx context.Context, req WitnessRequest) (*WitnessResult, error) {
	start := time.Now()
	realRepo, err := resolveDir(req.RepoDir)
	if err != nil {
		return nil, err
	}
	testRel, err := ValidateTestFilePath(req.TestFilePath)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.TestCode) == "" {
		return nil, errors.New("test_code is required")
	}
	if len(req.TestCode) > MaxTestCodeBytes {
		return nil, fmt.Errorf("test_code exceeds %d byte safety limit", MaxTestCodeBytes)
	}
	if strings.TrimSpace(req.UnifiedDiff) != "" {
		if _, err := patch.ValidateUnifiedDiff(req.UnifiedDiff); err != nil {
			return nil, fmt.Errorf("invalid unified_diff: %w", err)
		}
	}

	ecosystem := "custom"
	testArgv := req.TestArgv
	if len(testArgv) == 0 {
		eco, detected, derr := DetectTestRunner(realRepo, testRel)
		if derr != nil {
			return nil, derr
		}
		ecosystem = eco
		testArgv = detected
	}
	if err := patch.ValidateTestCommand(testArgv); err != nil {
		return nil, fmt.Errorf("disallowed witness test command: %w", err)
	}

	timeout := req.Timeout
	if timeout <= 0 || timeout > 10*time.Minute {
		timeout = DefaultTestTimeout
	}

	codeSum := sha256.Sum256([]byte(req.TestCode))
	res := &WitnessResult{
		FindingRef:     strings.TrimSpace(req.FindingRef),
		FindingTitle:   strings.TrimSpace(req.FindingTitle),
		TargetFilePath: strings.TrimSpace(req.TargetFilePath),
		TestFilePath:   testRel,
		TestCodeSHA256: hex.EncodeToString(codeSum[:]),
		Ecosystem:      ecosystem,
		TestCommand:    testArgv,
		GitCommitSHA:   gitHeadSHA(ctx, realRepo),
	}

	workDir, wsMode, cleanup, err := prepareIsolatedWorkspace(ctx, realRepo)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	res.WorkspaceMode = wsMode

	// Inject the defensive witness test ONLY inside the temporary worktree,
	// strictly rejecting symlinks along every parent component and the target file.
	if err := writeWitnessFileSafely(workDir, testRel, []byte(req.TestCode)); err != nil {
		return nil, err
	}

	// Step 1: Run defensive witness test on the UNPATCHED isolated workspace.
	res.BaseRan = true
	baseOut, basePassed, baseErr := executeAllowlisted(ctx, workDir, timeout, testArgv)
	res.BaseOutput = boundString(baseOut, MaxOutputBytes)
	res.BasePassed = basePassed
	res.BaseHarnessError = isHarnessError(baseOut, baseErr)

	switch {
	case res.BaseHarnessError:
		res.Verdict = VerdictNeedsReview
		res.VerdictReason = "Witness test encountered a compile, syntax, import, or runner setup error on unpatched code; human review required."
	case res.BasePassed:
		res.Verdict = VerdictDismissedMitigated
		res.VerdictReason = "Defensive security assertion already passed on unpatched code (finding appears mitigated or false positive)."
	default:
		res.Verdict = VerdictConfirmed
		res.VerdictReason = "Defensive security assertion failed on unpatched code as predicted, confirming the vulnerability."
	}

	// Step 2: Optional Red -> Green verification against a candidate UnifiedDiff.
	if strings.TrimSpace(req.UnifiedDiff) != "" && !res.BaseHarnessError {
		res.PatchAttempted = true
		applied, applyOut := applyUnifiedDiff(ctx, workDir, req.UnifiedDiff)
		res.PatchApplied = applied
		if !applied {
			res.PatchedOutput = boundString(applyOut, MaxOutputBytes)
			if res.Verdict == VerdictConfirmed {
				res.Verdict = VerdictPatchIneffective
				res.VerdictReason = "Vulnerability confirmed on unpatched code, but candidate patch failed to apply cleanly."
			}
		} else {
			pOut, pPassed, pErr := executeAllowlisted(ctx, workDir, timeout, testArgv)
			res.PatchedOutput = boundString(pOut, MaxOutputBytes)
			res.PatchedPassed = pPassed && !isHarnessError(pOut, pErr)
			if !res.BasePassed && res.PatchedPassed {
				res.Verdict = VerdictVerifiedFixed
				res.VerdictReason = "Red -> Green proven: witness assertion failed on unpatched code and passed after applying the candidate patch."
			} else if !res.BasePassed && !res.PatchedPassed {
				res.Verdict = VerdictPatchIneffective
				res.VerdictReason = "Vulnerability confirmed on unpatched code, and witness test still failed after applying the candidate patch."
			}
		}
	}

	res.DurationMs = time.Since(start).Milliseconds()
	res.WitnessSHA256 = computeWitnessDigest(res)
	return res, nil
}

func computeWitnessDigest(r *WitnessResult) string {
	canon := struct {
		FindingRef     string  `json:"finding_ref"`
		TestFilePath   string  `json:"test_file_path"`
		TestCodeSHA256 string  `json:"test_code_sha256"`
		GitCommitSHA   string  `json:"git_commit_sha"`
		Verdict        Verdict `json:"verdict"`
		BasePassed     bool    `json:"base_passed"`
		PatchApplied   bool    `json:"patch_applied"`
		PatchedPassed  bool    `json:"patched_passed"`
	}{
		FindingRef:     r.FindingRef,
		TestFilePath:   r.TestFilePath,
		TestCodeSHA256: r.TestCodeSHA256,
		GitCommitSHA:   r.GitCommitSHA,
		Verdict:        r.Verdict,
		BasePassed:     r.BasePassed,
		PatchApplied:   r.PatchApplied,
		PatchedPassed:  r.PatchedPassed,
	}
	raw, _ := json.Marshal(canon)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func executeAllowlisted(ctx context.Context, workDir string, timeout time.Duration, argv []string) (string, bool, error) {
	env := cleanEnv()
	out, err := sandbox.Run(ctx, sandbox.Request{
		WorkingDir: workDir,
		Env:        env,
		Timeout:    timeout,
		Argv:       argv,
	})
	exitMsg := extractSandboxExit(out)
	if isENOEXEC(err, exitMsg) && len(argv) > 0 {
		if resolved, lerr := exec.LookPath(argv[0]); lerr == nil {
			if shBin, serr := exec.LookPath("sh"); serr == nil {
				shArgv := make([]string, 0, len(argv)+1)
				shArgv = append(shArgv, shBin, resolved)
				shArgv = append(shArgv, argv[1:]...)
				out, err = sandbox.Run(ctx, sandbox.Request{
					WorkingDir: workDir,
					Env:        env,
					Timeout:    timeout,
					Argv:       shArgv,
				})
				exitMsg = extractSandboxExit(out)
			}
		}
	}
	if err != nil {
		return out, false, err
	}
	if exitMsg != "" {
		return out, false, errors.New(exitMsg)
	}
	return out, true, nil
}

func isHarnessError(output string, runErr error) bool {
	if runErr == nil {
		return false
	}
	lowErr := strings.ToLower(runErr.Error())
	if strings.Contains(lowErr, "executable file not found") ||
		strings.Contains(lowErr, "deadline exceeded") ||
		strings.Contains(lowErr, "context canceled") ||
		strings.Contains(lowErr, "no such file or directory") {
		return true
	}
	lowOut := strings.ToLower(output)
	for _, marker := range []string{
		"[build failed]",
		"[setup failed]",
		"syntaxerror:",
		"cannot find module",
		"modulenotfounderror",
		"importerror:",
		"ts2307:",
		"failed to resolve import",
		"error: could not compile",
	} {
		if strings.Contains(lowOut, marker) {
			return true
		}
	}
	return false
}

func isENOEXEC(err error, exitMsg string) bool {
	if err != nil && (errors.Is(err, syscall.ENOEXEC) || strings.Contains(strings.ToLower(err.Error()), "exec format error")) {
		return true
	}
	return strings.Contains(strings.ToLower(exitMsg), "exec format error")
}

func extractSandboxExit(output string) string {
	trimmed := strings.TrimSpace(output)
	idx := strings.LastIndex(trimmed, "\n[exit:")
	line := ""
	if idx >= 0 {
		line = strings.TrimSpace(trimmed[idx+1:])
	} else if strings.HasPrefix(trimmed, "[exit:") {
		line = trimmed
	}
	if strings.HasPrefix(line, "[exit:") && strings.HasSuffix(line, "]") {
		return strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(line, "[exit:"), "]"))
	}
	return ""
}

func nearestPackageName(repoRoot, relPath string) string {
	dir := filepath.Dir(filepath.FromSlash(relPath))
	for {
		if dir == "." || dir == "" || dir == string(filepath.Separator) {
			break
		}
		pkgPath := filepath.Join(repoRoot, dir, "package.json")
		if raw, err := os.ReadFile(pkgPath); err == nil {
			var meta struct {
				Name string `json:"name"`
			}
			if json.Unmarshal(raw, &meta) == nil && strings.TrimSpace(meta.Name) != "" {
				return strings.TrimSpace(meta.Name)
			}
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return ""
}

func hasWorkspacesField(repoRoot string) bool {
	raw, err := os.ReadFile(filepath.Join(repoRoot, "package.json"))
	if err != nil {
		return false
	}
	var meta map[string]any
	if json.Unmarshal(raw, &meta) != nil {
		return false
	}
	_, ok := meta["workspaces"]
	return ok
}

func resolveDir(dir string) (string, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return "", errors.New("repo_dir is required")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", fmt.Errorf("repo_dir inaccessible: %w", err)
	}
	st, err := os.Stat(real)
	if err != nil || !st.IsDir() {
		return "", errors.New("repo_dir must be an existing directory")
	}
	return real, nil
}

func hardenedGitArgs(dir string, extra ...string) []string {
	args := []string{
		"-C", dir,
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.fsmonitor=false",
		"-c", "protocol.file.allow=never",
		"-c", "filter.lfs.smudge=",
		"-c", "filter.lfs.clean=",
	}
	return append(args, extra...)
}

// writeWitnessFileSafely creates parent directories and writes the witness test
// file strictly inside workDir, rejecting any symlink component along the path
// or existing symlink at the destination so a repository symlink can never
// redirect writes outside the isolated worktree.
func writeWitnessFileSafely(workDir, testRel string, data []byte) error {
	realRoot, err := filepath.EvalSymlinks(workDir)
	if err != nil {
		return fmt.Errorf("resolve worktree root: %w", err)
	}
	parts := strings.Split(filepath.ToSlash(testRel), "/")
	cur := realRoot
	for i, seg := range parts {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("invalid path segment %q in witness test path %q", seg, testRel)
		}
		cur = filepath.Join(cur, seg)
		isLast := i == len(parts)-1
		info, lerr := os.Lstat(cur)
		if lerr == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("refusing to follow symlink %q inside isolated worktree", filepath.ToSlash(strings.Join(parts[:i+1], "/")))
			}
			if !isLast && !info.IsDir() {
				return fmt.Errorf("non-directory component %q in witness test path", seg)
			}
			if isLast && info.IsDir() {
				return fmt.Errorf("witness test path %q points to a directory", testRel)
			}
		} else if os.IsNotExist(lerr) {
			if !isLast {
				if err := os.Mkdir(cur, 0o755); err != nil {
					return fmt.Errorf("create witness test dir: %w", err)
				}
			}
		} else {
			return fmt.Errorf("inspect witness path %q: %w", seg, lerr)
		}
	}
	parentReal, err := filepath.EvalSymlinks(filepath.Dir(cur))
	if err != nil {
		return fmt.Errorf("resolve witness parent dir: %w", err)
	}
	relCheck, err := filepath.Rel(realRoot, parentReal)
	if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) {
		return fmt.Errorf("witness test parent directory escapes isolated worktree: %q", testRel)
	}
	if err := os.WriteFile(cur, data, 0o644); err != nil {
		return fmt.Errorf("write witness test file: %w", err)
	}
	return nil
}

func gitHeadSHA(ctx context.Context, repoDir string) string {
	gitBin, err := exec.LookPath("git")
	if err != nil {
		return ""
	}
	cmd := exec.CommandContext(ctx, gitBin, hardenedGitArgs(repoDir, "rev-parse", "HEAD")...)
	cmd.Env = cleanEnv()
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func prepareIsolatedWorkspace(ctx context.Context, repoDir string) (workDir, mode string, cleanup func(), err error) {
	tmpBase, err := os.MkdirTemp("", "artex-witness-ws-*")
	if err != nil {
		return "", "", nil, fmt.Errorf("create temp workspace: %w", err)
	}
	if gitBin, gerr := exec.LookPath("git"); gerr == nil {
		chk := exec.CommandContext(ctx, gitBin, hardenedGitArgs(repoDir, "rev-parse", "--is-inside-work-tree")...)
		chk.Env = cleanEnv()
		if out, cerr := chk.Output(); cerr == nil && strings.TrimSpace(string(out)) == "true" {
			wtDir := filepath.Join(tmpBase, "wt")
			add := exec.CommandContext(ctx, gitBin, hardenedGitArgs(repoDir, "worktree", "add", "--detach", "--quiet", wtDir, "HEAD")...)
			add.Env = cleanEnv()
			if _, werr := add.CombinedOutput(); werr == nil {
				linkWorktreeDependencies(repoDir, wtDir)
				return wtDir, "git-worktree", func() {
					rm := exec.Command(gitBin, hardenedGitArgs(repoDir, "worktree", "remove", "--force", wtDir)...)
					rm.Env = cleanEnv()
					_ = rm.Run()
					_ = os.RemoveAll(tmpBase)
				}, nil
			}
		}
	}
	copyDir := filepath.Join(tmpBase, "src")
	if err := copyTree(repoDir, copyDir); err != nil {
		_ = os.RemoveAll(tmpBase)
		return "", "", nil, err
	}
	linkWorktreeDependencies(repoDir, copyDir)
	return copyDir, "temp-copy", func() { _ = os.RemoveAll(tmpBase) }, nil
}

func linkWorktreeDependencies(repoDir, wtDir string) {
	linkIfMissing := func(rel string) {
		src := filepath.Join(repoDir, rel)
		dst := filepath.Join(wtDir, rel)
		info, err := os.Stat(src)
		if err != nil || !info.IsDir() {
			return
		}
		if _, err := os.Lstat(dst); err == nil {
			return
		}
		if _, err := os.Stat(filepath.Dir(dst)); err != nil {
			return
		}
		_ = os.Symlink(src, dst)
	}
	linkIfMissing("node_modules")
	for _, group := range []string{"apps", "packages", "services", "libs", "tests"} {
		entries, err := os.ReadDir(filepath.Join(repoDir, group))
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			base := filepath.Join(group, e.Name())
			linkIfMissing(filepath.Join(base, "node_modules"))
			if group == "packages" || group == "libs" {
				linkIfMissing(filepath.Join(base, "dist"))
			}
		}
	}
}

func copyTree(srcRoot, dstRoot string) error {
	const maxCopyBytes int64 = 256 << 20
	var copied int64
	return filepath.WalkDir(srcRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(srcRoot, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return os.MkdirAll(dstRoot, 0o755)
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", ".venv", "dist", "target":
				return filepath.SkipDir
			}
			return os.MkdirAll(filepath.Join(dstRoot, rel), 0o755)
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		copied += info.Size()
		if copied > maxCopyBytes {
			return fmt.Errorf("workspace copy exceeded %d byte limit", maxCopyBytes)
		}
		in, err := os.Open(path)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(filepath.Join(dstRoot, rel), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, info.Mode().Perm())
		if err != nil {
			return err
		}
		_, cerr := io.Copy(out, in)
		if err := out.Close(); err != nil && cerr == nil {
			cerr = err
		}
		return cerr
	})
}

func applyUnifiedDiff(ctx context.Context, workDir, diff string) (bool, string) {
	df, err := os.CreateTemp("", "artex-witness-patch-*.diff")
	if err != nil {
		return false, err.Error()
	}
	diffPath := df.Name()
	defer os.Remove(diffPath)
	norm := strings.ReplaceAll(diff, "\r\n", "\n")
	if !strings.HasSuffix(norm, "\n") {
		norm += "\n"
	}
	_, _ = df.WriteString(norm)
	_ = df.Close()

	if gitBin, err := exec.LookPath("git"); err == nil {
		chk := exec.CommandContext(ctx, gitBin, hardenedGitArgs(workDir, "apply", "--check", diffPath)...)
		chk.Env = cleanEnv()
		if out, err := chk.CombinedOutput(); err != nil {
			return false, string(out)
		}
		app := exec.CommandContext(ctx, gitBin, hardenedGitArgs(workDir, "apply", "--whitespace=nowarn", diffPath)...)
		app.Env = cleanEnv()
		out, err := app.CombinedOutput()
		return err == nil, string(out)
	}
	return false, "git binary not available"
}

func cleanEnv() []string {
	raw := os.Environ()
	env := make([]string, 0, len(raw)+2)
	for _, kv := range raw {
		if i := strings.IndexByte(kv, '='); i > 0 && policy.IsSecretEnvName(kv[:i]) {
			continue
		}
		env = append(env, kv)
	}
	env = append(env, "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1")
	return env
}

func boundString(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	return s[:maxBytes] + "\n... [output truncated]"
}
