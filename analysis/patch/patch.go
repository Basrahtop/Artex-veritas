// Package patch implements an enterprise defensive security patch verification
// and regression-testing engine. Candidate unified diffs are strictly validated
// against path traversal and VCS tampering, applied inside an isolated git
// worktree or temporary copy (never mutating the live repository), and verified
// using allowlisted build/test commands inside ARTEX-Ultra's sandbox boundary.
package patch

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/security/policy"
	"github.com/Autumn-27/artex/security/sandbox"
)

const (
	MaxDiffBytes       = 2 << 20 // 2 MiB
	MaxChangedFiles    = 25
	MaxHunks           = 200
	MaxOutputBytes     = 64 << 10 // 64 KiB
	DefaultTestTimeout = 4 * time.Minute
)

// DiffSummary holds validated metadata about a candidate unified diff.
type DiffSummary struct {
	DiffHash     string   `json:"diff_hash"`
	Files        []string `json:"files"`
	HunkCount    int      `json:"hunk_count"`
	LinesAdded   int      `json:"lines_added"`
	LinesRemoved int      `json:"lines_removed"`
}

// VerifyRequest describes one isolated patch application and regression run.
type VerifyRequest struct {
	RepoDir     string        `json:"repo_dir"`
	UnifiedDiff string        `json:"unified_diff"`
	TestArgv    []string      `json:"test_argv,omitempty"` // empty = auto-detect from repo
	Timeout     time.Duration `json:"-"`
}

// VerifyResult records the exact outcome of an isolated patch verification run.
type VerifyResult struct {
	WorkspaceMode  string      `json:"workspace_mode"` // git-worktree | temp-copy
	DiffSummary    DiffSummary `json:"diff_summary"`
	Applied        bool        `json:"applied"`
	ApplyOutput    string      `json:"apply_output,omitempty"`
	TestCommand    []string    `json:"test_command,omitempty"`
	TestsRan       bool        `json:"tests_ran"`
	TestsPassed    bool        `json:"tests_passed"`
	RegressionFree bool        `json:"regression_free"`
	DurationMs     int64       `json:"duration_ms"`
	TestOutput     string      `json:"test_output,omitempty"`
	Error          string      `json:"error,omitempty"`
}

// ValidateUnifiedDiff checks that a candidate patch is a well-formed unified
// text diff containing no path traversal, absolute paths, binary blobs, or
// sensitive VCS/CI workflow mutations.
func ValidateUnifiedDiff(diffText string) (*DiffSummary, error) {
	if strings.TrimSpace(diffText) == "" {
		return nil, errors.New("unified_diff is empty")
	}
	if len(diffText) > MaxDiffBytes {
		return nil, fmt.Errorf("unified_diff exceeds %d byte limit", MaxDiffBytes)
	}
	if strings.IndexByte(diffText, 0) >= 0 {
		return nil, errors.New("unified_diff contains NUL bytes")
	}

	normalized := strings.ReplaceAll(diffText, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")

	fileSet := map[string]bool{}
	var files []string
	var hunks, added, removed int

	for _, line := range lines {
		if strings.HasPrefix(line, "GIT binary patch") || strings.HasPrefix(line, "Binary files ") {
			return nil, errors.New("binary diffs are not permitted")
		}
		// Reject Git extended rename/copy/symlink-mode headers that can smuggle
		// unvalidated destination paths or create symlinks during `git apply`.
		if strings.HasPrefix(line, "rename from ") || strings.HasPrefix(line, "rename to ") ||
			strings.HasPrefix(line, "copy from ") || strings.HasPrefix(line, "copy to ") {
			return nil, fmt.Errorf("git rename/copy extended headers are not permitted in diff: %q", line)
		}
		if strings.HasPrefix(line, "new file mode ") || strings.HasPrefix(line, "old mode ") ||
			strings.HasPrefix(line, "new mode ") || strings.HasPrefix(line, "deleted file mode ") {
			modeFields := strings.Fields(line)
			if len(modeFields) > 0 && strings.HasPrefix(modeFields[len(modeFields)-1], "120") {
				return nil, fmt.Errorf("symlink file mode is not permitted in diff: %q", line)
			}
		}
		if strings.HasPrefix(line, "diff --git ") {
			if strings.ContainsAny(line, `"\`) {
				return nil, fmt.Errorf("quoted or escaped path in diff --git header is not permitted: %q", line)
			}
			fields := strings.Fields(line)
			if len(fields) >= 4 {
				if _, err := validateDiffPath(fields[2]); err != nil {
					return nil, err
				}
				if _, err := validateDiffPath(fields[3]); err != nil {
					return nil, err
				}
			}
			continue
		}
		if strings.HasPrefix(line, "--- ") || strings.HasPrefix(line, "+++ ") {
			rawPath := strings.TrimSpace(line[4:])
			// Strip optional timestamp after tab.
			if tab := strings.IndexByte(rawPath, '\t'); tab >= 0 {
				rawPath = strings.TrimSpace(rawPath[:tab])
			}
			if rawPath == "/dev/null" {
				continue
			}
			clean, err := validateDiffPath(rawPath)
			if err != nil {
				return nil, err
			}
			if !fileSet[clean] {
				fileSet[clean] = true
				files = append(files, clean)
				if len(files) > MaxChangedFiles {
					return nil, fmt.Errorf("diff touches more than %d files", MaxChangedFiles)
				}
			}
			continue
		}
		if strings.HasPrefix(line, "@@ ") {
			hunks++
			if hunks > MaxHunks {
				return nil, fmt.Errorf("diff contains more than %d hunks", MaxHunks)
			}
			continue
		}
		if hunks > 0 {
			if strings.HasPrefix(line, "+") && !strings.HasPrefix(line, "+++") {
				added++
			} else if strings.HasPrefix(line, "-") && !strings.HasPrefix(line, "---") {
				removed++
			}
		}
	}

	if len(files) == 0 || hunks == 0 {
		return nil, errors.New("unified_diff must contain at least one file header (---/+++) and hunk (@@)")
	}

	sum := sha256.Sum256([]byte(normalized))
	return &DiffSummary{
		DiffHash:     hex.EncodeToString(sum[:]),
		Files:        files,
		HunkCount:    hunks,
		LinesAdded:   added,
		LinesRemoved: removed,
	}, nil
}

func validateDiffPath(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	// Reject C-quoted or backslash-escaped paths (e.g. "\056\056/outside") that
	// Git unescapes after naive string validation.
	if strings.ContainsAny(p, `"'\`) {
		return "", fmt.Errorf("quoted or escaped diff path is forbidden: %q", raw)
	}
	if strings.HasPrefix(p, "a/") || strings.HasPrefix(p, "b/") {
		p = p[2:]
	}
	if p == "" {
		return "", errors.New("empty path in diff header")
	}
	if strings.HasPrefix(p, "/") || (len(p) >= 2 && p[1] == ':') {
		return "", fmt.Errorf("absolute path forbidden in diff: %q", raw)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return "", fmt.Errorf("path traversal forbidden in diff: %q", raw)
		}
	}
	cleaned := filepath.ToSlash(filepath.Clean(p))
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", fmt.Errorf("invalid diff path: %q", raw)
	}
	lower := strings.ToLower(cleaned)
	if lower == ".git" || strings.HasPrefix(lower, ".git/") || strings.HasPrefix(lower, ".github/workflows/") {
		return "", fmt.Errorf("modifying VCS or CI workflow path is forbidden: %q", cleaned)
	}
	return cleaned, nil
}

// allowedTestRunners restricts automated patch verification to known
// build/test tools without shell interpretation.
var allowedTestRunners = map[string]bool{
	"go":      true,
	"pytest":  true,
	"python":  true,
	"python3": true,
	"npm":     true,
	"pnpm":    true,
	"yarn":    true,
	"cargo":   true,
	"ctest":   true,
	"mvn":     true,
	"gradle":  true,
	"make":    true,
	"dotnet":  true,
	"rspec":   true,
	"phpunit": true,
}

// ValidateTestCommand validates an explicit argv test command against the
// runner allowlist and rejects inline code execution or shell metacharacters.
func ValidateTestCommand(argv []string) error {
	if len(argv) == 0 {
		return errors.New("test command is empty")
	}
	rawBin := strings.TrimSpace(argv[0])
	// Require a bare executable name (resolved only via trusted PATH) so
	// path-qualified untrusted binaries like "./go" or "/tmp/go" cannot bypass
	// the runner allowlist.
	if rawBin == "" || strings.ContainsAny(rawBin, `/\`) {
		return fmt.Errorf("test runner %q must be a bare allowlisted command name without path separators", argv[0])
	}
	bin := strings.ToLower(rawBin)
	if !allowedTestRunners[bin] {
		return fmt.Errorf("test runner %q is not in the allowlist", bin)
	}
	switch bin {
	case "python", "python3":
		// Only allow `python -m pytest` or `python -m unittest` — never `-c`.
		if len(argv) < 3 || argv[1] != "-m" || (argv[2] != "pytest" && argv[2] != "unittest") {
			return errors.New("python test runner only permits `-m pytest` or `-m unittest`")
		}
	case "go":
		if len(argv) < 2 || (argv[1] != "test" && argv[1] != "vet" && argv[1] != "build") {
			return errors.New("go runner only permits `go test`, `go vet`, or `go build`")
		}
		for _, a := range argv[2:] {
			la := strings.ToLower(strings.TrimSpace(a))
			if la == "-exec" || strings.HasPrefix(la, "-exec=") ||
				la == "-toolexec" || strings.HasPrefix(la, "-toolexec=") ||
				la == "-overlay" || strings.HasPrefix(la, "-overlay=") ||
				la == "-modfile" || strings.HasPrefix(la, "-modfile=") ||
				la == "-c" && a == "-C" || strings.HasPrefix(a, "-C=") {
				return fmt.Errorf("disallowed go runner flag %q", a)
			}
		}
	case "npm", "pnpm", "yarn":
		if err := validateJSPkgManagerCommand(bin, argv); err != nil {
			return err
		}
	case "cargo":
		if len(argv) < 2 || (argv[1] != "test" && argv[1] != "check") {
			return errors.New("cargo runner only permits `cargo test` or `cargo check`")
		}
	case "mvn":
		if len(argv) < 2 || (argv[1] != "test" && argv[1] != "verify" && argv[1] != "compile") {
			return errors.New("mvn runner only permits `mvn test`, `mvn verify`, or `mvn compile`")
		}
	case "gradle":
		if len(argv) < 2 || (argv[1] != "test" && argv[1] != "check") {
			return errors.New("gradle runner only permits `gradle test` or `gradle check`")
		}
	case "dotnet":
		if len(argv) < 2 || (argv[1] != "test" && argv[1] != "build") {
			return errors.New("dotnet runner only permits `dotnet test` or `dotnet build`")
		}
	case "make":
		if len(argv) != 2 || (argv[1] != "test" && argv[1] != "check") {
			return errors.New("make runner only permits `make test` or `make check` without custom flags or targets")
		}
	}
	for _, arg := range argv {
		if strings.ContainsAny(arg, "\x00\n\r;&|`$") {
			return fmt.Errorf("disallowed control/shell character in test argument %q", arg)
		}
	}
	return nil
}

// validateJSPkgManagerCommand permits standard and monorepo-scoped test/run
// invocations (such as `pnpm --filter @org/pkg test` or `npm --workspace pkg test`)
// while still blocking arbitrary install/exec/dlx subcommands and path traversal.
func validateJSPkgManagerCommand(bin string, argv []string) error {
	if len(argv) < 2 {
		return fmt.Errorf("%s runner requires a `test` or `run` subcommand", bin)
	}
	idx := 1
	for idx < len(argv) {
		tok := argv[idx]
		switch {
		case bin == "pnpm" && (tok == "--filter" || tok == "-F" || tok == "--dir" || tok == "-C"):
			if idx+1 >= len(argv) || strings.TrimSpace(argv[idx+1]) == "" {
				return fmt.Errorf("pnpm flag %s requires a value", tok)
			}
			val := argv[idx+1]
			if (tok == "--dir" || tok == "-C") && (strings.HasPrefix(val, "/") || strings.Contains(val, "..")) {
				return fmt.Errorf("disallowed path in pnpm %s: %q", tok, val)
			}
			idx += 2
		case bin == "npm" && (tok == "--workspace" || tok == "-w" || tok == "--prefix"):
			if idx+1 >= len(argv) || strings.TrimSpace(argv[idx+1]) == "" {
				return fmt.Errorf("npm flag %s requires a value", tok)
			}
			val := argv[idx+1]
			if tok == "--prefix" && (strings.HasPrefix(val, "/") || strings.Contains(val, "..")) {
				return fmt.Errorf("disallowed path in npm %s: %q", tok, val)
			}
			idx += 2
		case bin == "yarn" && tok == "workspace":
			if idx+1 >= len(argv) || strings.TrimSpace(argv[idx+1]) == "" {
				return errors.New("yarn workspace requires a workspace name")
			}
			idx += 2
		default:
			if tok == "test" || tok == "run" {
				return nil
			}
			return fmt.Errorf("%s runner only permits `test` or `run` (got %q)", bin, tok)
		}
	}
	return fmt.Errorf("%s runner requires a `test` or `run` subcommand", bin)
}

// DetectTestCommand infers a safe default regression-test command from project
// manifest files in repoDir.
func DetectTestCommand(repoDir string) []string {
	exists := func(name string) bool {
		_, err := os.Stat(filepath.Join(repoDir, name))
		return err == nil
	}
	switch {
	case exists("go.mod"):
		return []string{"go", "test", "./..."}
	case exists("Cargo.toml"):
		return []string{"cargo", "test"}
	case exists("pyproject.toml") || exists("pytest.ini") || exists("setup.py"):
		return []string{"pytest", "-q"}
	case exists("package.json") && exists("pnpm-lock.yaml"):
		return []string{"pnpm", "test"}
	case exists("package.json") && exists("yarn.lock"):
		return []string{"yarn", "test"}
	case exists("package.json"):
		return []string{"npm", "test"}
	case exists("pom.xml"):
		return []string{"mvn", "test"}
	default:
		return nil
	}
}

// VerifyPatch applies a validated unified diff in an isolated copy/worktree of
// RepoDir and runs the allowlisted test suite to verify build and regression
// status without mutating the live repository.
func VerifyPatch(ctx context.Context, req VerifyRequest) (*VerifyResult, error) {
	start := time.Now()
	summary, err := ValidateUnifiedDiff(req.UnifiedDiff)
	if err != nil {
		return nil, err
	}
	repoDir, err := resolveRepoDir(req.RepoDir)
	if err != nil {
		return nil, err
	}

	testArgv := req.TestArgv
	if len(testArgv) == 0 {
		testArgv = DetectTestCommand(repoDir)
	}
	if len(testArgv) > 0 {
		if err := ValidateTestCommand(testArgv); err != nil {
			return nil, err
		}
	}

	timeout := req.Timeout
	if timeout <= 0 {
		timeout = DefaultTestTimeout
	}

	workDir, mode, cleanup, err := prepareIsolatedWorkspace(ctx, repoDir)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	res := &VerifyResult{
		WorkspaceMode: mode,
		DiffSummary:   *summary,
		TestCommand:   testArgv,
	}

	// Write diff file into a sibling temp path outside the worktree.
	diffFile, err := os.CreateTemp("", "artex-patch-*.diff")
	if err != nil {
		return nil, fmt.Errorf("create temp diff: %w", err)
	}
	diffPath := diffFile.Name()
	defer os.Remove(diffPath)
	normalizedDiff := strings.ReplaceAll(req.UnifiedDiff, "\r\n", "\n")
	if !strings.HasSuffix(normalizedDiff, "\n") {
		normalizedDiff += "\n"
	}
	if _, err := diffFile.WriteString(normalizedDiff); err != nil {
		diffFile.Close()
		return nil, err
	}
	diffFile.Close()

	// Verify & apply patch cleanly inside the isolated workspace.
	applyOut, applyErr := applyPatchInDir(ctx, workDir, diffPath)
	res.ApplyOutput = boundString(applyOut, MaxOutputBytes)
	if applyErr != nil {
		res.Applied = false
		res.Error = "patch failed to apply cleanly: " + applyErr.Error()
		res.DurationMs = time.Since(start).Milliseconds()
		return res, nil
	}
	res.Applied = true

	if len(testArgv) == 0 {
		res.DurationMs = time.Since(start).Milliseconds()
		return res, nil
	}

	res.TestsRan = true
	testOut, testErr := runAllowlistedTest(ctx, workDir, timeout, testArgv)
	res.TestOutput = boundString(testOut, MaxOutputBytes)
	res.DurationMs = time.Since(start).Milliseconds()
	if testErr != nil {
		res.TestsPassed = false
		res.RegressionFree = false
		res.Error = testErr.Error()
		return res, nil
	}
	if exitErr := extractSandboxExitError(testOut); exitErr != "" {
		res.TestsPassed = false
		res.RegressionFree = false
		res.Error = exitErr
		return res, nil
	}
	res.TestsPassed = true
	res.RegressionFree = true
	return res, nil
}

// runAllowlistedTest executes an already-validated allowlisted test argv inside
// the sandbox boundary. If execve fails with ENOEXEC (for example, pnpm 11's
// intentionally shebang-less POSIX sh shim), it retries safely via
// `sh <resolvedExecutablePath> <args...>` using explicit argv elements (never
// `sh -c`, avoiding shell interpolation).
func runAllowlistedTest(ctx context.Context, workDir string, timeout time.Duration, testArgv []string) (string, error) {
	env := cleanPatchEnv()
	out, err := sandbox.Run(ctx, sandbox.Request{
		WorkingDir: workDir,
		Env:        env,
		Timeout:    timeout,
		Argv:       testArgv,
	})
	isENOEXEC := isExecFormatError(err) || strings.Contains(strings.ToLower(extractSandboxExitError(out)), "exec format error")
	if isENOEXEC && len(testArgv) > 0 {
		if resolved, lerr := exec.LookPath(testArgv[0]); lerr == nil {
			if shBin, serr := exec.LookPath("sh"); serr == nil {
				shArgv := make([]string, 0, len(testArgv)+1)
				shArgv = append(shArgv, shBin, resolved)
				shArgv = append(shArgv, testArgv[1:]...)
				return sandbox.Run(ctx, sandbox.Request{
					WorkingDir: workDir,
					Env:        env,
					Timeout:    timeout,
					Argv:       shArgv,
				})
			}
		}
	}
	return out, err
}

func isExecFormatError(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, syscall.ENOEXEC) || strings.Contains(strings.ToLower(err.Error()), "exec format error")
}

// extractSandboxExitError parses the trailing "[exit: ...]" line emitted by
// security/sandbox.Run when a command exits non-zero (sandbox.Run reserves Go
// errors for infrastructure/policy failures).
func extractSandboxExitError(output string) string {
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

func resolveRepoDir(dir string) (string, error) {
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

// hardenedGitArgs prepends safety overrides so untrusted repository Git configs,
// hooks, fsmonitor daemons, and LFS filters can never execute during analysis.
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

func isGitRepo(ctx context.Context, dir string) bool {
	if _, err := exec.LookPath("git"); err != nil {
		return false
	}
	cmd := exec.CommandContext(ctx, "git", hardenedGitArgs(dir, "rev-parse", "--is-inside-work-tree")...)
	cmd.Env = cleanPatchEnv()
	out, err := cmd.Output()
	return err == nil && strings.TrimSpace(string(out)) == "true"
}

func prepareIsolatedWorkspace(ctx context.Context, repoDir string) (workDir, mode string, cleanup func(), err error) {
	tmpBase, err := os.MkdirTemp("", "artex-patch-ws-*")
	if err != nil {
		return "", "", nil, fmt.Errorf("create temp workspace: %w", err)
	}

	if isGitRepo(ctx, repoDir) {
		wtDir := filepath.Join(tmpBase, "wt")
		cmd := exec.CommandContext(ctx, "git", hardenedGitArgs(repoDir, "worktree", "add", "--detach", "--quiet", wtDir, "HEAD")...)
		cmd.Env = cleanPatchEnv()
		if out, werr := cmd.CombinedOutput(); werr == nil {
			linkWorktreeDependencies(repoDir, wtDir)
			cleanupFn := func() {
				rm := exec.Command("git", hardenedGitArgs(repoDir, "worktree", "remove", "--force", wtDir)...)
				rm.Env = cleanPatchEnv()
				_ = rm.Run()
				_ = os.RemoveAll(tmpBase)
			}
			return wtDir, "git-worktree", cleanupFn, nil
		} else {
			_ = out // fall through to temp-copy if repo has no commits yet
		}
	}

	copyDir := filepath.Join(tmpBase, "src")
	if err := copyWorkspaceTree(repoDir, copyDir); err != nil {
		_ = os.RemoveAll(tmpBase)
		return "", "", nil, fmt.Errorf("copy workspace: %w", err)
	}
	return copyDir, "temp-copy", func() { _ = os.RemoveAll(tmpBase) }, nil
}

// linkWorktreeDependencies symlinks already-installed, gitignored JS/TS
// dependencies (`node_modules` and prebuilt workspace `dist` directories) from
// repoDir into a detached temporary git worktree so pnpm/npm/yarn monorepo
// tests can run immediately without reinstalling or mutating repoDir.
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

func copyWorkspaceTree(srcRoot, dstRoot string) error {
	const maxCopyBytes int64 = 256 << 20 // 256 MiB safety cap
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
		// Never follow symlinks when cloning into temp workspace.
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
		return copyFile(path, filepath.Join(dstRoot, rel), info.Mode().Perm())
	})
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	_, cerr := io.Copy(out, in)
	if err := out.Close(); err != nil && cerr == nil {
		cerr = err
	}
	return cerr
}

func applyPatchInDir(ctx context.Context, workDir, diffPath string) (string, error) {
	if gitBin, err := exec.LookPath("git"); err == nil {
		check := exec.CommandContext(ctx, gitBin, hardenedGitArgs(workDir, "apply", "--check", diffPath)...)
		check.Env = cleanPatchEnv()
		if out, err := check.CombinedOutput(); err != nil {
			return string(out), err
		}
		apply := exec.CommandContext(ctx, gitBin, hardenedGitArgs(workDir, "apply", "--whitespace=nowarn", diffPath)...)
		apply.Env = cleanPatchEnv()
		out, err := apply.CombinedOutput()
		return string(out), err
	}
	if patchBin, err := exec.LookPath("patch"); err == nil {
		cmd := exec.CommandContext(ctx, patchBin, "-p1", "--batch", "--forward", "-d", workDir, "-i", diffPath)
		cmd.Env = cleanPatchEnv()
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	return "", errors.New("neither git nor patch binary is available on PATH")
}

func cleanPatchEnv() []string {
	raw := os.Environ()
	env := make([]string, 0, len(raw)+2)
	for _, kv := range raw {
		i := strings.IndexByte(kv, '=')
		if i > 0 && policy.IsSecretEnvName(kv[:i]) {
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
