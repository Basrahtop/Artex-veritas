package patch

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// ApplyBranchRequest describes an isolated export of a validated security patch
// onto a brand-new local Git branch without ever touching the repository's
// currently checked-out branch or working tree.
type ApplyBranchRequest struct {
	RepoDir       string `json:"repo_dir"`
	UnifiedDiff   string `json:"unified_diff"`
	BaseRef       string `json:"base_ref,omitempty"` // default: HEAD
	BranchName    string `json:"branch_name"`        // required new branch name
	CommitMessage string `json:"commit_message,omitempty"`
	AuthorName    string `json:"author_name,omitempty"`
	AuthorEmail   string `json:"author_email,omitempty"`
}

// ApplyBranchResult records the newly created Git branch and commit metadata.
type ApplyBranchResult struct {
	BranchName    string      `json:"branch_name"`
	BaseRef       string      `json:"base_ref"`
	BaseCommitSHA string      `json:"base_commit_sha"`
	CommitSHA     string      `json:"commit_sha"`
	DiffSummary   DiffSummary `json:"diff_summary"`
	DurationMs    int64       `json:"duration_ms"`
}

var (
	protectedBranchNames = map[string]bool{
		"main":    true,
		"master":  true,
		"develop": true,
		"dev":     true,
		"prod":    true,
		"release": true,
		"head":    true,
	}
	validBranchPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{1,127}$`)
	validRefPattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/@^{}~-]{0,127}$`)
	slugStripPattern   = regexp.MustCompile(`[^a-z0-9-]+`)
)

// SanitizeBranchSlug turns an arbitrary label (such as a model ID or patch
// title) into a safe lowercase Git branch path segment.
func SanitizeBranchSlug(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.ReplaceAll(s, "_", "-")
	s = strings.ReplaceAll(s, "/", "-")
	s = strings.ReplaceAll(s, " ", "-")
	s = slugStripPattern.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-")
	for strings.Contains(s, "--") {
		s = strings.ReplaceAll(s, "--", "-")
	}
	if len(s) > 48 {
		s = strings.TrimRight(s[:48], "-")
	}
	if s == "" {
		return "patch"
	}
	return s
}

// ValidateBranchName verifies that branchName is a safe, non-protected Git
// branch name with no ref traversal, whitespace, or flag injection.
func ValidateBranchName(branchName string) (string, error) {
	b := strings.TrimSpace(branchName)
	if b == "" {
		return "", errors.New("branch_name is required")
	}
	if strings.HasPrefix(b, "-") || strings.HasPrefix(b, "/") || strings.HasSuffix(b, "/") || strings.HasSuffix(b, ".") || strings.HasSuffix(b, ".lock") {
		return "", fmt.Errorf("invalid branch_name %q", branchName)
	}
	if strings.Contains(b, "..") || strings.Contains(b, "//") || strings.Contains(b, "@{") {
		return "", fmt.Errorf("invalid ref sequence in branch_name %q", branchName)
	}
	if !validBranchPattern.MatchString(b) {
		return "", fmt.Errorf("branch_name %q contains disallowed characters", branchName)
	}
	lower := strings.ToLower(b)
	if strings.HasPrefix(lower, "refs/") {
		return "", fmt.Errorf("branch_name must be a short branch name without refs/ prefix: %q", branchName)
	}
	if protectedBranchNames[lower] {
		return "", fmt.Errorf("cannot write patch directly to protected branch %q; choose a new feature or audit branch", b)
	}
	return b, nil
}

// ValidateBaseRef verifies that baseRef is a safe Git ref expression with no
// leading dash, range operator, or control characters.
func ValidateBaseRef(baseRef string) (string, error) {
	r := strings.TrimSpace(baseRef)
	if r == "" {
		return "HEAD", nil
	}
	if strings.HasPrefix(r, "-") || strings.Contains(r, "..") {
		return "", fmt.Errorf("invalid base_ref %q", baseRef)
	}
	if !validRefPattern.MatchString(r) {
		return "", fmt.Errorf("base_ref %q contains disallowed characters", baseRef)
	}
	return r, nil
}

// ApplyPatchToNewBranch applies a validated unified diff inside a temporary
// isolated git worktree branched from BaseRef, creates a brand-new local Git
// branch with a single clean commit, and removes the temporary worktree.
//
// The repository's currently checked-out branch (such as main) and live working
// tree are never modified. If applying or committing fails, the newly created
// branch is automatically rolled back.
func ApplyPatchToNewBranch(ctx context.Context, req ApplyBranchRequest) (*ApplyBranchResult, error) {
	start := time.Now()

	summary, err := ValidateUnifiedDiff(req.UnifiedDiff)
	if err != nil {
		return nil, err
	}
	branchName, err := ValidateBranchName(req.BranchName)
	if err != nil {
		return nil, err
	}
	baseRef, err := ValidateBaseRef(req.BaseRef)
	if err != nil {
		return nil, err
	}
	repoDir, err := resolveRepoDir(req.RepoDir)
	if err != nil {
		return nil, err
	}
	if !isGitRepo(ctx, repoDir) {
		return nil, errors.New("repo_dir must be a Git repository to export a patch branch")
	}

	gitBin, err := exec.LookPath("git")
	if err != nil {
		return nil, errors.New("git binary is not available on PATH")
	}

	// Double-check branch name against Git's own ref format validator.
	chk := exec.CommandContext(ctx, gitBin, hardenedGitArgs(repoDir, "check-ref-format", "--branch", branchName)...)
	chk.Env = cleanPatchEnv()
	if out, err := chk.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("git rejected branch_name %q: %s", branchName, strings.TrimSpace(string(out)))
	}

	// Fail closed if the target branch already exists — never overwrite it.
	existsCmd := exec.CommandContext(ctx, gitBin, hardenedGitArgs(repoDir, "show-ref", "--verify", "--quiet", "refs/heads/"+branchName)...)
	existsCmd.Env = cleanPatchEnv()
	if err := existsCmd.Run(); err == nil {
		return nil, fmt.Errorf("branch %q already exists; choose a unique branch name", branchName)
	}

	// Resolve BaseRef to an immutable commit SHA.
	revCmd := exec.CommandContext(ctx, gitBin, hardenedGitArgs(repoDir, "rev-parse", "--verify", baseRef+"^{commit}")...)
	revCmd.Env = cleanPatchEnv()
	revOut, err := revCmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("base_ref %q does not resolve to a valid commit: %s", baseRef, strings.TrimSpace(string(revOut)))
	}
	baseSHA := strings.TrimSpace(string(revOut))

	tmpBase, err := os.MkdirTemp("", "artex-patch-branch-*")
	if err != nil {
		return nil, fmt.Errorf("create temp workspace: %w", err)
	}
	wtDir := filepath.Join(tmpBase, "wt")

	// Create isolated worktree on the brand-new branch starting at baseSHA.
	addWT := exec.CommandContext(ctx, gitBin, hardenedGitArgs(repoDir, "worktree", "add", "--quiet", "-b", branchName, wtDir, baseSHA)...)
	addWT.Env = cleanPatchEnv()
	if out, err := addWT.CombinedOutput(); err != nil {
		_ = os.RemoveAll(tmpBase)
		return nil, fmt.Errorf("create isolated branch worktree: %s", strings.TrimSpace(string(out)))
	}

	committed := false
	defer func() {
		rmWT := exec.Command(gitBin, hardenedGitArgs(repoDir, "worktree", "remove", "--force", wtDir)...)
		rmWT.Env = cleanPatchEnv()
		_ = rmWT.Run()
		_ = os.RemoveAll(tmpBase)
		if !committed {
			delBr := exec.Command(gitBin, hardenedGitArgs(repoDir, "branch", "-D", branchName)...)
			delBr.Env = cleanPatchEnv()
			_ = delBr.Run()
		}
	}()

	// Write normalized diff outside the worktree.
	diffFile, err := os.CreateTemp(tmpBase, "patch-*.diff")
	if err != nil {
		return nil, fmt.Errorf("create temp diff: %w", err)
	}
	diffPath := diffFile.Name()
	normalizedDiff := strings.ReplaceAll(req.UnifiedDiff, "\r\n", "\n")
	if !strings.HasSuffix(normalizedDiff, "\n") {
		normalizedDiff += "\n"
	}
	if _, err := diffFile.WriteString(normalizedDiff); err != nil {
		diffFile.Close()
		return nil, err
	}
	diffFile.Close()

	// Apply patch cleanly inside the isolated branch worktree.
	if out, err := applyPatchInDir(ctx, wtDir, diffPath); err != nil {
		return nil, fmt.Errorf("patch failed to apply cleanly on %s: %w (%s)", baseRef, err, strings.TrimSpace(out))
	}

	// Stage all patch changes inside the isolated worktree.
	stageCmd := exec.CommandContext(ctx, gitBin, hardenedGitArgs(wtDir, "add", "-A")...)
	stageCmd.Env = cleanPatchEnv()
	if out, err := stageCmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("git add failed: %s", strings.TrimSpace(string(out)))
	}

	// Confirm something actually changed before committing.
	diffChk := exec.CommandContext(ctx, gitBin, hardenedGitArgs(wtDir, "diff", "--cached", "--quiet")...)
	diffChk.Env = cleanPatchEnv()
	if err := diffChk.Run(); err == nil {
		return nil, errors.New("patch produced no file changes to commit")
	}

	authorName := strings.TrimSpace(req.AuthorName)
	if authorName == "" {
		authorName = "ARTEX-Ultra Security Audit"
	}
	authorEmail := strings.TrimSpace(req.AuthorEmail)
	if authorEmail == "" {
		authorEmail = "audit@artex-ultra.local"
	}
	commitMsg := strings.TrimSpace(req.CommitMessage)
	if commitMsg == "" {
		shortHash := summary.DiffHash
		if len(shortHash) > 12 {
			shortHash = shortHash[:12]
		}
		commitMsg = fmt.Sprintf("fix(security): apply verified patch %s", shortHash)
	}

	commitCmd := exec.CommandContext(
		ctx, gitBin, hardenedGitArgs(wtDir,
			"-c", "user.name="+authorName,
			"-c", "user.email="+authorEmail,
			"-c", "commit.gpgsign=false",
			"commit", "--no-verify", "-m", commitMsg,
		)...,
	)
	commitCmd.Env = cleanPatchEnv()
	if out, err := commitCmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("git commit failed: %s", strings.TrimSpace(string(out)))
	}

	shaCmd := exec.CommandContext(ctx, gitBin, hardenedGitArgs(wtDir, "rev-parse", "HEAD")...)
	shaCmd.Env = cleanPatchEnv()
	shaOut, err := shaCmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("read new commit SHA: %s", strings.TrimSpace(string(shaOut)))
	}
	commitSHA := strings.TrimSpace(string(shaOut))
	committed = true

	return &ApplyBranchResult{
		BranchName:    branchName,
		BaseRef:       baseRef,
		BaseCommitSHA: baseSHA,
		CommitSHA:     commitSHA,
		DiffSummary:   *summary,
		DurationMs:    time.Since(start).Milliseconds(),
	}, nil
}
