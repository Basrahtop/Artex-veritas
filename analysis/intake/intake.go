// Package intake implements hardened local and remote Git repository intake for
// Artex-veritas. It validates local paths against optional workspace roots via
// EvalSymlinks, validates remote Git URLs against SSRF and unsafe protocols
// (rejecting file://, ext::, http://, and private/loopback hosts by default),
// and performs shallow, hook-disabled clones into a managed workspace directory
// without ever embedding credentials in URLs, git configs, or logs.
package intake

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// SourceType identifies whether a repository snapshot came from a local path or
// a remote Git clone.
type SourceType string

const (
	SourceLocal SourceType = "local"
	SourceGit   SourceType = "git"

	defaultCloneTimeout = 5 * time.Minute
)

// SourceSpec describes a local repository directory or remote Git repository to
// prepare for security auditing.
type SourceSpec struct {
	LocalPath         string        `json:"local_path,omitempty"`
	GitURL            string        `json:"git_url,omitempty"`
	Ref               string        `json:"ref,omitempty"`
	AllowedRoot       string        `json:"allowed_root,omitempty"`
	WorkDir           string        `json:"work_dir,omitempty"`
	TokenEnvVar       string        `json:"token_env_var,omitempty"`
	AuthToken         string        `json:"-"` // never serialized
	AllowPrivateHosts bool          `json:"allow_private_hosts,omitempty"`
	Timeout           time.Duration `json:"timeout,omitempty"`
}

// RepoSnapshot records the canonical prepared repository location and Git
// metadata returned by Prepare.
type RepoSnapshot struct {
	RepoDir       string     `json:"repo_dir"`
	RepoSlug      string     `json:"repo_slug"`
	CommitSHA     string     `json:"commit_sha,omitempty"`
	Branch        string     `json:"branch,omitempty"`
	DefaultBranch string     `json:"default_branch,omitempty"`
	SourceType    SourceType `json:"source_type"`
	SourceURL     string     `json:"source_url"`
	IsGitRepo     bool       `json:"is_git_repo"`
	PreparedAt    time.Time  `json:"prepared_at"`
}

var (
	// validRefPattern enforces a strict allowlist for branch, tag, or commit refs.
	validRefPattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$`)
	fullSHAPattern     = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)
	envVarNamePattern  = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)
	slugInvalidPattern = regexp.MustCompile(`[^a-z0-9-]+`)
)

// ValidateRef verifies that ref is either empty (use remote default branch) or
// matches the strict allowlist with no leading dash, traversal, or control
// characters.
func ValidateRef(ref string) (string, error) {
	r := strings.TrimSpace(ref)
	if r == "" {
		return "", nil
	}
	if strings.HasPrefix(r, "-") || strings.HasPrefix(r, "/") || strings.HasSuffix(r, "/") ||
		strings.HasSuffix(r, ".") || strings.HasSuffix(r, ".lock") {
		return "", fmt.Errorf("invalid git ref %q", ref)
	}
	if strings.Contains(r, "..") || strings.Contains(r, "//") || strings.Contains(r, "@{") ||
		strings.Contains(r, `\`) {
		return "", fmt.Errorf("invalid sequence in git ref %q", ref)
	}
	if !validRefPattern.MatchString(r) {
		return "", fmt.Errorf("git ref %q contains disallowed characters", ref)
	}
	return r, nil
}

// ValidateGitURL checks that rawURL uses an allowed remote transport (https://
// or ssh://), carries no embedded credentials, has no argument-injection prefix,
// and does not resolve to loopback, RFC1918, link-local, metadata, or other
// private IP ranges unless allowPrivate is true (or ARTEX_ALLOW_PRIVATE_EGRESS=true).
func ValidateGitURL(ctx context.Context, rawURL string, allowPrivate bool) (*url.URL, error) {
	raw := strings.TrimSpace(rawURL)
	if raw == "" {
		return nil, errors.New("git_url is required")
	}
	if strings.HasPrefix(raw, "-") {
		return nil, fmt.Errorf("git_url %q must not start with '-'", rawURL)
	}
	if strings.ContainsAny(raw, " \t\r\n\x00") {
		return nil, errors.New("git_url must not contain whitespace or control characters")
	}
	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, "ext::") || strings.HasPrefix(lower, "fd::") ||
		strings.HasPrefix(lower, "file:") {
		return nil, fmt.Errorf("disallowed git transport in %q (only https:// and ssh:// are permitted)", rawURL)
	}

	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("parse git_url: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "ssh" {
		return nil, fmt.Errorf("unsupported git_url scheme %q (only https and ssh are permitted)", u.Scheme)
	}
	if u.User != nil {
		if _, hasPass := u.User.Password(); hasPass {
			return nil, errors.New("git_url must not embed passwords or tokens; pass credentials via token_env_var")
		}
		if scheme == "https" && u.User.Username() != "" {
			return nil, errors.New("https git_url must not embed userinfo; pass credentials via token_env_var")
		}
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" || strings.HasPrefix(host, "-") {
		return nil, fmt.Errorf("invalid git_url host %q", host)
	}
	if strings.Trim(u.Path, "/") == "" {
		return nil, fmt.Errorf("git_url %q must include a repository path", rawURL)
	}

	if !allowPrivate && !allowPrivateEgressEnv() {
		if err := validateRemoteGitHost(ctx, host); err != nil {
			return nil, err
		}
	}
	return u, nil
}

func allowPrivateEgressEnv() bool {
	return strings.EqualFold(strings.TrimSpace(os.Getenv("ARTEX_ALLOW_PRIVATE_EGRESS")), "true")
}

// isBlockedSSRFIP returns true for loopback, RFC1918 private, link-local
// (including cloud metadata 169.254.169.254), CGNAT, ULA, unspecified, and
// multicast IP addresses.
func isBlockedSSRFIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		// 100.64.0.0/10 (Carrier-Grade NAT / shared address space)
		if ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
			return true
		}
		// 0.0.0.0/8 ("this network")
		if ip4[0] == 0 {
			return true
		}
	}
	return false
}

func validateRemoteGitHost(ctx context.Context, host string) error {
	lower := strings.ToLower(strings.TrimSuffix(host, "."))
	if lower == "localhost" || strings.HasSuffix(lower, ".localhost") ||
		strings.HasSuffix(lower, ".local") || strings.HasSuffix(lower, ".internal") {
		return fmt.Errorf("blocked private/local git host %q", host)
	}
	if ip := net.ParseIP(host); ip != nil {
		if isBlockedSSRFIP(ip) {
			return fmt.Errorf("blocked SSRF git destination IP %s", ip.String())
		}
		return nil
	}
	lookupCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIPAddr(lookupCtx, host)
	if err != nil {
		return fmt.Errorf("resolve git host %q: %w", host, err)
	}
	if len(ips) == 0 {
		return fmt.Errorf("no IP addresses resolved for git host %q", host)
	}
	for _, ipAddr := range ips {
		if isBlockedSSRFIP(ipAddr.IP) {
			return fmt.Errorf("blocked SSRF git host %q resolved to private/internal IP %s", host, ipAddr.IP.String())
		}
	}
	return nil
}

// RepoSlugFromPath builds a safe deterministic lowercase slug for a local or
// remote repository identifier.
func RepoSlugFromPath(identifier string) string {
	clean := strings.TrimSpace(identifier)
	clean = strings.TrimSuffix(clean, "/")
	clean = strings.TrimSuffix(clean, ".git")

	base := filepath.Base(clean)
	parent := filepath.Base(filepath.Dir(clean))
	label := base
	if parent != "" && parent != "." && parent != "/" && !strings.Contains(parent, ":") {
		label = parent + "-" + base
	}
	label = strings.ToLower(label)
	label = strings.ReplaceAll(label, "_", "-")
	label = slugInvalidPattern.ReplaceAllString(label, "-")
	label = strings.Trim(label, "-")
	for strings.Contains(label, "--") {
		label = strings.ReplaceAll(label, "--", "-")
	}
	if len(label) > 40 {
		label = strings.TrimRight(label[:40], "-")
	}
	if label == "" {
		label = "repo"
	}

	sum := sha256.Sum256([]byte(clean))
	return fmt.Sprintf("%s-%s", label, hex.EncodeToString(sum[:4]))
}

// Prepare validates the requested local path or remote Git repository, clones
// or refreshes remote sources into a managed workspace directory, and returns a
// canonical RepoSnapshot ready for sharding and auditing.
func Prepare(ctx context.Context, spec SourceSpec) (*RepoSnapshot, error) {
	local := strings.TrimSpace(spec.LocalPath)
	remote := strings.TrimSpace(spec.GitURL)
	if local != "" && remote != "" {
		return nil, errors.New("specify either local_path or git_url, not both")
	}
	if local == "" && remote == "" {
		return nil, errors.New("either local_path or git_url is required")
	}
	if local != "" {
		return prepareLocal(ctx, spec, local)
	}
	return prepareRemoteGit(ctx, spec, remote)
}

func prepareLocal(ctx context.Context, spec SourceSpec, rawPath string) (*RepoSnapshot, error) {
	absPath, err := filepath.Abs(rawPath)
	if err != nil {
		return nil, fmt.Errorf("resolve local_path: %w", err)
	}
	canonPath, err := filepath.EvalSymlinks(absPath)
	if err != nil {
		return nil, fmt.Errorf("local_path does not exist or cannot be resolved: %w", err)
	}
	info, err := os.Stat(canonPath)
	if err != nil {
		return nil, fmt.Errorf("stat local_path: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("local_path %q is not a directory", canonPath)
	}

	if root := strings.TrimSpace(spec.AllowedRoot); root != "" {
		if err := ensureWithinRoot(root, canonPath); err != nil {
			return nil, fmt.Errorf("local_path violates allowed_root containment: %w", err)
		}
	}

	snap := &RepoSnapshot{
		RepoDir:    canonPath,
		RepoSlug:   RepoSlugFromPath(canonPath),
		SourceType: SourceLocal,
		SourceURL:  canonPath,
		PreparedAt: time.Now().UTC(),
	}
	populateGitMetadata(ctx, canonPath, snap)
	return snap, nil
}

func prepareRemoteGit(ctx context.Context, spec SourceSpec, rawURL string) (*RepoSnapshot, error) {
	ref, err := ValidateRef(spec.Ref)
	if err != nil {
		return nil, err
	}
	parsedURL, err := ValidateGitURL(ctx, rawURL, spec.AllowPrivateHosts)
	if err != nil {
		return nil, err
	}

	token, err := resolveAuthToken(spec)
	if err != nil {
		return nil, err
	}

	workDir := strings.TrimSpace(spec.WorkDir)
	if workDir == "" {
		workDir = filepath.Join(os.TempDir(), "artex-veritas-intake")
	}
	absWorkDir, err := filepath.Abs(workDir)
	if err != nil {
		return nil, fmt.Errorf("resolve work_dir: %w", err)
	}
	reposRoot := filepath.Join(absWorkDir, "repos")
	if err := os.MkdirAll(reposRoot, 0o750); err != nil {
		return nil, fmt.Errorf("create managed repos directory: %w", err)
	}
	canonReposRoot, err := filepath.EvalSymlinks(reposRoot)
	if err != nil {
		return nil, fmt.Errorf("resolve managed repos directory: %w", err)
	}

	sanitizedURL := sanitizedGitURL(parsedURL)
	slug := RepoSlugFromPath(parsedURL.Hostname() + "/" + strings.TrimPrefix(parsedURL.Path, "/"))
	targetDir := filepath.Join(canonReposRoot, slug)
	if err := ensureChildPath(canonReposRoot, targetDir); err != nil {
		return nil, err
	}

	timeout := spec.Timeout
	if timeout <= 0 {
		timeout = defaultCloneTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	gitBin, err := exec.LookPath("git")
	if err != nil {
		return nil, fmt.Errorf("git binary not found in PATH: %w", err)
	}

	env, extraArgs, cleanupAuth, err := buildGitEnvAndAuth(parsedURL.Scheme, token)
	if err != nil {
		return nil, err
	}
	defer cleanupAuth()

	if err := syncRemoteRepo(runCtx, gitBin, extraArgs, env, sanitizedURL, targetDir, ref, token); err != nil {
		return nil, err
	}

	canonTarget, err := filepath.EvalSymlinks(targetDir)
	if err != nil {
		return nil, fmt.Errorf("resolve cloned repository path: %w", err)
	}
	if err := ensureWithinRoot(canonReposRoot, canonTarget); err != nil {
		return nil, fmt.Errorf("cloned repository escaped managed root: %w", err)
	}

	snap := &RepoSnapshot{
		RepoDir:    canonTarget,
		RepoSlug:   slug,
		SourceType: SourceGit,
		SourceURL:  sanitizedURL,
		PreparedAt: time.Now().UTC(),
	}
	populateGitMetadata(runCtx, canonTarget, snap)
	if ref != "" && snap.Branch == "" {
		snap.Branch = ref
	}
	return snap, nil
}

func syncRemoteRepo(
	ctx context.Context,
	gitBin string,
	authArgs []string,
	env []string,
	remoteURL string,
	targetDir string,
	ref string,
	secretToRedact string,
) error {
	gitDir := filepath.Join(targetDir, ".git")
	if info, err := os.Stat(gitDir); err == nil && info.IsDir() {
		// Refresh existing managed clone cleanly without preserving stale local state.
		if err := runGit(ctx, gitBin, targetDir, authArgs, env, secretToRedact, "remote", "set-url", "origin", remoteURL); err != nil {
			return fmt.Errorf("update managed remote url: %w", err)
		}
		fetchArgs := []string{"fetch", "--depth", "1", "--no-tags", "origin"}
		if ref != "" {
			fetchArgs = append(fetchArgs, ref)
		} else {
			fetchArgs = append(fetchArgs, "HEAD")
		}
		if err := runGit(ctx, gitBin, targetDir, authArgs, env, secretToRedact, fetchArgs...); err != nil {
			return fmt.Errorf("git fetch failed: %w", err)
		}
		if err := runGit(ctx, gitBin, targetDir, authArgs, env, secretToRedact, "checkout", "--force", "--detach", "FETCH_HEAD"); err != nil {
			return fmt.Errorf("git checkout FETCH_HEAD failed: %w", err)
		}
		_ = runGit(ctx, gitBin, targetDir, authArgs, env, secretToRedact, "clean", "-fdx")
		return nil
	}

	// Clean any partial non-git leftover directory before cloning.
	_ = os.RemoveAll(targetDir)

	if ref != "" && fullSHAPattern.MatchString(ref) {
		return cloneByCommitSHA(ctx, gitBin, authArgs, env, remoteURL, targetDir, ref, secretToRedact)
	}

	cloneArgs := []string{"clone", "--depth", "1", "--single-branch", "--no-tags"}
	if ref != "" {
		cloneArgs = append(cloneArgs, "--branch", ref)
	}
	cloneArgs = append(cloneArgs, "--", remoteURL, targetDir)

	if err := runGit(ctx, gitBin, "", authArgs, env, secretToRedact, cloneArgs...); err != nil {
		// If --branch failed because ref is a short/full SHA or special ref, retry via init + fetch.
		if ref != "" {
			_ = os.RemoveAll(targetDir)
			if shaErr := cloneByCommitSHA(ctx, gitBin, authArgs, env, remoteURL, targetDir, ref, secretToRedact); shaErr == nil {
				return nil
			}
		}
		_ = os.RemoveAll(targetDir)
		return fmt.Errorf("git clone failed: %w", err)
	}
	return nil
}

func cloneByCommitSHA(
	ctx context.Context,
	gitBin string,
	authArgs []string,
	env []string,
	remoteURL string,
	targetDir string,
	ref string,
	secretToRedact string,
) error {
	if err := os.MkdirAll(targetDir, 0o750); err != nil {
		return fmt.Errorf("create target repo directory: %w", err)
	}
	if err := runGit(ctx, gitBin, targetDir, authArgs, env, secretToRedact, "init", "--quiet"); err != nil {
		return err
	}
	if err := runGit(ctx, gitBin, targetDir, authArgs, env, secretToRedact, "remote", "add", "origin", remoteURL); err != nil {
		return err
	}
	if err := runGit(ctx, gitBin, targetDir, authArgs, env, secretToRedact, "fetch", "--depth", "1", "--no-tags", "origin", ref); err != nil {
		return err
	}
	return runGit(ctx, gitBin, targetDir, authArgs, env, secretToRedact, "checkout", "--force", "--detach", "FETCH_HEAD")
}

func runGit(
	ctx context.Context,
	gitBin string,
	repoDir string,
	extraArgs []string,
	env []string,
	secretToRedact string,
	subArgs ...string,
) error {
	args := hardenedGitArgs(repoDir, extraArgs, subArgs...)
	cmd := exec.CommandContext(ctx, gitBin, args...)
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if secretToRedact != "" {
			msg = strings.ReplaceAll(msg, secretToRedact, "[REDACTED]")
		}
		if msg == "" {
			return err
		}
		return fmt.Errorf("%w: %s", err, msg)
	}
	return nil
}

func hardenedGitArgs(repoDir string, extraConfig []string, subArgs ...string) []string {
	args := []string{
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.fsmonitor=false",
		"-c", "protocol.file.allow=never",
		"-c", "protocol.ext.allow=never",
		"-c", "filter.lfs.smudge=",
		"-c", "filter.lfs.clean=",
		"-c", "submodule.recurse=false",
	}
	args = append(args, extraConfig...)
	if repoDir != "" {
		args = append(args, "-C", repoDir)
	}
	args = append(args, subArgs...)
	return args
}

func scrubbedGitEnv() []string {
	env := []string{
		"GIT_TERMINAL_PROMPT=0",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_ALLOW_PROTOCOL=https:ssh",
		"GIT_SSH_COMMAND=ssh -o BatchMode=yes -o ConnectTimeout=15",
	}
	for _, key := range []string{"PATH", "HOME", "TMPDIR", "SSH_AUTH_SOCK", "SSL_CERT_FILE", "SSL_CERT_DIR"} {
		if val, ok := os.LookupEnv(key); ok && val != "" {
			env = append(env, key+"="+val)
		}
	}
	return env
}

func resolveAuthToken(spec SourceSpec) (string, error) {
	if tok := strings.TrimSpace(spec.AuthToken); tok != "" {
		return tok, nil
	}
	envName := strings.TrimSpace(spec.TokenEnvVar)
	if envName == "" {
		return "", nil
	}
	if !envVarNamePattern.MatchString(envName) {
		return "", fmt.Errorf("invalid token_env_var %q", envName)
	}
	return strings.TrimSpace(os.Getenv(envName)), nil
}

func buildGitEnvAndAuth(scheme, token string) ([]string, []string, func(), error) {
	env := scrubbedGitEnv()
	noop := func() {}
	if token == "" || !strings.EqualFold(scheme, "https") {
		return env, nil, noop, nil
	}
	// Create an ephemeral 0700 GIT_ASKPASS script so tokens never appear in
	// argv, URLs, or .git/config.
	tmpDir, err := os.MkdirTemp("", "artex-git-askpass-*")
	if err != nil {
		return nil, nil, noop, fmt.Errorf("create askpass dir: %w", err)
	}
	_ = os.Chmod(tmpDir, 0o700)
	scriptPath := filepath.Join(tmpDir, "askpass.sh")
	script := "#!/bin/sh\ncase \"$1\" in\n  *Username*|*username*) printf '%s\\n' 'x-access-token' ;;\n  *) printf '%s\\n' \"$ARTEX_GIT_TOKEN\" ;;\nesac\n"
	if err := os.WriteFile(scriptPath, []byte(script), 0o700); err != nil {
		_ = os.RemoveAll(tmpDir)
		return nil, nil, noop, fmt.Errorf("write askpass script: %w", err)
	}
	env = append(env,
		"GIT_ASKPASS="+scriptPath,
		"ARTEX_GIT_TOKEN="+token,
	)
	extraArgs := []string{"-c", "credential.helper="}
	cleanup := func() {
		_ = os.RemoveAll(tmpDir)
	}
	return env, extraArgs, cleanup, nil
}

func sanitizedGitURL(u *url.URL) string {
	copyURL := *u
	if strings.EqualFold(copyURL.Scheme, "https") {
		copyURL.User = nil
	} else if copyURL.User != nil {
		// Preserve SSH username (e.g. git@) while stripping any password.
		copyURL.User = url.User(copyURL.User.Username())
	}
	return copyURL.String()
}

func populateGitMetadata(ctx context.Context, repoDir string, snap *RepoSnapshot) {
	gitBin, err := exec.LookPath("git")
	if err != nil {
		return
	}
	env := scrubbedGitEnv()
	readGit := func(args ...string) (string, bool) {
		cmd := exec.CommandContext(ctx, gitBin, hardenedGitArgs(repoDir, nil, args...)...)
		cmd.Env = env
		out, err := cmd.Output()
		if err != nil {
			return "", false
		}
		return strings.TrimSpace(string(out)), true
	}

	if inside, ok := readGit("rev-parse", "--is-inside-work-tree"); !ok || inside != "true" {
		return
	}
	snap.IsGitRepo = true
	if sha, ok := readGit("rev-parse", "HEAD"); ok {
		snap.CommitSHA = sha
	}
	if br, ok := readGit("rev-parse", "--abbrev-ref", "HEAD"); ok && br != "" {
		if br == "HEAD" {
			snap.Branch = "detached"
		} else {
			snap.Branch = br
		}
	}
	if originHead, ok := readGit("symbolic-ref", "--short", "refs/remotes/origin/HEAD"); ok && originHead != "" {
		snap.DefaultBranch = strings.TrimPrefix(originHead, "origin/")
	} else if snap.Branch != "" && snap.Branch != "detached" {
		snap.DefaultBranch = snap.Branch
	}
}

func ensureWithinRoot(rootPath, targetCanon string) error {
	absRoot, err := filepath.Abs(rootPath)
	if err != nil {
		return fmt.Errorf("resolve root: %w", err)
	}
	canonRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return fmt.Errorf("root path cannot be resolved: %w", err)
	}
	return ensureChildPath(canonRoot, targetCanon)
}

func ensureChildPath(canonRoot, targetPath string) error {
	rel, err := filepath.Rel(canonRoot, targetPath)
	if err != nil {
		return err
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return fmt.Errorf("path %q escapes allowed root %q", targetPath, canonRoot)
	}
	return nil
}
