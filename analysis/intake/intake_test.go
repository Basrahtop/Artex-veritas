package intake

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateRef(t *testing.T) {
	valid := []string{"", "main", "release/v1.2.3", "feat_native-orchestrator", "0123456789abcdef0123456789abcdef01234567"}
	for _, r := range valid {
		got, err := ValidateRef(r)
		if err != nil {
			t.Fatalf("expected ref %q to be valid, got error: %v", r, err)
		}
		if got != strings.TrimSpace(r) {
			t.Fatalf("unexpected normalized ref: got %q want %q", got, r)
		}
	}

	invalid := []string{
		"-u",
		"--upload-pack=sh",
		"main..HEAD",
		"refs/heads/main.lock",
		"foo//bar",
		"foo@{1}",
		"branch with space",
		"branch\nnewline",
		"/leading-slash",
		"trailing-slash/",
		`win\slash`,
	}
	for _, r := range invalid {
		if _, err := ValidateRef(r); err == nil {
			t.Fatalf("expected ref %q to be rejected", r)
		}
	}
}

func TestValidateGitURLSecurityBoundaries(t *testing.T) {
	ctx := context.Background()

	// Ensure private egress override is off for SSRF tests.
	t.Setenv("ARTEX_ALLOW_PRIVATE_EGRESS", "")

	rejected := []struct {
		name string
		raw  string
	}{
		{"file protocol", "file:///etc/passwd"},
		{"ext transport", "ext::sh -c id"},
		{"fd transport", "fd::1"},
		{"plain http", "http://github.com/owner/repo.git"},
		{"git unencrypted", "git://github.com/owner/repo.git"},
		{"leading dash", "-oProxyCommand=id"},
		{"embedded credentials", "https://user:secret@github.com/owner/repo.git"},
		{"embedded username https", "https://token@github.com/owner/repo.git"},
		{"loopback ipv4", "https://127.0.0.1/owner/repo.git"},
		{"loopback ipv6", "https://[::1]/owner/repo.git"},
		{"localhost hostname", "https://localhost/owner/repo.git"},
		{"metadata ip", "https://169.254.169.254/latest/meta-data"},
		{"rfc1918 private", "https://10.0.0.5/org/repo.git"},
		{"rfc1918 192.168", "https://192.168.1.10/org/repo.git"},
		{"cgnat range", "https://100.64.0.1/org/repo.git"},
		{"missing path", "https://github.com/"},
		{"whitespace injection", "https://github.com/owner/repo.git --config"},
	}

	for _, tc := range rejected {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ValidateGitURL(ctx, tc.raw, false); err == nil {
				t.Fatalf("expected URL %q (%s) to be rejected", tc.raw, tc.name)
			}
		})
	}

	// Explicit AllowPrivateHosts allows literal RFC1918 / loopback HTTPS/SSH URLs
	// while still rejecting unsafe transports like file:// and ext::.
	if _, err := ValidateGitURL(ctx, "https://127.0.0.1:8443/org/repo.git", true); err != nil {
		t.Fatalf("expected AllowPrivateHosts=true to permit loopback https URL, got: %v", err)
	}
	if _, err := ValidateGitURL(ctx, "ssh://git@10.0.0.5/org/repo.git", true); err != nil {
		t.Fatalf("expected AllowPrivateHosts=true to permit private ssh URL, got: %v", err)
	}
	if _, err := ValidateGitURL(ctx, "file:///tmp/repo", true); err == nil {
		t.Fatalf("file:// must remain rejected even with AllowPrivateHosts=true")
	}
	if _, err := ValidateGitURL(ctx, "ext::sh -c true", true); err == nil {
		t.Fatalf("ext:: must remain rejected even with AllowPrivateHosts=true")
	}
}

func TestPrepareLocalContainmentAndGitMetadata(t *testing.T) {
	ctx := context.Background()
	allowedRoot := t.TempDir()
	outsideDir := t.TempDir()

	// Create a genuine local Git repo inside allowedRoot.
	repoDir := filepath.Join(allowedRoot, "sample-service")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, repoDir, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(repoDir, "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, repoDir, "add", "main.go")
	runTestGit(t, repoDir, "-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "-m", "initial")

	snap, err := Prepare(ctx, SourceSpec{
		LocalPath:   repoDir,
		AllowedRoot: allowedRoot,
	})
	if err != nil {
		t.Fatalf("Prepare local valid repo failed: %v", err)
	}
	if snap.SourceType != SourceLocal {
		t.Fatalf("expected SourceType=%q, got %q", SourceLocal, snap.SourceType)
	}
	if !snap.IsGitRepo || len(snap.CommitSHA) != 40 {
		t.Fatalf("expected valid git metadata with 40-char CommitSHA, got IsGitRepo=%v CommitSHA=%q", snap.IsGitRepo, snap.CommitSHA)
	}
	if snap.Branch != "main" {
		t.Fatalf("expected branch=main, got %q", snap.Branch)
	}
	if snap.RepoSlug == "" {
		t.Fatalf("expected non-empty RepoSlug")
	}

	// Symlink inside allowedRoot pointing outside must be rejected via EvalSymlinks.
	escapeLink := filepath.Join(allowedRoot, "escape-link")
	if err := os.Symlink(outsideDir, escapeLink); err != nil {
		t.Fatal(err)
	}
	if _, err := Prepare(ctx, SourceSpec{
		LocalPath:   escapeLink,
		AllowedRoot: allowedRoot,
	}); err == nil {
		t.Fatalf("expected symlink escaping allowed_root to be rejected")
	}

	// Both LocalPath and GitURL simultaneously must fail.
	if _, err := Prepare(ctx, SourceSpec{
		LocalPath: repoDir,
		GitURL:    "https://127.0.0.1/org/repo.git",
	}); err == nil {
		t.Fatalf("expected specifying both local_path and git_url to fail")
	}
}

func TestHardenedGitArgsIncludeSecurityFlags(t *testing.T) {
	args := hardenedGitArgs("/tmp/repo", []string{"-c", "credential.helper="}, "status")
	joined := strings.Join(args, " ")
	for _, required := range []string{
		"core.hooksPath=/dev/null",
		"core.fsmonitor=false",
		"protocol.file.allow=never",
		"protocol.ext.allow=never",
		"filter.lfs.smudge=",
		"filter.lfs.clean=",
		"submodule.recurse=false",
		"credential.helper=",
	} {
		if !strings.Contains(joined, required) {
			t.Fatalf("expected hardened git args to contain %q, got: %s", required, joined)
		}
	}
}

func TestBuildGitEnvAndAuthCleansUpAskpass(t *testing.T) {
	env, extra, cleanup, err := buildGitEnvAndAuth("https", "ghp_super_secret_token")
	if err != nil {
		t.Fatalf("buildGitEnvAndAuth failed: %v", err)
	}
	var askpassPath string
	foundToken := false
	for _, kv := range env {
		if strings.HasPrefix(kv, "GIT_ASKPASS=") {
			askpassPath = strings.TrimPrefix(kv, "GIT_ASKPASS=")
		}
		if kv == "ARTEX_GIT_TOKEN=ghp_super_secret_token" {
			foundToken = true
		}
	}
	if askpassPath == "" || !foundToken {
		t.Fatalf("expected GIT_ASKPASS and ARTEX_GIT_TOKEN in env")
	}
	if len(extra) == 0 {
		t.Fatalf("expected credential.helper= override when explicit token is provided")
	}
	if _, err := os.Stat(askpassPath); err != nil {
		t.Fatalf("expected askpass script to exist before cleanup: %v", err)
	}
	cleanup()
	if _, err := os.Stat(askpassPath); !os.IsNotExist(err) {
		t.Fatalf("expected askpass script to be removed after cleanup")
	}
}

func TestRepoSlugFromPathDeterministic(t *testing.T) {
	s1 := RepoSlugFromPath("github.com/Basrahtop/Artex-veritas.git")
	s2 := RepoSlugFromPath("github.com/Basrahtop/Artex-veritas")
	if s1 != s2 {
		t.Fatalf("expected identical slug with/without .git suffix: %q vs %q", s1, s2)
	}
	if !strings.HasPrefix(s1, "basrahtop-artex-veritas-") {
		t.Fatalf("unexpected slug format: %q", s1)
	}
}

func runTestGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v failed: %v (%s)", args, err, string(out))
	}
}
