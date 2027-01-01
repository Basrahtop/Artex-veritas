package patch

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateUnifiedDiff_RejectsBypassVectors(t *testing.T) {
	cases := []struct {
		name string
		diff string
	}{
		{
			name: "C-quoted octal traversal escape",
			diff: "--- \"a/\\056\\056/outside.txt\"\n+++ \"b/\\056\\056/outside.txt\"\n@@ -1 +1 @@\n-a\n+b\n",
		},
		{
			name: "git rename extended header",
			diff: "diff --git a/foo.txt b/bar.txt\nrename from foo.txt\nrename to ../outside.txt\n--- a/foo.txt\n+++ b/foo.txt\n@@ -1 +1 @@\n-a\n+b\n",
		},
		{
			name: "git copy extended header",
			diff: "diff --git a/foo.txt b/bar.txt\ncopy from foo.txt\ncopy to bar.txt\n--- a/foo.txt\n+++ b/bar.txt\n@@ -1 +1 @@\n-a\n+b\n",
		},
		{
			name: "symlink file mode 120000",
			diff: "diff --git a/link b/link\nnew file mode 120000\n--- /dev/null\n+++ b/link\n@@ -0,0 +1 @@\n+/etc/hosts\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ValidateUnifiedDiff(tc.diff); err == nil {
				t.Fatalf("expected ValidateUnifiedDiff to reject %s, but got nil error", tc.name)
			}
		})
	}
}

func TestValidateTestCommand_RejectsPathQualifiedAndUnsafeFlags(t *testing.T) {
	bad := [][]string{
		{"./go", "test", "./..."},
		{"/usr/bin/go", "test", "./..."},
		{"go", "test", "-exec", "/bin/sh", "./..."},
		{"go", "test", "-exec=/bin/sh", "./..."},
		{"go", "test", "-toolexec=/bin/sh", "./..."},
		{"go", "test", "-overlay", "evil.json", "./..."},
		{"go", "test", "-modfile=evil.mod", "./..."},
		{"cargo", "run"},
		{"make", "-f", "evil.mk", "test"},
		{"make", "install"},
		{"mvn", "exec:java"},
		{"gradle", "publish"},
		{"dotnet", "run"},
	}
	for _, argv := range bad {
		if err := ValidateTestCommand(argv); err == nil {
			t.Fatalf("expected ValidateTestCommand to reject %v, got nil", argv)
		}
	}

	good := [][]string{
		{"go", "test", "-v", "-count=1", "-run", "TestFoo", "./analysis/patch"},
		{"cargo", "test"},
		{"make", "test"},
		{"pnpm", "--filter", "@org/pkg", "test"},
		{"python3", "-m", "pytest", "-q"},
	}
	for _, argv := range good {
		if err := ValidateTestCommand(argv); err != nil {
			t.Fatalf("expected ValidateTestCommand to allow %v, got error: %v", argv, err)
		}
	}
}

func TestApplyPatchToNewBranch_BlocksRepoGitHooks(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}

	base := t.TempDir()
	repoDir := filepath.Join(base, "repo")
	marker := filepath.Join(base, "hook_ran.marker")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}

	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repoDir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v (%s)", args, err, string(out))
		}
	}

	runGit("init", "-b", "main")
	runGit("config", "user.name", "Tester")
	runGit("config", "user.email", "tester@example.com")
	if err := os.WriteFile(filepath.Join(repoDir, "hello.txt"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "hello.txt")
	runGit("commit", "-m", "initial")

	// Install hostile post-checkout and pre-commit hooks inside repo .git/hooks.
	hookScript := "#!/bin/sh\necho ran > " + marker + "\n"
	for _, h := range []string{"post-checkout", "pre-commit", "post-commit"} {
		hp := filepath.Join(repoDir, ".git", "hooks", h)
		if err := os.WriteFile(hp, []byte(hookScript), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	diff := "--- a/hello.txt\n+++ b/hello.txt\n@@ -1 +1 @@\n-hello\n+world\n"
	res, err := ApplyPatchToNewBranch(context.Background(), ApplyBranchRequest{
		RepoDir:     repoDir,
		UnifiedDiff: diff,
		BaseRef:     "main",
		BranchName:  "audit/hardening-test",
	})
	if err != nil {
		t.Fatalf("ApplyPatchToNewBranch failed: %v", err)
	}
	if !strings.HasPrefix(res.BranchName, "audit/") {
		t.Fatalf("unexpected branch name: %q", res.BranchName)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatalf("security regression: repository Git hook executed during ApplyPatchToNewBranch")
	}
}
