package patch

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestValidateUnifiedDiffSafety(t *testing.T) {
	valid := `--- a/auth/check.go
+++ b/auth/check.go
@@ -10,3 +10,4 @@
 func ok(s string) bool {
-    return s != ""
+    return len(s) > 0 && s != "admin"
 }
`
	sum, err := ValidateUnifiedDiff(valid)
	if err != nil {
		t.Fatalf("ValidateUnifiedDiff(valid): %v", err)
	}
	if len(sum.Files) != 1 || sum.Files[0] != "auth/check.go" || sum.HunkCount != 1 || sum.LinesAdded != 1 || sum.LinesRemoved != 1 {
		t.Fatalf("unexpected summary: %+v", sum)
	}

	badCases := []struct {
		name string
		diff string
	}{
		{"traversal", "--- a/../etc/passwd\n+++ b/../etc/passwd\n@@ -1 +1 @@\n-a\n+b\n"},
		{"absolute", "--- /etc/passwd\n+++ /etc/passwd\n@@ -1 +1 @@\n-a\n+b\n"},
		{"git-config", "--- a/.git/config\n+++ b/.git/config\n@@ -1 +1 @@\n-a\n+b\n"},
		{"workflow", "--- a/.github/workflows/ci.yml\n+++ b/.github/workflows/ci.yml\n@@ -1 +1 @@\n-a\n+b\n"},
		{"binary", "GIT binary patch\nliteral 12\n"},
	}
	for _, tc := range badCases {
		if _, err := ValidateUnifiedDiff(tc.diff); err == nil {
			t.Fatalf("expected error for %s diff", tc.name)
		}
	}
}

func TestValidateTestCommandAllowlist(t *testing.T) {
	if err := ValidateTestCommand([]string{"go", "test", "./..."}); err != nil {
		t.Fatalf("go test should be allowed: %v", err)
	}
	if err := ValidateTestCommand([]string{"python3", "-m", "pytest", "-q"}); err != nil {
		t.Fatalf("python3 -m pytest should be allowed: %v", err)
	}
	for _, good := range [][]string{
		{"pnpm", "--filter", "@accordiax/api", "test"},
		{"pnpm", "-C", "apps/admin", "run", "test"},
		{"npm", "--workspace", "web", "test"},
		{"npm", "--prefix", "web", "run", "build:static"},
		{"yarn", "workspace", "api", "test"},
	} {
		if err := ValidateTestCommand(good); err != nil {
			t.Fatalf("expected allow for %v, got: %v", good, err)
		}
	}
	for _, bad := range [][]string{
		{"sh", "-c", "id"},
		{"bash", "-c", "echo hi"},
		{"python3", "-c", "import os"},
		{"go", "run", "evil.go"},
		{"go", "test", "./...;id"},
		{"pnpm", "dlx", "evil-pkg"},
		{"pnpm", "--filter", "@org/app", "exec", "sh"},
		{"pnpm", "-C", "../escape", "test"},
		{"npm", "--prefix", "/etc", "test"},
		{"npm", "install", "evil"},
	} {
		if err := ValidateTestCommand(bad); err == nil {
			t.Fatalf("expected rejection for %v", bad)
		}
	}
}

func TestVerifyPatchIsolatedGitWorktree(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	repo := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=test", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=test", "GIT_COMMITTER_EMAIL=t@example.com")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	if err := os.WriteFile(filepath.Join(repo, "go.mod"), []byte("module example.com/patchtest\n\ngo 1.22\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	origCode := "package patchtest\n\nfunc IsSafe(s string) bool {\n\treturn true\n}\n"
	testCode := "package patchtest\n\nimport \"testing\"\n\nfunc TestIsSafe(t *testing.T) {\n\tif IsSafe(\"../escape\") {\n\t\tt.Fatal(\"traversal was allowed\")\n\t}\n}\n"
	if err := os.WriteFile(filepath.Join(repo, "safe.go"), []byte(origCode), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "safe_test.go"), []byte(testCode), 0o644); err != nil {
		t.Fatal(err)
	}
	run("init")
	run("add", ".")
	run("commit", "-m", "initial")

	fixDiff := `--- a/safe.go
+++ b/safe.go
@@ -1,5 +1,7 @@
 package patchtest
 
+import "strings"
+
 func IsSafe(s string) bool {
-	return true
+	return !strings.Contains(s, "..")
 }
`
	res, err := VerifyPatch(context.Background(), VerifyRequest{
		RepoDir:     repo,
		UnifiedDiff: fixDiff,
	})
	if err != nil {
		t.Fatalf("VerifyPatch: %v", err)
	}
	if res.WorkspaceMode != "git-worktree" {
		t.Fatalf("WorkspaceMode = %q, want git-worktree", res.WorkspaceMode)
	}
	if !res.Applied || !res.TestsRan || !res.TestsPassed || !res.RegressionFree {
		t.Fatalf("expected passing patch verification, got %+v", res)
	}

	// Verify live working tree was NEVER mutated.
	after, err := os.ReadFile(filepath.Join(repo, "safe.go"))
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != origCode {
		t.Fatalf("live repo was mutated!\ngot:\n%s", string(after))
	}

	// Verify a broken patch reports regression_free=false.
	brokenDiff := `--- a/safe.go
+++ b/safe.go
@@ -1,5 +1,5 @@
 package patchtest
 
 func IsSafe(s string) bool {
-	return true
+	return s != ""
 }
`
	badRes, err := VerifyPatch(context.Background(), VerifyRequest{
		RepoDir:     repo,
		UnifiedDiff: brokenDiff,
	})
	if err != nil {
		t.Fatalf("VerifyPatch(broken): %v", err)
	}
	if !badRes.Applied || !badRes.TestsRan || badRes.TestsPassed || badRes.RegressionFree {
		t.Fatalf("expected failing test result, got %+v", badRes)
	}
	if !strings.Contains(badRes.TestOutput, "FAIL") {
		t.Fatalf("expected FAIL in test output, got: %s", badRes.TestOutput)
	}
}

func TestLinkWorktreeDependencies(t *testing.T) {
	repo := t.TempDir()
	wt := t.TempDir()
	for _, dir := range []string{
		filepath.Join(repo, "node_modules"),
		filepath.Join(repo, "packages", "domain", "node_modules"),
		filepath.Join(repo, "packages", "domain", "dist"),
		filepath.Join(repo, "apps", "api", "node_modules"),
		filepath.Join(wt, "packages", "domain"),
		filepath.Join(wt, "apps", "api"),
	} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	linkWorktreeDependencies(repo, wt)
	for _, rel := range []string{
		"node_modules",
		filepath.Join("packages", "domain", "node_modules"),
		filepath.Join("packages", "domain", "dist"),
		filepath.Join("apps", "api", "node_modules"),
	} {
		fi, err := os.Lstat(filepath.Join(wt, rel))
		if err != nil {
			t.Fatalf("expected symlink at %s: %v", rel, err)
		}
		if fi.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("%s is not a symlink", rel)
		}
	}
}

func TestRunAllowlistedTestRecoversShebanglessScript(t *testing.T) {
	binDir := t.TempDir()
	// Create a shebang-less POSIX sh script named "pnpm" (matching pnpm 11's shim).
	shimPath := filepath.Join(binDir, "pnpm")
	if err := os.WriteFile(shimPath, []byte("echo pnpm-shim-ok:$*\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	out, err := runAllowlistedTest(context.Background(), t.TempDir(), 10*time.Second, []string{"pnpm", "--filter", "@org/app", "test"})
	if err != nil {
		t.Fatalf("expected shebang-less shim to execute via POSIX sh fallback, got error: %v", err)
	}
	if !strings.Contains(out, "pnpm-shim-ok:--filter @org/app test") {
		t.Fatalf("unexpected shim output: %q", out)
	}
}

