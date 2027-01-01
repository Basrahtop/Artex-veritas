package witness

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestValidateTestFilePathSafety(t *testing.T) {
	good := []string{
		"auth/origin_test.go",
		"apps/api/src/routes/auth.test.ts",
		"tests/test_idor.py",
		"src/lib/check.spec.ts",
	}
	for _, p := range good {
		if _, err := ValidateTestFilePath(p); err != nil {
			t.Errorf("expected valid test file path %q, got error: %v", p, err)
		}
	}
	bad := []string{
		"",
		"/etc/passwd",
		"../outside_test.go",
		".git/hooks/pre-commit_test.go",
		".github/workflows/ci_test.go",
		"apps/api/src/routes/auth.ts", // production source file, not a test file
	}
	for _, p := range bad {
		if _, err := ValidateTestFilePath(p); err == nil {
			t.Errorf("expected rejection for unsafe/non-test path %q", p)
		}
	}
}

func TestDetectTestRunnerRepoAgnostic(t *testing.T) {
	// 1. Go repo
	goRepo := t.TempDir()
	_ = os.WriteFile(filepath.Join(goRepo, "go.mod"), []byte("module example.com/svc\n\ngo 1.22\n"), 0o644)
	eco, argv, err := DetectTestRunner(goRepo, "pkg/auth/origin_test.go")
	if err != nil || eco != "go" || len(argv) < 3 || argv[0] != "go" || argv[3] != "./pkg/auth" {
		t.Fatalf("go detection failed: eco=%q argv=%v err=%v", eco, argv, err)
	}

	// 2. pnpm monorepo (arbitrary org/app names)
	mono := t.TempDir()
	_ = os.WriteFile(filepath.Join(mono, "pnpm-workspace.yaml"), []byte("packages:\n  - 'services/*'\n"), 0o644)
	_ = os.MkdirAll(filepath.Join(mono, "services", "payments", "src"), 0o755)
	_ = os.WriteFile(filepath.Join(mono, "services", "payments", "package.json"), []byte(`{"name":"@acme/payments"}`), 0o644)
	eco, argv, err = DetectTestRunner(mono, "services/payments/src/refund.test.ts")
	if err != nil || eco != "pnpm-monorepo" || len(argv) != 4 || argv[2] != "@acme/payments" {
		t.Fatalf("pnpm monorepo detection failed: eco=%q argv=%v err=%v", eco, argv, err)
	}

	// 3. Python pytest repo
	pyRepo := t.TempDir()
	_ = os.WriteFile(filepath.Join(pyRepo, "pyproject.toml"), []byte("[project]\nname='svc'\n"), 0o644)
	eco, argv, err = DetectTestRunner(pyRepo, "tests/test_access.py")
	if err != nil || eco != "python" || len(argv) < 4 || argv[0] != "python3" {
		t.Fatalf("python detection failed: eco=%q argv=%v err=%v", eco, argv, err)
	}
}

func TestRunWitnessRedToGreenAndDismissalOnIsolatedGitRepo(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	repo := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-b", "main")
	runGit("config", "user.email", "test@example.com")
	runGit("config", "user.name", "Tester")

	_ = os.WriteFile(filepath.Join(repo, "go.mod"), []byte("module example.com/guard\n\ngo 1.22\n"), 0o644)
	_ = os.WriteFile(filepath.Join(repo, "origin.go"), []byte(`package guard

func IsAllowedOrigin(origin, expected string) bool {
	// Buggy: allows any non-empty origin!
	return origin != ""
}
`), 0o644)
	runGit("add", ".")
	runGit("commit", "-m", "initial")

	witnessCode := `package guard

import "testing"

func TestRejectCrossOrigin(t *testing.T) {
	if IsAllowedOrigin("https://untrusted.example", "https://app.example") {
		t.Fatal("expected cross-origin request to be rejected")
	}
}
`
	// 1. Unpatched run -> RED -> CONFIRMED
	res1, err := RunWitness(context.Background(), WitnessRequest{
		RepoDir:      repo,
		FindingRef:   "F-01",
		FindingTitle: "Origin check accepts untrusted origins",
		TestFilePath: "origin_witness_test.go",
		TestCode:     witnessCode,
	})
	if err != nil {
		t.Fatalf("RunWitness unpatched: %v", err)
	}
	if res1.Verdict != VerdictConfirmed || res1.BasePassed || res1.WitnessSHA256 == "" {
		t.Fatalf("expected CONFIRMED verdict on unpatched code, got %+v", res1)
	}
	// Verify base repository was NEVER mutated (witness test file must NOT exist in repo).
	if _, err := os.Stat(filepath.Join(repo, "origin_witness_test.go")); !os.IsNotExist(err) {
		t.Fatalf("witness leaked test file into base repository!")
	}

	// 2. Red -> Green run with candidate fix -> VERIFIED_FIXED
	fixDiff := `--- a/origin.go
+++ b/origin.go
@@ -1,6 +1,5 @@
 package guard
 
 func IsAllowedOrigin(origin, expected string) bool {
-	// Buggy: allows any non-empty origin!
-	return origin != ""
+	return origin != "" && origin == expected
 }
`
	res2, err := RunWitness(context.Background(), WitnessRequest{
		RepoDir:      repo,
		FindingRef:   "F-01",
		FindingTitle: "Origin check accepts untrusted origins",
		TestFilePath: "origin_witness_test.go",
		TestCode:     witnessCode,
		UnifiedDiff:  fixDiff,
	})
	if err != nil {
		t.Fatalf("RunWitness patched: %v", err)
	}
	if res2.Verdict != VerdictVerifiedFixed || res2.BasePassed || !res2.PatchApplied || !res2.PatchedPassed {
		t.Fatalf("expected VERIFIED_FIXED Red->Green verdict, got %+v", res2)
	}

	// 3. False-positive check: assertion that ALREADY passes on unpatched code -> DISMISSED_MITIGATED
	fpCode := `package guard

import "testing"

func TestRejectEmptyOrigin(t *testing.T) {
	if IsAllowedOrigin("", "https://app.example") {
		t.Fatal("expected empty origin to be rejected")
	}
}
`
	res3, err := RunWitness(context.Background(), WitnessRequest{
		RepoDir:      repo,
		FindingRef:   "F-FP",
		FindingTitle: "Empty origin accepted (false positive)",
		TestFilePath: "empty_origin_witness_test.go",
		TestCode:     fpCode,
	})
	if err != nil {
		t.Fatalf("RunWitness false positive: %v", err)
	}
	if res3.Verdict != VerdictDismissedMitigated || !res3.BasePassed {
		t.Fatalf("expected DISMISSED_MITIGATED verdict, got %+v", res3)
	}

	// 4. Summary aggregation
	sum := SummarizeWitnessResults([]WitnessResult{*res1, *res2, *res3})
	if sum.TotalEvaluated != 3 || sum.ConfirmedCount != 1 || sum.VerifiedFixedCount != 1 || sum.DismissedCount != 1 {
		t.Fatalf("unexpected witness summary: %+v", sum)
	}
	if sum.TruePositiveRatePct != 66.7 {
		t.Fatalf("expected 66.7%% true positive rate, got %.1f%%", sum.TruePositiveRatePct)
	}
}
