package witness

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/analysis/compliance"
	"github.com/Autumn-27/artex/analysis/dedup"
	"github.com/Autumn-27/artex/analysis/orchestrator"
	"github.com/Autumn-27/artex/analysis/proof"
)

const (
	defaultSynthesizerMaxTokens = 32768
	defaultMaxCompileRetries    = 2
)

// TestabilityClassification captures the deterministic pre-classification of a
// deduplicated cluster before invoking the witness synthesizer LLM.
type TestabilityClassification struct {
	Testable          bool     `json:"testable"`
	Ecosystem         string   `json:"ecosystem,omitempty"`
	SuggestedTestPath string   `json:"suggested_test_path,omitempty"`
	SuggestedTestName string   `json:"suggested_test_name,omitempty"`
	SuggestedArgv     []string `json:"suggested_argv,omitempty"`
	Reason            string   `json:"reason,omitempty"`
}

// BatchVerifyConfig configures the automated 100%-finding defensive witness
// synthesis and execution loop.
type BatchVerifyConfig struct {
	RepoDir           string                    `json:"repo_dir"`
	ProjectName       string                    `json:"project_name,omitempty"`
	Clusters          []dedup.Cluster           `json:"clusters"`
	SeverityFilter    []string                  `json:"severity_filter,omitempty"` // empty = 100% of findings
	SynthesizerModel  *orchestrator.ModelSpec   `json:"synthesizer_model,omitempty"`
	Client            orchestrator.ChatCompleter `json:"-"`
	MaxCompileRetries int                       `json:"max_compile_retries,omitempty"`
	Concurrency       int                       `json:"concurrency,omitempty"`
	CheckpointDir     string                    `json:"checkpoint_dir,omitempty"`
	Resume            bool                      `json:"resume,omitempty"`
	TestTimeout       time.Duration             `json:"-"`
	OnProgress        func(completed, total int, item ClusterWitnessOutcome) `json:"-"`
}

// ClusterWitnessOutcome binds a deduplicated cluster to its deterministic
// WitnessResult, synthesis telemetry, and compile-retry count.
type ClusterWitnessOutcome struct {
	ClusterID      string        `json:"cluster_id"`
	Severity       string        `json:"severity"`
	CWE            string        `json:"cwe,omitempty"`
	FilePath       string        `json:"file_path"`
	Title          string        `json:"title"`
	Attempts       int           `json:"attempts"`
	LLMCalls       int           `json:"llm_calls"`
	CostUSD        float64       `json:"cost_usd"`
	Resumed        bool          `json:"resumed,omitempty"`
	Result         WitnessResult `json:"result"`
}

// BatchWitnessReport summarizes automated witness execution across 100% of
// evaluated clusters.
type BatchWitnessReport struct {
	RepoDir       string                  `json:"repo_dir"`
	TotalClusters int                     `json:"total_clusters"`
	Outcomes      []ClusterWitnessOutcome `json:"outcomes"`
	Summary       WitnessSummary          `json:"summary"`
	TotalLLMCalls int                     `json:"total_llm_calls"`
	TotalCostUSD  float64                 `json:"total_cost_usd"`
	DurationMs    int64                   `json:"duration_ms"`
}

var (
	nonIdentPattern     = regexp.MustCompile(`[^A-Za-z0-9]+`)
	vitestTestsOnlyHint = regexp.MustCompile(`include\s*:\s*\[[^\]]*tests/`)
)

// ClassifyClusterTestability inspects repoDir and cluster.FilePath to determine
// whether a pure isolated local unit/integration witness test can be executed,
// or whether the finding must be honestly reported as UNVERIFIABLE_NEEDS_ENV.
func ClassifyClusterTestability(repoDir string, cluster dedup.Cluster) TestabilityClassification {
	realRoot, err := resolveDir(repoDir)
	if err != nil {
		return TestabilityClassification{
			Testable: false,
			Reason:   fmt.Sprintf("repository directory inaccessible: %v", err),
		}
	}

	rel := filepath.ToSlash(filepath.Clean(strings.TrimSpace(cluster.FilePath)))
	rel = strings.TrimPrefix(rel, "./")
	if rel == "" || strings.HasPrefix(rel, "/") || strings.HasPrefix(rel, "../") {
		return TestabilityClassification{
			Testable: false,
			Reason:   fmt.Sprintf("invalid relative target file path %q", cluster.FilePath),
		}
	}

	ext := strings.ToLower(filepath.Ext(rel))
	base := strings.ToLower(filepath.Base(rel))
	safeID := sanitizeIdentifier(cluster.ClusterID)
	if safeID == "" {
		safeID = "Finding"
	}

	// Static infrastructure/config files have no direct unit-test runtime.
	switch ext {
	case ".sql", ".yaml", ".yml", ".toml", ".tf", ".hcl", ".proto", ".graphql", ".gql":
		return TestabilityClassification{
			Testable: false,
			Reason:   fmt.Sprintf("static configuration/schema file (%s) requires live infrastructure or runtime harness", ext),
		}
	}
	if base == "dockerfile" || strings.HasPrefix(base, "dockerfile.") || base == "makefile" {
		return TestabilityClassification{
			Testable: false,
			Reason:   fmt.Sprintf("build/container definition (%s) requires live container or build harness", base),
		}
	}

	// Go source files.
	if ext == ".go" {
		if _, lookErr := exec.LookPath("go"); lookErr != nil {
			return TestabilityClassification{
				Testable: false,
				Reason:   "go toolchain not available in execution environment",
			}
		}
		dir := filepath.ToSlash(filepath.Dir(rel))
		testName := "TestWitness_" + safeID
		testFile := fmt.Sprintf("witness_%s_test.go", strings.ToLower(safeID))
		pkgArg := "."
		if dir != "" && dir != "." {
			testFile = dir + "/" + testFile
			pkgArg = "./" + dir
		} else {
			pkgArg = "./"
		}
		// Never include ^ or $ regex anchors in -run (rejected by patch.ValidateTestCommand).
		return TestabilityClassification{
			Testable:          true,
			Ecosystem:         "go",
			SuggestedTestPath: testFile,
			SuggestedTestName: testName,
			SuggestedArgv:     []string{"go", "test", "-v", "-count=1", "-run", testName, pkgArg},
		}
	}

	// TypeScript / JavaScript files.
	if ext == ".ts" || ext == ".tsx" || ext == ".js" || ext == ".jsx" || ext == ".mjs" || ext == ".cjs" {
		pkgDir, hasTestScript := inspectNearestNodePackage(realRoot, rel)
		if !hasTestScript {
			return TestabilityClassification{
				Testable: false,
				Reason:   fmt.Sprintf("nearest package.json for %s has no local test script configured (requires browser or test harness setup)", rel),
			}
		}
		testExt := ".test.ts"
		if ext == ".js" || ext == ".jsx" || ext == ".mjs" || ext == ".cjs" {
			testExt = ".test.js"
		}
		testFile := chooseJSTestFilePath(realRoot, pkgDir, rel, safeID, testExt)
		eco, argv, derr := DetectTestRunner(realRoot, testFile)
		if derr != nil || len(argv) == 0 {
			return TestabilityClassification{
				Testable: false,
				Reason:   fmt.Sprintf("no local JS/TS test runner detected for %s", rel),
			}
		}
		if _, lookErr := exec.LookPath(argv[0]); lookErr != nil {
			return TestabilityClassification{
				Testable: false,
				Reason:   fmt.Sprintf("JS/TS test runner binary %q not available in environment", argv[0]),
			}
		}
		return TestabilityClassification{
			Testable:          true,
			Ecosystem:         eco,
			SuggestedTestPath: testFile,
			SuggestedTestName: "witness_" + strings.ToLower(safeID),
			SuggestedArgv:     argv,
		}
	}

	// Python files.
	if ext == ".py" {
		if _, lookErr := exec.LookPath("python3"); lookErr != nil {
			return TestabilityClassification{
				Testable: false,
				Reason:   "python3 runtime not available in execution environment",
			}
		}
		dir := filepath.ToSlash(filepath.Dir(rel))
		testFile := fmt.Sprintf("test_witness_%s.py", strings.ToLower(safeID))
		if dir != "" && dir != "." {
			testFile = dir + "/" + testFile
		}
		return TestabilityClassification{
			Testable:          true,
			Ecosystem:         "python",
			SuggestedTestPath: testFile,
			SuggestedTestName: "test_witness_" + strings.ToLower(safeID),
			SuggestedArgv:     []string{"python3", "-m", "pytest", "-q", testFile},
		}
	}

	// Fallback to DetectTestRunner for Rust, Java, etc.
	eco, argv, derr := DetectTestRunner(realRoot, rel)
	if derr != nil || len(argv) == 0 {
		return TestabilityClassification{
			Testable: false,
			Reason:   fmt.Sprintf("no isolated local unit-test runner available for %s", rel),
		}
	}
	if _, lookErr := exec.LookPath(argv[0]); lookErr != nil {
		return TestabilityClassification{
			Testable: false,
			Reason:   fmt.Sprintf("detected test runner %q not installed in environment", argv[0]),
		}
	}
	return TestabilityClassification{
		Testable:          false,
		Ecosystem:         eco,
		Reason:            fmt.Sprintf("automated witness synthesis for %s (%s) requires dedicated language test harness", ext, eco),
	}
}

func inspectNearestNodePackage(realRoot, relPath string) (pkgDir string, hasTestScript bool) {
	dir := filepath.Dir(filepath.Join(realRoot, filepath.FromSlash(relPath)))
	for {
		pkgPath := filepath.Join(dir, "package.json")
		if raw, err := os.ReadFile(pkgPath); err == nil {
			var pkg struct {
				Scripts map[string]string `json:"scripts"`
			}
			if json.Unmarshal(raw, &pkg) == nil {
				script := strings.TrimSpace(pkg.Scripts["test"])
				if script != "" && !strings.Contains(strings.ToLower(script), "no test specified") {
					relDir, _ := filepath.Rel(realRoot, dir)
					return filepath.ToSlash(relDir), true
				}
				// Keep checking parent workspace root only if current package has no test script.
				if dir == realRoot {
					return ".", false
				}
			}
		}
		if dir == realRoot || dir == filepath.Dir(dir) {
			break
		}
		dir = filepath.Dir(dir)
	}
	return ".", false
}

func chooseJSTestFilePath(realRoot, pkgDir, relPath, safeID, testExt string) string {
	baseName := fmt.Sprintf("witness_%s%s", strings.ToLower(safeID), testExt)
	// Inspect vitest.config.* inside pkgDir to honor tests/**/*.test.ts include patterns.
	pkgAbs := realRoot
	if pkgDir != "" && pkgDir != "." {
		pkgAbs = filepath.Join(realRoot, filepath.FromSlash(pkgDir))
	}
	for _, cfgName := range []string{"vitest.config.ts", "vitest.config.mts", "vitest.config.js", "vitest.config.mjs"} {
		if raw, err := os.ReadFile(filepath.Join(pkgAbs, cfgName)); err == nil {
			if vitestTestsOnlyHint.Match(raw) {
				if pkgDir != "" && pkgDir != "." {
					return pkgDir + "/tests/" + baseName
				}
				return "tests/" + baseName
			}
		}
	}
	// If a tests/ folder already exists inside the package, prefer placing witness tests there.
	if info, err := os.Stat(filepath.Join(pkgAbs, "tests")); err == nil && info.IsDir() {
		if pkgDir != "" && pkgDir != "." {
			return pkgDir + "/tests/" + baseName
		}
		return "tests/" + baseName
	}
	dir := filepath.ToSlash(filepath.Dir(relPath))
	if dir == "" || dir == "." {
		return baseName
	}
	return dir + "/" + baseName
}

const witnessSynthesisSystemPrompt = `You are a defensive Application Security engineer writing strictly defensive unit/integration witness tests for Artex-veritas.

GOAL:
Write ONE self-contained, local, deterministic defensive security assertion test that verifies whether the described vulnerability currently exists in the target file.
- The test MUST assert the EXPECTED SECURE INVARIANT so that:
  - On vulnerable (unpatched) code, the assertion FAILS cleanly (RED -> CONFIRMED).
  - On already-fixed or mitigated code, the assertion PASSES cleanly (GREEN -> DISMISSED_MITIGATED or VERIFIED_FIXED).
- NEVER write offensive exploits, shell payloads, reverse shells, or network calls to external hosts.
- NEVER modify production files. Only return the new test file contents.
- If the finding genuinely cannot be tested locally without an unavailable external service (e.g., live PostgreSQL server, live browser/DOM, external SaaS API with no mockable interface), set "unverifiable_needs_env": true and explain "missing_dependency".

Return ONLY valid JSON matching this schema:
{
  "unverifiable_needs_env": false,
  "missing_dependency": "",
  "test_file_path": "relative/path/to/witness_test.go",
  "test_code": "complete compilable test file content"
}`

type synthesizedWitnessResponse struct {
	UnverifiableNeedsEnv bool   `json:"unverifiable_needs_env"`
	MissingDependency    string `json:"missing_dependency"`
	TestFilePath         string `json:"test_file_path"`
	TestCode             string `json:"test_code"`
}

// RunBatchWitnessVerification iterates over 100% of cfg.Clusters (unless
// SeverityFilter is explicitly specified), classifies local testability,
// synthesizes and runs strictly defensive witness tests in isolated Git
// worktrees with up to MaxCompileRetries compile-fix retries, and returns a
// complete BatchWitnessReport with zero silently skipped findings.
func RunBatchWitnessVerification(ctx context.Context, cfg BatchVerifyConfig) (*BatchWitnessReport, error) {
	if strings.TrimSpace(cfg.RepoDir) == "" {
		return nil, errors.New("repo_dir is required")
	}
	realRoot, err := resolveDir(cfg.RepoDir)
	if err != nil {
		return nil, err
	}

	// Default synthesizer model: deepseek-flash (32768 max_tokens).
	var modelSpec orchestrator.ModelSpec
	if cfg.SynthesizerModel != nil {
		modelSpec = *cfg.SynthesizerModel
	} else {
		spec, rerr := orchestrator.ResolveModelSpec("deepseek-flash")
		if rerr != nil {
			return nil, rerr
		}
		spec.MaxTokens = defaultSynthesizerMaxTokens
		modelSpec = spec
	}
	if modelSpec.MaxTokens <= 0 {
		modelSpec.MaxTokens = defaultSynthesizerMaxTokens
	}

	client := cfg.Client
	if client == nil {
		client = orchestrator.NewOpenAICompatClient()
	}

	maxRetries := cfg.MaxCompileRetries
	if maxRetries <= 0 {
		maxRetries = defaultMaxCompileRetries
	}
	concurrency := cfg.Concurrency
	if concurrency <= 0 {
		concurrency = 2
	}
	if concurrency > 6 {
		concurrency = 6
	}
	testTimeout := cfg.TestTimeout
	if testTimeout <= 0 {
		testTimeout = 2 * time.Minute
	}

	if cfg.CheckpointDir != "" {
		if err := os.MkdirAll(cfg.CheckpointDir, 0o750); err != nil {
			return nil, fmt.Errorf("create witness checkpoint dir: %w", err)
		}
	}

	// Filter clusters ONLY if the caller explicitly requested specific severities.
	sevAllow := make(map[string]bool)
	for _, s := range cfg.SeverityFilter {
		if u := strings.ToUpper(strings.TrimSpace(s)); u != "" {
			sevAllow[u] = true
		}
	}
	targets := make([]dedup.Cluster, 0, len(cfg.Clusters))
	for _, cl := range cfg.Clusters {
		if len(sevAllow) > 0 && !sevAllow[strings.ToUpper(cl.Severity)] {
			continue
		}
		targets = append(targets, cl)
	}

	started := time.Now()
	outcomes := make([]ClusterWitnessOutcome, len(targets))
	if len(targets) == 0 {
		return &BatchWitnessReport{
			RepoDir:       realRoot,
			TotalClusters: 0,
			Outcomes:      outcomes,
			Summary:       WitnessSummary{},
			DurationMs:    time.Since(started).Milliseconds(),
		}, nil
	}

	type workItem struct {
		idx     int
		cluster dedup.Cluster
	}
	ch := make(chan workItem, len(targets))
	for i, cl := range targets {
		ch <- workItem{idx: i, cluster: cl}
	}
	close(ch)

	workerCount := concurrency
	if len(targets) < workerCount {
		workerCount = len(targets)
	}

	var (
		wg        sync.WaitGroup
		mu        sync.Mutex
		completed int
	)

	for w := 0; w < workerCount; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for item := range ch {
				out := verifySingleCluster(ctx, realRoot, item.cluster, modelSpec, client, maxRetries, testTimeout, cfg.CheckpointDir, cfg.Resume)
				mu.Lock()
				outcomes[item.idx] = out
				completed++
				cur := completed
				mu.Unlock()

				if cfg.OnProgress != nil {
					cfg.OnProgress(cur, len(targets), out)
				}
			}
		}()
	}
	wg.Wait()

	results := make([]WitnessResult, 0, len(outcomes))
	totalCalls := 0
	totalCost := 0.0
	for _, o := range outcomes {
		results = append(results, o.Result)
		totalCalls += o.LLMCalls
		totalCost += o.CostUSD
	}

	return &BatchWitnessReport{
		RepoDir:       realRoot,
		TotalClusters: len(targets),
		Outcomes:      outcomes,
		Summary:       SummarizeWitnessResults(results),
		TotalLLMCalls: totalCalls,
		TotalCostUSD:  math.Round(totalCost*1_000_000) / 1_000_000,
		DurationMs:    time.Since(started).Milliseconds(),
	}, nil
}

func verifySingleCluster(
	ctx context.Context,
	realRoot string,
	cl dedup.Cluster,
	modelSpec orchestrator.ModelSpec,
	client orchestrator.ChatCompleter,
	maxCompileRetries int,
	testTimeout time.Duration,
	checkpointDir string,
	resume bool,
) ClusterWitnessOutcome {
	cpPath := witnessCheckpointPath(checkpointDir, cl.ClusterID)
	if resume && cpPath != "" {
		if prev, ok := loadWitnessCheckpoint(cpPath); ok && prev.Result.Verdict != "" {
			prev.Resumed = true
			return prev
		}
	}

	outcome := ClusterWitnessOutcome{
		ClusterID: cl.ClusterID,
		Severity:  cl.Severity,
		CWE:       cl.CWE,
		FilePath:  cl.FilePath,
		Title:     cl.Title,
	}

	cls := ClassifyClusterTestability(realRoot, cl)
	if !cls.Testable {
		outcome.Result = buildUnverifiableResult(cl, cls.Ecosystem, cls.Reason)
		saveWitnessCheckpoint(cpPath, outcome)
		return outcome
	}

	snippet, pkgHint, err := readTargetContext(realRoot, cl.FilePath, cl.StartLine, cl.EndLine)
	if err != nil {
		outcome.Result = buildUnverifiableResult(cl, cls.Ecosystem, fmt.Sprintf("unable to read target file: %v", err))
		saveWitnessCheckpoint(cpPath, outcome)
		return outcome
	}

	basePrompt := buildSynthesisPrompt(cl, cls, pkgHint, snippet)
	messages := []orchestrator.ChatMessage{
		{Role: "system", Content: witnessSynthesisSystemPrompt},
		{Role: "user", Content: basePrompt},
	}

	var lastResult *WitnessResult
	for attempt := 0; attempt <= maxCompileRetries; attempt++ {
		outcome.Attempts = attempt + 1
		outcome.LLMCalls++

		resp, callErr := client.Complete(ctx, orchestrator.ChatRequest{
			Model:           modelSpec,
			Messages:        messages,
			MaxTokens:       modelSpec.MaxTokens,
			ReasoningEffort: modelSpec.ReasoningEffort,
			JSONMode:        true,
		})
		if callErr != nil {
			outcome.Result = buildNeedsReviewResult(cl, cls.Ecosystem, cls.SuggestedTestPath, fmt.Sprintf("witness synthesizer LLM call failed: %v", callErr))
			saveWitnessCheckpoint(cpPath, outcome)
			return outcome
		}
		outcome.CostUSD = math.Round((outcome.CostUSD+resp.CostUSD)*1_000_000) / 1_000_000

		if resp.ProviderFiltered {
			outcome.Result = buildNeedsReviewResult(cl, cls.Ecosystem, cls.SuggestedTestPath, fmt.Sprintf("synthesizer provider filtered request (%s)", resp.FinishReason))
			saveWitnessCheckpoint(cpPath, outcome)
			return outcome
		}

		synth, parseErr := parseSynthesizedWitness(resp.Content)
		if parseErr != nil {
			if attempt < maxCompileRetries {
				messages = append(messages,
					orchestrator.ChatMessage{Role: "assistant", Content: resp.Content},
					orchestrator.ChatMessage{Role: "user", Content: fmt.Sprintf("Your previous reply could not be parsed as valid JSON (%v). Return strictly valid JSON with test_file_path and test_code.", parseErr)},
				)
				continue
			}
			outcome.Result = buildNeedsReviewResult(cl, cls.Ecosystem, cls.SuggestedTestPath, fmt.Sprintf("failed to parse synthesized witness JSON: %v", parseErr))
			saveWitnessCheckpoint(cpPath, outcome)
			return outcome
		}

		if synth.UnverifiableNeedsEnv {
			reason := strings.TrimSpace(synth.MissingDependency)
			if reason == "" {
				reason = "requires external runtime or service unavailable in isolated local worktree"
			}
			outcome.Result = buildUnverifiableResult(cl, cls.Ecosystem, reason)
			saveWitnessCheckpoint(cpPath, outcome)
			return outcome
		}

		testPath := strings.TrimSpace(synth.TestFilePath)
		if testPath == "" {
			testPath = cls.SuggestedTestPath
		}
		if _, vErr := ValidateTestFilePath(testPath); vErr != nil {
			testPath = cls.SuggestedTestPath
		}

		if cls.Ecosystem == "go" && cls.SuggestedTestName != "" && !strings.Contains(synth.TestCode, "func "+cls.SuggestedTestName+"(") {
			if attempt < maxCompileRetries {
				messages = append(messages,
					orchestrator.ChatMessage{Role: "assistant", Content: resp.Content},
					orchestrator.ChatMessage{Role: "user", Content: fmt.Sprintf("Your Go witness test MUST define `func %s(t *testing.T)` so `go test -run %s` executes it. Return valid JSON only.", cls.SuggestedTestName, cls.SuggestedTestName)},
				)
				continue
			}
			outcome.Result = buildNeedsReviewResult(cl, cls.Ecosystem, testPath, fmt.Sprintf("synthesized Go test missing required function %s", cls.SuggestedTestName))
			saveWitnessCheckpoint(cpPath, outcome)
			return outcome
		}

		wRes, runErr := RunWitness(ctx, WitnessRequest{
			RepoDir:        realRoot,
			FindingRef:     cl.ClusterID,
			FindingTitle:   cl.Title,
			TargetFilePath: cl.FilePath,
			TestFilePath:   testPath,
			TestCode:       synth.TestCode,
			TestArgv:       cls.SuggestedArgv,
			Timeout:        testTimeout,
		})
		if runErr != nil {
			if attempt < maxCompileRetries {
				messages = append(messages,
					orchestrator.ChatMessage{Role: "assistant", Content: resp.Content},
					orchestrator.ChatMessage{Role: "user", Content: fmt.Sprintf("Witness validation/execution failed: %v. Fix the test file and return valid JSON.", runErr)},
				)
				continue
			}
			outcome.Result = buildNeedsReviewResult(cl, cls.Ecosystem, testPath, fmt.Sprintf("witness execution error: %v", runErr))
			saveWitnessCheckpoint(cpPath, outcome)
			return outcome
		}
		if wRes.BasePassed && (strings.Contains(wRes.BaseOutput, "testing: warning: no tests to run") || strings.Contains(wRes.BaseOutput, "[no test files]")) {
			wRes.BaseHarnessError = true
			wRes.BasePassed = false
			wRes.Verdict = VerdictNeedsReview
			wRes.VerdictReason = "test runner executed zero tests (no tests matched -run filter)"
		}
		lastResult = wRes

		// If clean verdict (CONFIRMED, DISMISSED_MITIGATED, VERIFIED_FIXED, PATCH_INEFFECTIVE), stop immediately.
		if !wRes.BaseHarnessError && wRes.Verdict != VerdictNeedsReview {
			outcome.Result = *wRes
			saveWitnessCheckpoint(cpPath, outcome)
			return outcome
		}

		// Compile/harness failure: feed compiler error back for up to maxCompileRetries.
		if attempt < maxCompileRetries {
			errOutput := wRes.BaseOutput
			if len(errOutput) > 4000 {
				errOutput = errOutput[:4000]
			}
			messages = append(messages,
				orchestrator.ChatMessage{Role: "assistant", Content: resp.Content},
				orchestrator.ChatMessage{Role: "user", Content: fmt.Sprintf(
					"The witness test failed to compile or run (harness error).\nCommand: %v\nOutput:\n%s\n\nFix the compilation/import/harness issue while preserving the exact defensive security assertion. Return valid JSON only.",
					wRes.TestCommand, errOutput,
				)},
			)
			continue
		}
	}

	if lastResult != nil {
		outcome.Result = *lastResult
	} else {
		outcome.Result = buildNeedsReviewResult(cl, cls.Ecosystem, cls.SuggestedTestPath, "witness verification exhausted compile retries")
	}
	saveWitnessCheckpoint(cpPath, outcome)
	return outcome
}

// BuildPostureFromBatch maps deduplicated clusters and their witness verdicts
// into compliance.EvaluatePosture, automatically excluding DISMISSED_MITIGATED
// and VERIFIED_FIXED findings from the release gate.
func BuildPostureFromBatch(
	projectName string,
	clusters []dedup.Cluster,
	report *BatchWitnessReport,
	sbom *compliance.SBOMSummary,
) *compliance.PostureReport {
	verdictByID := make(map[string]Verdict)
	if report != nil {
		for _, o := range report.Outcomes {
			verdictByID[o.ClusterID] = o.Result.Verdict
		}
	}
	issues := make([]compliance.IssueInput, 0, len(clusters))
	for _, cl := range clusters {
		v := string(verdictByID[cl.ClusterID])
		issues = append(issues, compliance.IssueInput{
			CWE:            cl.CWE,
			Severity:       strings.ToLower(cl.Severity),
			TriageStatus:   "open",
			WitnessVerdict: v,
		})
	}
	pol := compliance.DefaultGatePolicy()
	return compliance.EvaluatePosture(compliance.PostureInput{
		ProjectName: projectName,
		Issues:      issues,
		SBOM:        sbom,
		Policy:      &pol,
	})
}

// BuildExecutionProofFromPipeline wires audit telemetry, deduplicated findings,
// witness verification outcomes, ASVS compliance posture, and SBOM metadata into
// a tamper-evident signed ExecutionProofReport.
func BuildExecutionProofFromPipeline(
	ctx context.Context,
	auditRes *orchestrator.AuditRunResult,
	dedupRes *dedup.DeduplicateResult,
	witnessRep *BatchWitnessReport,
	posture *compliance.PostureReport,
	sbom *compliance.SBOMSummary,
) (*proof.ExecutionProofReport, error) {
	if auditRes == nil {
		return nil, errors.New("audit result is required")
	}
	claims := make([]proof.FindingClaim, 0)
	if dedupRes != nil {
		for _, cl := range dedupRes.Clusters {
			claims = append(claims, proof.FindingClaim{
				ID:           cl.ClusterID,
				Title:        cl.Title,
				FilePath:     cl.FilePath,
				StartLine:    cl.StartLine,
				CodeEvidence: cl.CodeEvidence,
			})
		}
	}

	models := make([]proof.ModelTelemetry, 0, len(auditRes.ModelSummaries))
	for _, ms := range auditRes.ModelSummaries {
		models = append(models, proof.ModelTelemetry{
			Provider:           ms.Provider,
			Model:              ms.Model,
			ReasoningEffort:    ms.ReasoningEffort,
			Calls:              ms.ShardsCompleted + ms.ShardsFiltered + ms.ShardsFailed,
			LatencyMs:          ms.LatencyMs,
			PromptTokens:       ms.PromptTokens,
			ThinkingTokens:     ms.ThinkingTokens,
			CompletionTokens:   ms.BilledOutputTokens,
			BilledOutputTokens: ms.BilledOutputTokens,
			EstimatedCostUSD:   ms.CostUSD,
		})
	}

	in := proof.ProofInput{
		ProjectName:        auditRes.ProjectName,
		RepoDir:            auditRes.RepoDir,
		SourceFilesAudited: auditRes.TotalAuditableFiles,
		Findings:           claims,
		Models:             models,
	}
	if witnessRep != nil {
		in.WitnessEvaluated = witnessRep.Summary.TotalEvaluated
		in.WitnessConfirmed = witnessRep.Summary.ConfirmedCount
		in.WitnessVerifiedFixed = witnessRep.Summary.VerifiedFixedCount
		in.WitnessDismissed = witnessRep.Summary.DismissedCount
		in.WitnessTruePositivePct = witnessRep.Summary.TruePositiveRatePct
	}
	if posture != nil {
		in.ComplianceScore = posture.OverallScore
		in.ComplianceGate = posture.Gate.Verdict
		in.ComplianceReportHash = posture.ReportSHA256
	}
	if sbom != nil {
		in.SBOMCount = 1
		in.SBOMComponentCount = sbom.ComponentCount
	}
	return proof.BuildExecutionProof(ctx, in), nil
}

func buildSynthesisPrompt(cl dedup.Cluster, cls TestabilityClassification, pkgHint, snippet string) string {
	return fmt.Sprintf(
		`Target finding to verify defensively:
- Cluster ID: %s
- Severity: %s
- CWE: %s
- File: %s (lines %d-%d)
- Title: %s
- Root Cause: %s
- Evidence: %s
- Suggested Test File Path: %s
- Required Test Function Name: %s
- Test Runner Command: %v
- Package / Environment Hint: %s

Target source excerpt (with line numbers):
%s

Write a minimal, compilable, strictly defensive test at %q (using test name %q for Go) that FAILS when the vulnerability is present and PASSES when it is fixed or mitigated.`,
		cl.ClusterID, cl.Severity, cl.CWE, cl.FilePath, cl.StartLine, cl.EndLine,
		cl.Title, cl.RootCause, cl.CodeEvidence,
		cls.SuggestedTestPath, cls.SuggestedTestName, cls.SuggestedArgv, pkgHint,
		snippet, cls.SuggestedTestPath, cls.SuggestedTestName,
	)
}

func readTargetContext(realRoot, relPath string, startLine, endLine int) (snippet string, pkgHint string, err error) {
	full := filepath.Join(realRoot, filepath.FromSlash(relPath))
	resolved, err := filepath.EvalSymlinks(full)
	if err != nil {
		return "", "", err
	}
	relCheck, err := filepath.Rel(realRoot, resolved)
	if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) || filepath.IsAbs(relCheck) {
		return "", "", errors.New("target file escapes repository root")
	}
	raw, err := os.ReadFile(resolved)
	if err != nil {
		return "", "", err
	}
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")

	// Extract Go package name or header context.
	for i := 0; i < len(lines) && i < 30; i++ {
		trimmed := strings.TrimSpace(lines[i])
		if strings.HasPrefix(trimmed, "package ") {
			pkgHint = trimmed
			break
		}
	}

	// Include file header (first 40 lines for imports/types) + finding window [start-40, end+60].
	var b strings.Builder
	headerEnd := 40
	if headerEnd > len(lines) {
		headerEnd = len(lines)
	}
	for i := 0; i < headerEnd; i++ {
		fmt.Fprintf(&b, "L%d: %s\n", i+1, lines[i])
	}

	winStart := startLine - 40
	if winStart < headerEnd+1 {
		winStart = headerEnd + 1
	}
	if endLine < startLine {
		endLine = startLine
	}
	winEnd := endLine + 60
	if winEnd > len(lines) {
		winEnd = len(lines)
	}
	if winStart <= winEnd {
		if winStart > headerEnd+1 {
			b.WriteString("...\n")
		}
		for i := winStart - 1; i < winEnd; i++ {
			fmt.Fprintf(&b, "L%d: %s\n", i+1, lines[i])
		}
	}
	return b.String(), pkgHint, nil
}

func parseSynthesizedWitness(raw string) (*synthesizedWitnessResponse, error) {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "```") {
		if idx := strings.Index(s, "\n"); idx >= 0 {
			s = s[idx+1:]
		}
		if end := strings.LastIndex(s, "```"); end >= 0 {
			s = s[:end]
		}
		s = strings.TrimSpace(s)
	}
	if !strings.HasPrefix(s, "{") {
		if first, last := strings.Index(s, "{"), strings.LastIndex(s, "}"); first >= 0 && last > first {
			s = s[first : last+1]
		}
	}
	var out synthesizedWitnessResponse
	if err := json.Unmarshal([]byte(s), &out); err != nil {
		return nil, err
	}
	if !out.UnverifiableNeedsEnv && strings.TrimSpace(out.TestCode) == "" {
		return nil, errors.New("empty test_code in synthesizer response")
	}
	return &out, nil
}

func buildUnverifiableResult(cl dedup.Cluster, eco, reason string) WitnessResult {
	res := WitnessResult{
		FindingRef:     cl.ClusterID,
		FindingTitle:   cl.Title,
		TargetFilePath: cl.FilePath,
		Ecosystem:      eco,
		Verdict:        VerdictUnverifiableNeedsEnv,
		VerdictReason:  reason,
	}
	res.WitnessSHA256 = hashWitnessResult(res)
	return res
}

func buildNeedsReviewResult(cl dedup.Cluster, eco, testPath, reason string) WitnessResult {
	res := WitnessResult{
		FindingRef:     cl.ClusterID,
		FindingTitle:   cl.Title,
		TargetFilePath: cl.FilePath,
		TestFilePath:   testPath,
		Ecosystem:      eco,
		Verdict:        VerdictNeedsReview,
		VerdictReason:  reason,
	}
	res.WitnessSHA256 = hashWitnessResult(res)
	return res
}

func hashWitnessResult(r WitnessResult) string {
	copyRes := r
	copyRes.WitnessSHA256 = ""
	raw, _ := json.Marshal(copyRes)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func sanitizeIdentifier(s string) string {
	clean := nonIdentPattern.ReplaceAllString(strings.TrimSpace(s), "_")
	clean = strings.Trim(clean, "_")
	if len(clean) > 40 {
		clean = clean[:40]
	}
	return clean
}

func witnessCheckpointPath(dir, clusterID string) string {
	if strings.TrimSpace(dir) == "" {
		return ""
	}
	return filepath.Join(dir, "witness_"+sanitizeIdentifier(clusterID)+".json")
}

func loadWitnessCheckpoint(path string) (ClusterWitnessOutcome, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ClusterWitnessOutcome{}, false
	}
	var out ClusterWitnessOutcome
	if err := json.Unmarshal(raw, &out); err != nil {
		return ClusterWitnessOutcome{}, false
	}
	return out, true
}

func saveWitnessCheckpoint(path string, out ClusterWitnessOutcome) {
	if path == "" {
		return
	}
	raw, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".artex-wcp-*.tmp")
	if err != nil {
		return
	}
	tmp := f.Name()
	if _, err := f.Write(raw); err != nil {
		f.Close()
		_ = os.Remove(tmp)
		return
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return
	}
	_ = os.Chmod(tmp, 0o600)
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
	}
}
