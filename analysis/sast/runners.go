package sast

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/security/policy"
	"github.com/Autumn-27/artex/security/sandbox"
)

const defaultScanTimeout = 5 * time.Minute

type analyzerSpec struct {
	id          string
	name        string
	binary      string
	versionArgs []string
	languages   []string
	outputMode  string
	description string
}

var supportedAnalyzers = []analyzerSpec{
	{
		id: "semgrep", name: "Semgrep", binary: "semgrep",
		versionArgs: []string{"--version"},
		languages:   []string{"go", "python", "javascript", "typescript", "java", "c", "cpp", "rust", "php", "ruby", "terraform", "yaml"},
		outputMode:  "sarif",
		description: "Multi-language semantic SAST & data-flow rules emitting SARIF 2.1.0.",
	},
	{
		id: "codeql", name: "CodeQL", binary: "codeql",
		versionArgs: []string{"version", "--format=terse"},
		languages:   []string{"go", "python", "javascript", "typescript", "java", "c", "cpp", "csharp", "ruby"},
		outputMode:  "sarif",
		description: "Deep interprocedural data-flow & taint analysis emitting SARIF 2.1.0.",
	},
	{
		id: "gosec", name: "gosec", binary: "gosec",
		versionArgs: []string{"-version"},
		languages:   []string{"go"},
		outputMode:  "sarif",
		description: "Go AST security analyzer with CWE mappings and SARIF output.",
	},
	{
		id: "bandit", name: "Bandit", binary: "bandit",
		versionArgs: []string{"--version"},
		languages:   []string{"python"},
		outputMode:  "json",
		description: "Python AST security analyzer covering injection, crypto, and deserialization CWEs.",
	},
	{
		id: "cppcheck", name: "Cppcheck", binary: "cppcheck",
		versionArgs: []string{"--version"},
		languages:   []string{"c", "cpp"},
		outputMode:  "xml",
		description: "C/C++ static analyzer for memory safety, buffer overflows, null derefs, and lifetimes.",
	},
	{
		id: "clang-tidy", name: "clang-tidy", binary: "clang-tidy",
		versionArgs: []string{"--version"},
		languages:   []string{"c", "cpp"},
		outputMode:  "text",
		description: "LLVM Clang-based C/C++ static analyzer (bugprone, security, cert, clang-analyzer checks).",
	},
	{
		id: "trivy", name: "Trivy", binary: "trivy",
		versionArgs: []string{"--version"},
		languages:   []string{"iac", "dependencies", "secrets", "docker", "k8s"},
		outputMode:  "sarif",
		description: "Filesystem vulnerability, IaC misconfiguration, and secret scanner emitting SARIF.",
	},
}

// DetectAnalyzers probes all supported enterprise SAST tools on PATH without
// executing untrusted targets or leaking environment secrets.
func DetectAnalyzers(ctx context.Context) []AnalyzerInfo {
	out := make([]AnalyzerInfo, 0, len(supportedAnalyzers))
	for _, spec := range supportedAnalyzers {
		info := AnalyzerInfo{
			ID:          spec.id,
			Name:        spec.name,
			Languages:   spec.languages,
			OutputMode:  spec.outputMode,
			Description: spec.description,
		}
		bin, err := exec.LookPath(spec.binary)
		if err == nil {
			info.Installed = true
			info.BinaryPath = bin
			info.Version = probeVersion(ctx, bin, spec.versionArgs)
		}
		out = append(out, info)
	}
	return out
}

func probeVersion(ctx context.Context, bin string, args []string) string {
	pctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(pctx, bin, args...)
	cmd.Env = cleanExecEnv()
	raw, err := cmd.CombinedOutput()
	if err != nil && len(raw) == 0 {
		return ""
	}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			if len(line) > 120 {
				return line[:120]
			}
			return line
		}
	}
	return ""
}

func cleanExecEnv() []string {
	raw := os.Environ()
	env := make([]string, 0, len(raw)+2)
	for _, kv := range raw {
		i := strings.IndexByte(kv, '=')
		if i > 0 && policy.IsSecretEnvName(kv[:i]) {
			continue
		}
		env = append(env, kv)
	}
	env = append(env, "SEMGREP_SEND_METRICS=off", "DO_NOT_TRACK=1")
	return env
}

// RunScan executes the selected (or auto-detected applicable) static analyzers
// against TargetDir, normalizes every result into unified CWE-tagged Issues,
// deduplicates across tools, and screens output for prompt-injection taint.
func RunScan(ctx context.Context, opts ScanOptions) (*ScanResult, error) {
	targetDir, err := validateTargetDir(opts.TargetDir)
	if err != nil {
		return nil, err
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultScanTimeout
	}
	maxIssues := opts.MaxIssues
	if maxIssues <= 0 || maxIssues > MaxIssuesPerScan {
		maxIssues = MaxIssuesPerScan
	}

	langs := detectRepoLanguages(targetDir)
	selected := selectAnalyzers(ctx, opts.Analyzers, langs)

	res := &ScanResult{
		TargetDir: targetDir,
		StartedAt: time.Now().UTC(),
		Issues:    []Issue{},
	}

	seen := map[string]bool{}
	for _, id := range selected {
		runStart := time.Now()
		run := AnalyzerRun{Analyzer: id}
		issues, skippedReason, runErr := runSingleAnalyzer(ctx, id, targetDir, opts, timeout)
		run.DurationMs = time.Since(runStart).Milliseconds()
		switch {
		case skippedReason != "":
			run.Status = "skipped"
			run.Error = skippedReason
		case runErr != nil && len(issues) == 0:
			run.Status = "failed"
			run.Error = truncateText(runErr.Error(), 600)
		default:
			run.Status = "succeeded"
			if runErr != nil {
				run.Error = truncateText(runErr.Error(), 400)
			}
			added := 0
			for _, iss := range issues {
				if len(res.Issues) >= maxIssues {
					break
				}
				if seen[iss.Fingerprint] {
					continue
				}
				seen[iss.Fingerprint] = true
				res.Issues = append(res.Issues, iss)
				added++
			}
			run.IssueCount = added
		}
		res.AnalyzerRuns = append(res.AnalyzerRuns, run)
	}

	sortIssues(res.Issues)
	res.CompletedAt = time.Now().UTC()
	res.Summary = BuildSummary(res.Issues)
	return res, nil
}

func validateTargetDir(dir string) (string, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return "", errors.New("target_dir is required")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", fmt.Errorf("resolve target_dir: %w", err)
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", fmt.Errorf("target_dir inaccessible: %w", err)
	}
	st, err := os.Stat(real)
	if err != nil || !st.IsDir() {
		return "", errors.New("target_dir must be an existing directory")
	}
	return real, nil
}

func detectRepoLanguages(root string) map[string]bool {
	langs := map[string]bool{"iac": true}
	const maxWalk = 3000
	visited := 0
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "node_modules" || name == "vendor" || name == ".venv" || name == "dist" || name == "build" {
				return filepath.SkipDir
			}
			return nil
		}
		visited++
		if visited > maxWalk {
			return filepath.SkipAll
		}
		switch strings.ToLower(filepath.Ext(d.Name())) {
		case ".go":
			langs["go"] = true
		case ".py":
			langs["python"] = true
		case ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp":
			langs["c"] = true
			langs["cpp"] = true
		case ".js", ".jsx", ".mjs", ".cjs":
			langs["javascript"] = true
		case ".ts", ".tsx":
			langs["typescript"] = true
		case ".java":
			langs["java"] = true
		case ".rs":
			langs["rust"] = true
		case ".rb":
			langs["ruby"] = true
		case ".php":
			langs["php"] = true
		case ".cs":
			langs["csharp"] = true
		case ".tf", ".yaml", ".yml":
			langs["yaml"] = true
		}
		return nil
	})
	return langs
}

func selectAnalyzers(ctx context.Context, requested []string, langs map[string]bool) []string {
	if len(requested) > 0 {
		out := make([]string, 0, len(requested))
		seen := map[string]bool{}
		for _, r := range requested {
			id := strings.ToLower(strings.TrimSpace(r))
			if id == "" || seen[id] {
				continue
			}
			seen[id] = true
			out = append(out, id)
		}
		return out
	}
	installed := DetectAnalyzers(ctx)
	var out []string
	for _, info := range installed {
		if !info.Installed {
			continue
		}
		// CodeQL requires a prebuilt DB or explicit opt-in because DB creation is heavy.
		if info.ID == "codeql" {
			continue
		}
		for _, l := range info.Languages {
			if langs[l] {
				out = append(out, info.ID)
				break
			}
		}
	}
	return out
}

func runSingleAnalyzer(ctx context.Context, id, targetDir string, opts ScanOptions, timeout time.Duration) ([]Issue, string, error) {
	bin, err := exec.LookPath(id)
	if err != nil {
		return nil, fmt.Sprintf("%s not installed on PATH", id), nil
	}
	switch id {
	case "semgrep":
		return runSemgrep(ctx, bin, targetDir, timeout)
	case "gosec":
		return runGosec(ctx, bin, targetDir, timeout)
	case "bandit":
		return runBandit(ctx, bin, targetDir, timeout)
	case "cppcheck":
		return runCppcheck(ctx, bin, targetDir, timeout)
	case "clang-tidy":
		return runClangTidy(ctx, bin, targetDir, timeout)
	case "trivy":
		return runTrivy(ctx, bin, targetDir, timeout)
	case "codeql":
		return runCodeQL(ctx, bin, targetDir, opts, timeout)
	default:
		return nil, fmt.Sprintf("unsupported analyzer %q", id), nil
	}
}

func runSandboxedCmd(ctx context.Context, targetDir string, timeout time.Duration, argv ...string) (string, error) {
	return sandbox.Run(ctx, sandbox.Request{
		WorkingDir: targetDir,
		Env:        cleanExecEnv(),
		Timeout:    timeout,
		Argv:       argv,
	})
}

func runSemgrep(ctx context.Context, bin, targetDir string, timeout time.Duration) ([]Issue, string, error) {
	out, err := runSandboxedCmd(ctx, targetDir, timeout,
		bin, "scan", "--config", "auto", "--sarif", "--quiet", "--metrics=off", "--no-git-ignore", targetDir)
	raw := extractJSONObject(out)
	if len(raw) == 0 {
		return nil, "", fmt.Errorf("semgrep produced no SARIF output: %v", err)
	}
	issues, perr := ParseSARIF(raw, "semgrep")
	if perr != nil {
		return nil, "", perr
	}
	return normalizeIssuePaths(issues, targetDir), "", nil
}

func runGosec(ctx context.Context, bin, targetDir string, timeout time.Duration) ([]Issue, string, error) {
	out, err := runSandboxedCmd(ctx, targetDir, timeout,
		bin, "-fmt=sarif", "-no-fail", "-quiet", "./...")
	raw := extractJSONObject(out)
	if len(raw) == 0 {
		return nil, "", fmt.Errorf("gosec produced no SARIF output: %v", err)
	}
	issues, perr := ParseSARIF(raw, "gosec")
	if perr != nil {
		return nil, "", perr
	}
	return normalizeIssuePaths(issues, targetDir), "", nil
}

func runTrivy(ctx context.Context, bin, targetDir string, timeout time.Duration) ([]Issue, string, error) {
	out, err := runSandboxedCmd(ctx, targetDir, timeout,
		bin, "fs", "--format", "sarif", "--scanners", "vuln,misconfig,secret", "--quiet", targetDir)
	raw := extractJSONObject(out)
	if len(raw) == 0 {
		return nil, "", fmt.Errorf("trivy produced no SARIF output: %v", err)
	}
	issues, perr := ParseSARIF(raw, "trivy")
	if perr != nil {
		return nil, "", perr
	}
	return normalizeIssuePaths(issues, targetDir), "", nil
}

func runCodeQL(ctx context.Context, bin, targetDir string, opts ScanOptions, timeout time.Duration) ([]Issue, string, error) {
	dbPath := strings.TrimSpace(opts.CodeQLDB)
	if dbPath == "" {
		return nil, "codeql requires an existing codeql_db path", nil
	}
	absDB, err := filepath.Abs(dbPath)
	if err != nil {
		return nil, "", err
	}
	if st, err := os.Stat(absDB); err != nil || !st.IsDir() {
		return nil, "", fmt.Errorf("codeql_db directory not found: %s", absDB)
	}
	tmpDir, err := os.MkdirTemp("", "artex-codeql-*")
	if err != nil {
		return nil, "", fmt.Errorf("create temp sarif dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)
	tmpSarif := filepath.Join(tmpDir, "results.sarif")
	_, runErr := runSandboxedCmd(ctx, targetDir, timeout,
		bin, "database", "analyze", absDB, "--format=sarif-latest", "--output", tmpSarif)
	raw, readErr := os.ReadFile(tmpSarif)
	if readErr != nil {
		return nil, "", fmt.Errorf("codeql analyze failed: %v (%v)", runErr, readErr)
	}
	issues, perr := ParseSARIF(raw, "codeql")
	if perr != nil {
		return nil, "", perr
	}
	return normalizeIssuePaths(issues, targetDir), "", nil
}

// banditReport represents Bandit's native JSON output format.
type banditReport struct {
	Results []struct {
		Filename        string `json:"filename"`
		LineNumber      int    `json:"line_number"`
		EndColOffset    int    `json:"end_col_offset"`
		ColOffset       int    `json:"col_offset"`
		IssueSeverity   string `json:"issue_severity"`
		IssueConfidence string `json:"issue_confidence"`
		IssueText       string `json:"issue_text"`
		TestID          string `json:"test_id"`
		TestName        string `json:"test_name"`
		Code            string `json:"code"`
		MoreInfo        string `json:"more_info"`
		IssueCWE        struct {
			ID int `json:"id"`
		} `json:"issue_cwe"`
	} `json:"results"`
}

func runBandit(ctx context.Context, bin, targetDir string, timeout time.Duration) ([]Issue, string, error) {
	out, err := runSandboxedCmd(ctx, targetDir, timeout,
		bin, "-r", targetDir, "-f", "json", "-q")
	raw := extractJSONObject(out)
	if len(raw) == 0 {
		return nil, "", fmt.Errorf("bandit produced no JSON output: %v", err)
	}
	issues, perr := ParseBanditJSON(raw)
	if perr != nil {
		return nil, "", perr
	}
	return normalizeIssuePaths(issues, targetDir), "", nil
}

// ParseBanditJSON parses Bandit's JSON output into unified Issues.
func ParseBanditJSON(raw []byte) ([]Issue, error) {
	if len(raw) > MaxSARIFBytes {
		return nil, fmt.Errorf("bandit payload exceeds %d byte limit", MaxSARIFBytes)
	}
	var rep banditReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		return nil, fmt.Errorf("invalid bandit JSON: %w", err)
	}
	out := make([]Issue, 0, len(rep.Results))
	seen := map[string]bool{}
	for _, r := range rep.Results {
		if len(out) >= MaxIssuesPerScan {
			break
		}
		cwe := ""
		var cwes []string
		if r.IssueCWE.ID > 0 {
			cwe = fmt.Sprintf("CWE-%d", r.IssueCWE.ID)
			cwes = []string{cwe}
		}
		fp := ComputeFingerprint("bandit", r.TestID, sanitizeArtifactURI(r.Filename), r.LineNumber, cwe)
		if seen[fp] {
			continue
		}
		seen[fp] = true
		iss := Issue{
			Fingerprint: fp,
			Tool:        "bandit",
			RuleID:      r.TestID,
			RuleName:    r.TestName,
			CWE:         cwe,
			CWEList:     cwes,
			Severity:    NormalizeSeverity(r.IssueSeverity, 0),
			Confidence:  strings.ToLower(strings.TrimSpace(r.IssueConfidence)),
			FilePath:    sanitizeArtifactURI(r.Filename),
			StartLine:   max(r.LineNumber, 0),
			StartCol:    max(r.ColOffset, 0),
			EndCol:      max(r.EndColOffset, 0),
			Message:     truncateText(strings.TrimSpace(r.IssueText), 2000),
			Snippet:     truncateText(strings.TrimSpace(r.Code), 2000),
			HelpURI:     strings.TrimSpace(r.MoreInfo),
		}
		applyTaintCheck(&iss)
		out = append(out, iss)
	}
	sortIssues(out)
	return out, nil
}

// cppcheckResults parses Cppcheck XML v2 diagnostic output.
type cppcheckResults struct {
	Errors struct {
		Error []struct {
			ID       string `xml:"id,attr"`
			Severity string `xml:"severity,attr"`
			Msg      string `xml:"msg,attr"`
			Verbose  string `xml:"verbose,attr"`
			CWE      string `xml:"cwe,attr"`
			Location []struct {
				File   string `xml:"file,attr"`
				Line   int    `xml:"line,attr"`
				Column int    `xml:"column,attr"`
				Info   string `xml:"info,attr"`
			} `xml:"location"`
		} `xml:"error"`
	} `xml:"errors"`
}

func runCppcheck(ctx context.Context, bin, targetDir string, timeout time.Duration) ([]Issue, string, error) {
	out, err := runSandboxedCmd(ctx, targetDir, timeout,
		bin, "--enable=warning,security,portability,performance", "--xml", "--xml-version=2", "--quiet", targetDir)
	start := strings.Index(out, "<?xml")
	if start < 0 {
		start = strings.Index(out, "<results")
	}
	if start < 0 {
		return nil, "", fmt.Errorf("cppcheck produced no XML output: %v", err)
	}
	issues, perr := ParseCppcheckXML([]byte(out[start:]))
	if perr != nil {
		return nil, "", perr
	}
	return normalizeIssuePaths(issues, targetDir), "", nil
}

// ParseCppcheckXML parses Cppcheck XML v2 reports into unified CWE-tagged Issues.
func ParseCppcheckXML(raw []byte) ([]Issue, error) {
	if len(raw) > MaxSARIFBytes {
		return nil, fmt.Errorf("cppcheck XML exceeds %d byte limit", MaxSARIFBytes)
	}
	var doc cppcheckResults
	if err := xml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("invalid cppcheck XML: %w", err)
	}
	out := make([]Issue, 0, len(doc.Errors.Error))
	seen := map[string]bool{}
	for _, e := range doc.Errors.Error {
		if len(out) >= MaxIssuesPerScan {
			break
		}
		var filePath string
		var startLine, startCol int
		var flow []FlowStep
		if len(e.Location) > 0 {
			filePath = sanitizeArtifactURI(e.Location[0].File)
			startLine = max(e.Location[0].Line, 0)
			startCol = max(e.Location[0].Column, 0)
			if len(e.Location) > 1 {
				for idx, loc := range e.Location {
					flow = append(flow, FlowStep{
						Step:      idx + 1,
						FilePath:  sanitizeArtifactURI(loc.File),
						StartLine: max(loc.Line, 0),
						StartCol:  max(loc.Column, 0),
						Message:   truncateText(strings.TrimSpace(loc.Info), 400),
					})
				}
			}
		}
		var cwes []string
		if n, err := strconv.Atoi(strings.TrimSpace(e.CWE)); err == nil && n > 0 {
			cwes = []string{fmt.Sprintf("CWE-%d", n)}
		}
		cwe := ""
		if len(cwes) > 0 {
			cwe = cwes[0]
		}
		msg := strings.TrimSpace(e.Verbose)
		if msg == "" {
			msg = strings.TrimSpace(e.Msg)
		}
		fp := ComputeFingerprint("cppcheck", e.ID, filePath, startLine, cwe)
		if seen[fp] {
			continue
		}
		seen[fp] = true
		iss := Issue{
			Fingerprint: fp,
			Tool:        "cppcheck",
			RuleID:      strings.TrimSpace(e.ID),
			CWE:         cwe,
			CWEList:     cwes,
			Severity:    NormalizeSeverity(e.Severity, 0),
			FilePath:    filePath,
			StartLine:   startLine,
			StartCol:    startCol,
			Message:     truncateText(msg, 2000),
			DataFlow:    flow,
		}
		applyTaintCheck(&iss)
		out = append(out, iss)
	}
	sortIssues(out)
	return out, nil
}

var clangTidyDiagRe = regexp.MustCompile(`^([^:\n]+):(\d+):(\d+):\s+(warning|error|note):\s+(.+?)\s+\[([^\]]+)\]$`)

func runClangTidy(ctx context.Context, bin, targetDir string, timeout time.Duration) ([]Issue, string, error) {
	var files []string
	_ = filepath.WalkDir(targetDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			if d != nil && d.IsDir() && (d.Name() == ".git" || d.Name() == "build" || d.Name() == "vendor") {
				return filepath.SkipDir
			}
			return nil
		}
		switch strings.ToLower(filepath.Ext(d.Name())) {
		case ".c", ".cc", ".cpp", ".cxx":
			files = append(files, path)
			if len(files) >= 100 {
				return filepath.SkipAll
			}
		}
		return nil
	})
	if len(files) == 0 {
		return nil, "no C/C++ translation units found", nil
	}
	args := []string{bin, "-checks=-*,clang-analyzer-*,bugprone-*,cert-*,security-*"}
	args = append(args, files...)
	args = append(args, "--")
	out, _ := runSandboxedCmd(ctx, targetDir, timeout, args...)
	issues := ParseClangTidyOutput(out)
	return normalizeIssuePaths(issues, targetDir), "", nil
}

// ParseClangTidyOutput parses standard clang-tidy diagnostics into unified Issues.
func ParseClangTidyOutput(raw string) []Issue {
	var out []Issue
	seen := map[string]bool{}
	for _, line := range strings.Split(raw, "\n") {
		if len(out) >= MaxIssuesPerScan {
			break
		}
		m := clangTidyDiagRe.FindStringSubmatch(strings.TrimSpace(line))
		if len(m) != 7 {
			continue
		}
		if strings.EqualFold(m[4], "note") {
			continue
		}
		lineNum, _ := strconv.Atoi(m[2])
		colNum, _ := strconv.Atoi(m[3])
		filePath := sanitizeArtifactURI(m[1])
		ruleID := strings.TrimSpace(m[6])
		msg := strings.TrimSpace(m[5])
		cwes := ExtractCWEs(ruleID, msg)
		cwe := ""
		if len(cwes) > 0 {
			cwe = cwes[0]
		}
		fp := ComputeFingerprint("clang-tidy", ruleID, filePath, lineNum, cwe)
		if seen[fp] {
			continue
		}
		seen[fp] = true
		iss := Issue{
			Fingerprint: fp,
			Tool:        "clang-tidy",
			RuleID:      ruleID,
			CWE:         cwe,
			CWEList:     cwes,
			Severity:    NormalizeSeverity(m[4], 0),
			FilePath:    filePath,
			StartLine:   lineNum,
			StartCol:    colNum,
			Message:     truncateText(msg, 2000),
		}
		applyTaintCheck(&iss)
		out = append(out, iss)
	}
	sortIssues(out)
	return out
}

func extractJSONObject(s string) []byte {
	start := strings.IndexByte(s, '{')
	end := strings.LastIndexByte(s, '}')
	if start < 0 || end <= start {
		return nil
	}
	return []byte(s[start : end+1])
}

func normalizeIssuePaths(issues []Issue, targetDir string) []Issue {
	cleanRoot := filepath.ToSlash(filepath.Clean(targetDir))
	prefix := cleanRoot + "/"
	for i := range issues {
		if strings.HasPrefix(issues[i].FilePath, prefix) {
			issues[i].FilePath = strings.TrimPrefix(issues[i].FilePath, prefix)
			issues[i].Fingerprint = ComputeFingerprint(issues[i].Tool, issues[i].RuleID, issues[i].FilePath, issues[i].StartLine, issues[i].CWE)
		}
		for j := range issues[i].DataFlow {
			if strings.HasPrefix(issues[i].DataFlow[j].FilePath, prefix) {
				issues[i].DataFlow[j].FilePath = strings.TrimPrefix(issues[i].DataFlow[j].FilePath, prefix)
			}
		}
	}
	return issues
}
