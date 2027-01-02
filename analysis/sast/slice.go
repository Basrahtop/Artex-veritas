package sast

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/security/policy"
)

const (
	maxSliceFileBytes = 2 << 20 // 2 MiB
	maxSliceRadius    = 120
	maxCallerRefs     = 20
	maxCallerWalk     = 1500
)

var funcDeclPatterns = []*regexp.Regexp{
	// Go: func (r *Recv) Name(...) or func Name(...)
	regexp.MustCompile(`^\s*func\s+(?:\([^)]+\)\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\(`),
	// Python: def name(...) or async def name(...)
	regexp.MustCompile(`^\s*(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(`),
	// Rust: pub fn name(...) / async fn name(...)
	regexp.MustCompile(`^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*[<(]`),
	// JS/TS: function name(...) / export async function name(...)
	regexp.MustCompile(`^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*[<(]`),
	// C/C++/Java: return_type Name(args) {
	regexp.MustCompile(`^\s*(?:(?:public|private|protected|static|inline|virtual|extern|const|unsigned|signed|struct|class)\s+)*[A-Za-z_][A-Za-z0-9_:*&<>]*\s+([A-Za-z_][A-Za-z0-9_]*)\s*\([^;]*\)\s*\{?\s*$`),
}

// SliceCodeContext reads a bounded, path-jailed source window around focusLine,
// identifies the enclosing function symbol, locates bounded caller references
// across the repository, and scans the extracted context for prompt-injection
// attempts hidden in untrusted source files.
func SliceCodeContext(repoRoot, relPath string, focusLine, beforeLines, afterLines int, includeCallers bool) (*CodeSlice, error) {
	realRoot, err := validateTargetDir(repoRoot)
	if err != nil {
		return nil, err
	}
	targetFile, cleanRel, err := resolveJailedFile(realRoot, relPath)
	if err != nil {
		return nil, err
	}
	st, err := os.Stat(targetFile)
	if err != nil {
		return nil, err
	}
	if st.IsDir() {
		return nil, errors.New("file_path points to a directory")
	}
	if st.Size() > maxSliceFileBytes {
		return nil, fmt.Errorf("file exceeds %d byte inspection cap", maxSliceFileBytes)
	}
	raw, err := os.ReadFile(targetFile)
	if err != nil {
		return nil, err
	}
	if bytes.IndexByte(raw, 0) >= 0 {
		return nil, errors.New("refusing to slice binary file")
	}

	if beforeLines <= 0 {
		beforeLines = 25
	}
	if afterLines <= 0 {
		afterLines = 25
	}
	if beforeLines > maxSliceRadius {
		beforeLines = maxSliceRadius
	}
	if afterLines > maxSliceRadius {
		afterLines = maxSliceRadius
	}

	allLines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	if focusLine < 1 {
		focusLine = 1
	}
	if focusLine > len(allLines) {
		focusLine = len(allLines)
	}
	start := focusLine - beforeLines
	if start < 1 {
		start = 1
	}
	end := focusLine + afterLines
	if end > len(allLines) {
		end = len(allLines)
	}

	lines := make([]CodeLine, 0, end-start+1)
	var taintBuf strings.Builder
	for ln := start; ln <= end; ln++ {
		text := allLines[ln-1]
		lines = append(lines, CodeLine{Number: ln, Text: text})
		taintBuf.WriteString(text)
		taintBuf.WriteByte('\n')
	}

	enclosing := findEnclosingFunction(allLines, focusLine)
	var callers []CallerRef
	if includeCallers && enclosing != "" && !isIgnoredSymbol(enclosing) {
		callers = findCallers(realRoot, cleanRel, focusLine, enclosing)
		for _, c := range callers {
			taintBuf.WriteString(c.Text)
			taintBuf.WriteByte('\n')
		}
	}

	assess := policy.ScanContent(taintBuf.String())
	return &CodeSlice{
		FilePath:          cleanRel,
		StartLine:         start,
		EndLine:           end,
		FocusLine:         focusLine,
		EnclosingFunction: enclosing,
		Lines:             lines,
		Callers:           callers,
		Tainted:           len(assess.Signals) > 0,
		TaintReason:       assess.Reason,
	}, nil
}

func resolveJailedFile(realRoot, relPath string) (string, string, error) {
	p := strings.TrimSpace(relPath)
	if p == "" {
		return "", "", errors.New("file_path is required")
	}
	if filepath.IsAbs(p) {
		return "", "", errors.New("file_path must be relative to repo_root")
	}
	joined := filepath.Join(realRoot, filepath.Clean(p))
	realTarget, err := filepath.EvalSymlinks(joined)
	if err != nil {
		return "", "", fmt.Errorf("resolve file_path: %w", err)
	}
	rel, err := filepath.Rel(realRoot, realTarget)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", "", errors.New("file_path escapes repo_root")
	}
	return realTarget, filepath.ToSlash(rel), nil
}

func findEnclosingFunction(lines []string, focusLine int) string {
	idx := focusLine - 1
	if idx >= len(lines) {
		idx = len(lines) - 1
	}
	limit := idx - 250
	if limit < 0 {
		limit = 0
	}
	for i := idx; i >= limit; i-- {
		line := lines[i]
		for _, re := range funcDeclPatterns {
			if m := re.FindStringSubmatch(line); len(m) >= 2 {
				sym := m[1]
				if !isIgnoredSymbol(sym) {
					return sym
				}
			}
		}
	}
	return ""
}

func isIgnoredSymbol(sym string) bool {
	switch sym {
	case "if", "for", "while", "switch", "catch", "return", "sizeof", "typeof", "main", "init":
		return true
	default:
		return false
	}
}

func findCallers(realRoot, originRel string, originLine int, symbol string) []CallerRef {
	callRe, err := regexp.Compile(`\b` + regexp.QuoteMeta(symbol) + `\s*\(`)
	if err != nil {
		return nil
	}
	var refs []CallerRef
	visited := 0
	_ = filepath.WalkDir(realRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "vendor", ".venv", "dist", "build", "target":
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		visited++
		if visited > maxCallerWalk || len(refs) >= maxCallerRefs {
			return filepath.SkipAll
		}
		info, err := d.Info()
		if err != nil || info.Size() > maxSliceFileBytes {
			return nil
		}
		if !isSourceExtension(filepath.Ext(d.Name())) {
			return nil
		}
		resolved, err := filepath.EvalSymlinks(path)
		if err != nil {
			return nil
		}
		relCheck, err := filepath.Rel(realRoot, resolved)
		if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) {
			return nil
		}
		rel, err := filepath.Rel(realRoot, path)
		if err != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		f, err := os.Open(resolved)
		if err != nil {
			return nil
		}
		defer f.Close()
		scanner := bufio.NewScanner(f)
		scanner.Buffer(make([]byte, 0, 64<<10), 256<<10)
		ln := 0
		for scanner.Scan() {
			ln++
			line := scanner.Text()
			if !callRe.MatchString(line) {
				continue
			}
			if relSlash == originRel && ln == originLine {
				continue
			}
			// Skip function declarations themselves.
			if isDeclLine(line) {
				continue
			}
			refs = append(refs, CallerRef{
				FilePath: relSlash,
				Line:     ln,
				Text:     truncateText(strings.TrimSpace(line), 240),
			})
			if len(refs) >= maxCallerRefs {
				break
			}
		}
		return nil
	})
	return refs
}

func isDeclLine(line string) bool {
	for _, re := range funcDeclPatterns {
		if re.MatchString(line) {
			return true
		}
	}
	return false
}

func isSourceExtension(ext string) bool {
	switch strings.ToLower(ext) {
	case ".go", ".py", ".js", ".jsx", ".ts", ".tsx", ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".rs", ".java", ".rb", ".php", ".cs":
		return true
	default:
		return false
	}
}
