// Package intelqa implements enterprise long-form threat intelligence ingestion,
// structure-aware chunking, prompt-injection taint screening, IOC/CVE/ATT&CK
// extraction, BM25/FTS retrieval ranking, citation verification, and
// chronological timeline synthesis.
package intelqa

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/security/policy"
)

const (
	MaxDocumentBytes    = 10 << 20 // 10 MiB
	DefaultTargetChars  = 2400
	DefaultOverlapChars = 300
	MaxChunksPerDoc     = 2000
)

// ChunkOptions controls how long advisories are segmented.
type ChunkOptions struct {
	TargetChars  int
	OverlapChars int
}

// Chunk is one deterministic, provenance-tracked segment of an advisory.
type Chunk struct {
	Seq           int    `json:"seq"`
	SectionTitle  string `json:"section_title"`
	StartOffset   int    `json:"start_offset"`
	EndOffset     int    `json:"end_offset"`
	StartLine     int    `json:"start_line"`
	EndLine       int    `json:"end_line"`
	TokenEstimate int    `json:"token_estimate"`
	Content       string `json:"content"`
	Tainted       bool   `json:"tainted"`
	TaintReason   string `json:"taint_reason,omitempty"`
}

// IngestedDocument is the normalized document plus its provenance-tracked chunks.
type IngestedDocument struct {
	Title         string         `json:"title"`
	Format        string         `json:"format"` // markdown | text | html | json
	ContentSHA256 string         `json:"content_sha256"`
	CharCount     int            `json:"char_count"`
	TokenEstimate int            `json:"token_estimate"`
	ChunkCount    int            `json:"chunk_count"`
	TaintedChunks int            `json:"tainted_chunks"`
	Chunks        []Chunk        `json:"chunks"`
	Indicators    []ExtractedIOC `json:"indicators"`
}

var (
	htmlScriptStyleRe = regexp.MustCompile(`(?is)<(script|style|noscript)[^>]*>.*?</(script|style|noscript)>`)
	htmlBlockTagRe    = regexp.MustCompile(`(?i)</?(p|div|br|li|tr|h[1-6]|section|article|blockquote|pre)[^>]*>`)
	htmlTagRe         = regexp.MustCompile(`<[^>]+>`)
	mdHeadingRe       = regexp.MustCompile(`^(#{1,6})\s+(.+?)\s*#*$`)
)

// IngestDocument normalizes a long-form threat-intelligence report (Markdown,
// plain text, HTML, or JSON), splits it into overlapping structure-aware chunks
// with exact line/offset coordinates, screens every chunk for prompt-injection
// attempts, and extracts normalized IOC/CVE/CWE/ATT&CK indicators.
func IngestDocument(title, format, rawContent string, opts ChunkOptions) (*IngestedDocument, error) {
	if strings.TrimSpace(rawContent) == "" {
		return nil, errors.New("document content is empty")
	}
	if len(rawContent) > MaxDocumentBytes {
		return nil, fmt.Errorf("document size %d exceeds %d byte limit", len(rawContent), MaxDocumentBytes)
	}
	fmtNorm := normalizeFormat(format)
	text, err := normalizeContent(fmtNorm, rawContent)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(text) == "" {
		return nil, errors.New("normalized document content is empty")
	}

	target := opts.TargetChars
	if target <= 0 {
		target = DefaultTargetChars
	}
	if target < 400 {
		target = 400
	}
	overlap := opts.OverlapChars
	if overlap <= 0 {
		overlap = DefaultOverlapChars
	}
	if overlap >= target/2 {
		overlap = target / 4
	}

	chunks := chunkStructuredText(text, target, overlap)
	taintedCount := 0
	for i := range chunks {
		assess := policy.ScanContent(chunks[i].Content)
		if len(assess.Signals) > 0 {
			chunks[i].Tainted = true
			chunks[i].TaintReason = assess.Reason
			taintedCount++
		}
	}

	sum := sha256.Sum256([]byte(text))
	cleanTitle := strings.TrimSpace(title)
	if cleanTitle == "" {
		cleanTitle = "Threat Advisory " + hex.EncodeToString(sum[:4])
	}

	indicators := ExtractIndicators(text)
	return &IngestedDocument{
		Title:         cleanTitle,
		Format:        fmtNorm,
		ContentSHA256: hex.EncodeToString(sum[:]),
		CharCount:     utf8.RuneCountInString(text),
		TokenEstimate: estimateTokens(text),
		ChunkCount:    len(chunks),
		TaintedChunks: taintedCount,
		Chunks:        chunks,
		Indicators:    indicators,
	}, nil
}

func normalizeFormat(f string) string {
	switch strings.ToLower(strings.TrimSpace(f)) {
	case "md", "markdown":
		return "markdown"
	case "html", "htm":
		return "html"
	case "json", "stix":
		return "json"
	default:
		return "text"
	}
}

func normalizeContent(format, raw string) (string, error) {
	s := strings.ReplaceAll(raw, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	switch format {
	case "html":
		s = htmlScriptStyleRe.ReplaceAllString(s, "\n")
		s = htmlBlockTagRe.ReplaceAllString(s, "\n")
		s = htmlTagRe.ReplaceAllString(s, " ")
		s = html.UnescapeString(s)
		return collapseBlankLines(s), nil
	case "json":
		const (
			maxJSONNestingDepth = 32
			maxNormalizedBytes  = 4 << 20 // 4 MiB output cap
		)
		if err := validateJSONDepth(s, maxJSONNestingDepth); err != nil {
			return "", err
		}
		var parsed any
		if err := json.Unmarshal([]byte(s), &parsed); err != nil {
			return "", fmt.Errorf("invalid JSON advisory: %w", err)
		}
		pretty, err := json.MarshalIndent(parsed, "", "  ")
		if err != nil {
			return "", err
		}
		if len(pretty) > maxNormalizedBytes {
			return "", fmt.Errorf("normalized JSON advisory exceeds %d byte safety limit", maxNormalizedBytes)
		}
		return string(pretty), nil
	default:
		return collapseBlankLines(s), nil
	}
}

func validateJSONDepth(raw string, maxDepth int) error {
	dec := json.NewDecoder(strings.NewReader(raw))
	depth := 0
	for {
		tok, err := dec.Token()
		if err != nil {
			if err.Error() == "EOF" {
				return nil
			}
			return fmt.Errorf("invalid JSON advisory: %w", err)
		}
		if delim, ok := tok.(json.Delim); ok {
			switch delim {
			case '{', '[':
				depth++
				if depth > maxDepth {
					return fmt.Errorf("JSON advisory exceeds maximum nesting depth %d", maxDepth)
				}
			case '}', ']':
				depth--
			}
		}
	}
}

func collapseBlankLines(s string) string {
	lines := strings.Split(s, "\n")
	out := make([]string, 0, len(lines))
	blanks := 0
	for _, l := range lines {
		trimmed := strings.TrimRight(l, " \t")
		if strings.TrimSpace(trimmed) == "" {
			blanks++
			if blanks <= 1 {
				out = append(out, "")
			}
			continue
		}
		blanks = 0
		out = append(out, trimmed)
	}
	return strings.TrimSpace(strings.Join(out, "\n"))
}

type textLine struct {
	num    int
	offset int
	text   string
}

func chunkStructuredText(text string, targetChars, overlapChars int) []Chunk {
	rawLines := strings.Split(text, "\n")
	lines := make([]textLine, 0, len(rawLines))
	off := 0
	for i, l := range rawLines {
		lines = append(lines, textLine{num: i + 1, offset: off, text: l})
		off += len(l) + 1
	}

	var chunks []Chunk
	curSection := ""
	startIdx := 0

	for startIdx < len(lines) && len(chunks) < MaxChunksPerDoc {
		var b strings.Builder
		endIdx := startIdx
		chunkSection := curSection

		for endIdx < len(lines) {
			line := lines[endIdx].text
			if m := mdHeadingRe.FindStringSubmatch(strings.TrimSpace(line)); len(m) == 3 {
				heading := strings.TrimSpace(m[2])
				// Start a fresh chunk at a major heading if we already accumulated enough text.
				if b.Len() >= targetChars/2 {
					break
				}
				curSection = heading
				chunkSection = heading
			}
			if b.Len() > 0 && b.Len()+len(line)+1 > targetChars {
				break
			}
			if b.Len() > 0 {
				b.WriteByte('\n')
			}
			b.WriteString(line)
			endIdx++
		}

		// Handle a single oversized line safely by slicing it in bounded windows.
		if endIdx == startIdx {
			longLine := lines[startIdx].text
			for pos := 0; pos < len(longLine) && len(chunks) < MaxChunksPerDoc; {
				end := pos + targetChars
				if end > len(longLine) {
					end = len(longLine)
				}
				seg := strings.TrimSpace(longLine[pos:end])
				if seg != "" {
					chunks = append(chunks, Chunk{
						Seq:           len(chunks) + 1,
						SectionTitle:  chunkSection,
						StartOffset:   lines[startIdx].offset + pos,
						EndOffset:     lines[startIdx].offset + end,
						StartLine:     lines[startIdx].num,
						EndLine:       lines[startIdx].num,
						TokenEstimate: estimateTokens(seg),
						Content:       seg,
					})
				}
				if end >= len(longLine) {
					break
				}
				next := end - overlapChars
				if next <= pos {
					next = end
				}
				pos = next
			}
			startIdx++
			continue
		}

		content := strings.TrimSpace(b.String())
		if content != "" {
			lastLine := lines[endIdx-1]
			chunks = append(chunks, Chunk{
				Seq:           len(chunks) + 1,
				SectionTitle:  chunkSection,
				StartOffset:   lines[startIdx].offset,
				EndOffset:     lastLine.offset + len(lastLine.text),
				StartLine:     lines[startIdx].num,
				EndLine:       lastLine.num,
				TokenEstimate: estimateTokens(content),
				Content:       content,
			})
		}

		if endIdx >= len(lines) {
			break
		}

		// Step back by overlapChars lines so cross-boundary facts stay intact.
		backIdx := endIdx
		acc := 0
		for backIdx > startIdx+1 && acc < overlapChars {
			backIdx--
			acc += len(lines[backIdx].text) + 1
		}
		if backIdx <= startIdx {
			backIdx = endIdx
		}
		startIdx = backIdx
	}

	return chunks
}

func estimateTokens(s string) int {
	// Conservative approximation (~4 chars per token for mixed prose/code).
	n := len(s)
	if n == 0 {
		return 0
	}
	return (n + 3) / 4
}
