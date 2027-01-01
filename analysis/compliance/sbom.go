package compliance

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
)

const MaxSBOMBytes = 16 << 20 // 16 MiB

// CycloneDXBOM represents a valid CycloneDX 1.5 JSON Software Bill of Materials.
type CycloneDXBOM struct {
	BOMFormat       string               `json:"bomFormat"`
	SpecVersion     string               `json:"specVersion"`
	SerialNumber    string               `json:"serialNumber"`
	Version         int                  `json:"version"`
	Metadata        CycloneDXMetadata    `json:"metadata"`
	Components      []CycloneDXComponent `json:"components"`
	Vulnerabilities []CycloneDXVuln      `json:"vulnerabilities,omitempty"`
}

type CycloneDXMetadata struct {
	Timestamp string              `json:"timestamp"`
	Component *CycloneDXComponent `json:"component,omitempty"`
}

type CycloneDXComponent struct {
	Type     string             `json:"type"` // application | library
	Name     string             `json:"name"`
	Version  string             `json:"version,omitempty"`
	PURL     string             `json:"purl,omitempty"`
	Licenses []CycloneDXLicense `json:"licenses,omitempty"`
}

type CycloneDXLicense struct {
	License *struct {
		ID   string `json:"id,omitempty"`
		Name string `json:"name,omitempty"`
	} `json:"license,omitempty"`
	Expression string `json:"expression,omitempty"`
}

type CycloneDXVuln struct {
	ID      string `json:"id"`
	Ratings []struct {
		Severity string  `json:"severity,omitempty"`
		Score    float64 `json:"score,omitempty"`
	} `json:"ratings,omitempty"`
	CWEs []int `json:"cwes,omitempty"`
}

// SBOMSummary aggregates inventory, ecosystem, license, and vulnerability stats.
type SBOMSummary struct {
	BOMFormat          string         `json:"bom_format"`
	SpecVersion        string         `json:"spec_version"`
	ProjectName        string         `json:"project_name"`
	ComponentCount     int            `json:"component_count"`
	ByEcosystem        map[string]int `json:"by_ecosystem"`
	ByLicense          map[string]int `json:"by_license"`
	MissingVersion     int            `json:"missing_version"`
	MissingPURL        int            `json:"missing_purl"`
	VulnerabilityCount int            `json:"vulnerability_count"`
	VulnsBySeverity    map[string]int `json:"vulns_by_severity"`
}

// ParseCycloneDX validates and summarizes an imported CycloneDX JSON SBOM.
func ParseCycloneDX(raw []byte) (*CycloneDXBOM, *SBOMSummary, error) {
	if len(raw) == 0 {
		return nil, nil, errors.New("empty SBOM payload")
	}
	if len(raw) > MaxSBOMBytes {
		return nil, nil, fmt.Errorf("SBOM exceeds %d byte limit", MaxSBOMBytes)
	}
	var bom CycloneDXBOM
	if err := json.Unmarshal(raw, &bom); err != nil {
		return nil, nil, fmt.Errorf("invalid CycloneDX JSON: %w", err)
	}
	if !strings.EqualFold(strings.TrimSpace(bom.BOMFormat), "CycloneDX") {
		return nil, nil, fmt.Errorf("unsupported bomFormat %q (expected CycloneDX)", bom.BOMFormat)
	}
	if strings.TrimSpace(bom.SpecVersion) == "" {
		bom.SpecVersion = "1.5"
	}
	return &bom, SummarizeCycloneDX(&bom), nil
}

// SummarizeCycloneDX computes inventory and vulnerability metrics over a BOM.
func SummarizeCycloneDX(bom *CycloneDXBOM) *SBOMSummary {
	sum := &SBOMSummary{
		BOMFormat:          bom.BOMFormat,
		SpecVersion:        bom.SpecVersion,
		ComponentCount:     len(bom.Components),
		ByEcosystem:        map[string]int{},
		ByLicense:          map[string]int{},
		VulnerabilityCount: len(bom.Vulnerabilities),
		VulnsBySeverity:    map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
	}
	if bom.Metadata.Component != nil {
		sum.ProjectName = bom.Metadata.Component.Name
	}
	for _, c := range bom.Components {
		if strings.TrimSpace(c.Version) == "" {
			sum.MissingVersion++
		}
		if strings.TrimSpace(c.PURL) == "" {
			sum.MissingPURL++
		} else {
			eco := purlEcosystem(c.PURL)
			sum.ByEcosystem[eco]++
		}
		if len(c.Licenses) == 0 {
			sum.ByLicense["UNKNOWN"]++
		} else {
			for _, l := range c.Licenses {
				lic := strings.TrimSpace(l.Expression)
				if lic == "" && l.License != nil {
					lic = strings.TrimSpace(l.License.ID)
					if lic == "" {
						lic = strings.TrimSpace(l.License.Name)
					}
				}
				if lic == "" {
					lic = "UNKNOWN"
				}
				sum.ByLicense[lic]++
			}
		}
	}
	for _, v := range bom.Vulnerabilities {
		sev := "info"
		for _, r := range v.Ratings {
			s := strings.ToLower(strings.TrimSpace(r.Severity))
			if s == "critical" || s == "high" || s == "medium" || s == "low" {
				sev = s
				break
			}
		}
		sum.VulnsBySeverity[sev]++
	}
	return sum
}

func purlEcosystem(purl string) string {
	// Format: pkg:<type>/<name>@<version>
	if !strings.HasPrefix(purl, "pkg:") {
		return "other"
	}
	rest := purl[4:]
	if i := strings.IndexByte(rest, '/'); i > 0 {
		return rest[:i]
	}
	return "other"
}

// GenerateCycloneDX inspects repository manifests (go.mod, package.json,
// requirements.txt, Cargo.toml) in pure Go and produces a valid CycloneDX 1.5
// Software Bill of Materials.
func GenerateCycloneDX(repoDir, projectName string) (*CycloneDXBOM, *SBOMSummary, error) {
	dir := strings.TrimSpace(repoDir)
	if dir == "" {
		return nil, nil, errors.New("repo_dir is required")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, nil, err
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return nil, nil, err
	}
	st, err := os.Stat(real)
	if err != nil || !st.IsDir() {
		return nil, nil, errors.New("repo_dir must be an existing directory")
	}
	if strings.TrimSpace(projectName) == "" {
		projectName = filepath.Base(real)
	}

	seen := map[string]bool{}
	var components []CycloneDXComponent
	add := func(c CycloneDXComponent) {
		key := c.PURL
		if key == "" {
			key = c.Name + "@" + c.Version
		}
		if seen[key] {
			return
		}
		seen[key] = true
		components = append(components, c)
	}

	// Walk root and workspace subdirectories (up to depth 3) so pnpm/npm/yarn/Go
	// monorepos report their complete dependency inventory across all apps and
	// packages, skipping vendored or generated folders.
	skipDirs := map[string]bool{
		".git": true, "node_modules": true, ".next": true, "dist": true,
		"build": true, "out": true, "vendor": true, ".venv": true,
		"venv": true, "target": true, "__pycache__": true, ".turbo": true,
	}
	const maxManifests = 120
	scannedManifests := 0
	_ = filepath.WalkDir(real, func(path string, d os.DirEntry, werr error) error {
		if werr != nil {
			return nil
		}
		rel, err := filepath.Rel(real, path)
		if err != nil {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			if rel != "." && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			if rel != "." && strings.Count(filepath.ToSlash(rel), "/") >= 3 {
				return filepath.SkipDir
			}
			return nil
		}
		if scannedManifests >= maxManifests {
			return filepath.SkipAll
		}
		switch d.Name() {
		case "go.mod", "package.json", "requirements.txt", "Cargo.toml":
		default:
			return nil
		}
		resolved, rerr := filepath.EvalSymlinks(path)
		if rerr != nil {
			return nil
		}
		relCheck, rerr := filepath.Rel(real, resolved)
		if rerr != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) {
			return nil
		}
		st, serr := os.Stat(resolved)
		if serr != nil || st.IsDir() || st.Size() > MaxSBOMBytes {
			return nil
		}
		switch d.Name() {
		case "go.mod":
			scannedManifests++
			for _, c := range parseGoMod(resolved) {
				add(c)
			}
		case "package.json":
			scannedManifests++
			for _, c := range parsePackageJSON(resolved) {
				add(c)
			}
		case "requirements.txt":
			scannedManifests++
			for _, c := range parseRequirementsTxt(resolved) {
				add(c)
			}
		case "Cargo.toml":
			scannedManifests++
			for _, c := range parseCargoToml(resolved) {
				add(c)
			}
		}
		return nil
	})

	sort.Slice(components, func(i, j int) bool {
		if components[i].PURL != components[j].PURL {
			return components[i].PURL < components[j].PURL
		}
		return components[i].Name < components[j].Name
	})
	if components == nil {
		components = []CycloneDXComponent{}
	}

	bom := &CycloneDXBOM{
		BOMFormat:    "CycloneDX",
		SpecVersion:  "1.5",
		SerialNumber: "urn:uuid:" + uuid.NewString(),
		Version:      1,
		Metadata: CycloneDXMetadata{
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			Component: &CycloneDXComponent{
				Type: "application",
				Name: projectName,
			},
		},
		Components: components,
	}
	return bom, SummarizeCycloneDX(bom), nil
}

func parseGoMod(path string) []CycloneDXComponent {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []CycloneDXComponent
	inBlock := false
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if i := strings.Index(line, "//"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "require (") {
			inBlock = true
			continue
		}
		if inBlock && line == ")" {
			inBlock = false
			continue
		}
		if strings.HasPrefix(line, "require ") && !strings.Contains(line, "(") {
			line = strings.TrimSpace(strings.TrimPrefix(line, "require "))
		} else if !inBlock {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			name, ver := fields[0], fields[1]
			out = append(out, CycloneDXComponent{
				Type:    "library",
				Name:    name,
				Version: ver,
				PURL:    fmt.Sprintf("pkg:golang/%s@%s", name, ver),
			})
		}
	}
	return out
}

func parsePackageJSON(path string) []CycloneDXComponent {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var pkg struct {
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
	}
	if json.Unmarshal(raw, &pkg) != nil {
		return nil
	}
	var out []CycloneDXComponent
	addMap := func(m map[string]string) {
		for name, ver := range m {
			cleanVer := strings.TrimLeft(strings.TrimSpace(ver), "^~>=< ")
			out = append(out, CycloneDXComponent{
				Type:    "library",
				Name:    name,
				Version: cleanVer,
				PURL:    fmt.Sprintf("pkg:npm/%s@%s", strings.ReplaceAll(name, "@", "%40"), cleanVer),
			})
		}
	}
	addMap(pkg.Dependencies)
	addMap(pkg.DevDependencies)
	return out
}

var reqLineRe = regexp.MustCompile(`^([A-Za-z0-9_.-]+)\s*(?:==|>=|<=|~=|!=)?\s*([A-Za-z0-9_.*+-]+)?`)

func parseRequirementsTxt(path string) []CycloneDXComponent {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []CycloneDXComponent
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "-") {
			continue
		}
		if i := strings.IndexByte(line, ';'); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		m := reqLineRe.FindStringSubmatch(line)
		if len(m) >= 2 {
			name := strings.ToLower(m[1])
			ver := ""
			if len(m) >= 3 {
				ver = m[2]
			}
			purl := "pkg:pypi/" + name
			if ver != "" {
				purl += "@" + ver
			}
			out = append(out, CycloneDXComponent{
				Type:    "library",
				Name:    name,
				Version: ver,
				PURL:    purl,
			})
		}
	}
	return out
}

var cargoDepRe = regexp.MustCompile(`^([A-Za-z0-9_-]+)\s*=\s*(?:"([^"]+)"|\{[^}]*version\s*=\s*"([^"]+)")`)

func parseCargoToml(path string) []CycloneDXComponent {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []CycloneDXComponent
	inDeps := false
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			inDeps = line == "[dependencies]" || line == "[dev-dependencies]"
			continue
		}
		if !inDeps {
			continue
		}
		if m := cargoDepRe.FindStringSubmatch(line); len(m) >= 4 {
			name := m[1]
			ver := m[2]
			if ver == "" {
				ver = m[3]
			}
			out = append(out, CycloneDXComponent{
				Type:    "library",
				Name:    name,
				Version: ver,
				PURL:    fmt.Sprintf("pkg:cargo/%s@%s", name, ver),
			})
		}
	}
	return out
}
