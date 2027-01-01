// Package binforensics performs strictly static, read-only defensive forensics
// and compiler-hardening audits on ELF, PE, and Mach-O binary artifacts.
//
// It never executes target binaries and does not perform decompilation-driven
// binary vulnerability discovery. Its purpose is blue-team artifact triage:
// cryptographic hashing, format/architecture/section metadata, Shannon entropy
// anomaly detection (packing/encryption), compiler mitigation checks (PIE/ASLR,
// NX/DEP, RELRO, stack canary, FORTIFY_SOURCE, CFG, code-signing), and bounded
// import/string IOC candidate extraction for threat-intelligence correlation.
package binforensics

import (
	"bytes"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/Autumn-27/artex/security/policy"
)

const (
	// DefaultMaxFileBytes caps inspected binary size to protect server memory.
	DefaultMaxFileBytes = 64 << 20 // 64 MiB
	maxStringsExtracted = 250
	maxImportsExtracted = 300
	maxExportsExtracted = 200
	highEntropyThresh   = 7.2
)

// SectionInfo describes one binary section and its Shannon entropy.
type SectionInfo struct {
	Name        string  `json:"name"`
	Address     uint64  `json:"address"`
	Size        uint64  `json:"size"`
	Permissions string  `json:"permissions"` // e.g. "r-x", "rw-"
	Entropy     float64 `json:"entropy"`
	HighEntropy bool    `json:"high_entropy"`
}

// HardeningCheck is one evaluated compiler/linker security mitigation control.
type HardeningCheck struct {
	Control     string `json:"control"`  // e.g. "PIE", "NX", "RELRO", "Stack Canary"
	Status      string `json:"status"`   // pass | partial | fail | unknown
	Detail      string `json:"detail"`
	Remediation string `json:"remediation,omitempty"`
}

// HardeningSummary aggregates compiler mitigation checks into a 0-100 posture score.
type HardeningSummary struct {
	Score    int              `json:"score"`
	Grade    string           `json:"grade"` // A | B | C | D | F
	Controls []HardeningCheck `json:"controls"`
}

// ArtifactReport is the complete static defensive forensics report for one binary.
type ArtifactReport struct {
	FileName           string           `json:"file_name"`
	SizeBytes          int64            `json:"size_bytes"`
	SHA256             string           `json:"sha256"`
	SHA1               string           `json:"sha1"`
	MD5                string           `json:"md5"`
	Format             string           `json:"format"` // ELF | PE | Mach-O | unknown
	Architecture       string           `json:"architecture"`
	Bits               int              `json:"bits"`
	Endianness         string           `json:"endianness"`
	EntryPoint         uint64           `json:"entry_point,omitempty"`
	Stripped           bool             `json:"stripped"`
	HasDebugInfo       bool             `json:"has_debug_info"`
	Interpreter        string           `json:"interpreter,omitempty"`
	RPath              []string         `json:"rpath,omitempty"`
	Libraries          []string         `json:"libraries,omitempty"`
	Sections           []SectionInfo    `json:"sections"`
	OverallEntropy     float64          `json:"overall_entropy"`
	PackedSuspected    bool             `json:"packed_suspected"`
	Hardening          HardeningSummary `json:"hardening"`
	Imports            []string         `json:"imports,omitempty"`
	Exports            []string         `json:"exports,omitempty"`
	RiskCategories     []string         `json:"risk_categories,omitempty"`
	StringsSample      []string         `json:"strings_sample,omitempty"`
	IOCCandidates      []string         `json:"ioc_candidates,omitempty"`
	Tainted            bool             `json:"tainted"`
	TaintReason        string           `json:"taint_reason,omitempty"`
	InspectedAt        time.Time        `json:"inspected_at"`
}

// InspectFile reads a file safely within an optional root jail and analyzes it
// statically. If allowedRoot is non-empty, path traversal and symlink escapes
// outside allowedRoot are rejected.
func InspectFile(path, allowedRoot string, maxBytes int64) (*ArtifactReport, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxFileBytes
	}
	resolved, err := resolveSafeBinaryPath(path, allowedRoot)
	if err != nil {
		return nil, err
	}
	st, err := os.Stat(resolved)
	if err != nil {
		return nil, err
	}
	if st.IsDir() {
		return nil, errors.New("binary path points to a directory")
	}
	if st.Size() == 0 {
		return nil, errors.New("binary file is empty")
	}
	if st.Size() > maxBytes {
		return nil, fmt.Errorf("binary size %d exceeds %d byte inspection limit", st.Size(), maxBytes)
	}
	data, err := os.ReadFile(resolved)
	if err != nil {
		return nil, err
	}
	return InspectBytes(filepath.Base(resolved), data)
}

func resolveSafeBinaryPath(path, allowedRoot string) (string, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return "", errors.New("file path is required")
	}
	if strings.TrimSpace(allowedRoot) == "" {
		abs, err := filepath.Abs(path)
		if err != nil {
			return "", err
		}
		return filepath.EvalSymlinks(abs)
	}
	rootAbs, err := filepath.Abs(allowedRoot)
	if err != nil {
		return "", err
	}
	realRoot, err := filepath.EvalSymlinks(rootAbs)
	if err != nil {
		return "", err
	}
	candidate := path
	if !filepath.IsAbs(candidate) {
		candidate = filepath.Join(realRoot, filepath.Clean(candidate))
	}
	realTarget, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(realRoot, realTarget)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", errors.New("binary path escapes allowed root")
	}
	return realTarget, nil
}

// InspectBytes statically analyzes an in-memory binary payload without ever
// executing it.
func InspectBytes(fileName string, data []byte) (*ArtifactReport, error) {
	if len(data) == 0 {
		return nil, errors.New("empty binary payload")
	}
	if int64(len(data)) > DefaultMaxFileBytes {
		return nil, fmt.Errorf("payload size %d exceeds %d byte limit", len(data), DefaultMaxFileBytes)
	}

	s256 := sha256.Sum256(data)
	s1 := sha1.Sum(data)
	m5 := md5.Sum(data)

	rep := &ArtifactReport{
		FileName:       filepath.Base(strings.TrimSpace(fileName)),
		SizeBytes:      int64(len(data)),
		SHA256:         hex.EncodeToString(s256[:]),
		SHA1:           hex.EncodeToString(s1[:]),
		MD5:            hex.EncodeToString(m5[:]),
		Format:         "unknown",
		Architecture:   "unknown",
		Endianness:     "unknown",
		Sections:       []SectionInfo{},
		OverallEntropy: round2(shannonEntropy(data)),
		InspectedAt:    time.Now().UTC(),
	}
	if rep.FileName == "" || rep.FileName == "." {
		rep.FileName = "artifact.bin"
	}

	reader := bytes.NewReader(data)
	switch {
	case len(data) >= 4 && bytes.Equal(data[:4], []byte{0x7f, 'E', 'L', 'F'}):
		inspectELF(reader, data, rep)
	case len(data) >= 2 && bytes.Equal(data[:2], []byte{'M', 'Z'}):
		inspectPE(reader, data, rep)
	case isMachOMagic(data):
		inspectMachO(reader, data, rep)
	default:
		rep.Hardening = scoreHardening([]HardeningCheck{{
			Control: "Binary Format",
			Status:  "unknown",
			Detail:  "Unrecognized executable header (not ELF, PE, or Mach-O).",
		}})
	}

	if rep.OverallEntropy >= highEntropyThresh {
		rep.PackedSuspected = true
	}
	for _, sec := range rep.Sections {
		if sec.HighEntropy && sec.Size >= 4096 {
			rep.PackedSuspected = true
			break
		}
	}

	rep.RiskCategories = classifyImportCategories(rep.Imports)
	rep.StringsSample = extractPrintableStrings(data, 6, maxStringsExtracted)
	rep.IOCCandidates = extractStringIOCs(rep.StringsSample)

	// Screen extracted strings against prompt-injection patterns so an
	// adversarial binary cannot steer downstream LLM analysis.
	if len(rep.StringsSample) > 0 {
		assess := policy.ScanContent(strings.Join(rep.StringsSample, "\n"))
		if len(assess.Signals) > 0 {
			rep.Tainted = true
			rep.TaintReason = assess.Reason
		}
	}

	return rep, nil
}

func isMachOMagic(data []byte) bool {
	if len(data) < 4 {
		return false
	}
	m := binary.BigEndian.Uint32(data[:4])
	switch m {
	case 0xfeedface, 0xcefaedfe, 0xfeedfacf, 0xcffaedfe, 0xcafebabe, 0xbebafeca:
		return true
	default:
		return false
	}
}

func inspectELF(r *bytes.Reader, raw []byte, rep *ArtifactReport) {
	f, err := elf.NewFile(r)
	if err != nil {
		rep.Format = "ELF (malformed)"
		rep.Hardening = scoreHardening([]HardeningCheck{{Control: "ELF Header", Status: "unknown", Detail: err.Error()}})
		return
	}
	defer f.Close()

	rep.Format = "ELF"
	rep.Architecture = normalizeELFMachine(f.Machine)
	if f.Class == elf.ELFCLASS64 {
		rep.Bits = 64
	} else if f.Class == elf.ELFCLASS32 {
		rep.Bits = 32
	}
	if f.Data == elf.ELFDATA2LSB {
		rep.Endianness = "little"
	} else if f.Data == elf.ELFDATA2MSB {
		rep.Endianness = "big"
	}
	rep.EntryPoint = f.Entry

	// Dynamic libraries & RPATH/RUNPATH
	if libs, err := f.ImportedLibraries(); err == nil {
		rep.Libraries = boundSortedStrings(libs, 100)
	}
	if rpaths, err := f.DynString(elf.DT_RPATH); err == nil {
		rep.RPath = append(rep.RPath, rpaths...)
	}
	if runpaths, err := f.DynString(elf.DT_RUNPATH); err == nil {
		rep.RPath = append(rep.RPath, runpaths...)
	}

	// Program headers: PT_INTERP, PT_GNU_STACK, PT_GNU_RELRO
	var hasInterp, hasGNUStack, stackExecutable, hasRELRO bool
	for _, p := range f.Progs {
		switch p.Type {
		case elf.PT_INTERP:
			hasInterp = true
			if p.Filesz > 0 && p.Filesz < 512 && p.Off <= uint64(len(raw)) && p.Filesz <= uint64(len(raw))-p.Off {
				rep.Interpreter = strings.TrimRight(string(raw[p.Off:p.Off+p.Filesz]), "\x00 \t\r\n")
			}
		case elf.PT_GNU_STACK:
			hasGNUStack = true
			if p.Flags&elf.PF_X != 0 {
				stackExecutable = true
			}
		case elf.PT_GNU_RELRO:
			hasRELRO = true
		}
	}

	// Dynamic tags: DT_BIND_NOW / DT_FLAGS / DT_FLAGS_1
	var bindNow, pieFlag bool
	if dynSec := f.SectionByType(elf.SHT_DYNAMIC); dynSec != nil {
		if dbytes, err := dynSec.Data(); err == nil {
			bindNow, pieFlag = parseELFDynamicFlags(dbytes, f.Class, f.ByteOrder)
		}
	}

	// Sections & entropy + debug detection
	for _, s := range f.Sections {
		if s.Name == "" || s.Type == elf.SHT_NULL {
			continue
		}
		if strings.HasPrefix(s.Name, ".debug_") {
			rep.HasDebugInfo = true
		}
		var ent float64
		if s.Type != elf.SHT_NOBITS && s.Size > 0 && s.Offset <= uint64(len(raw)) && s.Size <= uint64(len(raw))-s.Offset {
			ent = round2(shannonEntropy(raw[s.Offset : s.Offset+s.Size]))
		}
		rep.Sections = append(rep.Sections, SectionInfo{
			Name:        s.Name,
			Address:     s.Addr,
			Size:        s.Size,
			Permissions: elfPermString(s.Flags),
			Entropy:     ent,
			HighEntropy: ent >= highEntropyThresh,
		})
	}

	// Symbols (static & dynamic)
	syms, symErr := f.Symbols()
	rep.Stripped = symErr != nil || len(syms) == 0

	var imports, exports []string
	var hasCanary, hasFortify bool
	checkSym := func(name string) {
		if strings.Contains(name, "__stack_chk_fail") || strings.Contains(name, "__stack_chk_guard") {
			hasCanary = true
		}
		if strings.HasSuffix(name, "_chk") && strings.HasPrefix(name, "__") {
			hasFortify = true
		}
	}
	if dynSyms, err := f.DynamicSymbols(); err == nil {
		for _, sym := range dynSyms {
			if sym.Name == "" {
				continue
			}
			checkSym(sym.Name)
			if sym.Section == elf.SHN_UNDEF {
				imports = append(imports, sym.Name)
			} else if elf.ST_BIND(sym.Info) == elf.STB_GLOBAL {
				exports = append(exports, sym.Name)
			}
		}
	}
	for _, sym := range syms {
		if sym.Name != "" {
			checkSym(sym.Name)
		}
	}
	rep.Imports = boundSortedStrings(imports, maxImportsExtracted)
	rep.Exports = boundSortedStrings(exports, maxExportsExtracted)

	// Hardening posture checks
	var checks []HardeningCheck

	// 1. PIE
	isPIE := f.Type == elf.ET_DYN && (pieFlag || hasInterp || f.Entry != 0)
	if isPIE {
		checks = append(checks, HardeningCheck{Control: "PIE", Status: "pass", Detail: "Position-Independent Executable (ET_DYN) enabled."})
	} else if f.Type == elf.ET_EXEC {
		checks = append(checks, HardeningCheck{Control: "PIE", Status: "fail", Detail: "Fixed-address ET_EXEC binary (ASLR incomplete for code segment).", Remediation: "Compile and link with -fPIE -pie (or Go -buildmode=pie)."})
	} else {
		checks = append(checks, HardeningCheck{Control: "PIE", Status: "unknown", Detail: fmt.Sprintf("ELF type %s.", f.Type)})
	}

	// 2. NX
	if hasGNUStack && !stackExecutable {
		checks = append(checks, HardeningCheck{Control: "NX", Status: "pass", Detail: "PT_GNU_STACK is non-executable (W^X stack)."})
	} else if stackExecutable {
		checks = append(checks, HardeningCheck{Control: "NX", Status: "fail", Detail: "PT_GNU_STACK marks stack executable (PF_X).", Remediation: "Link with -Wl,-z,noexecstack."})
	} else {
		checks = append(checks, HardeningCheck{Control: "NX", Status: "partial", Detail: "No PT_GNU_STACK header present; defaults depend on kernel/ABI.", Remediation: "Link explicitly with -Wl,-z,noexecstack."})
	}

	// 3. RELRO
	switch {
	case hasRELRO && bindNow:
		checks = append(checks, HardeningCheck{Control: "RELRO", Status: "pass", Detail: "Full RELRO (PT_GNU_RELRO + BIND_NOW) protects GOT."})
	case hasRELRO:
		checks = append(checks, HardeningCheck{Control: "RELRO", Status: "partial", Detail: "Partial RELRO only; lazy binding leaves GOT writable.", Remediation: "Link with -Wl,-z,relro,-z,now for Full RELRO."})
	default:
		checks = append(checks, HardeningCheck{Control: "RELRO", Status: "fail", Detail: "No PT_GNU_RELRO segment detected.", Remediation: "Link with -Wl,-z,relro,-z,now."})
	}

	// 4. Stack Canary
	if hasCanary {
		checks = append(checks, HardeningCheck{Control: "Stack Canary", Status: "pass", Detail: "Stack protector symbols (__stack_chk_fail) present."})
	} else {
		checks = append(checks, HardeningCheck{Control: "Stack Canary", Status: "fail", Detail: "No __stack_chk_fail symbol found (may be memory-safe runtime like Go/Rust or unprotected C/C++).", Remediation: "For C/C++, compile with -fstack-protector-strong."})
	}

	// 5. FORTIFY_SOURCE
	if hasFortify {
		checks = append(checks, HardeningCheck{Control: "FORTIFY_SOURCE", Status: "pass", Detail: "Checked libc wrappers (*_chk) present."})
	} else {
		checks = append(checks, HardeningCheck{Control: "FORTIFY_SOURCE", Status: "partial", Detail: "No *_chk fortified libc symbols detected.", Remediation: "For C/C++, compile with -O2 -D_FORTIFY_SOURCE=3."})
	}

	// 6. RPATH/RUNPATH hygiene
	if len(rep.RPath) == 0 {
		checks = append(checks, HardeningCheck{Control: "RPATH Hygiene", Status: "pass", Detail: "No hardcoded DT_RPATH or DT_RUNPATH entries."})
	} else {
		checks = append(checks, HardeningCheck{Control: "RPATH Hygiene", Status: "fail", Detail: "Hardcoded library search paths: " + strings.Join(rep.RPath, ", "), Remediation: "Remove DT_RPATH/DT_RUNPATH or restrict to immutable absolute paths."})
	}

	rep.Hardening = scoreHardening(checks)
}

func parseELFDynamicFlags(dbytes []byte, class elf.Class, bo binary.ByteOrder) (bindNow, pieFlag bool) {
	const (
		dfBindNow = 0x00000008
		df1Now    = 0x00000001
		df1Pie    = 0x08000000
	)
	step := 16
	if class == elf.ELFCLASS32 {
		step = 8
	}
	for off := 0; off+step <= len(dbytes); off += step {
		var tag, val uint64
		if class == elf.ELFCLASS64 {
			tag = bo.Uint64(dbytes[off : off+8])
			val = bo.Uint64(dbytes[off+8 : off+16])
		} else {
			tag = uint64(bo.Uint32(dbytes[off : off+4]))
			val = uint64(bo.Uint32(dbytes[off+4 : off+8]))
		}
		switch elf.DynTag(tag) {
		case elf.DT_NULL:
			return
		case elf.DT_BIND_NOW:
			bindNow = true
		case elf.DT_FLAGS:
			if val&dfBindNow != 0 {
				bindNow = true
			}
		case elf.DT_FLAGS_1:
			if val&df1Now != 0 {
				bindNow = true
			}
			if val&df1Pie != 0 {
				pieFlag = true
			}
		}
	}
	return
}

func inspectPE(r *bytes.Reader, raw []byte, rep *ArtifactReport) {
	f, err := pe.NewFile(r)
	if err != nil {
		rep.Format = "PE (malformed)"
		rep.Hardening = scoreHardening([]HardeningCheck{{Control: "PE Header", Status: "unknown", Detail: err.Error()}})
		return
	}
	defer f.Close()

	rep.Format = "PE"
	rep.Endianness = "little"
	rep.Architecture, rep.Bits = normalizePEMachine(f.Machine)
	rep.Stripped = len(f.Symbols) == 0

	var dllChars uint16
	var hasCert bool
	switch oh := f.OptionalHeader.(type) {
	case *pe.OptionalHeader64:
		rep.EntryPoint = uint64(oh.AddressOfEntryPoint)
		dllChars = oh.DllCharacteristics
		if len(oh.DataDirectory) > pe.IMAGE_DIRECTORY_ENTRY_SECURITY && oh.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_SECURITY].Size > 0 {
			hasCert = true
		}
	case *pe.OptionalHeader32:
		rep.EntryPoint = uint64(oh.AddressOfEntryPoint)
		dllChars = oh.DllCharacteristics
		if len(oh.DataDirectory) > pe.IMAGE_DIRECTORY_ENTRY_SECURITY && oh.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_SECURITY].Size > 0 {
			hasCert = true
		}
	}

	if libs, err := f.ImportedLibraries(); err == nil {
		rep.Libraries = boundSortedStrings(libs, 100)
	}
	if syms, err := f.ImportedSymbols(); err == nil {
		rep.Imports = boundSortedStrings(syms, maxImportsExtracted)
	}

	for _, s := range f.Sections {
		if strings.HasPrefix(s.Name, ".debug") {
			rep.HasDebugInfo = true
		}
		var ent float64
		if s.Size > 0 && uint64(s.Offset)+uint64(s.Size) <= uint64(len(raw)) {
			ent = round2(shannonEntropy(raw[s.Offset : s.Offset+s.Size]))
		}
		rep.Sections = append(rep.Sections, SectionInfo{
			Name:        s.Name,
			Address:     uint64(s.VirtualAddress),
			Size:        uint64(s.Size),
			Permissions: pePermString(s.Characteristics),
			Entropy:     ent,
			HighEntropy: ent >= highEntropyThresh,
		})
	}

	const (
		dllHighEntropyVA = 0x0020
		dllDynamicBase   = 0x0040
		dllForceInteg    = 0x0080
		dllNXCompat      = 0x0100
		dllNoSEH         = 0x0400
		dllGuardCF       = 0x4000
	)
	var checks []HardeningCheck
	if dllChars&dllDynamicBase != 0 {
		checks = append(checks, HardeningCheck{Control: "ASLR (DynamicBase)", Status: "pass", Detail: "IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE is set."})
	} else {
		checks = append(checks, HardeningCheck{Control: "ASLR (DynamicBase)", Status: "fail", Detail: "Dynamic base / ASLR flag missing.", Remediation: "Link with /DYNAMICBASE."})
	}
	if rep.Bits == 64 {
		if dllChars&dllHighEntropyVA != 0 {
			checks = append(checks, HardeningCheck{Control: "High-Entropy ASLR", Status: "pass", Detail: "64-bit high-entropy virtual address randomization enabled."})
		} else {
			checks = append(checks, HardeningCheck{Control: "High-Entropy ASLR", Status: "partial", Detail: "HIGH_ENTROPY_VA not set on 64-bit PE.", Remediation: "Link with /HIGHENTROPYVA."})
		}
	}
	if dllChars&dllNXCompat != 0 {
		checks = append(checks, HardeningCheck{Control: "DEP / NX", Status: "pass", Detail: "IMAGE_DLLCHARACTERISTICS_NX_COMPAT is set."})
	} else {
		checks = append(checks, HardeningCheck{Control: "DEP / NX", Status: "fail", Detail: "NX_COMPAT flag missing.", Remediation: "Link with /NXCOMPAT."})
	}
	if dllChars&dllGuardCF != 0 {
		checks = append(checks, HardeningCheck{Control: "Control Flow Guard", Status: "pass", Detail: "IMAGE_DLLCHARACTERISTICS_GUARD_CF is enabled."})
	} else {
		checks = append(checks, HardeningCheck{Control: "Control Flow Guard", Status: "fail", Detail: "Control Flow Guard (CFG) is not enabled.", Remediation: "Compile and link with /guard:cf."})
	}
	if dllChars&dllNoSEH != 0 || rep.Bits == 64 {
		checks = append(checks, HardeningCheck{Control: "SEH Protection", Status: "pass", Detail: "NO_SEH or 64-bit table-based exception handling."})
	} else {
		checks = append(checks, HardeningCheck{Control: "SEH Protection", Status: "partial", Detail: "32-bit PE without NO_SEH; verify /SAFESEH.", Remediation: "Link with /SAFESEH."})
	}
	if hasCert || dllChars&dllForceInteg != 0 {
		checks = append(checks, HardeningCheck{Control: "Code Signing", Status: "pass", Detail: "Authenticode signature directory or FORCE_INTEGRITY present."})
	} else {
		checks = append(checks, HardeningCheck{Control: "Code Signing", Status: "partial", Detail: "No Authenticode security directory found.", Remediation: "Sign release binaries with Authenticode and /INTEGRITYCHECK where applicable."})
	}

	rep.Hardening = scoreHardening(checks)
}

func inspectMachO(r *bytes.Reader, raw []byte, rep *ArtifactReport) {
	f, err := macho.NewFile(r)
	if err != nil {
		// Try Universal/Fat Mach-O and inspect first slice.
		if _, seekErr := r.Seek(0, 0); seekErr == nil {
			if fat, ferr := macho.NewFatFile(r); ferr == nil && len(fat.Arches) > 0 {
				defer fat.Close()
				f = fat.Arches[0].File
			} else {
				rep.Format = "Mach-O (malformed)"
				rep.Hardening = scoreHardening([]HardeningCheck{{Control: "Mach-O Header", Status: "unknown", Detail: err.Error()}})
				return
			}
		}
	} else {
		defer f.Close()
	}

	rep.Format = "Mach-O"
	rep.Architecture, rep.Bits = normalizeMachOCPU(f.Cpu)
	if f.ByteOrder == binary.LittleEndian {
		rep.Endianness = "little"
	} else {
		rep.Endianness = "big"
	}
	if libs, err := f.ImportedLibraries(); err == nil {
		rep.Libraries = boundSortedStrings(libs, 100)
	}
	if syms, err := f.ImportedSymbols(); err == nil {
		rep.Imports = boundSortedStrings(syms, maxImportsExtracted)
	}
	rep.Stripped = f.Symtab == nil || len(f.Symtab.Syms) == 0

	var hasCodeSign bool
	const lcCodeSignature macho.LoadCmd = 0x1d
	for _, l := range f.Loads {
		rawLoad := l.Raw()
		if len(rawLoad) >= 4 {
			cmd := macho.LoadCmd(f.ByteOrder.Uint32(rawLoad[:4]))
			if cmd == lcCodeSignature {
				hasCodeSign = true
			}
		}
	}

	for _, s := range f.Sections {
		if strings.HasPrefix(s.Name, "__debug") {
			rep.HasDebugInfo = true
		}
		var ent float64
		if s.Size > 0 && uint64(s.Offset) <= uint64(len(raw)) && s.Size <= uint64(len(raw))-uint64(s.Offset) {
			ent = round2(shannonEntropy(raw[s.Offset : uint64(s.Offset)+s.Size]))
		}
		rep.Sections = append(rep.Sections, SectionInfo{
			Name:        s.Seg + "." + s.Name,
			Address:     s.Addr,
			Size:        s.Size,
			Permissions: "sec",
			Entropy:     ent,
			HighEntropy: ent >= highEntropyThresh,
		})
	}

	var hasCanary bool
	for _, imp := range rep.Imports {
		if strings.Contains(imp, "stack_chk_fail") {
			hasCanary = true
			break
		}
	}

	const (
		mhPIE            = 0x200000
		mhAllowStackExec = 0x20000
		mhNoHeapExec     = 0x1000000
	)
	var checks []HardeningCheck
	if f.Flags&mhPIE != 0 {
		checks = append(checks, HardeningCheck{Control: "PIE", Status: "pass", Detail: "MH_PIE flag enabled."})
	} else {
		checks = append(checks, HardeningCheck{Control: "PIE", Status: "fail", Detail: "MH_PIE flag missing.", Remediation: "Link with -Wl,-pie."})
	}
	if f.Flags&mhAllowStackExec == 0 {
		checks = append(checks, HardeningCheck{Control: "NX Stack", Status: "pass", Detail: "MH_ALLOW_STACK_EXECUTION not set."})
	} else {
		checks = append(checks, HardeningCheck{Control: "NX Stack", Status: "fail", Detail: "Executable stack allowed (MH_ALLOW_STACK_EXECUTION).", Remediation: "Remove -Wl,-allow_stack_execute."})
	}
	if f.Flags&mhNoHeapExec != 0 {
		checks = append(checks, HardeningCheck{Control: "NX Heap", Status: "pass", Detail: "MH_NO_HEAP_EXECUTION enabled."})
	} else {
		checks = append(checks, HardeningCheck{Control: "NX Heap", Status: "partial", Detail: "MH_NO_HEAP_EXECUTION not explicitly set."})
	}
	if hasCodeSign {
		checks = append(checks, HardeningCheck{Control: "Code Signature", Status: "pass", Detail: "LC_CODE_SIGNATURE load command present."})
	} else {
		checks = append(checks, HardeningCheck{Control: "Code Signature", Status: "fail", Detail: "No LC_CODE_SIGNATURE found.", Remediation: "Sign binary with codesign --options runtime."})
	}
	if hasCanary {
		checks = append(checks, HardeningCheck{Control: "Stack Canary", Status: "pass", Detail: "___stack_chk_fail import present."})
	} else {
		checks = append(checks, HardeningCheck{Control: "Stack Canary", Status: "partial", Detail: "No stack_chk_fail import detected."})
	}
	rep.Hardening = scoreHardening(checks)
}

func scoreHardening(checks []HardeningCheck) HardeningSummary {
	if len(checks) == 0 {
		return HardeningSummary{Score: 0, Grade: "F", Controls: []HardeningCheck{}}
	}
	total := 0.0
	counted := 0.0
	for _, c := range checks {
		switch c.Status {
		case "pass":
			total += 1.0
			counted += 1.0
		case "partial":
			total += 0.5
			counted += 1.0
		case "fail":
			counted += 1.0
		}
	}
	score := 0
	if counted > 0 {
		score = int(math.Round((total / counted) * 100))
	}
	grade := "F"
	switch {
	case score >= 90:
		grade = "A"
	case score >= 75:
		grade = "B"
	case score >= 60:
		grade = "C"
	case score >= 45:
		grade = "D"
	}
	return HardeningSummary{Score: score, Grade: grade, Controls: checks}
}

func shannonEntropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	var counts [256]int
	for _, b := range data {
		counts[b]++
	}
	n := float64(len(data))
	var ent float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		ent -= p * math.Log2(p)
	}
	return ent
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

func elfPermString(flags elf.SectionFlag) string {
	r := "-"
	w := "-"
	x := "-"
	if flags&elf.SHF_ALLOC != 0 {
		r = "r"
	}
	if flags&elf.SHF_WRITE != 0 {
		w = "w"
	}
	if flags&elf.SHF_EXECINSTR != 0 {
		x = "x"
	}
	return r + w + x
}

func pePermString(ch uint32) string {
	const (
		scnMemExecute = 0x20000000
		scnMemRead    = 0x40000000
		scnMemWrite   = 0x80000000
	)
	r, w, x := "-", "-", "-"
	if ch&scnMemRead != 0 {
		r = "r"
	}
	if ch&scnMemWrite != 0 {
		w = "w"
	}
	if ch&scnMemExecute != 0 {
		x = "x"
	}
	return r + w + x
}

func normalizeELFMachine(m elf.Machine) string {
	switch m {
	case elf.EM_X86_64:
		return "x86_64"
	case elf.EM_AARCH64:
		return "arm64"
	case elf.EM_386:
		return "x86"
	case elf.EM_ARM:
		return "arm"
	case elf.EM_RISCV:
		return "riscv"
	default:
		return m.String()
	}
}

func normalizePEMachine(m uint16) (string, int) {
	switch m {
	case pe.IMAGE_FILE_MACHINE_AMD64:
		return "x86_64", 64
	case pe.IMAGE_FILE_MACHINE_ARM64:
		return "arm64", 64
	case pe.IMAGE_FILE_MACHINE_I386:
		return "x86", 32
	case pe.IMAGE_FILE_MACHINE_ARMNT:
		return "arm", 32
	default:
		return fmt.Sprintf("0x%x", m), 0
	}
}

func normalizeMachOCPU(cpu macho.Cpu) (string, int) {
	switch cpu {
	case macho.CpuAmd64:
		return "x86_64", 64
	case macho.CpuArm64:
		return "arm64", 64
	case macho.Cpu386:
		return "x86", 32
	case macho.CpuArm:
		return "arm", 32
	default:
		return cpu.String(), 0
	}
}

func boundSortedStrings(in []string, limit int) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	if len(out) > limit {
		return out[:limit]
	}
	return out
}

// classifyImportCategories tags notable API families for defensive artifact
// triage (process execution, dynamic loading, networking, memory protection).
func classifyImportCategories(imports []string) []string {
	cats := map[string]bool{}
	for _, imp := range imports {
		l := strings.ToLower(imp)
		switch {
		case strings.Contains(l, "ptrace") || strings.Contains(l, "isdebuggerpresent") || strings.Contains(l, "checkremotedebugger"):
			cats["anti-debug"] = true
		case strings.Contains(l, "virtualalloc") || strings.Contains(l, "virtualprotect") || strings.Contains(l, "mprotect"):
			cats["memory-protection"] = true
		case strings.Contains(l, "dlopen") || strings.Contains(l, "loadlibrary") || strings.Contains(l, "getprocaddress"):
			cats["dynamic-loading"] = true
		case strings.Contains(l, "execve") || strings.Contains(l, "system") || strings.Contains(l, "popen") || strings.Contains(l, "createprocess"):
			cats["process-execution"] = true
		case strings.Contains(l, "socket") || strings.Contains(l, "connect") || strings.Contains(l, "wsastartup") || strings.Contains(l, "winhttp"):
			cats["networking"] = true
		case strings.Contains(l, "crypt") || strings.Contains(l, "evp_") || strings.Contains(l, "bcrypt"):
			cats["cryptography"] = true
		}
	}
	out := make([]string, 0, len(cats))
	for c := range cats {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

func extractPrintableStrings(data []byte, minLen, limit int) []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) bool {
		s = strings.TrimSpace(s)
		if len(s) < minLen || len(s) > 256 || seen[s] {
			return len(out) < limit
		}
		seen[s] = true
		out = append(out, s)
		return len(out) < limit
	}

	// Scan bounded prefix/body (up to 4 MiB) for ASCII strings.
	scan := data
	if len(scan) > 4<<20 {
		scan = scan[:4<<20]
	}
	var buf []byte
	for _, b := range scan {
		if b >= 0x20 && b <= 0x7e {
			buf = append(buf, b)
		} else {
			if len(buf) >= minLen {
				if !add(string(buf)) {
					return out
				}
			}
			buf = buf[:0]
		}
	}
	if len(buf) >= minLen && len(out) < limit {
		_ = add(string(buf))
	}

	// UTF-16LE strings (common in Windows PE binaries).
	if len(out) < limit {
		var u16 []uint16
		for i := 0; i+1 < len(scan); i += 2 {
			v := binary.LittleEndian.Uint16(scan[i : i+2])
			if v >= 0x20 && v <= 0x7e {
				u16 = append(u16, v)
			} else {
				if len(u16) >= minLen {
					if !add(string(utf16.Decode(u16))) {
						return out
					}
				}
				u16 = u16[:0]
			}
		}
	}
	return out
}

var (
	strURLRe = regexp.MustCompile(`https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{6,200}`)
	strIPRe  = regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b`)
)

func extractStringIOCs(strs []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range strs {
		for _, u := range strURLRe.FindAllString(s, -1) {
			if !seen[u] {
				seen[u] = true
				out = append(out, u)
			}
		}
		for _, ip := range strIPRe.FindAllString(s, -1) {
			if ip == "0.0.0.0" || ip == "127.0.0.1" || ip == "255.255.255.255" {
				continue
			}
			if !seen[ip] {
				seen[ip] = true
				out = append(out, ip)
			}
		}
		if len(out) >= 50 {
			break
		}
	}
	return out
}
