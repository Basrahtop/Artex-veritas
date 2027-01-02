package sast

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFindCallers_IgnoresSymlinksOutsideRepo(t *testing.T) {
	outer := t.TempDir()
	repoDir := filepath.Join(outer, "repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	outsideGo := filepath.Join(outer, "secret.go")
	if err := os.WriteFile(outsideGo, []byte("package outside\nfunc x() { targetSym() }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideGo, filepath.Join(repoDir, "escape.go")); err != nil {
		t.Fatal(err)
	}

	refs := findCallers(repoDir, "main.go", 1, "targetSym")
	if len(refs) != 0 {
		t.Fatalf("security regression: findCallers followed symlink outside repo root: %+v", refs)
	}
}
