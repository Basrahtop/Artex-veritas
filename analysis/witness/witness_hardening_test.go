package witness

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWriteWitnessFileSafely_RejectsSymlinkEscape(t *testing.T) {
	outer := t.TempDir()
	workDir := filepath.Join(outer, "wt")
	if err := os.MkdirAll(filepath.Join(workDir, "pkg"), 0o755); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(outer, "sentinel.txt")
	if err := os.WriteFile(outsideFile, []byte("original"), 0o644); err != nil {
		t.Fatal(err)
	}
	outsideDir := filepath.Join(outer, "outside_dir")
	if err := os.MkdirAll(outsideDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Case 1: Existing file symlink at destination.
	if err := os.Symlink(outsideFile, filepath.Join(workDir, "pkg", "evil_test.go")); err != nil {
		t.Fatal(err)
	}
	if err := writeWitnessFileSafely(workDir, "pkg/evil_test.go", []byte("overwritten")); err == nil {
		t.Fatalf("expected error writing through destination file symlink")
	}
	got, _ := os.ReadFile(outsideFile)
	if string(got) != "original" {
		t.Fatalf("outside file was modified via symlink: %q", string(got))
	}

	// Case 2: Intermediate directory symlink escaping worktree.
	if err := os.Symlink(outsideDir, filepath.Join(workDir, "linked_pkg")); err != nil {
		t.Fatal(err)
	}
	if err := writeWitnessFileSafely(workDir, "linked_pkg/escape_test.go", []byte("overwritten")); err == nil {
		t.Fatalf("expected error writing through directory symlink")
	}
	if _, err := os.Stat(filepath.Join(outsideDir, "escape_test.go")); err == nil {
		t.Fatalf("file was created outside worktree via directory symlink")
	}

	// Case 3: Legitimate non-symlink nested test file succeeds.
	if err := writeWitnessFileSafely(workDir, "pkg/sub/ok_test.go", []byte("package sub\n")); err != nil {
		t.Fatalf("expected legitimate witness file write to succeed, got: %v", err)
	}
}
