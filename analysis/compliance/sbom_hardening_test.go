package compliance

import (
	"os"
	"path/filepath"
	"testing"
)

func TestGenerateCycloneDX_IgnoresSymlinksOutsideRepo(t *testing.T) {
	outer := t.TempDir()
	repoDir := filepath.Join(outer, "repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	outsidePkg := filepath.Join(outer, "outside_package.json")
	if err := os.WriteFile(outsidePkg, []byte(`{"dependencies":{"sentinel-outside-pkg":"1.0.0"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsidePkg, filepath.Join(repoDir, "package.json")); err != nil {
		t.Fatal(err)
	}

	bom, _, err := GenerateCycloneDX(repoDir, "test-proj")
	if err != nil {
		t.Fatalf("GenerateCycloneDX failed: %v", err)
	}
	for _, c := range bom.Components {
		if c.Name == "sentinel-outside-pkg" {
			t.Fatalf("security regression: SBOM walker followed symlink outside repo root: %+v", c)
		}
	}
}
