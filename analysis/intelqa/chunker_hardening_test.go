package intelqa

import (
	"strings"
	"testing"
)

func TestNormalizeContent_RejectsDeeplyNestedJSON(t *testing.T) {
	// 3000 nested arrays (~6 KB input) previously amplified 3000x to 18 MB during MarshalIndent.
	deep := strings.Repeat("[", 3000) + "0" + strings.Repeat("]", 3000)
	if _, err := normalizeContent("json", deep); err == nil {
		t.Fatalf("expected normalizeContent to reject deeply nested JSON exceeding max depth")
	}

	// Normal advisory JSON succeeds.
	okJSON := `{"id":"CVE-2027-0001","affected":[{"package":"demo","versions":["1.0.0"]}]}`
	out, err := normalizeContent("json", okJSON)
	if err != nil {
		t.Fatalf("expected normal JSON advisory to succeed, got: %v", err)
	}
	if !strings.Contains(out, "CVE-2027-0001") {
		t.Fatalf("unexpected normalized output: %q", out)
	}
}
