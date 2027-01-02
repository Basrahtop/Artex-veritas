package dedup

import (
	"testing"

	"github.com/Autumn-27/artex/analysis/orchestrator"
)

func TestDeduplicateClustersAndConsensusMatrix(t *testing.T) {
	findings := []orchestrator.AuditFinding{
		// Unanimous 3/3 finding in server/rbac.go with slightly different line ranges and severity (CRITICAL vs HIGH).
		{
			ID: "f1", Model: "gemini-helium", ShardID: "server", FilePath: "./server/rbac.go",
			StartLine: 77, EndLine: 95, Severity: "HIGH", CWE: "CWE-862",
			Title: "RBAC denylist allows operator access to admin settings", RootCause: "Denylist misses /api/settings route",
			Grounded: true,
		},
		{
			ID: "f2", Model: "deepseek-flash", ShardID: "server", FilePath: "server/rbac.go",
			StartLine: 80, EndLine: 109, Severity: "CRITICAL", CWE: "CWE-285",
			Title: "Operator privilege escalation via RBAC denylist gap", RootCause: "Admin routes not restricted by allowlist",
			CodeEvidence: "func authorizeRole()", Remediation: "Use strict role allowlist", Grounded: true,
		},
		{
			ID: "f3", Model: "deepseek-v4-pro", ShardID: "server", FilePath: "server/rbac.go",
			StartLine: 82, EndLine: 105, Severity: "CRITICAL", CWE: "CWE-863",
			Title: "Missing authorization allowlist for admin APIs", RootCause: "RBAC denylist permits operator access",
			Grounded: true,
		},
		// Exclusive finding caught only by deepseek-v4-pro in guard/ (which gemini-helium had filtered!).
		{
			ID: "f4", Model: "deepseek-v4-pro", ShardID: "guard", FilePath: "guard/guard.go",
			StartLine: 178, EndLine: 187, Severity: "HIGH", CWE: "CWE-78",
			Title: "Multiline command bypasses non-proxy egress check", RootCause: "Only first command token checked without newline splitting",
			Grounded: true,
		},
		// Cross-file companion finding referencing the exact same endpoint /api/analysis/witness.
		{
			ID: "f5", Model: "gemini-helium", ShardID: "server", FilePath: "server/analysis_api.go",
			StartLine: 1267, EndLine: 1276, Severity: "HIGH", CWE: "CWE-862",
			Title: "Missing admin check on /api/analysis/witness", RootCause: "Allows non-admin operator to execute witness tests on /api/analysis/witness",
			Grounded: true,
		},
		{
			ID: "f6", Model: "deepseek-flash", ShardID: "server", FilePath: "server/analysis_tools.go",
			StartLine: 855, EndLine: 864, Severity: "CRITICAL", CWE: "CWE-862",
			Title: "Unrestricted witness execution via /api/analysis/witness", RootCause: "Host tool mirrors /api/analysis/witness without admin guard",
			Grounded: true,
		},
	}

	res := Deduplicate(findings, ClusterOptions{
		Models: []string{"deepseek-flash", "deepseek-v4-pro", "gemini-helium"},
		ModelCostsUSD: map[string]float64{
			"deepseek-flash":  0.02,
			"deepseek-v4-pro": 0.06,
			"gemini-helium":   0.04,
		},
		FilteredShardsByModel: map[string][]string{
			"gemini-helium": {"guard"},
		},
	})

	if res.Matrix.TotalRaw != 6 {
		t.Fatalf("expected 6 raw findings, got %d", res.Matrix.TotalRaw)
	}
	if res.Matrix.TotalUnique != 3 {
		t.Fatalf("expected 3 unique clusters (rbac 3/3, witness cross-file 2/3, guard 1/3), got %d: %+v", res.Matrix.TotalUnique, res.Clusters)
	}
	if res.Matrix.UnanimousCount != 1 {
		t.Fatalf("expected 1 unanimous cluster, got %d", res.Matrix.UnanimousCount)
	}
	if res.Matrix.ExclusiveTotal != 1 {
		t.Fatalf("expected 1 exclusive cluster, got %d", res.Matrix.ExclusiveTotal)
	}

	// Verify canonical highest severity promoted to CRITICAL on the RBAC cluster.
	rbac := res.Clusters[0]
	if rbac.Severity != "CRITICAL" || !rbac.IsUnanimous || rbac.ConsensusCount != 3 {
		t.Fatalf("unexpected RBAC cluster: %+v", rbac)
	}

	// Verify apples-to-apples non-filtered shard overlap excludes the "guard" cluster (so 2 overlap clusters).
	if res.Matrix.OverlapTotalUnique != 2 {
		t.Fatalf("expected 2 non-filtered overlap clusters, got %d", res.Matrix.OverlapTotalUnique)
	}
	var heliumOverlap, proOverlap ModelConsensusMetrics
	for _, m := range res.Matrix.OverlapShardMetrics {
		if m.Model == "gemini-helium" {
			heliumOverlap = m
		}
		if m.Model == "deepseek-v4-pro" {
			proOverlap = m
		}
	}
	if heliumOverlap.RecallPct != 100.0 {
		t.Fatalf("expected gemini-helium overlap recall 100%% (caught both server clusters), got %.1f%%", heliumOverlap.RecallPct)
	}
	if proOverlap.RecallPct != 50.0 {
		t.Fatalf("expected deepseek-v4-pro overlap recall 50%% (caught 1 of 2 server clusters), got %.1f%%", proOverlap.RecallPct)
	}
}

func TestDeduplicateIsDeterministicRegardlessOfInputOrder(t *testing.T) {
	a := orchestrator.AuditFinding{
		ID: "1", Model: "m1", FilePath: "a/b.go", StartLine: 10, EndLine: 20,
		Severity: "HIGH", CWE: "CWE-22", Title: "Path traversal via symlink", RootCause: "Missing EvalSymlinks check", Grounded: true,
	}
	b := orchestrator.AuditFinding{
		ID: "2", Model: "m2", FilePath: "a/b.go", StartLine: 12, EndLine: 22,
		Severity: "MEDIUM", CWE: "CWE-59", Title: "Symlink escape path traversal", RootCause: "EvalSymlinks containment absent", Grounded: true,
	}

	r1 := Deduplicate([]orchestrator.AuditFinding{a, b}, ClusterOptions{})
	r2 := Deduplicate([]orchestrator.AuditFinding{b, a}, ClusterOptions{})

	if len(r1.Clusters) != 1 || len(r2.Clusters) != 1 {
		t.Fatalf("expected both orders to produce 1 cluster, got %d and %d", len(r1.Clusters), len(r2.Clusters))
	}
	if r1.Clusters[0].Severity != r2.Clusters[0].Severity || r1.Clusters[0].Title != r2.Clusters[0].Title {
		t.Fatalf("expected identical deterministic cluster output regardless of input order")
	}
}
