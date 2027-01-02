package db

import (
	"strings"
	"testing"
)

func TestSchemaContainsOrchestrationRunsTable(t *testing.T) {
	for _, want := range []string{
		"CREATE TABLE IF NOT EXISTS audit_orchestration_runs",
		"run_id               TEXT NOT NULL UNIQUE",
		"trial_count          INTEGER NOT NULL DEFAULT 1 CHECK (trial_count BETWEEN 1 AND 3)",
		"consensus_json       JSONB NOT NULL DEFAULT '{}'::jsonb",
		"witness_summary_json JSONB NOT NULL DEFAULT '{}'::jsonb",
		"posture_json         JSONB NOT NULL DEFAULT '{}'::jsonb",
		"proof_sha256         TEXT NOT NULL DEFAULT ''",
		"UNVERIFIABLE_NEEDS_ENV",
	} {
		if !strings.Contains(schemaSQL, want) {
			t.Fatalf("expected db/schema.sql to contain %q", want)
		}
	}
}
