package db

import (
	"testing"

	"github.com/Autumn-27/artex/security/secretbox"
)

func TestGetRuntimePolicy_FailsClosedOnNilOrBrokenDB(t *testing.T) {
	var nilDB *DB
	p := nilDB.GetRuntimePolicy()
	if !p.EmergencyStop || !p.ReadOnlyMode || p.EgressMode != "enforce" {
		t.Fatalf("GetRuntimePolicy failed open on nil DB: %+v", p)
	}

	emptyDB := &DB{}
	p2 := emptyDB.GetRuntimePolicy()
	if !p2.EmergencyStop || !p2.ReadOnlyMode || p2.EgressMode != "enforce" {
		t.Fatalf("GetRuntimePolicy failed open on uninitialized DB: %+v", p2)
	}
}

func TestSecretboxSealOpenRoundTripForLLMKeys(t *testing.T) {
	box, err := secretbox.LoadOrCreateKey(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	d := (&DB{}).WithSecrets(box)
	sealed, err := d.SealSecret("sk-super-secret-api-key")
	if err != nil {
		t.Fatal(err)
	}
	if sealed == "sk-super-secret-api-key" {
		t.Fatalf("expected API key to be encrypted, got plaintext")
	}
	opened, err := d.OpenSecret(sealed)
	if err != nil {
		t.Fatal(err)
	}
	if opened != "sk-super-secret-api-key" {
		t.Fatalf("round-trip mismatch: got %q", opened)
	}
}
