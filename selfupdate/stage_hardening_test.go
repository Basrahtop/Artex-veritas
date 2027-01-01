package selfupdate

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"strings"
	"testing"
)

func TestVerifyReleaseChecksumsSignature_RejectsUnsignedAndAcceptsSigned(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rawSums := []byte("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  artex_linux_amd64.zip\n")
	sig := ed25519.Sign(priv, rawSums)

	// Valid Ed25519 signature succeeds.
	if err := VerifyChecksumsSignature(rawSums, []byte(hex.EncodeToString(sig)), pub); err != nil {
		t.Fatalf("expected valid signature to pass, got: %v", err)
	}
	// Tampered manifest fails verification.
	tampered := append([]byte(nil), rawSums...)
	tampered[0] = 'f'
	if err := VerifyChecksumsSignature(tampered, sig, pub); err == nil {
		t.Fatalf("expected tampered SHA256SUMS to fail Ed25519 signature verification")
	}

	// Missing pinned public key fails closed by default.
	t.Setenv(UpdatePubKeyEnv, "")
	t.Setenv(AllowUnsignedUpdateEnv, "")
	rel := &Release{TagName: "v1.0.0"}
	if err := verifyReleaseChecksumsSignature(context.Background(), http.DefaultClient, rel, rawSums); err == nil || !strings.Contains(err.Error(), "unsigned update rejected") {
		t.Fatalf("expected unsigned update to be rejected by default, got: %v", err)
	}

	// Pinned public key set, but release missing SHA256SUMS.sig -> fail closed.
	t.Setenv(UpdatePubKeyEnv, hex.EncodeToString(pub))
	if err := verifyReleaseChecksumsSignature(context.Background(), http.DefaultClient, rel, rawSums); err == nil || !strings.Contains(err.Error(), sumsSigAsset) {
		t.Fatalf("expected missing %s to fail closed, got: %v", sumsSigAsset, err)
	}
}
