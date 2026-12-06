package testing

import (
	"testing"

	"github.com/stretchr/testify/require"

	spec "github.com/ssvlabs/dkg-spec"
)

// ---- missing proof ----

// legacyNilProofError is the error v1.2.0 returns when a SignedProof without a Proof is encoded.
const legacyNilProofError = "Proof.ValidatorPubKey (bytes array does not have the correct length): expected 48 and 0 found"

// Encoding a signed proof whose Proof is missing returns the field-length error and does not
// panic, also through the exported MarshalSSZTo methods that do not size their input first.
func TestWireNilProof(t *testing.T) {
	sig := make([]byte, 256)
	result := func() *spec.Result {
		return &spec.Result{
			DepositPartialSignature:    make([]byte, 96),
			OwnerNoncePartialSignature: make([]byte, 96),
			SignedProof:                spec.SignedProof{Signature: sig},
		}
	}
	for _, c := range []struct {
		name string
		call func() error
	}{
		{"signed_proof_marshal_ssz_to", func() error { _, err := (&spec.SignedProof{Signature: sig}).MarshalSSZTo(nil); return err }},
		{"signed_proof_marshal_ssz", func() error { _, err := (&spec.SignedProof{Signature: sig}).MarshalSSZ(); return err }},
		{"result_marshal_ssz_to", func() error { _, err := result().MarshalSSZTo(nil); return err }},
		{"result_marshal_ssz", func() error { _, err := result().MarshalSSZ(); return err }},
	} {
		t.Run(c.name, func(t *testing.T) {
			var err error
			require.NotPanics(t, func() { err = c.call() })
			require.EqualError(t, err, legacyNilProofError)
		})
	}
}
