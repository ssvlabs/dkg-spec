package testing

import (
	"bytes"
	"math/rand"
	"testing"

	"github.com/herumi/bls-eth-go-binary/bls"
	"github.com/stretchr/testify/require"

	spec_crypto "github.com/ssvlabs/dkg-spec/crypto"
)

// TestSharePoPSubgroupCheckWithoutDecoderOrder turns off herumi's subgroup check inside Deserialize,
// which is on by default and otherwise rejects the non-subgroup points before the library's own
// explicit check runs. With it off, only the explicit check is left, and it must still reject them.
//
// The decoder setting is process-wide: this test must never call t.Parallel, and no test in this
// package runs in parallel with it. The default is restored even when an assertion fails, and the
// test checks the restoration itself: after its cleanup, and before anything can initialize the
// library again, which would turn the check back on by itself, the decoder must reject the
// non-subgroup points as it did at the start.
//
// The canonical-form check has no comparable switch in herumi: its only serialization setting
// replaces the whole encoding format, so that check stays covered only by the vectors that the
// decoder already rejects.
func TestSharePoPSubgroupCheckWithoutDecoderOrder(t *testing.T) {
	vs, _ := loadPoPVectors(t)
	spec_crypto.InitBLS()
	rng := rand.New(rand.NewSource(sharePoPSeed))
	c := seededCommittee(t, rng, 4)
	valid := c.payload(t)
	validBytes := valid.bytes()
	require.NoError(t, spec_crypto.VerifySharePoPSharesData(validBytes, c.ids, c.reg), "control with default decoder")

	// decoderRejects asks herumi's own decoder only and calls nothing that initializes the library.
	// It reports each group by name, so a missing G1 restore and a missing G2 restore differ.
	g1Point := mustHex(t, vs.Encodings["non_subgroup_g1"].Encoding)
	g2Point := mustHex(t, vs.Encodings["non_subgroup_g2"].Encoding)
	decoderRejects := func(when string) {
		var pk bls.PublicKey
		if pk.Deserialize(bytes.Clone(g1Point)) == nil {
			t.Errorf("the G1 decoder accepts a non-subgroup point %s", when)
		}
		var sig bls.Sign
		if sig.Deserialize(bytes.Clone(g2Point)) == nil {
			t.Errorf("the G2 decoder accepts a non-subgroup point %s", when)
		}
	}
	decoderRejects("before the test turns its subgroup check off")
	// Cleanups run last in, first out: registered first, this one runs after the restoring cleanup
	// below.
	t.Cleanup(func() { decoderRejects("after the test restored its subgroup check") })

	bls.VerifyPublicKeyOrder(false)
	bls.VerifySignatureOrder(false)
	t.Cleanup(func() {
		// herumi's default; nothing in this library changes it.
		bls.VerifyPublicKeyOrder(true)
		bls.VerifySignatureOrder(true)
	})

	g1Cases := []string{"non_subgroup_g1", "g1_last_bit_flip_on_curve_non_subgroup"}
	for _, name := range g1Cases {
		t.Run(name, func(t *testing.T) {
			enc := mustHex(t, vs.Encodings[name].Encoding)
			// The decoder now accepts the point; only the explicit check can reject it.
			var pk bls.PublicKey
			require.NoError(t, pk.Deserialize(enc))
			require.False(t, pk.IsValidOrder())

			require.Error(t, spec_crypto.CheckBLSPublicKeyEncoding(enc))
			reg := c.reg
			reg.ValidatorPubKey = enc
			requireRejected(t, c, validBytes, validBytes, c.ids, reg, spec_crypto.SharePoPStepEncoding, noOperator())
			for k, id := range c.ids {
				alt := valid.clone()
				alt.pks[k] = enc
				requireRejected(t, c, validBytes, alt.bytes(), c.ids, c.reg, spec_crypto.SharePoPStepEncoding, operator(id))
			}
			if canon := vs.Encodings[name].Canonical; canon != "" {
				require.NoError(t, spec_crypto.CheckBLSPublicKeyEncoding(mustHex(t, canon)), "control")
			}
		})
	}
	t.Run("non_subgroup_g2", func(t *testing.T) {
		enc := mustHex(t, vs.Encodings["non_subgroup_g2"].Encoding)
		var sig bls.Sign
		require.NoError(t, sig.Deserialize(enc))
		require.False(t, sig.IsValidOrder())

		require.Error(t, spec_crypto.CheckBLSSignatureEncoding(enc))
		alt := valid.clone()
		alt.sig = enc
		requireRejected(t, c, validBytes, alt.bytes(), c.ids, c.reg, spec_crypto.SharePoPStepEncoding, noOperator())
		for k, id := range c.ids {
			alt := valid.clone()
			alt.proofs[k] = enc
			requireRejected(t, c, validBytes, alt.bytes(), c.ids, c.reg, spec_crypto.SharePoPStepEncoding, operator(id))
		}
		require.NoError(t, spec_crypto.CheckBLSSignatureEncoding(valid.sig), "control")
	})
}
