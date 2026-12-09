package testing

import (
	"fmt"
	"math"
	"math/rand"
	"strconv"
	"testing"

	"github.com/herumi/bls-eth-go-binary/bls"
	"github.com/stretchr/testify/require"

	spec "github.com/ssvlabs/dkg-spec"
	spec_crypto "github.com/ssvlabs/dkg-spec/crypto"
)

// The reconstruction step sees share keys and operator IDs and nothing that shows which of them is
// wrong: the check interpolates from the first threshold-1 keys, so one wrong key among them makes a
// correct key after them fail, and a wrong operator ID does the same. A failure of this step names
// no operator, whichever key or ID is wrong and however many are.

const (
	reconstructionStepPrefix = "shares data verification failed at share key reconstruction step: "
	causeNoReconstruction    = "the share public keys do not reconstruct the validator public key"
	causeNoInterpolation     = "could not interpolate the share public keys"
)

func causeDegreeBelow(threshold int) string {
	return fmt.Sprintf("polynomial degree below %d: %d shares reconstruct the validator public key", threshold-1, threshold-1)
}

// requireReconstructionStepOnly checks that err is a verification failure at the share key
// reconstruction step that names no operator, in its fields or in its text. A non-empty cause must
// be the whole text after the step.
func requireReconstructionStepOnly(t *testing.T, err error, cause string) {
	t.Helper()
	require.Error(t, err)
	var pe *spec_crypto.SharePoPError
	require.ErrorAs(t, err, &pe, "error %q is not a share proof verification error", err)
	require.Equal(t, spec_crypto.SharePoPStepReconstruction, pe.Step, "wrong step in %q", err)
	require.False(t, pe.HasOperatorID, "operator named in %q", err)
	require.Zero(t, pe.OperatorID, "operator ID set in %q", err)
	require.Empty(t, anyOperatorID.FindAllString(err.Error(), -1), "operator named in the text %q", err)
	if cause != "" {
		require.Equal(t, reconstructionStepPrefix+cause, err.Error())
	}
}

// requireRejectedStepOnly verifies the valid control, then the altered payload, then the control
// again.
func requireRejectedStepOnly(t *testing.T, c *popCommittee, valid, altered []byte, ids []uint64, cause string) {
	t.Helper()
	require.NoError(t, spec_crypto.VerifySharePoPSharesData(valid, c.ids, c.reg), "control before")
	requireReconstructionStepOnly(t, spec_crypto.VerifySharePoPSharesData(altered, ids, c.reg), cause)
	require.NoError(t, spec_crypto.VerifySharePoPSharesData(valid, c.ids, c.reg), "control after")
}

// requireResultsRejectedStepOnly builds every result of c with BuildResult, checks that each one is
// valid on its own, and that ValidateResults rejects the set at the reconstruction step, names no
// operator and returns nothing else.
func requireResultsRejectedStepOnly(t *testing.T, c *resultCommittee, cause string) {
	t.Helper()
	in := fixtureInput(c)
	results := buildResults(t, c, in)
	for _, r := range results {
		require.NoError(t, in.validateOne(r), "each result is valid on its own")
	}
	pk, deposit, sigma, sharesData, err := spec.ValidateResults(
		in.ops, in.wc, in.valPK, in.fork, in.owner, in.nonce, in.amount, in.reqID, in.chainID, in.contract, results,
	)
	require.Nil(t, pk)
	require.Nil(t, deposit)
	require.Nil(t, sigma)
	require.Nil(t, sharesData)
	requireReconstructionStepOnly(t, err, cause)
}

func frFromUint64(t *testing.T, v uint64) *bls.Fr {
	t.Helper()
	var x bls.Fr
	require.NoError(t, x.SetString(strconv.FormatUint(v, 10), 10))
	return &x
}

// shiftedShare returns share + s * x^power * prod(x - id) over others, evaluated at x.
func shiftedShare(t *testing.T, share *bls.SecretKey, s *bls.SecretKey, x uint64, power int, others []uint64) *bls.SecretKey {
	t.Helper()
	term := *bls.CastFromSecretKey(s)
	for e := 0; e < power; e++ {
		bls.FrMul(&term, &term, frFromUint64(t, x))
	}
	for _, id := range others {
		var d bls.Fr
		bls.FrSub(&d, frFromUint64(t, x), frFromUint64(t, id))
		bls.FrMul(&term, &term, &d)
	}
	out := *share
	out.Add(bls.CastToSecretKey(&term))
	return &out
}

// recoverAt interpolates the keys at the given payload positions and returns the value at 0.
func recoverAt(t *testing.T, p *popPayload, ids []uint64, positions []int) []byte {
	t.Helper()
	pks := make([]bls.PublicKey, len(positions))
	blsIDs := make([]bls.ID, len(positions))
	for i, k := range positions {
		require.NoError(t, pks[i].Deserialize(p.pks[k]))
		blsIDs[i] = *blsID(t, ids[k])
	}
	var out bls.PublicKey
	require.NoError(t, out.Recover(pks, blsIDs))
	return out.Serialize()
}

func positions(from, to int) []int {
	var out []int
	for k := from; k < to; k++ {
		out = append(out, k)
	}
	return out
}

func TestSharePoPReconstructionNamesNoOperator(t *testing.T) {
	spec_crypto.InitBLS()
	rng := rand.New(rand.NewSource(sharePoPSeed))
	var committees []*popCommittee
	for _, n := range []int{4, 7, 10, 13} {
		committees = append(committees, fixtureCommittee(t, n), seededCommittee(t, rng, n))
	}
	for _, c := range committees {
		c := c
		t.Run(c.name, func(t *testing.T) {
			valid := c.payload(t)
			validBytes := valid.bytes()
			reject := func(t *testing.T, raw []byte, ids []uint64, cause string) {
				t.Helper()
				requireRejectedStepOnly(t, c, validBytes, raw, ids, cause)
			}
			unused := uint64(0)
			for _, id := range c.ids {
				unused = max(unused, id)
			}
			require.Less(t, unused, uint64(math.MaxUint64))
			unused++
			f := (c.n - 1) / 3

			t.Run("one_key_resigned", func(t *testing.T) {
				// A key off the polynomial that signs its own proof: only reconstruction can tell.
				for k := 0; k < c.n; k++ {
					t.Run(fmt.Sprintf("index_%d", k), func(t *testing.T) {
						alt := valid.clone()
						alt.resignShare(c, k, randomSecret(t, rng))
						reject(t, alt.bytes(), c.ids, causeNoReconstruction)
					})
				}
			})
			t.Run("one_key_sign_flipped", func(t *testing.T) {
				// The negated key is a valid encoding of another point.
				for k := 0; k < c.n; k++ {
					t.Run(fmt.Sprintf("index_%d", k), func(t *testing.T) {
						alt := valid.clone()
						alt.pks[k][0] ^= 0x20
						require.NoError(t, spec_crypto.CheckBLSPublicKeyEncoding(alt.pks[k]))
						reject(t, alt.bytes(), c.ids, causeNoReconstruction)
					})
				}
			})
			t.Run("one_operator_id_replaced", func(t *testing.T) {
				// The payload is valid; one operator ID is replaced by an ID no operator here has.
				for k := 0; k < c.n; k++ {
					t.Run(fmt.Sprintf("index_%d", k), func(t *testing.T) {
						ids := append([]uint64{}, c.ids...)
						ids[k] = unused
						reject(t, validBytes, ids, causeNoReconstruction)
					})
				}
			})
			t.Run("one_operator_id_zero", func(t *testing.T) {
				// ID 0 is the point the validator key is interpolated at, so no share can have it.
				for k := 0; k < c.n; k++ {
					t.Run(fmt.Sprintf("index_%d", k), func(t *testing.T) {
						ids := append([]uint64{}, c.ids...)
						ids[k] = 0
						reject(t, validBytes, ids, causeNoInterpolation)
					})
				}
			})
			t.Run("two_keys_resigned", func(t *testing.T) {
				a := rng.Intn(c.n)
				b := (a + 1 + rng.Intn(c.n-1)) % c.n
				alt := valid.clone()
				alt.resignShare(c, a, randomSecret(t, rng))
				alt.resignShare(c, b, randomSecret(t, rng))
				reject(t, alt.bytes(), c.ids, causeNoReconstruction)
			})
			t.Run("keys_moved_to_another_polynomial", func(t *testing.T) {
				// The last f+1 keys move to q(x) = p(x) + s*x*prod(x - id_h) over the operators h at
				// positions 1..threshold-2. q has the degree of p and the validator key at 0, and
				// agrees with p everywhere but at the first operator and the moved ones. The keys
				// can be computed from public values alone.
				first := c.n - (f + 1)
				require.Equal(t, c.threshold-1, first)
				s := randomSecret(t, rng)
				alt := valid.clone()
				for i := first; i < c.n; i++ {
					alt.resignShare(c, i, shiftedShare(t, c.shares[i], s, c.ids[i], 1, c.ids[1:first]))
				}
				// Every key but the first operator's is consistent with the validator key, so a rule
				// that drops one key at a time would blame the first operator, whose key is unchanged.
				require.Equal(t, c.reg.ValidatorPubKey, recoverAt(t, alt, c.ids, positions(1, c.threshold+1)))
				require.Equal(t, c.reg.ValidatorPubKey, recoverAt(t, alt, c.ids, positions(c.n-c.threshold, c.n)))
				require.NotEqual(t, c.reg.ValidatorPubKey, recoverAt(t, alt, c.ids, positions(0, c.threshold)))
				reject(t, alt.bytes(), c.ids, causeNoReconstruction)
			})
			t.Run("polynomial_degree_above_threshold", func(t *testing.T) {
				// Every share moves by s*id^threshold: a polynomial of degree threshold with the same
				// value at 0. σ and every proof verify, and all n keys still interpolate to the
				// validator key, but threshold keys do not determine it.
				s := randomSecret(t, rng)
				alt := valid.clone()
				for i := range c.ids {
					alt.resignShare(c, i, shiftedShare(t, c.shares[i], s, c.ids[i], c.threshold, nil))
				}
				require.Equal(t, c.reg.ValidatorPubKey, recoverAt(t, alt, c.ids, positions(0, c.n)))
				reject(t, alt.bytes(), c.ids, causeNoReconstruction)
			})
		})
	}
}

// Results built by BuildResult from a polynomial of degree threshold-2 are each valid on their own;
// ValidateResults rejects them at the reconstruction step without naming an operator.
func TestValidateResultsReconstructionNamesNoOperator(t *testing.T) {
	rng := rand.New(rand.NewSource(sharePoPSeed))
	for _, n := range committeeSizes {
		t.Run(fmt.Sprintf("n%d", n), func(t *testing.T) {
			t.Run("polynomial_degree_below_threshold", func(t *testing.T) {
				c := seededResultCommittee(t, rng, n, thresholdFor(n)-2)
				requireResultsRejectedStepOnly(t, c, causeDegreeBelow(thresholdFor(n)))
			})
		})
	}
}
