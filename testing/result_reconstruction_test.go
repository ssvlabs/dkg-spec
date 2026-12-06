package testing

import (
	"fmt"
	mrand "math/rand"
	"regexp"
	"testing"

	"github.com/stretchr/testify/require"

	spec "github.com/ssvlabs/dkg-spec"
)

var anyOperatorID = regexp.MustCompile(`\boperator \d+\b`)

// requireReconstructionRejected checks that ValidateResults rejects results at the reconstruction
// step, returns nothing else, and names operatorID, or no operator when operatorID is zero.
func requireReconstructionRejected(t *testing.T, in resultsInput, results []*spec.Result, operatorID uint64) {
	t.Helper()
	pk, deposit, sigma, sharesData, err := spec.ValidateResults(
		in.ops, in.wc, in.valPK, in.fork, in.owner, in.nonce, in.amount, in.reqID, in.chainID, in.contract, results,
	)
	require.Error(t, err)
	require.Nil(t, pk)
	require.Nil(t, deposit)
	require.Nil(t, sigma)
	require.Nil(t, sharesData)
	require.ErrorContains(t, err, "invalid recovered validator pubkey")
	require.ErrorContains(t, err, "reconstruction step")
	named := anyOperatorID.FindAllString(err.Error(), -1)
	if operatorID == 0 {
		require.Empty(t, named, "no operator should be named in %q", err)
		return
	}
	require.NotEmpty(t, named, "no operator named in %q", err)
	for _, m := range named {
		require.Equal(t, fmt.Sprintf("operator %d", operatorID), m, "in %q", err)
	}
}

// A share public key that is inconsistent with the other operators' shares fails at the
// reconstruction step. When exactly one share key accounts for the difference, the error names
// that operator, whether or not its ceremony proof still verifies; otherwise it names none.
func TestValidateResultsReconstructionAttribution(t *testing.T) {
	rng := mrand.New(mrand.NewSource(sharePoPSeed))
	for _, n := range committeeSizes {
		t.Run(fmt.Sprintf("n%d", n), func(t *testing.T) {
			c := fixtureResultCommittee(t, n)
			in := fixtureInput(c)
			control := func(t *testing.T) {
				t.Helper()
				_, err := in.validate(fixtureResults(n))
				require.NoError(t, err, "control")
			}
			positions := func() []int { return []int{0, n - 1, rng.Intn(n)} }

			t.Run("share_key_substituted_proof_stale", func(t *testing.T) {
				control(t)
				for _, i := range positions() {
					rs := cloneResults(fixtureResults(n))
					// another operator's valid share key; the ceremony proof no longer matches
					rs[i].SignedProof.Proof.SharePubKey = c.shares[(i+1)%n].GetPublicKey().Serialize()
					require.Error(t, spec.VerifyCeremonyProof(c.ops[i].PubKey, rs[i].SignedProof))
					requireReconstructionRejected(t, in, rs, rs[i].OperatorID)
				}
				control(t)
			})
			t.Run("share_key_substituted_proof_resigned", func(t *testing.T) {
				control(t)
				for _, i := range positions() {
					rs := cloneResults(fixtureResults(n))
					// the operator signs its own proof over a share key that is not its share's
					rs[i].SignedProof.Proof.SharePubKey = randomSecret(t, rng).GetPublicKey().Serialize()
					resignProof(t, rs[i], c.opSKs[i])
					require.NoError(t, spec.VerifyCeremonyProof(c.ops[i].PubKey, rs[i].SignedProof))
					requireReconstructionRejected(t, in, rs, rs[i].OperatorID)
				}
				control(t)
			})
			t.Run("expected_validator_key_wrong", func(t *testing.T) {
				control(t)
				altered := in
				altered.valPK = randomSecret(t, rng).GetPublicKey().Serialize()
				requireReconstructionRejected(t, altered, cloneResults(fixtureResults(n)), 0)
				control(t)
			})
			t.Run("two_shares_substituted", func(t *testing.T) {
				control(t)
				for k := 0; k < 3; k++ {
					rs := cloneResults(fixtureResults(n))
					perm := rng.Perm(n)
					for _, i := range perm[:2] {
						rs[i].SignedProof.Proof.SharePubKey = randomSecret(t, rng).GetPublicKey().Serialize()
						resignProof(t, rs[i], c.opSKs[i])
					}
					requireReconstructionRejected(t, in, rs, 0)
				}
				control(t)
			})
		})
	}
}

// ValidateResult called directly names the operator when its share proof of possession does not
// decode or does not verify.
func TestValidateResultSharePoPNamesOperator(t *testing.T) {
	rng := mrand.New(mrand.NewSource(sharePoPSeed))
	for _, n := range committeeSizes {
		t.Run(fmt.Sprintf("n%d", n), func(t *testing.T) {
			c := fixtureResultCommittee(t, n)
			in := fixtureInput(c)
			cases := []struct {
				name  string
				alter func(rs []*spec.Result, i int)
			}{
				{"share_pop_zero", func(rs []*spec.Result, i int) { rs[i].SharePoP = [96]byte{} }},
				{"share_pop_of_other_operator", func(rs []*spec.Result, i int) { rs[i].SharePoP = rs[(i+1)%n].SharePoP }},
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					for _, i := range []int{0, n - 1, rng.Intn(n)} {
						rs := cloneResults(fixtureResults(n))
						require.NoError(t, in.validateOne(rs[i]), "control before")
						tc.alter(rs, i)
						err := in.validateOne(rs[i])
						require.Error(t, err)
						require.ErrorContains(t, err, "share proof of possession")
						require.Regexp(t, regexp.MustCompile(fmt.Sprintf(`\boperator %d\b`, rs[i].OperatorID)), err.Error())
						require.NoError(t, in.validateOne(fixtureResults(n)[i]), "control after")
					}
				})
			}
		})
	}
}
