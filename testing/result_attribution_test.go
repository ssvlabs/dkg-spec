package testing

import (
	"fmt"
	mrand "math/rand"
	"regexp"
	"testing"

	"github.com/stretchr/testify/require"

	spec "github.com/ssvlabs/dkg-spec"
)

// requireRejectedFor checks that ValidateResults rejects results, returns nothing else, names the
// operator whose result is at fault and keeps the underlying cause.
func requireRejectedFor(t *testing.T, in resultsInput, results []*spec.Result, operatorID uint64, cause string) {
	t.Helper()
	pk, deposit, sigma, sharesData, err := spec.ValidateResults(
		in.ops, in.wc, in.valPK, in.fork, in.owner, in.nonce, in.amount, in.reqID, in.chainID, in.contract, results,
	)
	require.Error(t, err)
	require.Nil(t, pk)
	require.Nil(t, deposit)
	require.Nil(t, sigma)
	require.Nil(t, sharesData)
	require.Regexp(t, regexp.MustCompile(fmt.Sprintf(`\boperator %d\b`, operatorID)), err.Error())
	require.ErrorContains(t, err, cause)
}

// A malformed share proof of possession from one operator names that operator.
func TestValidateResultsNamesOperatorOfMalformedSharePoP(t *testing.T) {
	c := fixtureResultCommittee(t, 4)
	in := fixtureInput(c)
	_, err := in.validate(fixtureResults(4))
	require.NoError(t, err, "control")
	rs := cloneResults(fixtureResults(4))
	rs[2].SharePoP = [96]byte{}
	require.Equal(t, uint64(3), rs[2].OperatorID)
	requireRejectedFor(t, in, rs, 3, "share proof of possession")
}

// attributionCase corrupts the result at index i, or uses it to build an invalid set, so that only
// that result's operator is at fault.
type attributionCase struct {
	name  string
	alter func(t *testing.T, c *resultCommittee, in resultsInput, rs []*spec.Result, i int) []*spec.Result
	cause string
}

func attributionCases() []attributionCase {
	return []attributionCase{
		{"share_pop_zero", func(t *testing.T, c *resultCommittee, in resultsInput, rs []*spec.Result, i int) []*spec.Result {
			rs[i].SharePoP = [96]byte{}
			return rs
		}, "share proof of possession"},
		{"share_pop_of_other_operator", func(t *testing.T, c *resultCommittee, in resultsInput, rs []*spec.Result, i int) []*spec.Result {
			rs[i].SharePoP = rs[(i+1)%len(rs)].SharePoP
			return rs
		}, "share proof of possession"},
		{"result_request_id", func(t *testing.T, c *resultCommittee, in resultsInput, rs []*spec.Result, i int) []*spec.Result {
			rs[i].RequestID[0] ^= 0xff
			return rs
		}, "invalid request ID"},
		{"deposit_partial_signature", func(t *testing.T, c *resultCommittee, in resultsInput, rs []*spec.Result, i int) []*spec.Result {
			rs[i].DepositPartialSignature = rs[(i+1)%len(rs)].DepositPartialSignature
			return rs
		}, "failed to verify partial signatures"},
		{"owner_nonce_partial_signature", func(t *testing.T, c *resultCommittee, in resultsInput, rs []*spec.Result, i int) []*spec.Result {
			rs[i].OwnerNoncePartialSignature = rs[(i+1)%len(rs)].OwnerNoncePartialSignature
			return rs
		}, "failed to verify partial signatures"},
		{"proof_signature", func(t *testing.T, c *resultCommittee, in resultsInput, rs []*spec.Result, i int) []*spec.Result {
			rs[i].SignedProof.Signature[0] ^= 0x01
			return rs
		}, "failed to validate ceremony proof"},
		{"proof_signed_by_other_operator", func(t *testing.T, c *resultCommittee, in resultsInput, rs []*spec.Result, i int) []*spec.Result {
			resignProof(t, rs[i], c.opSKs[(i+1)%len(rs)])
			return rs
		}, "failed to validate ceremony proof"},
		{"proof_owner", func(t *testing.T, c *resultCommittee, in resultsInput, rs []*spec.Result, i int) []*spec.Result {
			rs[i].SignedProof.Proof.Owner[0] ^= 0xff
			resignProof(t, rs[i], c.opSKs[i])
			return rs
		}, "proof owner does not match"},
		{"ciphertext_255_bytes", func(t *testing.T, c *resultCommittee, in resultsInput, rs []*spec.Result, i int) []*spec.Result {
			rs[i].SignedProof.Proof.EncryptedShare = rs[i].SignedProof.Proof.EncryptedShare[:255]
			resignProof(t, rs[i], c.opSKs[i])
			return rs
		}, "encrypted share length 255, want 256"},
		{"share_key_undecodable", func(t *testing.T, c *resultCommittee, in resultsInput, rs []*spec.Result, i int) []*spec.Result {
			bad := make([]byte, 48)
			for k := range bad {
				bad[k] = 0xff
			}
			rs[i].SignedProof.Proof.SharePubKey = bad
			resignProof(t, rs[i], c.opSKs[i])
			return rs
		}, "share public key"},
		{"nil_ceremony_proof", func(t *testing.T, c *resultCommittee, in resultsInput, rs []*spec.Result, i int) []*spec.Result {
			rs[i].SignedProof.Proof = nil
			return rs
		}, "missing ceremony proof"},
		{"duplicate_in_n_slots", func(t *testing.T, c *resultCommittee, in resultsInput, rs []*spec.Result, i int) []*spec.Result {
			rs[(i+1)%len(rs)] = cloneResult(rs[i])
			return rs
		}, "duplicate result"},
	}
}

// Every error that ValidateResults returns for one operator's result names that operator, for every
// committee size and a seeded choice of the operator at fault.
func TestValidateResultsErrorAttribution(t *testing.T) {
	rng := mrand.New(mrand.NewSource(sharePoPSeed))
	for _, n := range committeeSizes {
		t.Run(fmt.Sprintf("n%d", n), func(t *testing.T) {
			c := fixtureResultCommittee(t, n)
			in := fixtureInput(c)
			for _, tc := range attributionCases() {
				t.Run(tc.name, func(t *testing.T) {
					_, err := in.validate(fixtureResults(n))
					require.NoError(t, err, "control before")
					for _, i := range []int{0, n - 1, rng.Intn(n)} {
						rs := cloneResults(fixtureResults(n))
						id := rs[i].OperatorID
						rs = tc.alter(t, c, in, rs, i)
						requireRejectedFor(t, in, rs, id, tc.cause)
					}
					_, err = in.validate(fixtureResults(n))
					require.NoError(t, err, "control after")
				})
			}
		})
	}
}
