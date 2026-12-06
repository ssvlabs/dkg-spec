package testing

import (
	"fmt"
	mrand "math/rand"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/stretchr/testify/require"

	spec "github.com/ssvlabs/dkg-spec"
)

// requireRequestRejected checks that ValidateResults rejects results, returns nothing else, includes
// want, and names exactly operatorID, or no operator when operatorID is zero.
func requireRequestRejected(t *testing.T, in resultsInput, results []*spec.Result, operatorID uint64, want string) {
	t.Helper()
	pk, deposit, sigma, sharesData, err := spec.ValidateResults(
		in.ops, in.wc, in.valPK, in.fork, in.owner, in.nonce, in.amount, in.reqID, in.chainID, in.contract, results,
	)
	require.Error(t, err)
	require.Nil(t, pk)
	require.Nil(t, deposit)
	require.Nil(t, sigma)
	require.Nil(t, sharesData)
	require.ErrorContains(t, err, want)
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

// A request value that every result disagrees with names no operator: the caller's value may be
// what is wrong.
func TestValidateResultsRequestMismatchNamesNoOperator(t *testing.T) {
	for _, n := range committeeSizes {
		t.Run(fmt.Sprintf("n%d", n), func(t *testing.T) {
			c := fixtureResultCommittee(t, n)
			in := fixtureInput(c)
			cases := []struct {
				name  string
				alter func(in *resultsInput)
				cause string
			}{
				{"wrong_owner", func(in *resultsInput) {
					in.owner = [20]byte(common.HexToAddress("0x00000000000000000000000000000000000000aa"))
				}, "failed to verify partial signatures"},
				{"wrong_request_id", func(in *resultsInput) { in.reqID[0] ^= 0xff }, "invalid request ID"},
				{"wrong_chain_id", func(in *resultsInput) { in.chainID++ }, "share proof of possession"},
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					_, err := in.validate(fixtureResults(n))
					require.NoError(t, err, "control before")
					altered := in
					tc.alter(&altered)
					requireRequestRejected(t, altered, cloneResults(fixtureResults(n)), 0, "every result disagrees with the request")
					requireRequestRejected(t, altered, cloneResults(fixtureResults(n)), 0, tc.cause)
					_, err = in.validate(fixtureResults(n))
					require.NoError(t, err, "control after")
				})
			}
		})
	}
}

// A single result that fails while the other results pass is identified by its operator, with its
// cause.
func TestValidateResultsSingleResultNamed(t *testing.T) {
	rng := mrand.New(mrand.NewSource(sharePoPSeed))
	for _, n := range committeeSizes {
		t.Run(fmt.Sprintf("n%d", n), func(t *testing.T) {
			c := fixtureResultCommittee(t, n)
			in := fixtureInput(c)
			cases := []struct {
				name  string
				alter func(rs []*spec.Result, i int)
				cause string
			}{
				{"request_id", func(rs []*spec.Result, i int) { rs[i].RequestID[0] ^= 0xff }, "invalid request ID"},
				{"share_pop_zero", func(rs []*spec.Result, i int) { rs[i].SharePoP = [96]byte{} }, "share proof of possession"},
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					_, err := in.validate(fixtureResults(n))
					require.NoError(t, err, "control before")
					for _, i := range []int{0, n - 1, rng.Intn(n)} {
						rs := cloneResults(fixtureResults(n))
						tc.alter(rs, i)
						requireRequestRejected(t, in, rs, rs[i].OperatorID, fmt.Sprintf("the result for operator %d fails: ", rs[i].OperatorID))
						requireRequestRejected(t, in, rs, rs[i].OperatorID, tc.cause)
					}
					_, err = in.validate(fixtureResults(n))
					require.NoError(t, err, "control after")
				})
			}
		})
	}
}
