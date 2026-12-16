package testing

import (
	"bytes"
	"fmt"
	"math/big"
	mrand "math/rand"
	"regexp"
	"testing"

	"github.com/herumi/bls-eth-go-binary/bls"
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
// reconstruction step. The error names an operator only when that operator's ceremony proof is not
// signed by its own RSA key; a share key that the operator signed itself, a wrong expected key and
// any number of self-signed bad shares name no operator.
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
				// every operator whose proof is not signed by it is named
				rs := cloneResults(fixtureResults(n))
				perm := rng.Perm(n)
				for _, i := range perm[:2] {
					rs[i].SignedProof.Proof.SharePubKey = randomSecret(t, rng).GetPublicKey().Serialize()
				}
				_, _, _, sharesData, err := spec.ValidateResults(in.ops, in.wc, in.valPK, in.fork, in.owner, in.nonce, in.amount, in.reqID, in.chainID, in.contract, rs)
				require.Nil(t, sharesData)
				require.ErrorContains(t, err, "reconstruction step")
				named := anyOperatorID.FindAllString(err.Error(), -1)
				want := []string{fmt.Sprintf("operator %d", rs[perm[0]].OperatorID), fmt.Sprintf("operator %d", rs[perm[1]].OperatorID)}
				require.ElementsMatch(t, want, named, "in %q", err)
				control(t)
			})
			t.Run("share_key_substituted_proof_resigned", func(t *testing.T) {
				control(t)
				for _, i := range positions() {
					rs := cloneResults(fixtureResults(n))
					// the operator signs its own proof over a share key that is not its share's;
					// the share keys alone cannot tell which operator is at fault
					rs[i].SignedProof.Proof.SharePubKey = randomSecret(t, rng).GetPublicKey().Serialize()
					resignProof(t, rs[i], c.opSKs[i])
					require.NoError(t, spec.VerifyCeremonyProof(c.ops[i].PubKey, rs[i].SignedProof))
					requireReconstructionRejected(t, in, rs, 0)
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
			t.Run("colluding_pair_shifted_shares", func(t *testing.T) {
				control(t)
				// operators 2 and 3 against honest operator 1, then a seeded pair and honest operator
				perm := rng.Perm(n)
				for _, pick := range [][3]int{{1, 2, 0}, {perm[0], perm[1], perm[2]}} {
					a, b, honest := pick[0], pick[1], pick[2]
					rs := cloneResults(fixtureResults(n))
					rs[a], rs[b] = colludingPair(t, c, in, a, b, honest)
					for _, i := range []int{a, b} {
						require.NoError(t, in.validateOne(rs[i]), "operator %d's result is individually valid", rs[i].OperatorID)
					}
					others := make([]*spec.Result, 0, n-1)
					others = append(others, rs[:honest]...)
					others = append(others, rs[honest+1:]...)
					pk, err := spec.RecoverValidatorPKFromResults(others)
					require.NoError(t, err)
					require.True(t, bytes.Equal(pk, in.valPK), "leaving out honest operator %d recovers the expected key", rs[honest].OperatorID)
					requireReconstructionRejected(t, in, rs, 0)
				}
				control(t)
			})
		})
	}
}

// blsOrder is the order r of the BLS12-381 scalar field.
var blsOrder, _ = new(big.Int).SetString("73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001", 16)

// lagrangeAtZero returns the Lagrange coefficient of id at zero over ids, modulo r.
func lagrangeAtZero(id uint64, ids []uint64) *big.Int {
	num, den := big.NewInt(1), big.NewInt(1)
	for _, m := range ids {
		if m == id {
			continue
		}
		num.Mul(num, new(big.Int).SetUint64(m))
		den.Mul(den, new(big.Int).Sub(new(big.Int).SetUint64(m), new(big.Int).SetUint64(id)))
	}
	den.Mod(den, blsOrder)
	return num.Mul(num, den.ModInverse(den, blsOrder)).Mod(num, blsOrder)
}

// colludingPair builds results for the operators at indexes a and b over shares shifted so that
// the key recovered from every operator but the one at index honest is the validator key. Each
// result is signed by its own operator's keys and is individually valid.
func colludingPair(t *testing.T, c *resultCommittee, in resultsInput, a, b, honest int) (*spec.Result, *spec.Result) {
	t.Helper()
	var ids []uint64
	for i, op := range c.ops {
		if i != honest {
			ids = append(ids, op.ID)
		}
	}
	// λa·δa + λb·δb = 0 with δa = λb and δb = −λa
	la, lb := lagrangeAtZero(c.ops[a].ID, ids), lagrangeAtZero(c.ops[b].ID, ids)
	deltas := map[int]*big.Int{a: lb, b: new(big.Int).Mod(new(big.Int).Neg(la), blsOrder)}
	out := map[int]*spec.Result{}
	for _, i := range []int{a, b} {
		offset := &bls.SecretKey{}
		require.NoError(t, offset.SetDecString(deltas[i].String()))
		share := &bls.SecretKey{}
		require.NoError(t, share.Deserialize(c.shares[i].Serialize()))
		share.Add(offset)
		r, err := spec.BuildResult(c.ops[i].ID, in.reqID, share, c.opSKs[i], in.valPK, in.owner, in.wc, in.fork, in.nonce, in.amount, in.chainID, in.contract)
		require.NoError(t, err)
		out[i] = r
	}
	return out[a], out[b]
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
