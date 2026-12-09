package testing

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"fmt"
	"math"
	mrand "math/rand"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/herumi/bls-eth-go-binary/bls"
	"github.com/stretchr/testify/require"

	spec "github.com/ssvlabs/dkg-spec"
	spec_crypto "github.com/ssvlabs/dkg-spec/crypto"
	"github.com/ssvlabs/dkg-spec/testing/fixtures"
)

// The fixture results carry a share proof for the fixture registration, signed by the stored share
// over the stored ciphertext.
func TestResultFixturesSharePoP(t *testing.T) {
	for _, n := range committeeSizes {
		t.Run(fmt.Sprintf("n%d", n), func(t *testing.T) {
			c := fixtureResultCommittee(t, n)
			in := fixtureInput(c)
			for i, r := range fixtureResults(n) {
				require.Equal(t, c.ops[i].ID, r.OperatorID)
				require.Len(t, r.SignedProof.Proof.EncryptedShare, 256)
				require.Equal(t, c.shares[i].GetPublicKey().Serialize(), r.SignedProof.Proof.SharePubKey)
				require.Equal(t, popOf(t, c.shares[i], in.registration(), r.OperatorID, r.SignedProof.Proof.EncryptedShare), r.SharePoP, "operator %d", r.OperatorID)
			}
		})
	}
}

// BuildResult encrypts the share once and signs the share proof over exactly the ciphertext it
// returns. Encryption is randomized, so the checks use the bytes of this one result.
func TestBuildResultSharePoP(t *testing.T) {
	for _, n := range committeeSizes {
		t.Run(fmt.Sprintf("n%d", n), func(t *testing.T) {
			c := fixtureResultCommittee(t, n)
			in := fixtureInput(c)
			reg := in.registration()
			results := buildResults(t, c, in)
			base := baseValues[n]
			for i, r := range results {
				p := r.SignedProof.Proof
				id := c.ops[i].ID
				require.Equal(t, id, r.OperatorID)
				require.Equal(t, in.reqID, r.RequestID)
				require.Equal(t, c.validatorPK, p.ValidatorPubKey)
				require.Equal(t, c.shares[i].GetPublicKey().Serialize(), p.SharePubKey)
				require.Equal(t, in.owner, p.Owner)

				enc := p.EncryptedShare
				require.Len(t, enc, 256)
				plain, err := spec_crypto.Decrypt(c.opSKs[i], enc)
				require.NoError(t, err)
				require.Equal(t, []byte(c.shares[i].SerializeToHexStr()), plain)
				require.NoError(t, spec.VerifyCeremonyProof(c.ops[i].PubKey, r.SignedProof))

				// Deposit and registration partial signatures are those of v1.2.0.
				require.Equal(t, base.depositPartials[i], hex.EncodeToString(r.DepositPartialSignature))
				require.Equal(t, c.shares[i].SignByte(ownerNonceRoot(in.owner, in.nonce)).Serialize(), r.OwnerNoncePartialSignature)

				// The share proof is over the captured ciphertext, and over nothing else.
				require.Equal(t, popOf(t, c.shares[i], reg, id, enc), r.SharePoP)
				require.NoError(t, spec_crypto.VerifySharePoP(p.SharePubKey, reg, id, enc, r.SharePoP[:]))
				flipped := append([]byte{}, enc...)
				flipped[i%256] ^= 0x01
				require.Error(t, spec_crypto.VerifySharePoP(p.SharePubKey, reg, id, flipped, r.SharePoP[:]))
			}
			got, err := in.validate(results)
			require.NoError(t, err)
			requireValidCommittee(t, c, in, results, got)
			require.Equal(t, base.nonce0Sigma, hex.EncodeToString(got.sigma.Serialize()))
			require.Equal(t, base.depositSignature, hex.EncodeToString(got.deposit.Signature[:]))
			root, err := got.deposit.HashTreeRoot()
			require.NoError(t, err)
			require.Equal(t, base.depositDataRoot, hex.EncodeToString(root[:]))
		})
	}
}

// BuildResult signs nothing without a usable share, key and validator key, and refuses a
// ciphertext that is not 256 bytes.
func TestBuildResultRefuses(t *testing.T) {
	c := fixtureResultCommittee(t, 4)
	in := fixtureInput(c)
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	require.NoError(t, err)
	identity := mustHex(t, g1IdentityEncoding)
	cases := []struct {
		name  string
		share *bls.SecretKey
		sk    *rsa.PrivateKey
		valPK []byte
		want  string
	}{
		{"nil_share", nil, c.opSKs[0], c.validatorPK, "share"},
		{"zero_share", &bls.SecretKey{}, c.opSKs[0], c.validatorPK, "share"},
		{"nil_rsa_key", c.shares[0], nil, c.validatorPK, "key"},
		{"validator_key_47_bytes", c.shares[0], c.opSKs[0], c.validatorPK[:47], "validator public key"},
		{"validator_key_identity", c.shares[0], c.opSKs[0], identity, "validator public key"},
		{"rsa_key_1024_bits", c.shares[0], small, c.validatorPK, "encrypted share length 128, want 256"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, err := spec.BuildResult(1, in.reqID, c.shares[0], c.opSKs[0], c.validatorPK, in.owner, in.wc, in.fork, in.nonce, in.amount, in.chainID, in.contract)
			require.NoError(t, err, "control")
			require.NotNil(t, r)
			r, err = spec.BuildResult(1, in.reqID, tc.share, tc.sk, tc.valPK, in.owner, in.wc, in.fork, in.nonce, in.amount, in.chainID, in.contract)
			require.Error(t, err)
			require.ErrorContains(t, err, tc.want)
			require.Nil(t, r)
		})
	}
}

// The registration signature uses the owner nonce modulo 65536, as the share proof does. Below
// 65536 every value equals v1.2.0's.
func TestBuildResultNonceReduction(t *testing.T) {
	nonces := []uint64{0, 1, 65535, 65536, 65537, 1<<53 + 1, math.MaxUint64}
	for _, nonce := range nonces {
		t.Run(nonceName(nonce), func(t *testing.T) {
			for _, n := range committeeSizes {
				t.Run(fmt.Sprintf("n%d", n), func(t *testing.T) {
					c := fixtureResultCommittee(t, n)
					in := fixtureInput(c)
					in.nonce = nonce
					reduced := nonce % 65536
					base := baseValues[n]
					results := buildResults(t, c, in)
					for i, r := range results {
						require.Equal(t, c.shares[i].SignByte(ownerNonceRoot(in.owner, reduced)).Serialize(), r.OwnerNoncePartialSignature)
						require.Equal(t, base.depositPartials[i], hex.EncodeToString(r.DepositPartialSignature))
						if nonce == 65535 {
							require.Equal(t, base.nonce65535Partials[i], hex.EncodeToString(r.OwnerNoncePartialSignature))
						}
						if nonce >= 65536 {
							require.NotEqual(t, c.shares[i].SignByte(ownerNonceRoot(in.owner, nonce)).Serialize(), r.OwnerNoncePartialSignature)
						}
					}
					got, err := in.validate(results)
					require.NoError(t, err)
					requireValidCommittee(t, c, in, results, got)
					require.Equal(t, base.depositSignature, hex.EncodeToString(got.deposit.Signature[:]))
					switch nonce {
					case 0:
						require.Equal(t, base.nonce0Sigma, hex.EncodeToString(got.sigma.Serialize()))
					case 65535:
						require.Equal(t, base.nonce65535Sigma, hex.EncodeToString(got.sigma.Serialize()))
					}
					if nonce >= 65536 {
						require.NotEqual(t, c.validatorSK.SignByte(ownerNonceRoot(in.owner, nonce)).Serialize(), got.sigma.Serialize())
					}
				})
			}
		})
	}
	t.Run("owner_mixed_case", func(t *testing.T) {
		for _, nonce := range []uint64{65535, 65536, 65537} {
			c := fixtureResultCommittee(t, 4)
			in := fixtureInput(c)
			in.owner = mixedCaseOwner
			in.nonce = nonce
			require.NotEqual(t, "0x"+hex.EncodeToString(in.owner[:]), eip55(in.owner))
			results := buildResults(t, c, in)
			for i, r := range results {
				require.Equal(t, c.shares[i].SignByte(ownerNonceRoot(in.owner, nonce%65536)).Serialize(), r.OwnerNoncePartialSignature, "nonce %d", nonce)
			}
			got, err := in.validate(results)
			require.NoError(t, err)
			requireValidCommittee(t, c, in, results, got)
		}
	})
}

func TestPartialNonceRootReduction(t *testing.T) {
	owners := [][20]byte{fixtures.TestOwnerAddress, mixedCaseOwner}
	t.Run("below_65536_matches_v1_2_0", func(t *testing.T) {
		for _, owner := range owners {
			for _, nonce := range []uint64{0, 1, 65535} {
				key := fmt.Sprintf("%s:%d", eip55(owner), nonce)
				want, ok := basePartialNonceRoots[key]
				require.True(t, ok, key)
				require.Equal(t, want, hex.EncodeToString(spec.PartialNonceRoot(owner, nonce)), key)
				require.Equal(t, ownerNonceRoot(owner, nonce), spec.PartialNonceRoot(owner, nonce))
			}
		}
	})
	t.Run("reduced_mod_65536", func(t *testing.T) {
		for _, owner := range owners {
			for _, c := range []struct{ full, reduced uint64 }{
				{65536, 0}, {65537, 1}, {131071, 65535}, {1<<53 + 1, 1}, {math.MaxUint64, 65535},
			} {
				require.Equal(t, ownerNonceRoot(owner, c.reduced), spec.PartialNonceRoot(owner, c.full), "nonce %d", c.full)
				require.NotEqual(t, ownerNonceRoot(owner, c.full), spec.PartialNonceRoot(owner, c.full), "nonce %d", c.full)
			}
		}
	})
}

// resultsCommitteeCase alters a copy of the valid results or of the expected input.
type resultsCommitteeCase struct {
	name  string
	alter func(t *testing.T, c *resultCommittee, in *resultsInput, rs []*spec.Result) []*spec.Result
	want  string
}

func resultsCommitteeCases(rng *mrand.Rand) []resultsCommitteeCase {
	otherOwner := [20]byte(common.HexToAddress("0x00000000000000000000000000000000000000aa"))
	return []resultsCommitteeCase{
		{"missing_one_result", func(t *testing.T, c *resultCommittee, in *resultsInput, rs []*spec.Result) []*spec.Result {
			drop := rng.Intn(len(rs))
			return append(rs[:drop:drop], rs[drop+1:]...)
		}, "mistmatch results count"},
		{"threshold_results_only", func(t *testing.T, c *resultCommittee, in *resultsInput, rs []*spec.Result) []*spec.Result {
			return rs[:thresholdFor(c.n)]
		}, "mistmatch results count"},
		{"extra_result", func(t *testing.T, c *resultCommittee, in *resultsInput, rs []*spec.Result) []*spec.Result {
			return append(rs, cloneResult(rs[0]))
		}, "mistmatch results count"},
		{"duplicate_id_n_slots", func(t *testing.T, c *resultCommittee, in *resultsInput, rs []*spec.Result) []*spec.Result {
			i := 1 + rng.Intn(len(rs)-1)
			rs[i] = cloneResult(rs[0])
			return rs
		}, "duplicate result for operator 1"},
		{"id_outside_committee_n_slots", func(t *testing.T, c *resultCommittee, in *resultsInput, rs []*spec.Result) []*spec.Result {
			rs[len(rs)-1].OperatorID = 99
			return rs
		}, "the result for operator 99 is not in the committee"},
		{"nil_result", func(t *testing.T, c *resultCommittee, in *resultsInput, rs []*spec.Result) []*spec.Result {
			rs[rng.Intn(len(rs))] = nil
			return rs
		}, "missing result"},
		{"nil_ceremony_proof", func(t *testing.T, c *resultCommittee, in *resultsInput, rs []*spec.Result) []*spec.Result {
			rs[rng.Intn(len(rs))].SignedProof.Proof = nil
			return rs
		}, "missing ceremony proof"},
		{"operators_duplicate_id", func(t *testing.T, c *resultCommittee, in *resultsInput, rs []*spec.Result) []*spec.Result {
			ops := append([]*spec.Operator{}, in.ops...)
			ops[len(ops)-1] = ops[0]
			in.ops = ops
			return rs
		}, "operators not unique"},
		{"result_request_id", func(t *testing.T, c *resultCommittee, in *resultsInput, rs []*spec.Result) []*spec.Result {
			rs[rng.Intn(len(rs))].RequestID[0] ^= 0xff
			return rs
		}, "invalid request ID"},
		{"expected_request_id", func(t *testing.T, c *resultCommittee, in *resultsInput, rs []*spec.Result) []*spec.Result {
			in.reqID[23] ^= 0xff
			return rs
		}, "invalid request ID"},
		{"expected_owner", func(t *testing.T, c *resultCommittee, in *resultsInput, rs []*spec.Result) []*spec.Result {
			in.owner = otherOwner
			return rs
		}, "failed to verify nonce partial signatures"},
		{"proof_owner_substituted", func(t *testing.T, c *resultCommittee, in *resultsInput, rs []*spec.Result) []*spec.Result {
			i := rng.Intn(len(rs))
			rs[i].SignedProof.Proof.Owner = otherOwner
			resignProof(t, rs[i], c.opSKs[i])
			return rs
		}, "proof owner does not match"},
		{"expected_validator_key", func(t *testing.T, c *resultCommittee, in *resultsInput, rs []*spec.Result) []*spec.Result {
			other := fixtures.TestValidator4Operators
			if c.n == 4 {
				other = fixtures.TestValidator7Operators
			}
			in.valPK = fixtures.ShareSK(other).GetPublicKey().Serialize()
			return rs
		}, "invalid recovered validator pubkey"},
		{"share_key_substituted", func(t *testing.T, c *resultCommittee, in *resultsInput, rs []*spec.Result) []*spec.Result {
			i := rng.Intn(len(rs))
			rs[i].SignedProof.Proof.SharePubKey = randomSecret(t, rng).GetPublicKey().Serialize()
			resignProof(t, rs[i], c.opSKs[i])
			return rs
		}, "invalid recovered validator pubkey"},
		{"ciphertext_substituted", func(t *testing.T, c *resultCommittee, in *resultsInput, rs []*spec.Result) []*spec.Result {
			i := rng.Intn(len(rs))
			enc, err := spec_crypto.Encrypt(&c.opSKs[i].PublicKey, []byte(c.shares[i].SerializeToHexStr()))
			require.NoError(t, err)
			require.Len(t, enc, 256)
			rs[i].SignedProof.Proof.EncryptedShare = enc
			resignProof(t, rs[i], c.opSKs[i])
			return rs
		}, "share proof of possession"},
		{"ciphertext_255_bytes", func(t *testing.T, c *resultCommittee, in *resultsInput, rs []*spec.Result) []*spec.Result {
			i := rng.Intn(len(rs))
			rs[i].SignedProof.Proof.EncryptedShare = rs[i].SignedProof.Proof.EncryptedShare[:255]
			resignProof(t, rs[i], c.opSKs[i])
			return rs
		}, "encrypted share length 255, want 256"},
		{"ciphertext_257_bytes", func(t *testing.T, c *resultCommittee, in *resultsInput, rs []*spec.Result) []*spec.Result {
			i := rng.Intn(len(rs))
			rs[i].SignedProof.Proof.EncryptedShare = append(rs[i].SignedProof.Proof.EncryptedShare, 0)
			resignProof(t, rs[i], c.opSKs[i])
			return rs
		}, "encrypted share length 257, want 256"},
		{"share_pop_of_other_operator", func(t *testing.T, c *resultCommittee, in *resultsInput, rs []*spec.Result) []*spec.Result {
			i := 1 + rng.Intn(len(rs)-1)
			rs[i].SharePoP = rs[0].SharePoP
			return rs
		}, "share proof of possession"},
		{"share_pop_zero", func(t *testing.T, c *resultCommittee, in *resultsInput, rs []*spec.Result) []*spec.Result {
			rs[rng.Intn(len(rs))].SharePoP = [96]byte{}
			return rs
		}, "share proof of possession"},
		{"share_pop_other_validator_key", func(t *testing.T, c *resultCommittee, in *resultsInput, rs []*spec.Result) []*spec.Result {
			i := rng.Intn(len(rs))
			reg := in.registration()
			reg.ValidatorPubKey = randomSecret(t, rng).GetPublicKey().Serialize()
			rs[i].SharePoP = popOf(t, c.shares[i], reg, rs[i].OperatorID, rs[i].SignedProof.Proof.EncryptedShare)
			return rs
		}, "share proof of possession"},
		{"expected_chain_id", func(t *testing.T, c *resultCommittee, in *resultsInput, rs []*spec.Result) []*spec.Result {
			in.chainID++
			return rs
		}, "share proof of possession"},
		{"expected_contract", func(t *testing.T, c *resultCommittee, in *resultsInput, rs []*spec.Result) []*spec.Result {
			in.contract = [20]byte(common.HexToAddress(hoodiStageContract))
			return rs
		}, "share proof of possession"},
	}
}

// ValidateResults accepts only the whole committee, each operator exactly once, with every result
// bound to the expected request, validator key, owner, registration and operator.
func TestValidateResultsCommittee(t *testing.T) {
	rng := mrand.New(mrand.NewSource(sharePoPSeed))
	for _, n := range committeeSizes {
		t.Run(fmt.Sprintf("n%d", n), func(t *testing.T) {
			c := fixtureResultCommittee(t, n)
			in := fixtureInput(c)
			t.Run("valid", func(t *testing.T) {
				got, err := in.validate(fixtureResults(n))
				require.NoError(t, err)
				requireValidCommittee(t, c, in, fixtureResults(n), got)
				base := baseValues[n]
				require.Equal(t, base.nonce0Sigma, hex.EncodeToString(got.sigma.Serialize()))
				root, err := got.deposit.HashTreeRoot()
				require.NoError(t, err)
				require.Equal(t, base.depositDataRoot, hex.EncodeToString(root[:]))
			})
			t.Run("operators_unordered", func(t *testing.T) {
				shuffled := in
				shuffled.ops = append([]*spec.Operator{}, in.ops...)
				rng.Shuffle(len(shuffled.ops), func(i, j int) { shuffled.ops[i], shuffled.ops[j] = shuffled.ops[j], shuffled.ops[i] })
				got, err := shuffled.validate(fixtureResults(n))
				require.NoError(t, err)
				requireValidCommittee(t, c, in, fixtureResults(n), got)
			})
			for _, tc := range resultsCommitteeCases(rng) {
				t.Run(tc.name, func(t *testing.T) {
					altered := in
					rs := tc.alter(t, c, &altered, cloneResults(fixtureResults(n)))
					requireResultsRejected(t, in, fixtureResults(n), altered, rs, tc.want)
				})
			}
		})
	}
}

// Any order of the same results gives the same validator key, deposit data, σ and sharesData, in
// ascending operator order, and leaves the caller's slice as it was.
func TestValidateResultsPermutations(t *testing.T) {
	rng := mrand.New(mrand.NewSource(sharePoPSeed))
	for _, n := range committeeSizes {
		t.Run(fmt.Sprintf("n%d", n), func(t *testing.T) {
			c := fixtureResultCommittee(t, n)
			in := fixtureInput(c)
			want, err := in.validate(fixtureResults(n))
			require.NoError(t, err)
			wantRoot, err := want.deposit.HashTreeRoot()
			require.NoError(t, err)
			for k := 0; k < 8; k++ {
				ordered := fixtureResults(n)
				perm := rng.Perm(n)
				permuted := make([]*spec.Result, n)
				for i, j := range perm {
					permuted[i] = ordered[j]
				}
				got, err := in.validate(permuted)
				require.NoError(t, err, "permutation %v", perm)
				require.Equal(t, want.pk.Serialize(), got.pk.Serialize())
				require.Equal(t, want.sigma.Serialize(), got.sigma.Serialize())
				require.Equal(t, want.sharesData, got.sharesData)
				root, err := got.deposit.HashTreeRoot()
				require.NoError(t, err)
				require.Equal(t, wantRoot, root)
				for i, j := range perm {
					require.Equal(t, ordered[j].OperatorID, permuted[i].OperatorID, "input order changed")
				}
			}
		})
	}
}

// ValidateResult checks one result, including its share proof, after the existing checks.
func TestValidateResultSharePoP(t *testing.T) {
	for _, n := range committeeSizes {
		t.Run(fmt.Sprintf("n%d", n), func(t *testing.T) {
			c := fixtureResultCommittee(t, n)
			in := fixtureInput(c)
			for _, r := range fixtureResults(n) {
				require.NoError(t, in.validateOne(r))
			}
			r := cloneResult(fixtureResults(n)[0])
			other := in
			other.chainID = 1
			require.ErrorContains(t, other.validateOne(r), "share proof of possession")
			other = in
			other.nonce = 1
			require.Error(t, other.validateOne(r))
			r.SignedProof.Proof = nil
			require.ErrorContains(t, in.validateOne(r), "missing ceremony proof")
			require.ErrorContains(t, in.validateOne(nil), "missing result")
		})
	}
}

// seededResultCommittee draws a validator polynomial of the given degree from rng and splits it
// among the fixture operators 1..n.
func seededResultCommittee(t *testing.T, rng *mrand.Rand, n, degree int) *resultCommittee {
	t.Helper()
	coefficients := make([]bls.SecretKey, degree+1)
	for i := range coefficients {
		coefficients[i] = *randomSecret(t, rng)
	}
	c := &resultCommittee{n: n, ops: fixtures.GenerateOperators(n), validatorSK: &coefficients[0]}
	c.validatorPK = c.validatorSK.GetPublicKey().Serialize()
	for i := 0; i < n; i++ {
		c.opSKs = append(c.opSKs, fixtures.OperatorSK(operatorSKs()[i]))
		share := &bls.SecretKey{}
		require.NoError(t, share.Set(coefficients, blsID(t, uint64(i+1))))
		c.shares = append(c.shares, share)
	}
	return c
}

// Shares on a polynomial of lower degree than the threshold pass every per-result check, and the
// validator key is still their interpolation at 0, but fewer than threshold shares then reconstruct
// it and a node rejects the registration. ValidateResults rejects it at the reconstruction step.
func TestValidateResultsSeededCommittee(t *testing.T) {
	rng := mrand.New(mrand.NewSource(sharePoPSeed))
	// The higher degrees draw from a stream of their own, so the cases above keep their committees.
	higher := mrand.New(mrand.NewSource(sharePoPSeed))
	for _, n := range committeeSizes {
		t.Run(fmt.Sprintf("n%d", n), func(t *testing.T) {
			t.Run("valid", func(t *testing.T) {
				c := seededResultCommittee(t, rng, n, thresholdFor(n)-1)
				in := fixtureInput(c)
				in.nonce = 65536 + uint64(rng.Intn(65536))
				results := buildResults(t, c, in)
				got, err := in.validate(results)
				require.NoError(t, err)
				requireValidCommittee(t, c, in, results, got)
			})
			t.Run("polynomial_degree_below_threshold", func(t *testing.T) {
				c := seededResultCommittee(t, rng, n, thresholdFor(n)-2)
				in := fixtureInput(c)
				results := buildResults(t, c, in)
				for _, r := range results {
					require.NoError(t, in.validateOne(r), "each result is valid on its own")
				}
				got, err := in.validate(results)
				require.Nil(t, got)
				requireSharePoPStep(t, err, spec_crypto.SharePoPStepReconstruction, noOperator())
			})
			// Shares on a polynomial of higher degree with the same value at 0 are each valid on
			// their own and all n of them interpolate to the validator key, but threshold of them do
			// not determine it. Every operator is equally involved, so none is named.
			t.Run("polynomial_degree_threshold", func(t *testing.T) {
				c := seededResultCommittee(t, higher, n, thresholdFor(n))
				requireResultsRejectedStepOnly(t, c, causeNoReconstruction)
			})
			t.Run("polynomial_degree_n_minus_1", func(t *testing.T) {
				c := seededResultCommittee(t, higher, n, n-1)
				requireResultsRejectedStepOnly(t, c, causeNoReconstruction)
			})
		})
	}
}
