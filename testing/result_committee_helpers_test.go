package testing

import (
	"bytes"
	"crypto/rsa"
	"encoding/hex"
	"fmt"
	"strconv"
	"testing"

	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/ethereum/go-ethereum/common"
	eth_crypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/herumi/bls-eth-go-binary/bls"
	"github.com/stretchr/testify/require"

	spec "github.com/ssvlabs/dkg-spec"
	spec_crypto "github.com/ssvlabs/dkg-spec/crypto"
	"github.com/ssvlabs/dkg-spec/testing/fixtures"
)

// Committee sizes the library supports.
var committeeSizes = []int{4, 7, 10, 13}

// resultCommittee is one fixture validator with its operators, their RSA keys and their shares.
type resultCommittee struct {
	n           int
	ops         []*spec.Operator
	opSKs       []*rsa.PrivateKey
	validatorSK *bls.SecretKey
	validatorPK []byte
	shares      []*bls.SecretKey
}

func fixtureResultCommittee(t *testing.T, n int) *resultCommittee {
	t.Helper()
	validator, shareHexes := fixtureShares(n)
	c := &resultCommittee{
		n:           n,
		ops:         fixtures.GenerateOperators(n),
		validatorSK: blsSecret(t, validator),
	}
	c.validatorPK = c.validatorSK.GetPublicKey().Serialize()
	for i := 0; i < n; i++ {
		c.opSKs = append(c.opSKs, fixtures.OperatorSK(operatorSKs()[i]))
		c.shares = append(c.shares, blsSecret(t, shareHexes[i]))
	}
	return c
}

func fixtureResults(n int) []*spec.Result {
	switch n {
	case 4:
		return fixtures.Results4Operators()
	case 7:
		return fixtures.Results7Operators()
	case 10:
		return fixtures.Results10Operators()
	case 13:
		return fixtures.Results13Operators()
	}
	panic("unsupported committee size")
}

// resultsInput is everything a caller of ValidateResults supplies besides the results.
type resultsInput struct {
	ops      []*spec.Operator
	wc       []byte
	valPK    []byte
	fork     [4]byte
	owner    [20]byte
	nonce    uint64
	amount   phase0.Gwei
	reqID    [24]byte
	chainID  uint64
	contract [20]byte
}

// fixtureInput is the registration the fixture results were made for.
func fixtureInput(c *resultCommittee) resultsInput {
	return resultsInput{
		ops:      c.ops,
		wc:       fixtures.TestWithdrawalCred,
		valPK:    c.validatorPK,
		fork:     fixtures.TestFork,
		owner:    fixtures.TestOwnerAddress,
		nonce:    fixtures.TestNonce,
		amount:   fixtures.TestAmount,
		reqID:    fixtures.TestRequestID,
		chainID:  fixtures.TestChainID,
		contract: fixtures.TestContractAddress,
	}
}

type validatedResults struct {
	pk         *bls.PublicKey
	deposit    *phase0.DepositData
	sigma      *bls.Sign
	sharesData []byte
}

func (in resultsInput) validate(results []*spec.Result) (*validatedResults, error) {
	pk, deposit, sigma, sharesData, err := spec.ValidateResults(
		in.ops, in.wc, in.valPK, in.fork, in.owner, in.nonce, in.amount, in.reqID, in.chainID, in.contract, results,
	)
	if err != nil {
		return nil, err
	}
	return &validatedResults{pk: pk, deposit: deposit, sigma: sigma, sharesData: sharesData}, nil
}

func (in resultsInput) validateOne(result *spec.Result) error {
	return spec.ValidateResult(in.ops, in.owner, in.reqID, in.wc, in.valPK, in.fork, in.nonce, in.amount, in.chainID, in.contract, result)
}

func (in resultsInput) registration() spec_crypto.SharePoPRegistration {
	return spec_crypto.SharePoPRegistration{
		ChainID:         in.chainID,
		Contract:        in.contract,
		Owner:           in.owner,
		Nonce:           in.nonce,
		ValidatorPubKey: in.valPK,
	}
}

// buildResults runs BuildResult for every operator of c with the registration in.
func buildResults(t *testing.T, c *resultCommittee, in resultsInput) []*spec.Result {
	t.Helper()
	out := make([]*spec.Result, c.n)
	for i := 0; i < c.n; i++ {
		r, err := spec.BuildResult(c.ops[i].ID, in.reqID, c.shares[i], c.opSKs[i], in.valPK, in.owner, in.wc, in.fork, in.nonce, in.amount, in.chainID, in.contract)
		require.NoError(t, err)
		out[i] = r
	}
	return out
}

func cloneResult(r *spec.Result) *spec.Result {
	out := *r
	out.DepositPartialSignature = bytes.Clone(r.DepositPartialSignature)
	out.OwnerNoncePartialSignature = bytes.Clone(r.OwnerNoncePartialSignature)
	out.SignedProof.Signature = bytes.Clone(r.SignedProof.Signature)
	if r.SignedProof.Proof != nil {
		p := *r.SignedProof.Proof
		p.ValidatorPubKey = bytes.Clone(p.ValidatorPubKey)
		p.EncryptedShare = bytes.Clone(p.EncryptedShare)
		p.SharePubKey = bytes.Clone(p.SharePubKey)
		out.SignedProof.Proof = &p
	}
	return &out
}

func cloneResults(rs []*spec.Result) []*spec.Result {
	out := make([]*spec.Result, len(rs))
	for i, r := range rs {
		out[i] = cloneResult(r)
	}
	return out
}

// resignProof signs r's ceremony proof again with the operator's RSA key, so that only the check the
// case is about can reject it.
func resignProof(t *testing.T, r *spec.Result, sk *rsa.PrivateKey) {
	t.Helper()
	root, err := r.SignedProof.Proof.HashTreeRoot()
	require.NoError(t, err)
	sig, err := spec_crypto.SignRSA(sk, root[:])
	require.NoError(t, err)
	r.SignedProof.Signature = sig
	require.NoError(t, spec.VerifyCeremonyProof(encodeRSAPub(t, sk), r.SignedProof))
}

func encodeRSAPub(t *testing.T, sk *rsa.PrivateKey) []byte {
	t.Helper()
	b, err := spec_crypto.EncodeRSAPublicKey(&sk.PublicKey)
	require.NoError(t, err)
	return b
}

// eip55 encodes addr as EIP-55 mixed-case hex, independently of the address type's own encoder.
func eip55(addr [20]byte) string {
	lower := hex.EncodeToString(addr[:])
	h := eth_crypto.Keccak256([]byte(lower))
	out := []byte("0x")
	for i, ch := range []byte(lower) {
		nibble := h[i/2]
		if i%2 == 0 {
			nibble >>= 4
		}
		if ch >= 'a' && ch <= 'f' && nibble&0x0f >= 8 {
			ch -= 'a' - 'A'
		}
		out = append(out, ch)
	}
	return string(out)
}

// ownerNonceRoot is keccak256 of the EIP-55 owner, a colon and the decimal nonce, as given.
func ownerNonceRoot(owner [20]byte, nonce uint64) []byte {
	return eth_crypto.Keccak256([]byte(eip55(owner) + ":" + strconv.FormatUint(nonce, 10)))
}

// assembleSharesData lays out σ ‖ PK_1..PK_n ‖ Enc_1..Enc_n ‖ π_1..π_n from results already in
// ascending operator order.
func assembleSharesData(sigma []byte, ordered []*spec.Result) []byte {
	var b bytes.Buffer
	b.Write(sigma)
	for _, r := range ordered {
		b.Write(r.SignedProof.Proof.SharePubKey)
	}
	for _, r := range ordered {
		b.Write(r.SignedProof.Proof.EncryptedShare)
	}
	for _, r := range ordered {
		b.Write(r.SharePoP[:])
	}
	return b.Bytes()
}

func operatorIDs(ops []*spec.Operator) []uint64 {
	out := make([]uint64, len(ops))
	for i, op := range ops {
		out[i] = op.ID
	}
	return out
}

// requireValidCommittee checks a successful ValidateResults against values computed here: the
// validator key, σ as the validator key's own signature over the reduced owner nonce root, and
// sharesData assembled from the results in ascending operator order and accepted by the share proof
// verifier.
func requireValidCommittee(t *testing.T, c *resultCommittee, in resultsInput, ordered []*spec.Result, got *validatedResults) {
	t.Helper()
	require.Equal(t, c.validatorPK, got.pk.Serialize())
	wantSigma := c.validatorSK.SignByte(ownerNonceRoot(in.owner, in.nonce%65536)).Serialize()
	require.Equal(t, wantSigma, got.sigma.Serialize())
	require.Len(t, got.sharesData, 96+400*c.n)
	require.Equal(t, assembleSharesData(wantSigma, ordered), got.sharesData)
	require.NoError(t, spec_crypto.VerifySharePoPSharesData(got.sharesData, operatorIDs(c.ops), in.registration()))
	require.Equal(t, c.validatorPK, got.deposit.PublicKey[:])
	require.Equal(t, in.wc, got.deposit.WithdrawalCredentials)
	require.Equal(t, in.amount, got.deposit.Amount)
}

// requireResultsRejected checks the valid control, then the altered call, then the control again.
func requireResultsRejected(t *testing.T, in resultsInput, valid []*spec.Result, altered resultsInput, results []*spec.Result, want string) {
	t.Helper()
	_, err := in.validate(valid)
	require.NoError(t, err, "control before")
	got, err := altered.validate(results)
	require.Error(t, err)
	require.Nil(t, got)
	require.ErrorContains(t, err, want)
	_, err = in.validate(valid)
	require.NoError(t, err, "control after")
}

func popOf(t *testing.T, share *bls.SecretKey, reg spec_crypto.SharePoPRegistration, operatorID uint64, enc []byte) [96]byte {
	t.Helper()
	pk := share.GetPublicKey().Serialize()
	return [96]byte(share.SignByte(testDigest(reg, pk, operatorID, enc)).Serialize())
}

func nonceName(nonce uint64) string { return fmt.Sprintf("nonce_%d", nonce) }

var mixedCaseOwner = [20]byte(common.HexToAddress("0xe25583099ba105d9ec0a67f5ae86d90e50036425"))
