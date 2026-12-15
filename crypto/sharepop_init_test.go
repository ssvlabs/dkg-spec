package crypto

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/herumi/bls-eth-go-binary/bls"
	"github.com/stretchr/testify/require"
)

// The BLS library is initialized once, during package initialization. herumi's initialization is
// not thread-safe, so no share proof entry point may initialize it again while other goroutines
// could be using it.

type initTestCommittee struct {
	ids        []uint64
	reg        SharePoPRegistration
	shares     []*bls.SecretKey
	encs       [][]byte
	sharesData []byte
}

func newInitTestCommittee(t *testing.T) *initTestCommittee {
	t.Helper()
	const n, threshold = 4, 3
	coeffs := make([]bls.SecretKey, threshold)
	for i := range coeffs {
		buf := sha256.Sum256([]byte(fmt.Sprintf("init-test/coefficient/%d", i)))
		require.NoError(t, coeffs[i].SetLittleEndianMod(buf[:]))
	}
	c := &initTestCommittee{ids: []uint64{1, 2, 3, 4}}
	c.reg = SharePoPRegistration{
		ChainID:         560048,
		Contract:        common.HexToAddress("0x80b1D93D1b27d0C2f6Bf11F8A29337537De575d2"),
		Owner:           common.HexToAddress("0xe25583099ba105d9ec0a67f5ae86d90e50036425"),
		Nonce:           65537,
		ValidatorPubKey: coeffs[0].GetPublicKey().Serialize(),
	}
	root := RegistrationSignatureRoot(c.reg.Owner, c.reg.Nonce)
	sd := &SharePoPSharesData{Signature: coeffs[0].SignByte(root[:]).Serialize()}
	for i, id := range c.ids {
		var blsID bls.ID
		require.NoError(t, blsID.SetDecString(fmt.Sprintf("%d", id)))
		share := &bls.SecretKey{}
		require.NoError(t, share.Set(coeffs, &blsID))
		enc := make([]byte, EncryptedShareLength)
		enc[0], enc[255] = byte(i), byte(id)
		proof, err := SignSharePoP(share, c.reg, id, enc)
		require.NoError(t, err)
		c.shares = append(c.shares, share)
		c.encs = append(c.encs, enc)
		sd.SharePubKeys = append(sd.SharePubKeys, share.GetPublicKey().Serialize())
		sd.EncryptedShares = append(sd.EncryptedShares, enc)
		sd.Proofs = append(sd.Proofs, proof)
	}
	raw, err := sd.Bytes()
	require.NoError(t, err)
	c.sharesData = raw
	require.Len(t, raw, SharePoPSharesDataLength(n))
	return c
}

// callEveryEntryPoint runs every share proof entry point on valid inputs and returns the errors of
// the ones that can fail.
func callEveryEntryPoint(t *testing.T, c *initTestCommittee) []error {
	t.Helper()
	var errs []error
	_ = SharePoPNonce(c.reg.Nonce)
	_ = RegistrationSignatureRoot(c.reg.Owner, c.reg.Nonce)
	_ = LegacySharesDataLength(4)
	_ = SharePoPSharesDataLength(4)
	pk := c.shares[0].GetPublicKey().Serialize()
	_, err := SharePoPPreimage(c.reg, pk, c.ids[0], c.encs[0])
	require.NoError(t, err)
	_, err = SharePoPMessage(c.reg, pk, c.ids[0], c.encs[0])
	require.NoError(t, err)
	sd, err := ParseSharePoPSharesData(c.sharesData, 4)
	require.NoError(t, err)
	_, err = sd.Bytes()
	require.NoError(t, err)

	proof, err := SignSharePoP(c.shares[0], c.reg, c.ids[0], c.encs[0])
	errs = append(errs, err)
	if err != nil {
		proof = sd.Proofs[0]
	}
	errs = append(errs, VerifySharePoP(pk, c.reg, c.ids[0], c.encs[0], proof))
	errs = append(errs, CheckBLSPublicKeyEncoding(pk))
	errs = append(errs, CheckBLSSignatureEncoding(proof))
	errs = append(errs, VerifySharePoPSharesData(c.sharesData, c.ids, c.reg))
	return errs
}

// The count is read before any share proof entry point runs in this test binary (no earlier test in
// this package calls one), so a first-use initialization is counted too.
func TestSharePoPEntryPointsDoNotReinitializeBLS(t *testing.T) {
	before := blsInitCount.Load()
	require.GreaterOrEqual(t, before, uint64(1), "package initialization must have initialized BLS")
	c := newInitTestCommittee(t)
	for _, err := range callEveryEntryPoint(t, c) {
		require.NoError(t, err)
	}
	require.Equal(t, before, blsInitCount.Load(), "an entry point initialized BLS at run time")
}

func TestSharePoPEntryPointsFailClosedWithoutBLS(t *testing.T) {
	c := newInitTestCommittee(t)
	require.NoError(t, VerifySharePoPSharesData(c.sharesData, c.ids, c.reg), "control before")

	saved := blsInitErr
	failure := errors.New("BLS initialization failed in this test")
	blsInitErr = failure
	defer func() { blsInitErr = saved }()

	before := blsInitCount.Load()
	for i, err := range callEveryEntryPoint(t, c) {
		require.ErrorIs(t, err, failure, "entry point %d", i)
	}
	require.Equal(t, before, blsInitCount.Load(), "a failed initialization must not be retried at run time")

	blsInitErr = saved
	require.NoError(t, VerifySharePoPSharesData(c.sharesData, c.ids, c.reg), "control after")
}
