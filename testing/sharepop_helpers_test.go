package testing

import (
	"bytes"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"math/rand"
	"os"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	eth_crypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/herumi/bls-eth-go-binary/bls"
	"github.com/stretchr/testify/require"

	spec_crypto "github.com/ssvlabs/dkg-spec/crypto"
	"github.com/ssvlabs/dkg-spec/testing/fixtures"
)

// The test helpers below build preimages, digests, signatures and payloads on their own, from the
// field table, so that the library is compared against an independent assembly and against the
// known-answer vectors, never against itself.

const (
	// Seed for every committee, permutation and perturbation in these tests.
	sharePoPSeed = 65537

	vectorsPath   = "fixtures/vectors.json"
	vectorsSHA256 = "f2623ed5efa04aa477fc1d9d1dcf1ab4e9a9a2e9f624d8ef35c5d224ff260c14"

	popDST = "BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_"
	nulDST = "BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_"

	// Deployments used for the committee cases: Hoodi and its staging contract share one chain.
	hoodiChainID       = uint64(560048)
	hoodiContract      = "0x58410Bef803ECd7E63B23664C586A6DB72DAf59c"
	hoodiStageContract = "0xc07B3E9671f884FDa67E1e7D43d952E0e1369fd8"
	blsFieldModulusHex = "1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab"
)

// Canonical encodings of the identity in G1 and G2: compression and infinity flags, all else zero.
var (
	g1IdentityEncoding = "c0" + strings.Repeat("00", 47)
	g2IdentityEncoding = "c0" + strings.Repeat("00", 95)
)

type popVector struct {
	Name                        string `json:"name"`
	ChainID                     uint64 `json:"chain_id"`
	Contract                    string `json:"contract"`
	Owner                       string `json:"owner"`
	EarlierValidatorAddedEvents uint64 `json:"earlier_validator_added_events"`
	Nonce                       uint64 `json:"nonce"`
	ValidatorSecretKey          string `json:"validator_secret_key"`
	ValidatorPublicKey          string `json:"validator_public_key"`
	ShareSecretKey              string `json:"share_secret_key"`
	SharePublicKey              string `json:"share_public_key"`
	OperatorID                  uint64 `json:"operator_id"`
	EncryptedKey                string `json:"encrypted_key"`
	Preimage                    string `json:"preimage"`
	Digest                      string `json:"digest"`
	Signature                   string `json:"signature"`
}

type popWrongCiphersuite struct {
	Base                      string `json:"base"`
	BasicCiphersuiteSignature string `json:"basic_ciphersuite_signature"`
	SHA3Digest                string `json:"sha3_digest"`
	SHA3DigestSignature       string `json:"sha3_digest_signature"`
	UnhashedPreimageSignature string `json:"unhashed_preimage_signature"`
}

type popEncoding struct {
	Encoding  string `json:"encoding"`
	Canonical string `json:"canonical"`
	// Coordinates the generator searched from, for the two non-subgroup points.
	X   *uint64 `json:"x"`
	XRe *uint64 `json:"x_re"`
	XIm *uint64 `json:"x_im"`
}

type popVectors struct {
	Comment          string                 `json:"comment"`
	Ciphersuite      string                 `json:"ciphersuite"`
	Vectors          []popVector            `json:"vectors"`
	WrongCiphersuite popWrongCiphersuite    `json:"wrong_ciphersuite"`
	Encodings        map[string]popEncoding `json:"encodings"`
}

func loadPoPVectors(t *testing.T) (*popVectors, []byte) {
	t.Helper()
	raw, err := os.ReadFile(vectorsPath)
	require.NoError(t, err)
	var v popVectors
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	require.NoError(t, dec.Decode(&v))
	return &v, raw
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
	require.NoError(t, err)
	return b
}

func blsSecret(t *testing.T, hexStr string) *bls.SecretKey {
	t.Helper()
	spec_crypto.InitBLS()
	sk := &bls.SecretKey{}
	require.NoError(t, sk.SetHexString(hexStr))
	return sk
}

// testPreimage lays out the 202-byte transcript field by field: tag (16), chain ID (8, big-endian),
// contract (20), owner (20), nonce mod 2^16 (2, big-endian), validator key (48), share key (48),
// operator ID (8, big-endian), keccak256 of the ciphertext (32).
func testPreimage(chainID uint64, contract, owner common.Address, nonce uint64, validatorPK, sharePK []byte, operatorID uint64, enc []byte) []byte {
	out := make([]byte, 202)
	copy(out[0:16], "SSV_SHARE_POP_V1")
	binary.BigEndian.PutUint64(out[16:24], chainID)
	copy(out[24:44], contract[:])
	copy(out[44:64], owner[:])
	binary.BigEndian.PutUint16(out[64:66], uint16(nonce%65536))
	copy(out[66:114], validatorPK)
	copy(out[114:162], sharePK)
	binary.BigEndian.PutUint64(out[162:170], operatorID)
	copy(out[170:202], eth_crypto.Keccak256(enc))
	return out
}

func testDigest(reg spec_crypto.SharePoPRegistration, sharePK []byte, operatorID uint64, enc []byte) []byte {
	return eth_crypto.Keccak256(testPreimage(reg.ChainID, reg.Contract, reg.Owner, reg.Nonce, reg.ValidatorPubKey, sharePK, operatorID, enc))
}

// testRegistrationRoot is keccak256 of "<EIP-55 owner>:<nonce mod 2^16>".
func testRegistrationRoot(owner common.Address, nonce uint64) []byte {
	return eth_crypto.Keccak256([]byte(fmt.Sprintf("%s:%d", owner.Hex(), nonce%65536)))
}

// signWithDST signs msg with another hash-to-curve domain tag and restores the proof-of-possession
// tag before returning.
func signWithDST(t *testing.T, sk *bls.SecretKey, msg []byte, dst string) []byte {
	t.Helper()
	require.NoError(t, bls.SetDstG2(dst))
	defer func() { require.NoError(t, bls.SetDstG2(popDST)) }()
	return sk.SignByte(msg).Serialize()
}

// noncanonicalG2 returns sig with x_re (the second 48 bytes, no flag bits) replaced by x_re + p, a
// second encoding of the same point.
func noncanonicalG2(t *testing.T, sig []byte) []byte {
	t.Helper()
	require.Len(t, sig, 96)
	p, ok := new(big.Int).SetString(blsFieldModulusHex, 16)
	require.True(t, ok)
	xre := new(big.Int).SetBytes(sig[48:])
	xre.Add(xre, p)
	out := append([]byte{}, sig[:48]...)
	out = append(out, xre.FillBytes(make([]byte, 48))...)
	require.NotEqual(t, sig, out)
	return out
}

func randomSecret(t *testing.T, rng *rand.Rand) *bls.SecretKey {
	t.Helper()
	buf := make([]byte, 32)
	_, _ = rng.Read(buf)
	sk := &bls.SecretKey{}
	require.NoError(t, sk.SetLittleEndianMod(buf))
	require.False(t, sk.IsZero())
	return sk
}

func blsID(t *testing.T, id uint64) *bls.ID {
	t.Helper()
	out := &bls.ID{}
	require.NoError(t, out.SetDecString(fmt.Sprintf("%d", id)))
	return out
}

// popCommittee is one validator split among n operators with the material a verifier sees.
type popCommittee struct {
	name        string
	n           int
	threshold   int
	ids         []uint64
	validatorSK *bls.SecretKey
	shares      []*bls.SecretKey
	encs        [][]byte
	reg         spec_crypto.SharePoPRegistration
	// coefficients is nil for fixture committees, whose polynomial is not known.
	coefficients []bls.SecretKey
}

func thresholdFor(n int) int { return 2*((n-1)/3) + 1 }

func operatorSKs() []string {
	return []string{
		fixtures.TestOperator1SK, fixtures.TestOperator2SK, fixtures.TestOperator3SK, fixtures.TestOperator4SK,
		fixtures.TestOperator5SK, fixtures.TestOperator6SK, fixtures.TestOperator7SK, fixtures.TestOperator8SK,
		fixtures.TestOperator9SK, fixtures.TestOperator10SK, fixtures.TestOperator11SK, fixtures.TestOperator12SK,
		fixtures.TestOperator13SK,
	}
}

func fixtureShares(n int) (string, []string) {
	switch n {
	case 4:
		return fixtures.TestValidator4Operators, []string{fixtures.TestValidator4OperatorsShare1, fixtures.TestValidator4OperatorsShare2, fixtures.TestValidator4OperatorsShare3, fixtures.TestValidator4OperatorsShare4}
	case 7:
		return fixtures.TestValidator7Operators, []string{fixtures.TestValidator7OperatorsShare1, fixtures.TestValidator7OperatorsShare2, fixtures.TestValidator7OperatorsShare3, fixtures.TestValidator7OperatorsShare4, fixtures.TestValidator7OperatorsShare5, fixtures.TestValidator7OperatorsShare6, fixtures.TestValidator7OperatorsShare7}
	case 10:
		return fixtures.TestValidator10Operators, []string{fixtures.TestValidator10OperatorsShare1, fixtures.TestValidator10OperatorsShare2, fixtures.TestValidator10OperatorsShare3, fixtures.TestValidator10OperatorsShare4, fixtures.TestValidator10OperatorsShare5, fixtures.TestValidator10OperatorsShare6, fixtures.TestValidator10OperatorsShare7, fixtures.TestValidator10OperatorsShare8, fixtures.TestValidator10OperatorsShare9, fixtures.TestValidator10OperatorsShare10}
	case 13:
		return fixtures.TestValidator13Operators, []string{fixtures.TestValidator13OperatorsShare1, fixtures.TestValidator13OperatorsShare2, fixtures.TestValidator13OperatorsShare3, fixtures.TestValidator13OperatorsShare4, fixtures.TestValidator13OperatorsShare5, fixtures.TestValidator13OperatorsShare6, fixtures.TestValidator13OperatorsShare7, fixtures.TestValidator13OperatorsShare8, fixtures.TestValidator13OperatorsShare9, fixtures.TestValidator13OperatorsShare10, fixtures.TestValidator13OperatorsShare11, fixtures.TestValidator13OperatorsShare12, fixtures.TestValidator13OperatorsShare13}
	}
	panic("unsupported committee size")
}

// fixtureCommittee uses the stored validator shares at IDs 1..n and encrypts each share for its
// operator's RSA key, as a ceremony result does.
func fixtureCommittee(t *testing.T, n int) *popCommittee {
	t.Helper()
	validator, shareHexes := fixtureShares(n)
	c := &popCommittee{
		name:        fmt.Sprintf("fixture_n%d", n),
		n:           n,
		threshold:   thresholdFor(n),
		validatorSK: blsSecret(t, validator),
	}
	opSKs := operatorSKs()
	for i := 0; i < n; i++ {
		share := blsSecret(t, shareHexes[i])
		c.ids = append(c.ids, uint64(i+1))
		c.shares = append(c.shares, share)
		var pub *rsa.PublicKey = &fixtures.OperatorSK(opSKs[i]).PublicKey
		enc, err := spec_crypto.Encrypt(pub, []byte(share.SerializeToHexStr()))
		require.NoError(t, err)
		require.Len(t, enc, 256)
		c.encs = append(c.encs, enc)
	}
	c.reg = spec_crypto.SharePoPRegistration{
		ChainID:         hoodiChainID,
		Contract:        common.HexToAddress(hoodiContract),
		Owner:           fixtures.TestOwnerAddress,
		Nonce:           fixtures.TestNonce,
		ValidatorPubKey: c.validatorSK.GetPublicKey().Serialize(),
	}
	return c
}

// seededCommittee draws a polynomial of degree threshold-1, ascending operator IDs and ciphertexts
// from rng. It uses the staging contract and a nonce above 2^16 so that the reduced nonce is used.
func seededCommittee(t *testing.T, rng *rand.Rand, n int) *popCommittee {
	t.Helper()
	spec_crypto.InitBLS()
	th := thresholdFor(n)
	c := &popCommittee{name: fmt.Sprintf("seeded_n%d", n), n: n, threshold: th}
	c.coefficients = make([]bls.SecretKey, th)
	for i := range c.coefficients {
		c.coefficients[i] = *randomSecret(t, rng)
	}
	c.validatorSK = &c.coefficients[0]
	seen := map[uint64]bool{}
	for len(c.ids) < n {
		id := uint64(rng.Int63n(1<<40)) + 1
		if !seen[id] {
			seen[id] = true
			c.ids = append(c.ids, id)
		}
	}
	sortUint64(c.ids)
	for _, id := range c.ids {
		share := &bls.SecretKey{}
		require.NoError(t, share.Set(c.coefficients, blsID(t, id)))
		c.shares = append(c.shares, share)
		enc := make([]byte, 256)
		_, _ = rng.Read(enc)
		c.encs = append(c.encs, enc)
	}
	c.reg = spec_crypto.SharePoPRegistration{
		ChainID:         hoodiChainID,
		Contract:        common.HexToAddress(hoodiStageContract),
		Owner:           common.HexToAddress("0xe25583099ba105d9ec0a67f5ae86d90e50036425"),
		Nonce:           65536 + uint64(rng.Intn(65536)),
		ValidatorPubKey: c.validatorSK.GetPublicKey().Serialize(),
	}
	return c
}

func sortUint64(s []uint64) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j-1] > s[j]; j-- {
			s[j-1], s[j] = s[j], s[j-1]
		}
	}
}

// popPayload holds the parts of sharesData so a case can change one part and reassemble.
type popPayload struct {
	sig    []byte
	pks    [][]byte
	encs   [][]byte
	proofs [][]byte
}

func (c *popCommittee) payload(t *testing.T) *popPayload {
	t.Helper()
	p := &popPayload{
		sig: c.validatorSK.SignByte(testRegistrationRoot(c.reg.Owner, c.reg.Nonce)).Serialize(),
	}
	for i, share := range c.shares {
		pk := share.GetPublicKey().Serialize()
		p.pks = append(p.pks, pk)
		p.encs = append(p.encs, append([]byte{}, c.encs[i]...))
		p.proofs = append(p.proofs, share.SignByte(testDigest(c.reg, pk, c.ids[i], c.encs[i])).Serialize())
	}
	return p
}

func (p *popPayload) clone() *popPayload {
	out := &popPayload{sig: append([]byte{}, p.sig...)}
	for i := range p.pks {
		out.pks = append(out.pks, append([]byte{}, p.pks[i]...))
		out.encs = append(out.encs, append([]byte{}, p.encs[i]...))
		out.proofs = append(out.proofs, append([]byte{}, p.proofs[i]...))
	}
	return out
}

// bytes concatenates σ ‖ PK_1..PK_n ‖ Enc_1..Enc_n ‖ π_1..π_n.
func (p *popPayload) bytes() []byte {
	var b bytes.Buffer
	b.Write(p.sig)
	for _, pk := range p.pks {
		b.Write(pk)
	}
	for _, enc := range p.encs {
		b.Write(enc)
	}
	for _, proof := range p.proofs {
		b.Write(proof)
	}
	return b.Bytes()
}

// resignShare replaces operator i's share key with sk's and signs its proof with sk, so only the
// reconstruction step can tell.
func (p *popPayload) resignShare(c *popCommittee, i int, sk *bls.SecretKey) {
	pk := sk.GetPublicKey().Serialize()
	p.pks[i] = pk
	p.proofs[i] = sk.SignByte(testDigest(c.reg, pk, c.ids[i], p.encs[i])).Serialize()
}

func noOperator() *uint64 { return nil }

func operator(id uint64) *uint64 { return &id }

// requireSharePoPStep checks that err is a verification error at the given step, naming the given
// operator, or no operator when op is nil.
func requireSharePoPStep(t *testing.T, err error, step spec_crypto.SharePoPStep, op *uint64) {
	t.Helper()
	require.Error(t, err)
	var pe *spec_crypto.SharePoPError
	require.ErrorAs(t, err, &pe, "error %q is not a share proof verification error", err)
	require.Equal(t, step, pe.Step, "wrong step in %q", err)
	if op == nil {
		require.False(t, pe.HasOperatorID, "unexpected operator in %q", err)
	} else {
		require.True(t, pe.HasOperatorID, "no operator in %q", err)
		require.Equal(t, *op, pe.OperatorID, "wrong operator in %q", err)
	}
}

// requireRejected verifies the valid control, then the altered payload, then the control again.
func requireRejected(t *testing.T, c *popCommittee, valid []byte, altered []byte, ids []uint64, reg spec_crypto.SharePoPRegistration, step spec_crypto.SharePoPStep, op *uint64) {
	t.Helper()
	require.NoError(t, spec_crypto.VerifySharePoPSharesData(valid, c.ids, c.reg), "control before")
	requireSharePoPStep(t, spec_crypto.VerifySharePoPSharesData(altered, ids, reg), step, op)
	require.NoError(t, spec_crypto.VerifySharePoPSharesData(valid, c.ids, c.reg), "control after")
}

func fileSHA256(t *testing.T, raw []byte) string {
	t.Helper()
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
