package crypto

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"

	"github.com/ethereum/go-ethereum/common"
	eth_crypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/herumi/bls-eth-go-binary/bls"
)

// Share proof of possession.
//
// Every operator signs, with its share secret, a message that names the registration the share is
// for: the network, the SSV contract, the owner and nonce, the validator key, its own share key and
// operator ID, and the hash of the encrypted share it returned. A node accepts a registration only if
// every share key in it has signed that message.
//
// The registration's sharesData is σ ‖ PK_1..PK_n ‖ Enc_1..Enc_n ‖ π_1..π_n, with fixed widths of 96,
// 48, 256 and 96 bytes, operators in the order of the registration's operator IDs.

const (
	// SharePoPTag is the domain tag at the start of every share proof message: 16 ASCII bytes.
	SharePoPTag = "SSV_SHARE_POP_V1"

	// BLSPublicKeyLength is the length of a compressed G1 point.
	BLSPublicKeyLength = 48
	// BLSSignatureLength is the length of a compressed G2 point.
	BLSSignatureLength = 96
	// EncryptedShareLength is the length of one RSA-encrypted share in sharesData.
	EncryptedShareLength = 256
	// SharePoPPreimageLength is the length of the share proof preimage.
	SharePoPPreimageLength = len(SharePoPTag) + 8 + common.AddressLength + common.AddressLength + 2 +
		BLSPublicKeyLength + BLSPublicKeyLength + 8 + 32
)

// SharePoPNonce returns the owner nonce as it appears in signed registration messages: the full
// nonce modulo 2^16.
func SharePoPNonce(nonce uint64) uint16 {
	return uint16(nonce % (1 << 16))
}

// RegistrationSignatureRoot returns keccak256("<EIP-55 owner>:<nonce mod 2^16>"), the message the
// validator key signs in sharesData (σ). Below 2^16 it equals the existing owner nonce root.
func RegistrationSignatureRoot(owner common.Address, nonce uint64) [32]byte {
	data := fmt.Sprintf("%s:%d", owner.Hex(), SharePoPNonce(nonce))
	return [32]byte(eth_crypto.Keccak256([]byte(data)))
}

// SharePoPRegistration names the registration that every share proof in it signs.
type SharePoPRegistration struct {
	ChainID uint64
	// Contract is the SSV network contract the registration is sent to.
	Contract common.Address
	// Owner is the account that sends the registration.
	Owner common.Address
	// Nonce is the full owner nonce. Signed messages carry it modulo 2^16.
	Nonce uint64
	// ValidatorPubKey is the 48-byte validator public key.
	ValidatorPubKey []byte
}

// SharePoPPreimage returns the 202-byte share proof preimage: tag ‖ chain ID ‖ contract ‖ owner ‖
// nonce mod 2^16 ‖ validator key ‖ share key ‖ operator ID ‖ keccak256(encrypted share). Integers are
// big-endian; there are no length prefixes. Every input must have its fixed width.
func SharePoPPreimage(reg SharePoPRegistration, sharePubKey []byte, operatorID uint64, encryptedShare []byte) ([]byte, error) {
	if len(reg.ValidatorPubKey) != BLSPublicKeyLength {
		return nil, fmt.Errorf("validator public key length %d, want %d", len(reg.ValidatorPubKey), BLSPublicKeyLength)
	}
	if len(sharePubKey) != BLSPublicKeyLength {
		return nil, fmt.Errorf("share public key length %d, want %d", len(sharePubKey), BLSPublicKeyLength)
	}
	if len(encryptedShare) != EncryptedShareLength {
		return nil, fmt.Errorf("encrypted share length %d, want %d", len(encryptedShare), EncryptedShareLength)
	}
	b := make([]byte, 0, SharePoPPreimageLength)
	b = append(b, SharePoPTag...)
	b = binary.BigEndian.AppendUint64(b, reg.ChainID)
	b = append(b, reg.Contract.Bytes()...)
	b = append(b, reg.Owner.Bytes()...)
	b = binary.BigEndian.AppendUint16(b, SharePoPNonce(reg.Nonce))
	b = append(b, reg.ValidatorPubKey...)
	b = append(b, sharePubKey...)
	b = binary.BigEndian.AppendUint64(b, operatorID)
	b = append(b, eth_crypto.Keccak256(encryptedShare)...)
	if len(b) != SharePoPPreimageLength {
		return nil, fmt.Errorf("preimage length %d, want %d", len(b), SharePoPPreimageLength)
	}
	return b, nil
}

// SharePoPMessage returns keccak256 of the share proof preimage, the 32 bytes a share key signs.
func SharePoPMessage(reg SharePoPRegistration, sharePubKey []byte, operatorID uint64, encryptedShare []byte) ([32]byte, error) {
	pre, err := SharePoPPreimage(reg, sharePubKey, operatorID, encryptedShare)
	if err != nil {
		return [32]byte{}, err
	}
	return [32]byte(eth_crypto.Keccak256(pre)), nil
}

// SignSharePoP returns the share proof of possession for share. The share public key in the message
// is derived from share itself. Callers must take the validator key, the operator ID and the
// encrypted share from their own validated ceremony output, never from a request.
func SignSharePoP(share *bls.SecretKey, reg SharePoPRegistration, operatorID uint64, encryptedShare []byte) ([]byte, error) {
	if err := blsReady(); err != nil {
		return nil, err
	}
	if share == nil || share.IsZero() {
		return nil, errors.New("share secret key is missing or zero")
	}
	m, err := SharePoPMessage(reg, share.GetPublicKey().Serialize(), operatorID, encryptedShare)
	if err != nil {
		return nil, err
	}
	return share.SignByte(m[:]).Serialize(), nil
}

// VerifySharePoP checks one share proof: both points are valid encodings and the proof verifies
// under sharePubKey for the message of this registration, operator and encrypted share.
func VerifySharePoP(sharePubKey []byte, reg SharePoPRegistration, operatorID uint64, encryptedShare []byte, proof []byte) error {
	pk, err := decodeBLSPublicKey(sharePubKey)
	if err != nil {
		return fmt.Errorf("share public key: %w", err)
	}
	sig, err := decodeBLSSignature(proof)
	if err != nil {
		return fmt.Errorf("proof: %w", err)
	}
	m, err := SharePoPMessage(reg, sharePubKey, operatorID, encryptedShare)
	if err != nil {
		return err
	}
	if !sig.VerifyByte(pk, m[:]) {
		return fmt.Errorf("share proof of possession of operator %d does not verify", operatorID)
	}
	return nil
}

// LegacySharesDataLength is the length of sharesData without share proofs for n operators.
func LegacySharesDataLength(n int) int {
	return BLSSignatureLength + (BLSPublicKeyLength+EncryptedShareLength)*n
}

// SharePoPSharesDataLength is the length of sharesData with share proofs for n operators.
func SharePoPSharesDataLength(n int) int {
	return LegacySharesDataLength(n) + BLSSignatureLength*n
}

// SharePoPSharesData is sharesData with share proofs, split into its fixed-width parts.
type SharePoPSharesData struct {
	Signature       []byte
	SharePubKeys    [][]byte
	EncryptedShares [][]byte
	Proofs          [][]byte
}

// ParseSharePoPSharesData splits sharesData for operatorCount operators. Only the length with share
// proofs is accepted; every part has its fixed width and is never derived from the remaining
// length. The returned slices alias sharesData.
func ParseSharePoPSharesData(sharesData []byte, operatorCount int) (*SharePoPSharesData, error) {
	if operatorCount <= 0 {
		return nil, fmt.Errorf("invalid operator count %d", operatorCount)
	}
	if want := SharePoPSharesDataLength(operatorCount); len(sharesData) != want {
		return nil, fmt.Errorf("shares data length %d, want %d for %d operators", len(sharesData), want, operatorCount)
	}
	pubKeysOffset := BLSSignatureLength
	encOffset := pubKeysOffset + BLSPublicKeyLength*operatorCount
	proofsOffset := encOffset + EncryptedShareLength*operatorCount
	return &SharePoPSharesData{
		Signature:       sharesData[:BLSSignatureLength:BLSSignatureLength],
		SharePubKeys:    splitFixed(sharesData[pubKeysOffset:encOffset], BLSPublicKeyLength),
		EncryptedShares: splitFixed(sharesData[encOffset:proofsOffset], EncryptedShareLength),
		Proofs:          splitFixed(sharesData[proofsOffset:], BLSSignatureLength),
	}, nil
}

func splitFixed(buf []byte, width int) [][]byte {
	out := make([][]byte, 0, len(buf)/width)
	for len(buf) >= width {
		out = append(out, buf[:width:width])
		buf = buf[width:]
	}
	return out
}

// Bytes serializes sd as σ ‖ PK_1..PK_n ‖ Enc_1..Enc_n ‖ π_1..π_n. It refuses parts of the wrong width
// and mismatched counts.
func (sd *SharePoPSharesData) Bytes() ([]byte, error) {
	n := len(sd.SharePubKeys)
	if n == 0 {
		return nil, errors.New("no share public keys")
	}
	if len(sd.EncryptedShares) != n || len(sd.Proofs) != n {
		return nil, fmt.Errorf("%d share public keys, %d encrypted shares, %d proofs", n, len(sd.EncryptedShares), len(sd.Proofs))
	}
	if len(sd.Signature) != BLSSignatureLength {
		return nil, fmt.Errorf("signature length %d, want %d", len(sd.Signature), BLSSignatureLength)
	}
	out := make([]byte, 0, SharePoPSharesDataLength(n))
	out = append(out, sd.Signature...)
	for i, pk := range sd.SharePubKeys {
		if len(pk) != BLSPublicKeyLength {
			return nil, fmt.Errorf("share public key %d length %d, want %d", i, len(pk), BLSPublicKeyLength)
		}
		out = append(out, pk...)
	}
	for i, enc := range sd.EncryptedShares {
		if len(enc) != EncryptedShareLength {
			return nil, fmt.Errorf("encrypted share %d length %d, want %d", i, len(enc), EncryptedShareLength)
		}
		out = append(out, enc...)
	}
	for i, proof := range sd.Proofs {
		if len(proof) != BLSSignatureLength {
			return nil, fmt.Errorf("proof %d length %d, want %d", i, len(proof), BLSSignatureLength)
		}
		out = append(out, proof...)
	}
	return out, nil
}

// CheckBLSPublicKeyEncoding returns nil if b is a canonical compressed G1 point that is not the
// identity and lies in the prime-order subgroup.
func CheckBLSPublicKeyEncoding(b []byte) error {
	_, err := decodeBLSPublicKey(b)
	return err
}

// CheckBLSSignatureEncoding returns nil if b is a canonical compressed G2 point that is not the
// identity and lies in the prime-order subgroup.
func CheckBLSSignatureEncoding(b []byte) error {
	_, err := decodeBLSSignature(b)
	return err
}

func decodeBLSPublicKey(b []byte) (*bls.PublicKey, error) {
	if err := blsReady(); err != nil {
		return nil, err
	}
	if len(b) != BLSPublicKeyLength {
		return nil, fmt.Errorf("length %d, want %d", len(b), BLSPublicKeyLength)
	}
	pk := &bls.PublicKey{}
	if err := pk.Deserialize(bytes.Clone(b)); err != nil {
		return nil, errors.New("not a valid compressed G1 point")
	}
	// The library decodes the identity without error; it is refused here.
	if pk.IsZero() {
		return nil, errors.New("identity point")
	}
	if !pk.IsValidOrder() {
		return nil, errors.New("not in the prime-order subgroup")
	}
	if !bytes.Equal(pk.Serialize(), b) {
		return nil, errors.New("non-canonical encoding")
	}
	return pk, nil
}

func decodeBLSSignature(b []byte) (*bls.Sign, error) {
	if err := blsReady(); err != nil {
		return nil, err
	}
	if len(b) != BLSSignatureLength {
		return nil, fmt.Errorf("length %d, want %d", len(b), BLSSignatureLength)
	}
	sig := &bls.Sign{}
	if err := sig.Deserialize(bytes.Clone(b)); err != nil {
		return nil, errors.New("not a valid compressed G2 point")
	}
	if sig.IsZero() {
		return nil, errors.New("identity point")
	}
	if !sig.IsValidOrder() {
		return nil, errors.New("not in the prime-order subgroup")
	}
	if !bytes.Equal(sig.Serialize(), b) {
		return nil, errors.New("non-canonical encoding")
	}
	return sig, nil
}

// SharePoPStep is a step of sharesData verification, in the order the steps run.
type SharePoPStep int

const (
	// SharePoPStepOperators checks the operator ID list: a supported committee size, no duplicates.
	SharePoPStepOperators SharePoPStep = iota + 1
	// SharePoPStepLength checks the exact length with share proofs.
	SharePoPStepLength
	// SharePoPStepEncoding checks the validator key, every share key, σ and every proof.
	SharePoPStepEncoding
	// SharePoPStepRegistrationSignature checks σ over the owner and reduced nonce.
	SharePoPStepRegistrationSignature
	// SharePoPStepReconstruction checks that the share keys lie on one polynomial of degree
	// threshold-1 whose value at 0 is the validator key.
	SharePoPStepReconstruction
	// SharePoPStepProof checks every share proof, in operator order.
	SharePoPStepProof
)

func (s SharePoPStep) String() string {
	switch s {
	case SharePoPStepOperators:
		return "operators"
	case SharePoPStepLength:
		return "length"
	case SharePoPStepEncoding:
		return "encoding"
	case SharePoPStepRegistrationSignature:
		return "registration signature"
	case SharePoPStepReconstruction:
		return "share key reconstruction"
	case SharePoPStepProof:
		return "share proof"
	}
	return "step " + strconv.Itoa(int(s))
}

// SharePoPError is a sharesData verification failure. It names the step and, where one operator's
// key or proof failed, that operator's ID. It carries public values only.
type SharePoPError struct {
	Step          SharePoPStep
	OperatorID    uint64
	HasOperatorID bool
	Err           error
}

func (e *SharePoPError) Error() string {
	if e.HasOperatorID {
		return fmt.Sprintf("shares data verification failed at %s step, operator %d: %v", e.Step, e.OperatorID, e.Err)
	}
	return fmt.Sprintf("shares data verification failed at %s step: %v", e.Step, e.Err)
}

func (e *SharePoPError) Unwrap() error { return e.Err }

func stepError(step SharePoPStep, err error) error {
	return &SharePoPError{Step: step, Err: err}
}

func operatorStepError(step SharePoPStep, operatorID uint64, err error) error {
	return &SharePoPError{Step: step, OperatorID: operatorID, HasOperatorID: true, Err: err}
}

// sharePoPThreshold returns the threshold 2f+1 for the supported committee sizes n = 3f+1.
func sharePoPThreshold(n int) (int, bool) {
	switch n {
	case 4, 7, 10, 13:
		return 2*((n-1)/3) + 1, true
	}
	return 0, false
}

// VerifySharePoPSharesData verifies sharesData with share proofs as a node does before it accepts the
// registration, in this order: the operator list; the length; the encodings of the validator key,
// every share key, σ and every proof; σ over the owner and reduced nonce; reconstruction of the
// validator key from the share keys; every share proof. operatorIDs gives the operator of each
// share, in payload order. The first failure is returned as a *SharePoPError.
func VerifySharePoPSharesData(sharesData []byte, operatorIDs []uint64, reg SharePoPRegistration) error {
	if err := blsReady(); err != nil {
		return err
	}

	// Operators.
	n := len(operatorIDs)
	threshold, ok := sharePoPThreshold(n)
	if !ok {
		return stepError(SharePoPStepOperators, fmt.Errorf("unsupported committee size %d", n))
	}
	seen := make(map[uint64]struct{}, n)
	for _, id := range operatorIDs {
		if _, dup := seen[id]; dup {
			return stepError(SharePoPStepOperators, fmt.Errorf("duplicate operator ID %d", id))
		}
		seen[id] = struct{}{}
	}

	// Length.
	sd, err := ParseSharePoPSharesData(sharesData, n)
	if err != nil {
		return stepError(SharePoPStepLength, err)
	}

	// Encodings.
	validatorPK, err := decodeBLSPublicKey(reg.ValidatorPubKey)
	if err != nil {
		return stepError(SharePoPStepEncoding, fmt.Errorf("validator public key: %w", err))
	}
	sharePKs := make([]bls.PublicKey, n)
	for i, b := range sd.SharePubKeys {
		pk, err := decodeBLSPublicKey(b)
		if err != nil {
			return operatorStepError(SharePoPStepEncoding, operatorIDs[i], fmt.Errorf("share public key: %w", err))
		}
		sharePKs[i] = *pk
	}
	sig, err := decodeBLSSignature(sd.Signature)
	if err != nil {
		return stepError(SharePoPStepEncoding, fmt.Errorf("registration signature: %w", err))
	}
	proofs := make([]*bls.Sign, n)
	for i, b := range sd.Proofs {
		proofs[i], err = decodeBLSSignature(b)
		if err != nil {
			return operatorStepError(SharePoPStepEncoding, operatorIDs[i], fmt.Errorf("proof: %w", err))
		}
	}

	// Registration signature.
	root := RegistrationSignatureRoot(reg.Owner, reg.Nonce)
	if !sig.VerifyByte(validatorPK, root[:]) {
		return stepError(SharePoPStepRegistrationSignature, errors.New("signature does not verify for the owner and nonce under the validator public key"))
	}

	// Reconstruction.
	if err := verifySharePublicKeys(validatorPK, operatorIDs, sharePKs, threshold); err != nil {
		return err
	}

	// Proofs.
	for i, id := range operatorIDs {
		m, err := SharePoPMessage(reg, sd.SharePubKeys[i], id, sd.EncryptedShares[i])
		if err != nil {
			return operatorStepError(SharePoPStepProof, id, err)
		}
		if !proofs[i].VerifyByte(&sharePKs[i], m[:]) {
			return operatorStepError(SharePoPStepProof, id, errors.New("proof does not verify"))
		}
	}
	return nil
}

// verifySharePublicKeys checks that the share keys are evaluations, at the operator IDs, of one
// polynomial of degree exactly threshold-1 whose value at 0 is the validator key. The first
// threshold-1 shares form a base; together with (0, validator key) they fix a polynomial of degree at
// most threshold-1. The base alone must not reconstruct the validator key, or the degree is lower.
// The base plus each remaining share must reconstruct it, which puts every share on the polynomial.
//
// A failure names no operator. A wrong key in the base makes a correct key after it fail, and so does
// a wrong operator ID, so the key at which the check stops need not be the wrong one.
func verifySharePublicKeys(validatorPK *bls.PublicKey, operatorIDs []uint64, sharePKs []bls.PublicKey, threshold int) error {
	ids := make([]bls.ID, len(operatorIDs))
	for i, id := range operatorIDs {
		if err := ids[i].SetDecString(strconv.FormatUint(id, 10)); err != nil {
			return stepError(SharePoPStepReconstruction, errors.New("invalid operator ID"))
		}
	}
	base := threshold - 1

	baseRecovered := bls.PublicKey{}
	if err := baseRecovered.Recover(sharePKs[:base], ids[:base]); err != nil {
		return stepError(SharePoPStepReconstruction, errors.New("could not interpolate the share public keys"))
	}
	if baseRecovered.IsEqual(validatorPK) {
		return stepError(SharePoPStepReconstruction, fmt.Errorf("polynomial degree below %d: %d shares reconstruct the validator public key", base, base))
	}

	subIDs := make([]bls.ID, threshold)
	subPKs := make([]bls.PublicKey, threshold)
	copy(subIDs, ids[:base])
	copy(subPKs, sharePKs[:base])
	for j := base; j < len(sharePKs); j++ {
		subIDs[base] = ids[j]
		subPKs[base] = sharePKs[j]
		recovered := bls.PublicKey{}
		if err := recovered.Recover(subPKs, subIDs); err != nil {
			return stepError(SharePoPStepReconstruction, errors.New("could not interpolate the share public keys"))
		}
		if !recovered.IsEqual(validatorPK) {
			return stepError(SharePoPStepReconstruction, errors.New("the share public keys do not reconstruct the validator public key"))
		}
	}
	return nil
}
