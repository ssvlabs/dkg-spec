package spec

import (
	"bytes"
	"crypto/rsa"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/ethereum/go-ethereum/common"
	"github.com/herumi/bls-eth-go-binary/bls"
	"github.com/ssvlabs/dkg-spec/crypto"
	"github.com/ssvlabs/eth2-key-manager/core"
)

// BuildResult builds an operator's result for a ceremony. share must be the share secret key that
// the operator's own run of the ceremony produced, and validatorPK the validator public key of that
// same run; the result signs for both. The share is encrypted once, to the operator's RSA key, and
// the share proof of possession signs exactly those ciphertext bytes, so chainID and
// contractAddress must be those of the request.
func BuildResult(
	operatorID uint64,
	requestID [24]byte,
	share *bls.SecretKey,
	sk *rsa.PrivateKey,
	validatorPK []byte,
	owner [20]byte,
	withdrawalCredentials []byte,
	fork [4]byte,
	nonce uint64,
	amount phase0.Gwei,
	chainID uint64,
	contractAddress [20]byte,
) (*Result, error) {
	if share == nil || share.IsZero() {
		return nil, fmt.Errorf("share secret key is missing or zero")
	}
	if sk == nil {
		return nil, fmt.Errorf("RSA private key is missing")
	}
	if err := crypto.CheckBLSPublicKeyEncoding(validatorPK); err != nil {
		return nil, fmt.Errorf("validator public key: %w", err)
	}
	// sign deposit data
	depositDataRoot, err := crypto.DepositDataRootForFork(
		fork,
		validatorPK,
		withdrawalCredentials,
		phase0.Gwei(amount),
	)
	if err != nil {
		return nil, err
	}
	depositDataSig := share.SignByte(depositDataRoot[:])
	// encrypt the share once; the proof and the share proof of possession use these bytes
	encryptedShare, err := crypto.Encrypt(&sk.PublicKey, []byte(share.SerializeToHexStr()))
	if err != nil {
		return nil, err
	}
	if len(encryptedShare) != crypto.EncryptedShareLength {
		return nil, fmt.Errorf("encrypted share length %d, want %d", len(encryptedShare), crypto.EncryptedShareLength)
	}
	// sign proof
	newProof := &Proof{
		ValidatorPubKey: validatorPK,
		EncryptedShare:  encryptedShare,
		SharePubKey:     share.GetPublicKey().Serialize(),
		Owner:           owner,
	}
	hash, err := newProof.HashTreeRoot()
	if err != nil {
		return nil, err
	}
	proofSig, err := crypto.SignRSA(sk, hash[:])
	if err != nil {
		return nil, err
	}
	// sign the share proof of possession
	sharePoP, err := crypto.SignSharePoP(share, sharePoPRegistration(chainID, contractAddress, owner, nonce, validatorPK), operatorID, encryptedShare)
	if err != nil {
		return nil, err
	}

	return &Result{
		OperatorID:                 operatorID,
		RequestID:                  requestID,
		DepositPartialSignature:    depositDataSig.Serialize(),
		OwnerNoncePartialSignature: share.SignByte(PartialNonceRoot(owner, nonce)).Serialize(),
		SignedProof: SignedProof{
			Proof:     newProof,
			Signature: proofSig,
		},
		SharePoP: [96]byte(sharePoP),
	}, nil
}

func sharePoPRegistration(chainID uint64, contractAddress, owner [20]byte, nonce uint64, validatorPK []byte) crypto.SharePoPRegistration {
	return crypto.SharePoPRegistration{
		ChainID:         chainID,
		Contract:        contractAddress,
		Owner:           owner,
		Nonce:           nonce,
		ValidatorPubKey: validatorPK,
	}
}

// ValidateResults checks the results of a ceremony against the request. It requires exactly one
// valid result from every operator of the committee, in any order, and checks each result's
// partial signatures, ceremony proof and share proof of possession against the expected request
// ID, validator key, owner, nonce, chain ID and contract. It returns the validator public key, the
// deposit data, the registration signature (σ, over the owner and the nonce modulo 65536) and the
// sharesData of the registration: σ ‖ share public keys ‖ encrypted shares ‖ share proofs, in
// ascending operator ID order, which it has verified as a node does before accepting it.
//
// The caller is expected to have authenticated each result as coming from its operator, as the
// initiator does with each operator's signed message. A per-result error identifies the result by
// its operator ID and states what failed; it attributes the failure to that operator only under that
// authentication. If every result fails a check, no operator is named, since the request itself may
// be what is wrong. A validator key that the share public keys do not recover names only the
// operators whose ceremony proof is not signed by their own RSA key.
func ValidateResults(
	operators []*Operator,
	withdrawalCredentials []byte,
	validatorPK []byte,
	fork [4]byte,
	ownerAddress [20]byte,
	nonce uint64,
	amount phase0.Gwei,
	requestID [24]byte,
	chainID uint64,
	contractAddress [20]byte,
	results []*Result,
) (*bls.PublicKey, *phase0.DepositData, *bls.Sign, []byte, error) {
	if _, err := ThresholdForCluster(operators); err != nil {
		return nil, nil, nil, nil, err
	}
	committee, err := orderedCommittee(operators)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	if len(results) != len(committee) {
		return nil, nil, nil, nil, fmt.Errorf("mistmatch results count")
	}
	// every operator of the committee exactly once, before anything is interpolated
	ordered, err := orderResults(committee, results)
	if err != nil {
		return nil, nil, nil, nil, err
	}

	// recover and validate validator pk
	pk, err := RecoverValidatorPKFromResults(ordered)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	if !bytes.Equal(validatorPK, pk) {
		return nil, nil, nil, nil, reconstructionError(committee, ordered)
	}

	ids := make([]uint64, 0, len(ordered))
	sharePubKeys := make([]*bls.PublicKey, 0, len(ordered))
	sigsPartialDeposit := make([]*bls.Sign, 0, len(ordered))
	sigsPartialOwnerNonce := make([]*bls.Sign, 0, len(ordered))

	// validate individual result
	// check validates a result and decodes its partial signatures; every failure of either goes
	// through resultCheckError, which identifies the result
	check := func(result *Result) (*bls.PublicKey, *bls.Sign, *bls.Sign, error) {
		if err := ValidateResult(committee, ownerAddress, requestID, withdrawalCredentials, validatorPK, fork, nonce, amount, chainID, contractAddress, result); err != nil {
			return nil, nil, nil, err
		}
		return GetPartialSigsFromResult(result)
	}
	for _, result := range ordered {
		pub, deposit, ownerNonce, err := check(result)
		if err != nil {
			return nil, nil, nil, nil, resultCheckError(ordered, func(r *Result) error {
				_, _, _, err := check(r)
				return err
			})
		}
		ids = append(ids, result.OperatorID)
		sharePubKeys = append(sharePubKeys, pub)
		sigsPartialDeposit = append(sigsPartialDeposit, deposit)
		sigsPartialOwnerNonce = append(sigsPartialOwnerNonce, ownerNonce)
	}

	// validate deposit data signature
	validatorRecoveredPK, err := crypto.RecoverValidatorPublicKey(ids, sharePubKeys)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("failed to recover validator public key from results")
	}
	masterDepositSig, masterOwnerNonceSig, err := ReconstructMasterSignatures(ids, sigsPartialDeposit, sigsPartialOwnerNonce)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	network, err := core.NetworkFromForkVersion(fork)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	if err := crypto.ValidateWithdrawalCredentials(withdrawalCredentials); err != nil {
		return nil, nil, nil, nil, err
	}
	depositData := &phase0.DepositData{
		PublicKey:             phase0.BLSPubKey(validatorRecoveredPK.Serialize()),
		Amount:                phase0.Gwei(amount),
		WithdrawalCredentials: withdrawalCredentials,
		Signature:             phase0.BLSSignature(masterDepositSig.Serialize()),
	}
	err = crypto.VerifyDepositData(network, depositData)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("failed to verify master deposit signature: %v", err)
	}
	hash := PartialNonceRoot(ownerAddress, nonce)
	if !masterOwnerNonceSig.VerifyByte(validatorRecoveredPK, hash) {
		return nil, nil, nil, nil, fmt.Errorf("failed to verify master owner/nonce signature")
	}

	// assemble the registration's sharesData and verify it as a node does
	sd := &crypto.SharePoPSharesData{Signature: masterOwnerNonceSig.Serialize()}
	for _, result := range ordered {
		sd.SharePubKeys = append(sd.SharePubKeys, result.SignedProof.Proof.SharePubKey)
		sd.EncryptedShares = append(sd.EncryptedShares, result.SignedProof.Proof.EncryptedShare)
		sd.Proofs = append(sd.Proofs, result.SharePoP[:])
	}
	sharesData, err := sd.Bytes()
	if err != nil {
		return nil, nil, nil, nil, err
	}
	if err := crypto.VerifySharePoPSharesData(sharesData, ids, sharePoPRegistration(chainID, contractAddress, ownerAddress, nonce, validatorPK)); err != nil {
		return nil, nil, nil, nil, err
	}
	return validatorRecoveredPK, depositData, masterOwnerNonceSig, sharesData, nil
}

// orderedCommittee returns a copy of the operators in ascending ID order, or an error if an ID
// repeats or is zero.
func orderedCommittee(operators []*Operator) ([]*Operator, error) {
	committee := make([]*Operator, len(operators))
	copy(committee, operators)
	for _, op := range committee {
		if op == nil {
			return nil, fmt.Errorf("missing operator")
		}
	}
	sort.SliceStable(committee, func(i, j int) bool { return committee[i].ID < committee[j].ID })
	if !UniqueAndOrderedOperators(committee) {
		return nil, fmt.Errorf("operators not unique, or an operator ID is zero")
	}
	return committee, nil
}

// orderResults returns the results in the order of committee. Every result must belong to an
// operator of the committee, and every operator must have exactly one result.
func orderResults(committee []*Operator, results []*Result) ([]*Result, error) {
	position := make(map[uint64]int, len(committee))
	for i, op := range committee {
		position[op.ID] = i
	}
	ordered := make([]*Result, len(committee))
	for _, result := range results {
		if result == nil {
			return nil, fmt.Errorf("missing result")
		}
		if result.SignedProof.Proof == nil {
			return nil, fmt.Errorf("the result for operator %d fails: missing ceremony proof", result.OperatorID)
		}
		i, ok := position[result.OperatorID]
		if !ok {
			return nil, fmt.Errorf("the result for operator %d is not in the committee", result.OperatorID)
		}
		if ordered[i] != nil {
			return nil, fmt.Errorf("duplicate result for operator %d", result.OperatorID)
		}
		ordered[i] = result
	}
	for i, result := range ordered {
		if result == nil {
			return nil, fmt.Errorf("missing the result for operator %d", committee[i].ID)
		}
	}
	return ordered, nil
}

// ValidateResult returns nil if result is valid against init object: it comes from an operator of
// operators for requestID, its partial signatures verify, its ceremony proof is signed by that
// operator for validatorPK and ownerAddress, its encrypted share is 256 bytes, and its share proof of
// possession verifies for the registration (chainID, contractAddress, ownerAddress, nonce).
func ValidateResult(
	operators []*Operator,
	ownerAddress [20]byte,
	requestID [24]byte,
	withdrawalCredentials []byte,
	validatorPK []byte,
	fork [4]byte,
	nonce uint64,
	amount phase0.Gwei,
	chainID uint64,
	contractAddress [20]byte,
	result *Result,
) error {
	if result == nil {
		return fmt.Errorf("missing result")
	}
	if result.SignedProof.Proof == nil {
		return fmt.Errorf("missing ceremony proof")
	}
	// verify operator
	operator := GetOperator(operators, result.OperatorID)
	if operator == nil {
		return fmt.Errorf("operator not found")
	}

	// verify request ID
	if !bytes.Equal(requestID[:], result.RequestID[:]) {
		return fmt.Errorf("invalid request ID")
	}

	if err := VerifyPartialSignatures(
		withdrawalCredentials,
		fork,
		ownerAddress,
		nonce,
		amount,
		result,
	); err != nil {
		return fmt.Errorf("failed to verify partial signatures: %v", err)
	}

	// verify ceremony proof
	if err := ValidateCeremonyProof(
		validatorPK,
		operator,
		result.SignedProof,
	); err != nil {
		return fmt.Errorf("failed to validate ceremony proof: %v", err)
	}
	proof := result.SignedProof.Proof
	if !bytes.Equal(proof.Owner[:], ownerAddress[:]) {
		return fmt.Errorf("proof owner does not match the expected owner")
	}

	// verify share proof of possession
	if len(proof.EncryptedShare) != crypto.EncryptedShareLength {
		return fmt.Errorf("encrypted share length %d, want %d", len(proof.EncryptedShare), crypto.EncryptedShareLength)
	}
	if err := crypto.VerifySharePoP(
		proof.SharePubKey,
		sharePoPRegistration(chainID, contractAddress, ownerAddress, nonce, validatorPK),
		result.OperatorID,
		proof.EncryptedShare,
		result.SharePoP[:],
	); err != nil {
		return fmt.Errorf("failed to verify %w of operator %d: %w", errSharePoP, result.OperatorID, err)
	}

	return nil
}

// errSharePoP marks a ValidateResult error from the share proof of possession check, whose text
// names the operator.
var errSharePoP = errors.New("share proof of possession")

// resultCheckError is the error for results of which at least one fails check. Every result is
// checked. If all fail, the request the caller supplied may be what is wrong, so no operator is
// named and the first cause is given. Otherwise each failing result is identified by its operator
// ID, with its own cause.
func resultCheckError(ordered []*Result, check func(*Result) error) error {
	var failing []string
	var first error
	for _, result := range ordered {
		if err := check(result); err != nil {
			if first == nil {
				first = err
			}
			failing = append(failing, fmt.Sprintf("the result for operator %d fails: %v", result.OperatorID, err))
		}
	}
	if len(failing) < len(ordered) {
		return errors.New(strings.Join(failing, "; "))
	}
	cause := first.Error()
	if errors.Is(first, errSharePoP) {
		cause = "failed to verify share proof of possession"
	}
	return fmt.Errorf("every result disagrees with the request, so no operator is named; first cause: %s", cause)
}

// reconstructionError is the error for a validator key recovered from the share public keys of
// ordered that differs from the expected key. The share keys alone cannot show which operator is at
// fault, so it names only the operators whose ceremony proof, which carries the share key, is not
// signed by their own RSA key in the committee. It compares nothing with the caller's expected
// values. committee and ordered are in the same operator order.
func reconstructionError(committee []*Operator, ordered []*Result) error {
	var unsigned []string
	for i, result := range ordered {
		if err := VerifyCeremonyProof(committee[i].PubKey, result.SignedProof); err != nil {
			unsigned = append(unsigned, fmt.Sprintf("operator %d: ceremony proof is not signed by that operator", result.OperatorID))
		}
	}
	if len(unsigned) == 0 {
		return fmt.Errorf("invalid recovered validator pubkey: reconstruction step: every ceremony proof is signed by its operator, so no operator can be identified from the share keys")
	}
	return fmt.Errorf("invalid recovered validator pubkey: reconstruction step: %s", strings.Join(unsigned, "; "))
}

// RecoverValidatorPKFromResults returns validator PK recovered from results
func RecoverValidatorPKFromResults(results []*Result) ([]byte, error) {
	ids := make([]uint64, len(results))
	pks := make([]*bls.PublicKey, len(results))

	for i, result := range results {
		pk, err := BLSPKEncode(result.SignedProof.Proof.SharePubKey)
		if err != nil {
			return nil, fmt.Errorf("the result for operator %d fails: share public key: %w", result.OperatorID, err)
		}
		pks[i] = pk
		ids[i] = result.OperatorID
	}

	validatorRecoveredPK, err := crypto.RecoverValidatorPublicKey(ids, pks)
	if err != nil {
		return nil, fmt.Errorf("failed to recover validator public key from results")
	}

	return validatorRecoveredPK.Serialize(), nil
}

func VerifyPartialSignatures(
	withdrawalCredentials []byte,
	fork [4]byte,
	ownerAddress [20]byte,
	nonce uint64,
	amount phase0.Gwei,
	result *Result,
) error {
	pk, err := BLSPKEncode(result.SignedProof.Proof.SharePubKey)
	if err != nil {
		return err
	}

	depositSig, err := BLSSignatureEncode(result.DepositPartialSignature)
	if err != nil {
		return err
	}

	nonceSig, err := BLSSignatureEncode(result.OwnerNoncePartialSignature)
	if err != nil {
		return err
	}

	if err := VerifyPartialDepositDataSignatures(
		withdrawalCredentials,
		fork,
		result.SignedProof.Proof.ValidatorPubKey,
		[]*bls.Sign{depositSig},
		[]*bls.PublicKey{pk},
		amount,
	); err != nil {
		return err
	}

	if err := VerifyPartialNonceSignatures(ownerAddress, nonce, []*bls.Sign{nonceSig}, []*bls.PublicKey{pk}); err != nil {
		return err
	}

	return nil
}

// PartialNonceRoot returns root for singing owner nonce: keccak256 of the EIP-55 owner address, a
// colon and the decimal owner nonce modulo 65536. Below 65536 the nonce is unchanged.
func PartialNonceRoot(address common.Address, nonce uint64) []byte {
	root := crypto.RegistrationSignatureRoot(address, nonce)
	return root[:]
}

func VerifyPartialNonceSignatures(
	ownerAddress [20]byte,
	nonce uint64,
	sigs []*bls.Sign,
	pks []*bls.PublicKey,
) error {
	hash := PartialNonceRoot(ownerAddress, nonce)

	// Verify partial signatures and recovered threshold signature
	err := crypto.VerifyPartialSigs(sigs, pks, hash)
	if err != nil {
		return fmt.Errorf("failed to verify nonce partial signatures")
	}
	return nil
}

func VerifyPartialDepositDataSignatures(
	withdrawalCredentials []byte,
	fork [4]byte,
	validatorPubKey []byte,
	sigs []*bls.Sign,
	pks []*bls.PublicKey,
	amount phase0.Gwei,
) error {
	network, err := core.NetworkFromForkVersion(fork)
	if err != nil {
		return err
	}

	if err := crypto.ValidateWithdrawalCredentials(withdrawalCredentials); err != nil {
		return err
	}
	shareRoot, err := crypto.ComputeDepositMessageSigningRoot(network, &phase0.DepositMessage{
		PublicKey:             phase0.BLSPubKey(validatorPubKey),
		Amount:                amount,
		WithdrawalCredentials: withdrawalCredentials,
	})
	if err != nil {
		return fmt.Errorf("failed to compute deposit data root: %w", err)
	}

	// Verify partial signatures and recovered threshold signature
	err = crypto.VerifyPartialSigs(sigs, pks, shareRoot[:])
	if err != nil {
		return fmt.Errorf("failed to verify deposit partial signatures: %w", err)
	}
	return nil
}

// GetOperator returns operator by ID or nil if not found
func GetOperator(operators []*Operator, id uint64) *Operator {
	for _, operator := range operators {
		if operator.ID == id {
			return operator
		}
	}
	return nil
}

func OperatorIDByPubKey(operators []*Operator, pkBytes []byte) (uint64, error) {
	for _, op := range operators {
		if bytes.Equal(op.PubKey, pkBytes) {
			return op.ID, nil
		}
	}
	return 0, fmt.Errorf("wrong operator")
}

func BLSPKEncode(pkBytes []byte) (*bls.PublicKey, error) {
	ret := &bls.PublicKey{}
	if err := ret.Deserialize(pkBytes); err != nil {
		return nil, err
	}

	return ret, nil
}

func BLSSignatureEncode(pkBytes []byte) (*bls.Sign, error) {
	ret := &bls.Sign{}
	if err := ret.Deserialize(pkBytes); err != nil {
		return nil, err
	}
	return ret, nil
}

func GetPartialSigsFromResult(result *Result) (sharePubKey *bls.PublicKey, depositShareSig, ownerNonceShareSig *bls.Sign, err error) {
	sharePubKey = &bls.PublicKey{}
	if err := sharePubKey.Deserialize(result.SignedProof.Proof.SharePubKey); err != nil {
		return nil, nil, nil, err
	}
	depositShareSig = &bls.Sign{}
	if err := depositShareSig.Deserialize(result.DepositPartialSignature); err != nil {
		return nil, nil, nil, err
	}
	ownerNonceShareSig = &bls.Sign{}
	if err := ownerNonceShareSig.Deserialize(result.OwnerNoncePartialSignature); err != nil {
		return nil, nil, nil, err
	}
	return sharePubKey, depositShareSig, ownerNonceShareSig, nil
}

func ReconstructMasterSignatures(ids []uint64, sigsPartialDeposit, sigsPartialSSVContractOwnerNonce []*bls.Sign) (reconstructedDepositMasterSig, reconstructedOwnerNonceMasterSig *bls.Sign, err error) {
	reconstructedDepositMasterSig, err = crypto.RecoverBLSSignature(ids, sigsPartialDeposit)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to recover master signature from shares: %v", err)
	}
	reconstructedOwnerNonceMasterSig, err = crypto.RecoverBLSSignature(ids, sigsPartialSSVContractOwnerNonce)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to recover master signature from shares: %v", err)
	}
	return reconstructedDepositMasterSig, reconstructedOwnerNonceMasterSig, nil
}
