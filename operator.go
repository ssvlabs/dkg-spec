package spec

import (
	"bytes"
	"context"
	"crypto/rsa"
	"errors"
	"fmt"

	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/herumi/bls-eth-go-binary/bls"
	"github.com/ssvlabs/dkg-spec/crypto"
	"github.com/ssvlabs/dkg-spec/eip1271"
)

// errNoLocalOutput is returned where a reference operator would sign for the output of its own run
// of a ceremony. This package does not run the distributed key generation, so there is no such
// output, and the reference operator signs nothing rather than sign for a key it did not derive.
var errNoLocalOutput = errors.New("no local ceremony output: the distributed key generation is not part of this package")

// localOutput is what an operator's own run of a ceremony produced: its share of the validator key
// and the validator public key.
type localOutput struct {
	share       *bls.SecretKey
	validatorPK []byte
}

// runCeremony stands for the operator's run of the distributed key generation or resharing. An
// implementation returns the share and validator key that its own run produced.
func runCeremony() (*localOutput, error) {
	return nil, errNoLocalOutput
}

// Init is called on operator side when a new init message is received from initiator
func (op *Operator) Init(
	init *Init,
	requestID [24]byte,
	sk *rsa.PrivateKey,
) (*Result, error) {
	if err := ValidateInitMessage(init); err != nil {
		return nil, err
	}

	/*
		DKG ceremony
		ALL participants must participate
	*/
	out, err := runCeremony()
	if err != nil {
		return nil, err
	}

	// sign deposit data
	return BuildResult(
		op.ID,
		requestID,
		out.share,
		sk,
		out.validatorPK,
		init.Owner,
		init.WithdrawalCredentials,
		init.Fork,
		init.Nonce,
		phase0.Gwei(init.Amount),
		init.ChainID,
		init.ContractAddress,
	)
}

// Reshare is called when an operator receives a reshare message
func (op *Operator) Reshare(
	signedReshare *SignedReshare,
	sk *rsa.PrivateKey,
	client eip1271.ETHClient,
) ([]*Result, error) {
	results := make([]*Result, 0)
	if len(signedReshare.Messages) == 0 {
		return nil, fmt.Errorf("no reshare messages")
	}
	chainIDs := make([]uint64, 0, len(signedReshare.Messages))
	for _, msg := range signedReshare.Messages {
		chainIDs = append(chainIDs, msg.Reshare.ChainID)
	}
	if err := checkNodeChainID(client, chainIDs); err != nil {
		return nil, err
	}
	reshareMsgs := make([]SSZMarshaller, 0)
	for _, msg := range signedReshare.Messages {
		reshareMsgs = append(reshareMsgs, msg)
	}
	MsgHash, err := GetBulkMessageHash(reshareMsgs)
	if err != nil {
		return nil, err
	}
	if err = crypto.VerifySignedMessageByOwner(
		client,
		signedReshare.Messages[0].Reshare.Owner,
		MsgHash,
		bytes.Clone(signedReshare.Signature),
	); err != nil {
		return nil, err
	}
	self, err := ownOperator(op.ID, sk)
	if err != nil {
		return nil, err
	}
	// run ceremonies one by one
	for _, reshareMsg := range signedReshare.Messages {
		position := FindOperatorPosition(reshareMsg.Reshare.OldOperators, op.ID)
		newPosition := FindOperatorPosition(reshareMsg.Reshare.NewOperators, op.ID)
		if position == -1 && newPosition == -1 {
			return nil, fmt.Errorf("operator %d is not in the old or new committee", op.ID)
		}
		if position != -1 {
			// this operator is an old operator
			if position >= len(reshareMsg.Proofs) {
				return nil, fmt.Errorf("no ceremony proof for operator %d", op.ID)
			}
			if err := ValidateReshareMessage(reshareMsg.Reshare, self, reshareMsg.Proofs[position]); err != nil {
				return nil, err
			}
		}

		reqID, err := GetReqIDFromMsg(reshareMsg)
		if err != nil {
			return nil, err
		}

		/*
			reshare ceremony
			All new participants must participate
			T out of old participants must participate
		*/
		if newPosition == -1 {
			// an operator that leaves the committee holds no new share and returns no result
			continue
		}
		out, err := runCeremony()
		if err != nil {
			return nil, err
		}
		// sign only for the validator key this operator's own run of the resharing produced
		if !bytes.Equal(out.validatorPK, reshareMsg.Reshare.ValidatorPubKey) {
			return nil, fmt.Errorf("resharing produced a validator public key that differs from the request")
		}

		result, err := BuildResult(
			op.ID,
			reqID,
			out.share,
			sk,
			out.validatorPK,
			reshareMsg.Reshare.Owner,
			reshareMsg.Reshare.WithdrawalCredentials,
			reshareMsg.Reshare.Fork,
			reshareMsg.Reshare.Nonce,
			phase0.Gwei(reshareMsg.Reshare.Amount),
			reshareMsg.Reshare.ChainID,
			reshareMsg.Reshare.ContractAddress,
		)
		if err != nil {
			return nil, err
		}
		results = append(results, result)
	}

	return results, nil
}

// Resign is called when an operator receives a re-sign message. share is the operator's share,
// decrypted from the encrypted share of its own ceremony proof. The operator signs only if the
// share's public key is the share public key of its own RSA-signed ceremony proof, and takes the
// validator key from that proof.
func (op *Operator) Resign(
	signedResign *SignedResign,
	share *bls.SecretKey,
	sk *rsa.PrivateKey, // operator's encryption private key
	client eip1271.ETHClient,
) ([]*Result, error) {
	if len(signedResign.Messages) == 0 {
		return nil, fmt.Errorf("no reshare messages")
	}
	chainIDs := make([]uint64, 0, len(signedResign.Messages))
	for _, msg := range signedResign.Messages {
		chainIDs = append(chainIDs, msg.Resign.ChainID)
	}
	if err := checkNodeChainID(client, chainIDs); err != nil {
		return nil, err
	}
	resignMsgs := make([]SSZMarshaller, 0)
	for _, msg := range signedResign.Messages {
		resignMsgs = append(resignMsgs, msg)
	}
	MsgHash, err := GetBulkMessageHash(resignMsgs)
	if err != nil {
		return nil, err
	}
	if err = crypto.VerifySignedMessageByOwner(
		client,
		signedResign.Messages[0].Resign.Owner,
		MsgHash,
		bytes.Clone(signedResign.Signature),
	); err != nil {
		return nil, err
	}
	self, err := ownOperator(op.ID, sk)
	if err != nil {
		return nil, err
	}
	results := make([]*Result, 0)
	// run ceremonies one by one
	for _, resignMsg := range signedResign.Messages {
		position := FindOperatorPosition(resignMsg.Operators, op.ID)
		if position == -1 {
			return nil, fmt.Errorf("operator not found in the list")
		}
		if position >= len(resignMsg.Proofs) {
			return nil, fmt.Errorf("no ceremony proof for operator %d", op.ID)
		}
		if err := ValidateResignMessage(resignMsg.Resign, self, resignMsg.Proofs[position]); err != nil {
			return nil, err
		}
		ownProof := resignMsg.Proofs[position].Proof
		if share == nil || share.IsZero() {
			return nil, fmt.Errorf("share secret key is missing")
		}
		if !bytes.Equal(share.GetPublicKey().Serialize(), ownProof.SharePubKey) {
			return nil, fmt.Errorf("share does not match the operator's ceremony proof")
		}

		reqID, err := GetReqIDFromMsg(resignMsg)
		if err != nil {
			return nil, err
		}

		/*
			resign ceremony...
		*/

		result, err := BuildResult(
			op.ID,
			reqID,
			share,
			sk,
			ownProof.ValidatorPubKey,
			resignMsg.Resign.Owner,
			resignMsg.Resign.WithdrawalCredentials,
			resignMsg.Resign.Fork,
			resignMsg.Resign.Nonce,
			phase0.Gwei(resignMsg.Resign.Amount),
			resignMsg.Resign.ChainID,
			resignMsg.Resign.ContractAddress,
		)
		if err != nil {
			return nil, err
		}
		results = append(results, result)
	}
	return results, nil
}

// ownOperator is the operator as identified by its own RSA key, against which its ceremony proofs
// are checked.
func ownOperator(id uint64, sk *rsa.PrivateKey) (*Operator, error) {
	if sk == nil {
		return nil, fmt.Errorf("RSA private key is missing")
	}
	pk, err := crypto.EncodeRSAPublicKey(&sk.PublicKey)
	if err != nil {
		return nil, err
	}
	return &Operator{ID: id, PubKey: pk}, nil
}

// checkNodeChainID requires every message to name the chain the operator's own Ethereum node is on,
// before the owner's signature is checked against that node.
func checkNodeChainID(client eip1271.ETHClient, chainIDs []uint64) error {
	if client == nil {
		return fmt.Errorf("no Ethereum client")
	}
	nodeChainID, err := client.ChainID(context.Background())
	if err != nil {
		return fmt.Errorf("failed to get the chain ID of the Ethereum node: %w", err)
	}
	for _, id := range chainIDs {
		if !nodeChainID.IsUint64() || nodeChainID.Uint64() != id {
			return fmt.Errorf("chain ID %d of the message differs from the chain ID %s of the Ethereum node", id, nodeChainID)
		}
	}
	return nil
}
