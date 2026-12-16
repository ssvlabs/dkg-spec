package spec

import (
	"github.com/attestantio/go-eth2-client/spec/phase0"
)

// RunDKG is called when an initiator wants to start a new DKG ceremony
func RunDKG(init *Init) ([]*Result, error) {
	id := NewID()

	var results []*Result
	/*
		DKG ceremony ...
	*/
	_, _, _, _, err := ValidateResults(
		init.Operators,
		init.WithdrawalCredentials,
		results[0].SignedProof.Proof.ValidatorPubKey,
		init.Fork,
		init.Owner,
		init.Nonce,
		phase0.Gwei(init.Amount),
		id,
		init.ChainID,
		init.ContractAddress,
		results)
	return results, err
}

func RunReshare(signedReshare *SignedReshare) ([][]*Result, error) {
	id := NewID()

	var results [][]*Result
	/*
		reshare ceremonies ...
	*/
	for i, reshareMsg := range signedReshare.Messages {
		_, _, _, _, err := ValidateResults(
			reshareMsg.Reshare.NewOperators,
			reshareMsg.Reshare.WithdrawalCredentials,
			reshareMsg.Reshare.ValidatorPubKey,
			reshareMsg.Reshare.Fork,
			reshareMsg.Reshare.Owner,
			reshareMsg.Reshare.Nonce,
			phase0.Gwei(reshareMsg.Reshare.Amount),
			id,
			reshareMsg.Reshare.ChainID,
			reshareMsg.Reshare.ContractAddress,
			results[i])
		if err != nil {
			return nil, err
		}
	}
	return results, nil
}

func RunResign(signedResign *SignedResign) ([][]*Result, error) {
	id := NewID()

	var results [][]*Result
	/*
		DKG ceremony ...
	*/

	for i, resignMsg := range signedResign.Messages {
		_, _, _, _, err := ValidateResults(
			resignMsg.Operators,
			resignMsg.Resign.WithdrawalCredentials,
			resignMsg.Resign.ValidatorPubKey,
			resignMsg.Resign.Fork,
			resignMsg.Resign.Owner,
			resignMsg.Resign.Nonce,
			phase0.Gwei(resignMsg.Resign.Amount),
			id,
			resignMsg.Resign.ChainID,
			resignMsg.Resign.ContractAddress,
			results[i])
		if err != nil {
			return nil, err
		}
	}
	return results, nil
}
