package testing

import (
	"bytes"
	"context"
	"crypto/rsa"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"testing"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/common"
	eth_crypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/require"

	spec "github.com/ssvlabs/dkg-spec"
	"github.com/ssvlabs/dkg-spec/eip1271"
	"github.com/ssvlabs/dkg-spec/testing/fixtures"
	"github.com/ssvlabs/dkg-spec/testing/stubs"
)

// countingClient records the owner-signature lookups an operator makes, so a test can tell whether
// it got as far as checking the owner.
type countingClient struct {
	*stubs.Client
	codeAt       int
	callContract int
	digests      [][32]byte
}

func (c *countingClient) CodeAt(ctx context.Context, contract common.Address, blockNumber *big.Int) ([]byte, error) {
	c.codeAt++
	return c.Client.CodeAt(ctx, contract, blockNumber)
}

func (c *countingClient) CallContract(ctx context.Context, call ethereum.CallMsg, blockNumber *big.Int) ([]byte, error) {
	c.callContract++
	if len(call.Data) >= 36 {
		c.digests = append(c.digests, [32]byte(call.Data[4:36]))
	}
	return c.Client.CallContract(ctx, call, blockNumber)
}

// rawOwnerDigest is keccak256 over the concatenated SSZ encodings of the messages, in order.
func rawOwnerDigest(t *testing.T, msgs ...spec.SSZMarshaller) [32]byte {
	t.Helper()
	var buf []byte
	for _, m := range msgs {
		b, err := m.MarshalSSZ()
		require.NoError(t, err)
		buf = append(buf, b...)
	}
	return [32]byte(eth_crypto.Keccak256(buf))
}

// eip191OwnerDigest is the personal-message digest of the lowercase hex of the raw digest.
func eip191OwnerDigest(raw [32]byte) [32]byte {
	text := hex.EncodeToString(raw[:])
	return [32]byte(eth_crypto.Keccak256([]byte("\x19Ethereum Signed Message:\n" + strconv.Itoa(len(text)) + text)))
}

// contractOwnerClient answers as a contract wallet at owner that accepts exactly the given digest.
// The node reports chainID.
func contractOwnerClient(owner [20]byte, accept [32]byte, chainID uint64) *countingClient {
	return &countingClient{Client: &stubs.Client{
		ChainIDValue: chainID,
		CodeAtMap:    map[common.Address]bool{common.Address(owner): true},
		CallContractF: func(call ethereum.CallMsg) ([]byte, error) {
			ret := make([]byte, 32)
			if len(call.Data) >= 36 && bytes.Equal(call.Data[4:36], accept[:]) {
				copy(ret, eip1271.MAGIC_VALUE[:])
			} else {
				copy(ret, eip1271.InvalidSigValue[:])
			}
			return ret, nil
		},
	}}
}

func contractSignature() []byte { return bytes.Repeat([]byte{0x01}, 65) }

func fixtureResign(n int) spec.Resign {
	switch n {
	case 4:
		return fixtures.TestResign4Operators
	case 7:
		return fixtures.TestResign7Operators
	case 10:
		return fixtures.TestResign10Operators
	case 13:
		return fixtures.TestResign13Operators
	}
	panic("unsupported committee size")
}

func fixtureReshare(n int) spec.Reshare {
	switch n {
	case 4:
		return fixtures.TestReshare4Operators
	case 7:
		return fixtures.TestReshare7Operators
	case 10:
		return fixtures.TestReshare10Operators
	case 13:
		return fixtures.TestReshare13Operators
	}
	panic("unsupported committee size")
}

// resignMessage is the fixture resign for n operators with the fixture registration's chain and
// contract.
func resignMessage(n int) *spec.ResignMessage {
	r := fixtureResign(n)
	r.ChainID = fixtures.TestChainID
	r.ContractAddress = fixtures.TestContractAddress
	return &spec.ResignMessage{Operators: fixtures.GenerateOperators(n), Resign: &r, Proofs: committeeProofs(n)}
}

func reshareMessage(n int) *spec.ReshareMessage {
	r := fixtureReshare(n)
	r.ChainID = fixtures.TestChainID
	r.ContractAddress = fixtures.TestContractAddress
	return &spec.ReshareMessage{Reshare: &r, Proofs: committeeProofs(n)}
}

func requestIDOf(t *testing.T, msg spec.SSZMarshaller) [24]byte {
	t.Helper()
	b, err := msg.MarshalSSZ()
	require.NoError(t, err)
	return [24]byte(eth_crypto.Keccak256(b)[:24])
}

// operatorKey returns the operator entry and RSA key of fixture operator id.
func operatorKey(id uint64) (*spec.Operator, *rsa.PrivateKey) {
	sks := append(operatorSKs(), fixtures.TestOperator14SK)
	sk := fixtures.OperatorSK(sks[id-1])
	return &spec.Operator{ID: id, PubKey: fixtures.EncodedOperatorPK(sks[id-1])}, sk
}

// The reference operator has no distributed key generation, so it has no share and no validator
// key of its own, and must not produce a result.
func TestOperatorInitFailsClosed(t *testing.T) {
	for _, n := range committeeSizes {
		t.Run(fmt.Sprintf("n%d", n), func(t *testing.T) {
			init := &spec.Init{
				Operators:             fixtures.GenerateOperators(n),
				T:                     uint64(thresholdFor(n)),
				WithdrawalCredentials: fixtures.TestWithdrawalCred,
				Fork:                  fixtures.TestFork,
				Owner:                 fixtures.TestOwnerAddress,
				Nonce:                 fixtures.TestNonce,
				Amount:                uint64(fixtures.TestAmount),
				ChainID:               fixtures.TestChainID,
				ContractAddress:       fixtures.TestContractAddress,
			}
			require.NoError(t, spec.ValidateInitMessage(init))
			for i, op := range init.Operators {
				_, sk := operatorKey(op.ID)
				res, err := op.Init(init, fixtures.TestRequestID, sk)
				require.ErrorContains(t, err, "no local ceremony output", "operator %d", i+1)
				require.Nil(t, res)
			}
		})
	}
	t.Run("invalid_init", func(t *testing.T) {
		op, sk := operatorKey(1)
		res, err := op.Init(&spec.Init{Operators: fixtures.GenerateOperators(4), T: 2}, fixtures.TestRequestID, sk)
		require.ErrorContains(t, err, "threshold set is invalid")
		require.Nil(t, res)
	})
}

// The reference resign signs only for the share whose public key is in the operator's own
// RSA-signed ceremony proof, after checking the node's chain and the owner's signature.
func TestOperatorResign(t *testing.T) {
	for _, n := range committeeSizes {
		t.Run(fmt.Sprintf("n%d", n), func(t *testing.T) {
			c := fixtureResultCommittee(t, n)
			msg := resignMessage(n)
			signed := &spec.SignedResign{Messages: []*spec.ResignMessage{msg}, Signature: contractSignature()}
			digest := rawOwnerDigest(t, msg)
			owner := msg.Resign.Owner
			newClient := func() *countingClient { return contractOwnerClient(owner, digest, fixtures.TestChainID) }

			t.Run("reference_smoke", func(t *testing.T) {
				var results []*spec.Result
				for i, op := range c.ops {
					res, err := op.Resign(signed, c.shares[i], c.opSKs[i], newClient())
					require.NoError(t, err, "operator %d", op.ID)
					require.Len(t, res, 1)
					own := msg.Proofs[i].Proof
					require.Equal(t, own.ValidatorPubKey, res[0].SignedProof.Proof.ValidatorPubKey)
					require.Equal(t, own.SharePubKey, res[0].SignedProof.Proof.SharePubKey)
					results = append(results, res[0])
				}
				in := fixtureInput(c)
				in.nonce = msg.Resign.Nonce
				in.reqID = requestIDOf(t, msg)
				got, err := in.validate(results)
				require.NoError(t, err)
				requireValidCommittee(t, c, in, results, got)
			})
			t.Run("chain_id_mismatch", func(t *testing.T) {
				client := contractOwnerClient(owner, digest, 1)
				res, err := c.ops[0].Resign(signed, c.shares[0], c.opSKs[0], client)
				require.ErrorContains(t, err, fmt.Sprintf("chain ID %d", fixtures.TestChainID))
				require.Nil(t, res)
				require.Zero(t, client.codeAt+client.callContract, "owner checked before the chain")
			})
			t.Run("chain_id_rpc_error", func(t *testing.T) {
				client := newClient()
				client.ChainIDErr = errors.New("node unavailable")
				res, err := c.ops[0].Resign(signed, c.shares[0], c.opSKs[0], client)
				require.ErrorContains(t, err, "node unavailable")
				require.Nil(t, res)
				require.Zero(t, client.codeAt+client.callContract)
			})
			t.Run("owner_signature_invalid", func(t *testing.T) {
				client := contractOwnerClient(owner, eip191OwnerDigest(digest), fixtures.TestChainID)
				res, err := c.ops[0].Resign(signed, c.shares[0], c.opSKs[0], client)
				require.ErrorContains(t, err, "invalid eip1271 signature")
				require.Nil(t, res)
			})
			t.Run("other_operator_share", func(t *testing.T) {
				res, err := c.ops[0].Resign(signed, c.shares[1], c.opSKs[0], newClient())
				require.ErrorContains(t, err, "share does not match the operator's ceremony proof")
				require.Nil(t, res)
			})
			t.Run("nil_share", func(t *testing.T) {
				res, err := c.ops[0].Resign(signed, nil, c.opSKs[0], newClient())
				require.ErrorContains(t, err, "share secret key is missing")
				require.Nil(t, res)
			})
			t.Run("proof_not_own", func(t *testing.T) {
				m := resignMessage(n)
				m.Proofs[0], m.Proofs[1] = m.Proofs[1], m.Proofs[0]
				s := &spec.SignedResign{Messages: []*spec.ResignMessage{m}, Signature: contractSignature()}
				client := contractOwnerClient(owner, rawOwnerDigest(t, m), fixtures.TestChainID)
				res, err := c.ops[0].Resign(s, c.shares[1], c.opSKs[0], client)
				require.ErrorContains(t, err, "crypto/rsa: verification error")
				require.Nil(t, res)
			})
			t.Run("operator_not_in_committee", func(t *testing.T) {
				op, sk := operatorKey(14)
				res, err := op.Resign(signed, c.shares[0], sk, newClient())
				require.ErrorContains(t, err, "operator not found in the list")
				require.Nil(t, res)
			})
		})
	}
	t.Run("bulk_two_validators_one_share", func(t *testing.T) {
		c := fixtureResultCommittee(t, 4)
		m4, m7 := resignMessage(4), resignMessage(7)
		signed := &spec.SignedResign{Messages: []*spec.ResignMessage{m4, m7}, Signature: contractSignature()}
		client := contractOwnerClient(m4.Resign.Owner, rawOwnerDigest(t, m4, m7), fixtures.TestChainID)
		res, err := c.ops[0].Resign(signed, c.shares[0], c.opSKs[0], client)
		require.ErrorContains(t, err, "share does not match the operator's ceremony proof")
		require.Nil(t, res, "no result for the first validator either")
	})
}

// The reference reshare produces no proof for an operator that leaves the committee, and fails
// closed for every member of the new committee, because it has no ceremony output to sign for.
func TestOperatorReshare(t *testing.T) {
	for _, n := range committeeSizes {
		t.Run(fmt.Sprintf("n%d", n), func(t *testing.T) {
			msg := reshareMessage(n)
			signed := &spec.SignedReshare{Messages: []*spec.ReshareMessage{msg}, Signature: contractSignature()}
			digest := rawOwnerDigest(t, msg)
			owner := msg.Reshare.Owner
			newClient := func() *countingClient { return contractOwnerClient(owner, digest, fixtures.TestChainID) }
			departing := uint64(n)
			newMember := msg.Reshare.NewOperators[len(msg.Reshare.NewOperators)-1].ID
			require.Equal(t, -1, spec.FindOperatorPosition(msg.Reshare.NewOperators, departing))
			require.Equal(t, -1, spec.FindOperatorPosition(msg.Reshare.OldOperators, newMember))

			t.Run("departing_operator_signs_nothing", func(t *testing.T) {
				op, sk := operatorKey(departing)
				client := newClient()
				res, err := op.Reshare(signed, sk, client)
				require.NoError(t, err)
				require.Empty(t, res)
				require.Equal(t, [][32]byte{digest}, client.digests)
			})
			t.Run("retained_operator_fails_closed", func(t *testing.T) {
				op, sk := operatorKey(1)
				res, err := op.Reshare(signed, sk, newClient())
				require.ErrorContains(t, err, "no local ceremony output")
				require.Nil(t, res)
			})
			t.Run("new_operator_fails_closed", func(t *testing.T) {
				op, sk := operatorKey(newMember)
				res, err := op.Reshare(signed, sk, newClient())
				require.ErrorContains(t, err, "no local ceremony output")
				require.Nil(t, res)
			})
			t.Run("operator_outside_committees", func(t *testing.T) {
				_, sk := operatorKey(14)
				op := &spec.Operator{ID: 99, PubKey: encodeRSAPub(t, sk)}
				res, err := op.Reshare(signed, sk, newClient())
				require.ErrorContains(t, err, "operator 99 is not in the old or new committee")
				require.Nil(t, res)
			})
			t.Run("chain_id_mismatch", func(t *testing.T) {
				op, sk := operatorKey(departing)
				client := contractOwnerClient(owner, digest, 1)
				res, err := op.Reshare(signed, sk, client)
				require.ErrorContains(t, err, fmt.Sprintf("chain ID %d", fixtures.TestChainID))
				require.Nil(t, res)
				require.Zero(t, client.codeAt+client.callContract, "owner checked before the chain")
			})
			t.Run("chain_id_rpc_error", func(t *testing.T) {
				op, sk := operatorKey(departing)
				client := newClient()
				client.ChainIDErr = errors.New("node unavailable")
				res, err := op.Reshare(signed, sk, client)
				require.ErrorContains(t, err, "node unavailable")
				require.Nil(t, res)
				require.Zero(t, client.codeAt+client.callContract)
			})
			t.Run("owner_signature_invalid", func(t *testing.T) {
				op, sk := operatorKey(departing)
				res, err := op.Reshare(signed, sk, contractOwnerClient(owner, eip191OwnerDigest(digest), fixtures.TestChainID))
				require.ErrorContains(t, err, "invalid eip1271 signature")
				require.Nil(t, res)
			})
		})
	}
}

// The reference operator verifies the owner's signature over the raw keccak256 of the concatenated
// SSZ messages. The ssv-dkg tool instead signs and checks the EIP-191 digest of its hex text; the
// reference rejects a signature over that digest.
func TestReferenceOwnerDigest(t *testing.T) {
	key := wireTestOwnerKey()
	owner := [20]byte(eth_crypto.PubkeyToAddress(key.PublicKey))
	c := fixtureResultCommittee(t, 4)
	in := fixtureInput(c)
	in.owner = owner
	in.nonce = 3
	built := buildResults(t, c, in)
	proofs := make([]*spec.SignedProof, len(built))
	for i, r := range built {
		sp := r.SignedProof
		proofs[i] = &sp
	}
	resignMsg := &spec.ResignMessage{
		Operators: c.ops,
		Resign: &spec.Resign{
			ValidatorPubKey: c.validatorPK, Fork: in.fork, WithdrawalCredentials: in.wc, Owner: owner,
			Nonce: 4, Amount: uint64(in.amount), ChainID: in.chainID, ContractAddress: in.contract,
		},
		Proofs: proofs,
	}
	reshareMsg := &spec.ReshareMessage{
		Reshare: &spec.Reshare{
			ValidatorPubKey: c.validatorPK, OldOperators: c.ops,
			NewOperators: []*spec.Operator{c.ops[0], c.ops[1], c.ops[2], fixtures.GenerateOperators(7)[4]},
			OldT:         3, NewT: 3, Fork: in.fork, WithdrawalCredentials: in.wc, Owner: owner,
			Nonce: 4, Amount: uint64(in.amount), ChainID: in.chainID, ContractAddress: in.contract,
		},
		Proofs: proofs,
	}
	resignRaw := rawOwnerDigest(t, resignMsg)
	reshareRaw := rawOwnerDigest(t, reshareMsg)
	sign := func(d [32]byte) []byte {
		sig, err := eth_crypto.Sign(d[:], key)
		require.NoError(t, err)
		return sig
	}
	eoaClient := func() *stubs.Client { return &stubs.Client{ChainIDValue: in.chainID} }

	t.Run("resign_raw_digest_accepted", func(t *testing.T) {
		gotDigest, err := spec.GetBulkMessageHash([]spec.SSZMarshaller{resignMsg})
		require.NoError(t, err)
		require.Equal(t, resignRaw, gotDigest)
		res, err := c.ops[0].Resign(&spec.SignedResign{Messages: []*spec.ResignMessage{resignMsg}, Signature: sign(resignRaw)}, c.shares[0], c.opSKs[0], eoaClient())
		require.NoError(t, err)
		require.Len(t, res, 1)
		resigned := in
		resigned.nonce = resignMsg.Resign.Nonce
		resigned.reqID = requestIDOf(t, resignMsg)
		require.NoError(t, resigned.validateOne(res[0]))
	})
	t.Run("resign_eip191_digest_rejected", func(t *testing.T) {
		res, err := c.ops[0].Resign(&spec.SignedResign{Messages: []*spec.ResignMessage{resignMsg}, Signature: sign(eip191OwnerDigest(resignRaw))}, c.shares[0], c.opSKs[0], eoaClient())
		require.ErrorContains(t, err, "invalid EOA signature")
		require.Nil(t, res)
	})
	t.Run("reshare_raw_digest_accepted", func(t *testing.T) {
		gotDigest, err := spec.GetBulkMessageHash([]spec.SSZMarshaller{reshareMsg})
		require.NoError(t, err)
		require.Equal(t, reshareRaw, gotDigest)
		res, err := c.ops[3].Reshare(&spec.SignedReshare{Messages: []*spec.ReshareMessage{reshareMsg}, Signature: sign(reshareRaw)}, c.opSKs[3], eoaClient())
		require.NoError(t, err)
		require.Empty(t, res)
	})
	t.Run("reshare_eip191_digest_rejected", func(t *testing.T) {
		res, err := c.ops[3].Reshare(&spec.SignedReshare{Messages: []*spec.ReshareMessage{reshareMsg}, Signature: sign(eip191OwnerDigest(reshareRaw))}, c.opSKs[3], eoaClient())
		require.ErrorContains(t, err, "invalid EOA signature")
		require.Nil(t, res)
	})
	t.Run("contract_wallet_receives_raw_digest", func(t *testing.T) {
		client := contractOwnerClient(owner, resignRaw, in.chainID)
		_, err := c.ops[0].Resign(&spec.SignedResign{Messages: []*spec.ResignMessage{resignMsg}, Signature: contractSignature()}, c.shares[0], c.opSKs[0], client)
		require.NoError(t, err)
		require.Equal(t, [][32]byte{resignRaw}, client.digests)
		client = contractOwnerClient(owner, reshareRaw, in.chainID)
		_, err = c.ops[3].Reshare(&spec.SignedReshare{Messages: []*spec.ReshareMessage{reshareMsg}, Signature: contractSignature()}, c.opSKs[3], client)
		require.NoError(t, err)
		require.Equal(t, [][32]byte{reshareRaw}, client.digests)
	})
}

func TestStubClientChainID(t *testing.T) {
	t.Run("default_chain_1", func(t *testing.T) {
		id, err := (&stubs.Client{}).ChainID(context.Background())
		require.NoError(t, err)
		require.Equal(t, int64(1), id.Int64())
	})
	t.Run("selected_chain", func(t *testing.T) {
		id, err := (&stubs.Client{ChainIDValue: 560048}).ChainID(context.Background())
		require.NoError(t, err)
		require.Equal(t, uint64(560048), id.Uint64())
	})
	t.Run("rpc_error", func(t *testing.T) {
		id, err := (&stubs.Client{ChainIDValue: 560048, ChainIDErr: errors.New("node unavailable")}).ChainID(context.Background())
		require.EqualError(t, err, "node unavailable")
		require.Nil(t, id)
	})
}
