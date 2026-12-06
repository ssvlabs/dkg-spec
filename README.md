# SSV Distributed Key Generation Spec

## Introduction
This repository contains spec of distributed key generation (DKG) used in SSV. Based on verifiable secret sharing, DKG allows a set of *n* operators to generate a  **BLS** key share for each operator, such that a BLS private key can only be used when threshold $t$ out of $n$ operators agree. $t$ is defined by the number of faults admissible: $t = n - f$, where $n = 3 * f + 1$.

---

## Functionalities
Operations are initiated by an initiator, and executed by operators. An initiator can initiate:

### Init
When a init message is sent to the operators, all operators participate and run a DKG ceremony to create key shares. A DKG ceremony asks each operator to verifiably share locally generated secrets with other operators, and combine secret shares from all operators to derive its own BLS key share. An init message specifies an owner ethAddress. The owner is the entity that owns the Ethereum validator which the generated secret shares control. After the ceremony, each operator generates a **Result** with a **SignedProof** (see below) for verification. Proofs are referred to when an initiator asks for re-sign or reshare. 

### Re-sign
In the case where the nonces of a DKG ceremony is not correct, to prevent replay attack, the initiator sends re-sign messages for operators to create new signatures with correct nonces without generating a new validator key. For operators to perform re-sign, owner's secret key must be used to sign a re-sign message, convincing the operators that the request is regarding a completed ceremony and it is indeed the owner of this ceremony that requested to re-sign.

### Reshare
When the set of operators changed (including change of size and change of operators), a reshare is initiated to generate new key shares among the new operators. This process requires participation from *t* old operators and all new operators. For operators to perform reshare, owner's secret key must be used to sign a reshare message, convincing the operators that the request is regarding a completed ceremony and it is indeed the owner of this ceremony that requested to reshare.


---

## Security Assumptions
All messages are authenticated using the initiator's and operators' public keys. Initiators and operators are assumed to keep their secret keys secure. An initiator has no motivation to deviate from the protocol or trick operators to create unexpected results, because wrong DKG outputs only damage the initator itself, e.g. operators will not be able to perform duties for the initiator if DKG key shares are incorrect. 

---

## Validations
In a DKG ceremony, each message sent between the initiator and the operators are validated by the operators such that:
- The message is signed by the sender, preventing spoofing attacks.
- Where replay attacks are possible, a valid nonce is included to ensure the message is fresh (otherwise **Re-sign**).
- The message is in the same scope, i.e., the message is regarding the same ceremony, the same set of operators and it is in the correct stage as the receiver expects.

---

## Result and Proof struct
After execution of init, re-sign and reshare, a **result** is returned by the operators as an important validation for the completion of the ceremony.
```go
type Result struct {
	// Operator ID
	OperatorID uint64
	// RequestID for the DKG instance (not used for signing)
	RequestID [24]byte `ssz-size:"24"`
	// Partial Operator Signature of Deposit data
	DepositPartialSignature []byte `ssz-size:"96"`
	// SSV owner + nonce signature
	OwnerNoncePartialSignature []byte `ssz-size:"96"`
	// Signed proof for the ceremony
	SignedProof SignedProof
	// BLS proof of possession of the operator's share
	SharePoP [96]byte `ssz-size:"96"`
}
```

In a **result**, the **SignedProof** is a **Proof** with a signature. A **Proof** contains:
```go
type Proof struct {
	// the resulting public key corresponding to the shared private key
	ValidatorPubKey []byte `ssz-size:"48"`
	// standard SSV encrypted share
	EncryptedShare []byte `ssz-max:"512"`
	// the share's BLS pubkey
	SharePubKey []byte `ssz-size:"48"`
	// owner address
	Owner [20]byte `ssz-size:"20"`
}
```
As a 4-operator example, after the ceremony, each operator $i$ obtains a secret share $s_i$. The aggregated secret key $S$ can be recovered from any 3 out of the 4 secret shares $s_1, s_2, s_3, s_4$. In this example, *ValidatorPubKey* is the public key of the aggregated secret $S$. *EncryptedShare* is the encrypted secret share of the operator, e.g. encrypted $s_1$ for operator 1. *SharePubKey* is the corresponding public key of the operator's secret share $s_i$. 

**Proof**s are published by the initiator after the DKG ceremony. All **Proof** from a ceremony together validates the completion of this ceremony. they can make sure:
- Partial signatures of operators are publically verifiable using the *SharePubKey* in the **proof** with BLS signature verification (given the message, *SharePubKey*, and the signature, returns whether the signature is valid or not). If an operator created invalid partial signatures, the network is able to identify and potentially take further action.
- An operator knows its peers have completed the protocol locally and has a secret share ready to use. It prevents the case where some operators failed to derive their secret shares while others are unaware.
- The initiator refers to a completed valid DKG ceremony when initiating **Re-sign** and **Reshare**. Operators are able to identify and verify the corresponding ceremony when receiving requests from the initiator.


---

## Wire format

Requests and results are SSZ containers. Integers are little-endian `uint64`. A variable-size field takes a 4-byte little-endian offset in the fixed part, counted from the start of the container, and its bytes follow the fixed part in field order. A list of variable-size elements (`Operator`, `SignedProof`) starts with one 4-byte offset per element, counted from the start of the list.

`Init`, `Resign` and `Reshare` end with `ChainID` and `ContractAddress`: the chain ID and the address of the SSV network contract that the validator is registered with. `Result` ends with `SharePoP`, the operator's BLS proof of possession of its key share. Every older field keeps its position, and `Proof` and `SignedProof` are unchanged, so existing ceremony proofs and their RSA signatures stay valid. An encoding in the previous layout does not decode as the new containers: its first offset points inside the new fixed part.

`ChainID` is little-endian here, as every SSZ integer. The proof-of-possession message signed by an operator encodes the chain ID big-endian; the two encodings are separate.

In the tables, Start and End are byte positions in the fixed part (End excluded).

### Init

| # | Field | SSZ type | Start | End |
|---|---|---|---|---|
| 0 | `Operators` | List[Operator, 13], offset | 0 | 4 |
| 1 | `T` | uint64 | 4 | 12 |
| 2 | `WithdrawalCredentials` | List[byte, 32], offset | 12 | 16 |
| 3 | `Fork` | Vector[byte, 4] | 16 | 20 |
| 4 | `Owner` | Vector[byte, 20] | 20 | 40 |
| 5 | `Nonce` | uint64 | 40 | 48 |
| 6 | `Amount` | uint64 | 48 | 56 |
| 7 | `ChainID` | uint64 | 56 | 64 |
| 8 | `ContractAddress` | Vector[byte, 20] | 64 | 84 |

The fixed part is 84 bytes, followed by the operators and the withdrawal credentials.

### Resign

| # | Field | SSZ type | Start | End |
|---|---|---|---|---|
| 0 | `ValidatorPubKey` | Vector[byte, 48] | 0 | 48 |
| 1 | `Fork` | Vector[byte, 4] | 48 | 52 |
| 2 | `WithdrawalCredentials` | List[byte, 32], offset | 52 | 56 |
| 3 | `Owner` | Vector[byte, 20] | 56 | 76 |
| 4 | `Nonce` | uint64 | 76 | 84 |
| 5 | `Amount` | uint64 | 84 | 92 |
| 6 | `ChainID` | uint64 | 92 | 100 |
| 7 | `ContractAddress` | Vector[byte, 20] | 100 | 120 |

The fixed part is 120 bytes, followed by the withdrawal credentials.

### Reshare

| # | Field | SSZ type | Start | End |
|---|---|---|---|---|
| 0 | `ValidatorPubKey` | Vector[byte, 48] | 0 | 48 |
| 1 | `OldOperators` | List[Operator, 13], offset | 48 | 52 |
| 2 | `NewOperators` | List[Operator, 13], offset | 52 | 56 |
| 3 | `OldT` | uint64 | 56 | 64 |
| 4 | `NewT` | uint64 | 64 | 72 |
| 5 | `Fork` | Vector[byte, 4] | 72 | 76 |
| 6 | `WithdrawalCredentials` | List[byte, 32], offset | 76 | 80 |
| 7 | `Owner` | Vector[byte, 20] | 80 | 100 |
| 8 | `Nonce` | uint64 | 100 | 108 |
| 9 | `Amount` | uint64 | 108 | 116 |
| 10 | `ChainID` | uint64 | 116 | 124 |
| 11 | `ContractAddress` | Vector[byte, 20] | 124 | 144 |

The fixed part is 144 bytes, followed by the old operators, the new operators and the withdrawal credentials.

### Result

| # | Field | SSZ type | Start | End |
|---|---|---|---|---|
| 0 | `OperatorID` | uint64 | 0 | 8 |
| 1 | `RequestID` | Vector[byte, 24] | 8 | 32 |
| 2 | `DepositPartialSignature` | Vector[byte, 96] | 32 | 128 |
| 3 | `OwnerNoncePartialSignature` | Vector[byte, 96] | 128 | 224 |
| 4 | `SignedProof` | SignedProof, offset | 224 | 228 |
| 5 | `SharePoP` | Vector[byte, 96] | 228 | 324 |

The fixed part is 324 bytes, followed by the signed proof.

### Unchanged containers

- `Operator`: `ID` (uint64), then `PubKey` (List[byte, 2048], offset); fixed part 12 bytes.
- `Proof`: `ValidatorPubKey` (Vector[byte, 48]), `EncryptedShare` (List[byte, 512], offset), `SharePubKey` (Vector[byte, 48]), `Owner` (Vector[byte, 20]); fixed part 120 bytes.
- `SignedProof`: `Proof` (offset), then `Signature` (Vector[byte, 256]); fixed part 260 bytes.
- `ResignMessage`: `Operators` (offset), `Resign` (offset), `Proofs` (List[SignedProof, 13], offset); fixed part 12 bytes.
- `ReshareMessage`: `Reshare` (offset), `Proofs` (List[SignedProof, 13], offset); fixed part 8 bytes.

### Resign example

The `Resign` of the `resign_single` example below, 152 bytes: `ValidatorPubKey`, `Fork`, the offset 120, `Owner`, `Nonce` 1, `Amount` 32000000000, `ChainID` 560048, `ContractAddress`, then the withdrawal credentials. One field per line:

```
98c17341aa2f38da6895429bf1cd5b15bcdc9d621fb66632de81062b33b18d4f38941218d01d50580bde0329c7b30f0e
10000910
78000000
9732188a963470668c5c2da5f889f44394a2ad95
0100000000000000
0040597307000000
b08b080000000000
58410bef803ecd7e63b23664c586a6db72daf59c
0100000000000000000000009732188a963470668c5c2da5f889f44394a2ad95
```

## Owner signature for resign and reshare

A resign or reshare request carries one message per validator: `ResignMessage` or `ReshareMessage`. The owner authorizes all of them with one signature:

1. Build the messages in the order of the validators in the proofs file. Message `i` (from 0) carries the owner nonce plus `i`. The nonce is the full `uint64`.
2. Concatenate the SSZ encodings of the messages, with no separator or length prefix.
3. Take `keccak256` of the concatenation. `generate-resign-msg` and `generate-reshare-msg` print it as 64 lowercase hex characters without `0x`.
4. The owner signs those 64 characters as an EIP-191 personal message: the signed digest is `keccak256("\x19Ethereum Signed Message:\n64" || hex)`. Operators check the signature against this digest, by address recovery for an externally owned account and by EIP-1271 `isValidSignature` for a contract wallet.

Because `ChainID` and `ContractAddress` are fields of the signed messages, the signature binds the request to one chain and one SSV contract. Hashes and signatures made for earlier versions of these messages, which lack the two fields, are not valid for this version.

### Examples

The examples use the operators and RSA-signed proofs in `testing/fixtures` and these values:

- Owner `0x9732188A963470668C5c2DA5F889F44394a2Ad95`.
- Hoodi: `ChainID` 560048, `ContractAddress` `0x58410Bef803ECd7E63B23664C586A6DB72DAf59c`, `Fork` `0x10000910`.
- `WithdrawalCredentials` `0x01`, eleven zero bytes, then the owner address; `Amount` 32000000000.

| Example | Messages, in order | Printed hash | Owner digest |
|---|---|---|---|
| `resign_single` | 4-operator validator, operators 1–4, nonce 1 | `f914eafbec3590dc71bf95eaa4f8030224b804d280dd05c532501ec1685b072b` | `358a04ebbadc4667543317075f241a5ba1daeceaecf3b622fcc847d2cc2bc757` |
| `resign_bulk` | 4-operator validator, operators 1–4, nonce 65535; 7-operator validator, operators 1–7, nonce 65536 | `d3d61c0c665c31a52998cff71cbc66802d391938745ba19fde4b34e4b7553a42` | `20c97ea196532ea7e75965b6bfd9d2212c001cea379a2a439eb323b2e92e583b` |
| `reshare_single` | 4-operator validator, operators 1–4 to 5–8, thresholds 3 and 3, nonce 1 | `ad8d56a1f2e715363e5956cb66e27a5336352c81530a58b2077e2d0ff78efa35` | `78700416eb44a60196850d3801b96ae38395ce6faba5ef62ea49a21823b1f62d` |
| `reshare_bulk` | 4-operator validator, operators 1–4 to 5–8, thresholds 3 and 3, nonce 65535; 7-operator validator, operators 1–7 to 7–13, thresholds 5 and 5, nonce 65536 | `11e0fb6e489006000563794b6dfa1e871d65e63362d2aae854560b6dda7b8b60` | `2f8c70dfff129f770915c43d40f8c3fcce453b8875b14240c9cb0a1dc771bef4` |

`testing/wire_test.go` builds these messages and checks the hashes, the layouts above and the example bytes.

---

## Testing
The tests are located in the `testing/` folder. To run tests, use:
```shell
go generate ./...
```
then:
```shell
go test testing
```
