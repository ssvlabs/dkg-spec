package testing

// An SSZ encoder and hasher for the request and result containers, written from the field
// layout rather than from the generated code, so that the generated code can be checked against
// it. Integers are little-endian, as SSZ requires. Variable-size fields are 4-byte offsets in the
// fixed part, counted from the start of the container, and their bytes follow in field order.

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"strconv"

	eth_crypto "github.com/ethereum/go-ethereum/crypto"

	spec "github.com/ssvlabs/dkg-spec"
	"github.com/ssvlabs/dkg-spec/testing/fixtures"
)

// wireDomain is the chain ID and SSV contract address appended to the requests. A nil
// *wireDomain selects the layout from before the extension.
type wireDomain struct {
	ChainID         uint64
	ContractAddress [20]byte
}

type wireInit struct {
	Operators             []*spec.Operator
	T                     uint64
	WithdrawalCredentials []byte
	Fork                  [4]byte
	Owner                 [20]byte
	Nonce                 uint64
	Amount                uint64
}

type wireResign struct {
	ValidatorPubKey       []byte
	Fork                  [4]byte
	WithdrawalCredentials []byte
	Owner                 [20]byte
	Nonce                 uint64
	Amount                uint64
}

type wireReshare struct {
	ValidatorPubKey       []byte
	OldOperators          []*spec.Operator
	NewOperators          []*spec.Operator
	OldT                  uint64
	NewT                  uint64
	Fork                  [4]byte
	WithdrawalCredentials []byte
	Owner                 [20]byte
	Nonce                 uint64
	Amount                uint64
}

type wireResult struct {
	OperatorID                 uint64
	RequestID                  [24]byte
	DepositPartialSignature    []byte
	OwnerNoncePartialSignature []byte
	SignedProof                *spec.SignedProof
}

// ---- encoding ----

type sszField struct {
	bytes    []byte
	variable bool
}

func fixedField(b []byte) sszField { return sszField{bytes: b} }
func varField(b []byte) sszField   { return sszField{bytes: b, variable: true} }

func le64(v uint64) []byte {
	b := make([]byte, 8)
	binary.LittleEndian.PutUint64(b, v)
	return b
}

func le32(v uint32) []byte {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, v)
	return b
}

func sszContainer(fields ...sszField) []byte {
	fixedLen := 0
	for _, f := range fields {
		if f.variable {
			fixedLen += 4
		} else {
			fixedLen += len(f.bytes)
		}
	}
	out := make([]byte, 0, fixedLen)
	offset := fixedLen
	for _, f := range fields {
		if f.variable {
			out = append(out, le32(uint32(offset))...)
			offset += len(f.bytes)
		} else {
			out = append(out, f.bytes...)
		}
	}
	for _, f := range fields {
		if f.variable {
			out = append(out, f.bytes...)
		}
	}
	return out
}

// sszVariableList encodes a list of variable-size elements: one offset per element, counted from
// the start of the list, then the elements.
func sszVariableList(items [][]byte) []byte {
	out := []byte{}
	offset := 4 * len(items)
	for _, it := range items {
		out = append(out, le32(uint32(offset))...)
		offset += len(it)
	}
	for _, it := range items {
		out = append(out, it...)
	}
	return out
}

func encOperator(op *spec.Operator) []byte {
	return sszContainer(fixedField(le64(op.ID)), varField(op.PubKey))
}

func encOperators(ops []*spec.Operator) []byte {
	items := make([][]byte, len(ops))
	for i, op := range ops {
		items[i] = encOperator(op)
	}
	return sszVariableList(items)
}

func encProof(p *spec.Proof) []byte {
	return sszContainer(
		fixedField(p.ValidatorPubKey),
		varField(p.EncryptedShare),
		fixedField(p.SharePubKey),
		fixedField(p.Owner[:]),
	)
}

func encSignedProof(sp *spec.SignedProof) []byte {
	return sszContainer(varField(encProof(sp.Proof)), fixedField(sp.Signature))
}

func encSignedProofs(sps []*spec.SignedProof) []byte {
	items := make([][]byte, len(sps))
	for i, sp := range sps {
		items[i] = encSignedProof(sp)
	}
	return sszVariableList(items)
}

func domainFields(d *wireDomain) []sszField {
	if d == nil {
		return nil
	}
	return []sszField{fixedField(le64(d.ChainID)), fixedField(d.ContractAddress[:])}
}

func encInit(w wireInit, d *wireDomain) []byte {
	fields := []sszField{
		varField(encOperators(w.Operators)),
		fixedField(le64(w.T)),
		varField(w.WithdrawalCredentials),
		fixedField(w.Fork[:]),
		fixedField(w.Owner[:]),
		fixedField(le64(w.Nonce)),
		fixedField(le64(w.Amount)),
	}
	return sszContainer(append(fields, domainFields(d)...)...)
}

func encResign(w wireResign, d *wireDomain) []byte {
	fields := []sszField{
		fixedField(w.ValidatorPubKey),
		fixedField(w.Fork[:]),
		varField(w.WithdrawalCredentials),
		fixedField(w.Owner[:]),
		fixedField(le64(w.Nonce)),
		fixedField(le64(w.Amount)),
	}
	return sszContainer(append(fields, domainFields(d)...)...)
}

func encReshare(w wireReshare, d *wireDomain) []byte {
	fields := []sszField{
		fixedField(w.ValidatorPubKey),
		varField(encOperators(w.OldOperators)),
		varField(encOperators(w.NewOperators)),
		fixedField(le64(w.OldT)),
		fixedField(le64(w.NewT)),
		fixedField(w.Fork[:]),
		varField(w.WithdrawalCredentials),
		fixedField(w.Owner[:]),
		fixedField(le64(w.Nonce)),
		fixedField(le64(w.Amount)),
	}
	return sszContainer(append(fields, domainFields(d)...)...)
}

// encResult encodes a Result; a nil sharePoP selects the layout from before the extension.
func encResult(w wireResult, sharePoP *[96]byte) []byte {
	fields := []sszField{
		fixedField(le64(w.OperatorID)),
		fixedField(w.RequestID[:]),
		fixedField(w.DepositPartialSignature),
		fixedField(w.OwnerNoncePartialSignature),
		varField(encSignedProof(w.SignedProof)),
	}
	if sharePoP != nil {
		fields = append(fields, fixedField(sharePoP[:]))
	}
	return sszContainer(fields...)
}

func encResignMessage(ops []*spec.Operator, resign []byte, proofs []*spec.SignedProof) []byte {
	return sszContainer(varField(encOperators(ops)), varField(resign), varField(encSignedProofs(proofs)))
}

func encReshareMessage(reshare []byte, proofs []*spec.SignedProof) []byte {
	return sszContainer(varField(reshare), varField(encSignedProofs(proofs)))
}

// ---- hash tree root ----

type chunk = [32]byte

func sha(a, b chunk) chunk {
	return sha256.Sum256(append(append([]byte{}, a[:]...), b[:]...))
}

func chunksOf(b []byte) []chunk {
	out := []chunk{}
	for i := 0; i < len(b); i += 32 {
		var c chunk
		copy(c[:], b[i:])
		out = append(out, c)
	}
	return out
}

// merkleize pads the leaves with zero chunks to the next power of two of max(limit, 1) and returns
// the root of the binary SHA-256 tree.
func merkleize(leaves []chunk, limit int) chunk {
	if len(leaves) > limit {
		panic("too many leaves")
	}
	width := 1
	for width < limit {
		width *= 2
	}
	layer := make([]chunk, width)
	copy(layer, leaves)
	for len(layer) > 1 {
		next := make([]chunk, len(layer)/2)
		for i := range next {
			next[i] = sha(layer[2*i], layer[2*i+1])
		}
		layer = next
	}
	return layer[0]
}

func mixInLength(root chunk, n int) chunk {
	var l chunk
	binary.LittleEndian.PutUint64(l[:], uint64(n))
	return sha(root, l)
}

func htrUint64(v uint64) chunk {
	var c chunk
	binary.LittleEndian.PutUint64(c[:], v)
	return c
}

func htrBytesVector(b []byte) chunk {
	c := chunksOf(b)
	return merkleize(c, len(c))
}

func htrBytesList(b []byte, max int) chunk {
	return mixInLength(merkleize(chunksOf(b), (max+31)/32), len(b))
}

func htrContainer(fields ...chunk) chunk { return merkleize(fields, len(fields)) }

func htrOperator(op *spec.Operator) chunk {
	return htrContainer(htrUint64(op.ID), htrBytesList(op.PubKey, 2048))
}

func htrOperators(ops []*spec.Operator) chunk {
	roots := make([]chunk, len(ops))
	for i, op := range ops {
		roots[i] = htrOperator(op)
	}
	return mixInLength(merkleize(roots, 13), len(ops))
}

func htrProof(p *spec.Proof) chunk {
	return htrContainer(
		htrBytesVector(p.ValidatorPubKey),
		htrBytesList(p.EncryptedShare, 512),
		htrBytesVector(p.SharePubKey),
		htrBytesVector(p.Owner[:]),
	)
}

func htrSignedProof(sp *spec.SignedProof) chunk {
	return htrContainer(htrProof(sp.Proof), htrBytesVector(sp.Signature))
}

func htrDomain(d wireDomain) []chunk {
	return []chunk{htrUint64(d.ChainID), htrBytesVector(d.ContractAddress[:])}
}

func htrInit(w wireInit, d wireDomain) chunk {
	return htrContainer(append([]chunk{
		htrOperators(w.Operators),
		htrUint64(w.T),
		htrBytesList(w.WithdrawalCredentials, 32),
		htrBytesVector(w.Fork[:]),
		htrBytesVector(w.Owner[:]),
		htrUint64(w.Nonce),
		htrUint64(w.Amount),
	}, htrDomain(d)...)...)
}

func htrResign(w wireResign, d wireDomain) chunk {
	return htrContainer(append([]chunk{
		htrBytesVector(w.ValidatorPubKey),
		htrBytesVector(w.Fork[:]),
		htrBytesList(w.WithdrawalCredentials, 32),
		htrBytesVector(w.Owner[:]),
		htrUint64(w.Nonce),
		htrUint64(w.Amount),
	}, htrDomain(d)...)...)
}

func htrReshare(w wireReshare, d wireDomain) chunk {
	return htrContainer(append([]chunk{
		htrBytesVector(w.ValidatorPubKey),
		htrOperators(w.OldOperators),
		htrOperators(w.NewOperators),
		htrUint64(w.OldT),
		htrUint64(w.NewT),
		htrBytesVector(w.Fork[:]),
		htrBytesList(w.WithdrawalCredentials, 32),
		htrBytesVector(w.Owner[:]),
		htrUint64(w.Nonce),
		htrUint64(w.Amount),
	}, htrDomain(d)...)...)
}

func htrResult(w wireResult, sharePoP [96]byte) chunk {
	return htrContainer(
		htrUint64(w.OperatorID),
		htrBytesVector(w.RequestID[:]),
		htrBytesVector(w.DepositPartialSignature),
		htrBytesVector(w.OwnerNoncePartialSignature),
		htrSignedProof(w.SignedProof),
		htrBytesVector(sharePoP[:]),
	)
}

// ---- owner hash ----

// ownerHashHex is what generate-resign-msg and generate-reshare-msg print: the lowercase hex of
// keccak256 over the concatenated SSZ encodings of the messages, in order.
func ownerHashHex(msgs [][]byte) string {
	buf := []byte{}
	for _, m := range msgs {
		buf = append(buf, m...)
	}
	return hex.EncodeToString(eth_crypto.Keccak256(buf))
}

// ownerDigest is the EIP-191 personal-message digest of the printed hex text, which is what the
// owner signs.
func ownerDigest(hexText string) [32]byte {
	var d [32]byte
	copy(d[:], eth_crypto.Keccak256([]byte("\x19Ethereum Signed Message:\n"+strconv.Itoa(len(hexText))+hexText)))
	return d
}

// wireTestOwnerKey is a throwaway secp256k1 key derived from a fixed label, used only by these
// tests to sign owner hashes.
func wireTestOwnerKey() *ecdsa.PrivateKey {
	k, err := eth_crypto.ToECDSA(eth_crypto.Keccak256([]byte("dkg-spec wire test owner")))
	if err != nil {
		panic(err)
	}
	return k
}

// ---- owner-hash examples ----

// Hoodi values: chain ID 560048, the SSV contract and the Hoodi genesis fork version.
var (
	wireHoodiFork   = [4]byte{0x10, 0x00, 0x09, 0x10}
	wireHoodiDomain = wireDomain{
		ChainID:         560048,
		ContractAddress: [20]byte(mustDecodeHex("80b1d93d1b27d0c2f6bf11f8a29337537de575d2")),
	}
)

func mustDecodeHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

type exampleResignMsg struct {
	operators []*spec.Operator
	resign    wireResign
	proofs    []*spec.SignedProof
}

type exampleReshareMsg struct {
	reshare wireReshare
	proofs  []*spec.SignedProof
}

// ownerHashExample is one generate-resign-msg or generate-reshare-msg input: the messages in the
// order of the proofs file, message i carrying nonce + i.
type ownerHashExample struct {
	name     string
	resigns  []exampleResignMsg
	reshares []exampleReshareMsg
}

func exampleOwner() [20]byte {
	return [20]byte(eth_crypto.PubkeyToAddress(wireTestOwnerKey().PublicKey))
}

func exampleResign(n int, nonce uint64) exampleResignMsg {
	owner := exampleOwner()
	proofs := committeeProofs(n)
	return exampleResignMsg{
		operators: committeeOperators(n),
		resign: wireResign{
			ValidatorPubKey:       proofs[0].Proof.ValidatorPubKey,
			Fork:                  wireHoodiFork,
			WithdrawalCredentials: exampleWithdrawalCredentials(owner),
			Owner:                 owner,
			Nonce:                 nonce,
			Amount:                32000000000,
		},
		proofs: proofs,
	}
}

func exampleReshare(n int, nonce uint64, newOperators []*spec.Operator, t uint64) exampleReshareMsg {
	owner := exampleOwner()
	proofs := committeeProofs(n)
	return exampleReshareMsg{
		reshare: wireReshare{
			ValidatorPubKey:       proofs[0].Proof.ValidatorPubKey,
			OldOperators:          committeeOperators(n),
			NewOperators:          newOperators,
			OldT:                  t,
			NewT:                  t,
			Fork:                  wireHoodiFork,
			WithdrawalCredentials: exampleWithdrawalCredentials(owner),
			Owner:                 owner,
			Nonce:                 nonce,
			Amount:                32000000000,
		},
		proofs: proofs,
	}
}

// exampleWithdrawalCredentials is 0x01, eleven zero bytes, then the address.
func exampleWithdrawalCredentials(addr [20]byte) []byte {
	return append(append([]byte{0x01}, make([]byte, 11)...), addr[:]...)
}

func ownerHashExamples() []ownerHashExample {
	return []ownerHashExample{
		{name: "resign_single", resigns: []exampleResignMsg{exampleResign(4, 1)}},
		{name: "resign_bulk", resigns: []exampleResignMsg{exampleResign(4, 65535), exampleResign(7, 65536)}},
		{name: "reshare_single", reshares: []exampleReshareMsg{
			exampleReshare(4, 1, committeeOperators(10)[4:8], 3),
		}},
		{name: "reshare_bulk", reshares: []exampleReshareMsg{
			exampleReshare(4, 65535, committeeOperators(10)[4:8], 3),
			exampleReshare(7, 65536, committeeOperators(13)[6:13], 5),
		}},
	}
}

// handBytes encodes the example's messages with this file's encoder; a nil domain selects the
// layout from before the extension.
func (e ownerHashExample) handBytes(d *wireDomain) [][]byte {
	out := [][]byte{}
	for _, m := range e.resigns {
		out = append(out, encResignMessage(m.operators, encResign(m.resign, d), m.proofs))
	}
	for _, m := range e.reshares {
		out = append(out, encReshareMessage(encReshare(m.reshare, d), m.proofs))
	}
	return out
}

// fixtureProofs are the RSA-signed ceremony proofs of testing/fixtures by committee size, in
// operator order.
var fixtureProofs = map[int][]spec.SignedProof{
	4:  {fixtures.TestOperator1Proof4Operators, fixtures.TestOperator2Proof4Operators, fixtures.TestOperator3Proof4Operators, fixtures.TestOperator4Proof4Operators},
	7:  {fixtures.TestOperator1Proof7Operators, fixtures.TestOperator2Proof7Operators, fixtures.TestOperator3Proof7Operators, fixtures.TestOperator4Proof7Operators, fixtures.TestOperator5Proof7Operators, fixtures.TestOperator6Proof7Operators, fixtures.TestOperator7Proof7Operators},
	10: {fixtures.TestOperator1Proof10Operators, fixtures.TestOperator2Proof10Operators, fixtures.TestOperator3Proof10Operators, fixtures.TestOperator4Proof10Operators, fixtures.TestOperator5Proof10Operators, fixtures.TestOperator6Proof10Operators, fixtures.TestOperator7Proof10Operators, fixtures.TestOperator8Proof10Operators, fixtures.TestOperator9Proof10Operators, fixtures.TestOperator10Proof10Operators},
	13: {fixtures.TestOperator1Proof13Operators, fixtures.TestOperator2Proof13Operators, fixtures.TestOperator3Proof13Operators, fixtures.TestOperator4Proof13Operators, fixtures.TestOperator5Proof13Operators, fixtures.TestOperator6Proof13Operators, fixtures.TestOperator7Proof13Operators, fixtures.TestOperator8Proof13Operators, fixtures.TestOperator9Proof13Operators, fixtures.TestOperator10Proof13Operators, fixtures.TestOperator11Proof13Operators, fixtures.TestOperator12Proof13Operators, fixtures.TestOperator13Proof13Operators},
}

func committeeProofs(n int) []*spec.SignedProof {
	out := make([]*spec.SignedProof, len(fixtureProofs[n]))
	for i := range fixtureProofs[n] {
		p := fixtureProofs[n][i]
		out[i] = &p
	}
	return out
}

func committeeOperators(n int) []*spec.Operator { return fixtures.GenerateOperators(n) }
