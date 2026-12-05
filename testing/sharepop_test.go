package testing

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"math"
	"math/big"
	"math/rand"
	"sort"
	"strconv"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	eth_crypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/herumi/bls-eth-go-binary/bls"
	"github.com/stretchr/testify/require"

	spec "github.com/ssvlabs/dkg-spec"
	spec_crypto "github.com/ssvlabs/dkg-spec/crypto"
)

var vectorNames = []string{"basic", "nonce_max", "nonce_wrapped", "mainnet", "hoodi", "large_operator_id"}

var encodingNames = []string{
	"non_subgroup_g1",
	"non_subgroup_g2",
	"g1_x_plus_p",
	"g2_x_im_plus_p",
	"g2_x_re_plus_p",
	"g1_infinity_nonzero_x",
	"g2_infinity_nonzero_x",
	"g1_infinity_sign_bit",
	"g2_infinity_sign_bit",
	"g1_uncompressed_flag_cleared",
	"g1_sign_bit_flipped",
	"g1_last_bit_flip_off_curve",
	"g1_last_bit_flip_on_curve_non_subgroup",
}

func TestSharePoPVectorsFixture(t *testing.T) {
	v, raw := loadPoPVectors(t)
	require.Equal(t, vectorsSHA256, fileSHA256(t, raw))
	require.Equal(t, popDST, v.Ciphersuite)
	require.Len(t, v.Vectors, 6)
	for i, name := range vectorNames {
		require.Equal(t, name, v.Vectors[i].Name)
	}
	require.Equal(t, "basic", v.WrongCiphersuite.Base)
	require.Len(t, v.Encodings, 13)
	for _, name := range encodingNames {
		require.Contains(t, v.Encodings, name)
	}
}

func TestSharePoPConstants(t *testing.T) {
	require.Equal(t, "SSV_SHARE_POP_V1", spec_crypto.SharePoPTag)
	require.Len(t, spec_crypto.SharePoPTag, 16)
	require.Equal(t, 48, spec_crypto.BLSPublicKeyLength)
	require.Equal(t, 96, spec_crypto.BLSSignatureLength)
	require.Equal(t, 256, spec_crypto.EncryptedShareLength)
	require.Equal(t, 202, spec_crypto.SharePoPPreimageLength)
	require.Equal(t, 16+8+20+20+2+48+48+8+32, spec_crypto.SharePoPPreimageLength)
}

func TestSharePoPNonce(t *testing.T) {
	for _, c := range []struct {
		in   uint64
		want uint16
	}{
		{0, 0}, {1, 1}, {7, 7}, {65535, 65535}, {65536, 0}, {65537, 1}, {1<<53 + 1, 1}, {math.MaxUint64, 65535},
	} {
		require.Equal(t, c.want, spec_crypto.SharePoPNonce(c.in), "nonce %d", c.in)
	}
}

func TestRegistrationSignatureRoot(t *testing.T) {
	owners := []common.Address{
		common.HexToAddress("0xe25583099ba105d9ec0a67f5ae86d90e50036425"),
		common.HexToAddress("0x0102030405060708090a0b0c0d0e0f1011121314"),
	}
	t.Run("below_65536_unchanged", func(t *testing.T) {
		for _, owner := range owners {
			for _, nonce := range []uint64{0, 1, 7, 65535} {
				root := spec_crypto.RegistrationSignatureRoot(owner, nonce)
				require.Equal(t, testRegistrationRoot(owner, nonce), root[:])
				require.Equal(t, spec.PartialNonceRoot(owner, nonce), root[:])
			}
		}
	})
	t.Run("reduced_mod_65536", func(t *testing.T) {
		for _, owner := range owners {
			for _, c := range []struct{ full, reduced uint64 }{
				{65536, 0}, {65537, 1}, {131071, 65535}, {1<<53 + 1, 1}, {math.MaxUint64, 65535},
			} {
				root := spec_crypto.RegistrationSignatureRoot(owner, c.full)
				require.Equal(t, eth_crypto.Keccak256([]byte(owner.Hex()+":"+itoa(c.reduced))), root[:], "nonce %d", c.full)
				require.Equal(t, spec.PartialNonceRoot(owner, c.reduced), root[:], "nonce %d", c.full)
			}
		}
	})
	t.Run("eip55_owner_text", func(t *testing.T) {
		owner := owners[0]
		require.NotEqual(t, owner.Hex(), "0x"+common.Bytes2Hex(owner[:]), "fixture owner must have mixed-case EIP-55 text")
		lower := eth_crypto.Keccak256([]byte("0x" + common.Bytes2Hex(owner[:]) + ":7"))
		root := spec_crypto.RegistrationSignatureRoot(owner, 7)
		require.NotEqual(t, lower, root[:])
	})
}

func itoa(n uint64) string { return strconv.FormatUint(n, 10) }

func vectorRegistration(t *testing.T, v popVector) spec_crypto.SharePoPRegistration {
	return spec_crypto.SharePoPRegistration{
		ChainID:         v.ChainID,
		Contract:        common.HexToAddress(v.Contract),
		Owner:           common.HexToAddress(v.Owner),
		Nonce:           v.EarlierValidatorAddedEvents,
		ValidatorPubKey: mustHex(t, v.ValidatorPublicKey),
	}
}

func TestSharePoPVectors(t *testing.T) {
	vs, _ := loadPoPVectors(t)
	spec_crypto.InitBLS()
	for _, v := range vs.Vectors {
		v := v
		t.Run(v.Name, func(t *testing.T) {
			reg := vectorRegistration(t, v)
			sharePK := mustHex(t, v.SharePublicKey)
			enc := mustHex(t, v.EncryptedKey)
			wantPre := mustHex(t, v.Preimage)
			wantDigest := mustHex(t, v.Digest)
			wantSig := mustHex(t, v.Signature)
			share := blsSecret(t, v.ShareSecretKey)
			validator := blsSecret(t, v.ValidatorSecretKey)

			// The vector's inputs are consistent: keys derive from secrets, nonce is reduced.
			require.Equal(t, sharePK, share.GetPublicKey().Serialize())
			require.Equal(t, reg.ValidatorPubKey, validator.GetPublicKey().Serialize())
			require.Equal(t, v.EarlierValidatorAddedEvents%65536, v.Nonce)
			require.Len(t, enc, 256)

			// Field table, byte widths and big-endian integers.
			require.Len(t, wantPre, 202)
			require.Equal(t, []byte("SSV_SHARE_POP_V1"), wantPre[0:16])
			require.Equal(t, v.ChainID, binary.BigEndian.Uint64(wantPre[16:24]))
			require.Equal(t, reg.Contract.Bytes(), wantPre[24:44])
			require.Equal(t, reg.Owner.Bytes(), wantPre[44:64])
			require.Equal(t, uint16(v.Nonce), binary.BigEndian.Uint16(wantPre[64:66]))
			require.Equal(t, reg.ValidatorPubKey, wantPre[66:114])
			require.Equal(t, sharePK, wantPre[114:162])
			require.Equal(t, v.OperatorID, binary.BigEndian.Uint64(wantPre[162:170]))
			require.Equal(t, eth_crypto.Keccak256(enc), wantPre[170:202])
			require.Equal(t, wantPre, testPreimage(reg.ChainID, reg.Contract, reg.Owner, reg.Nonce, reg.ValidatorPubKey, sharePK, v.OperatorID, enc))
			require.Equal(t, wantDigest, eth_crypto.Keccak256(wantPre))

			// The library matches byte for byte.
			pre, err := spec_crypto.SharePoPPreimage(reg, sharePK, v.OperatorID, enc)
			require.NoError(t, err)
			require.Equal(t, wantPre, pre)
			digest, err := spec_crypto.SharePoPMessage(reg, sharePK, v.OperatorID, enc)
			require.NoError(t, err)
			require.Equal(t, wantDigest, digest[:])
			sig, err := spec_crypto.SignSharePoP(share, reg, v.OperatorID, enc)
			require.NoError(t, err)
			require.Equal(t, wantSig, sig)
			require.NoError(t, spec_crypto.VerifySharePoP(sharePK, reg, v.OperatorID, enc, wantSig))

			// Each field is bound: changing any one of them rejects the proof.
			other := func(mut func(r *spec_crypto.SharePoPRegistration, pk *[]byte, op *uint64, enc *[]byte)) error {
				r := reg
				r.ValidatorPubKey = append([]byte{}, reg.ValidatorPubKey...)
				pk2 := append([]byte{}, sharePK...)
				op2 := v.OperatorID
				enc2 := append([]byte{}, enc...)
				mut(&r, &pk2, &op2, &enc2)
				return spec_crypto.VerifySharePoP(pk2, r, op2, enc2, wantSig)
			}
			otherKey := blsSecret(t, vs.Vectors[(indexOf(vectorNames, v.Name)+1)%6].ShareSecretKey).GetPublicKey().Serialize()
			cases := map[string]func(r *spec_crypto.SharePoPRegistration, pk *[]byte, op *uint64, enc *[]byte){
				"chain_id": func(r *spec_crypto.SharePoPRegistration, _ *[]byte, _ *uint64, _ *[]byte) { r.ChainID ^= 1 },
				"contract": func(r *spec_crypto.SharePoPRegistration, _ *[]byte, _ *uint64, _ *[]byte) { r.Contract[19] ^= 1 },
				"owner":    func(r *spec_crypto.SharePoPRegistration, _ *[]byte, _ *uint64, _ *[]byte) { r.Owner[0] ^= 0x80 },
				"nonce":    func(r *spec_crypto.SharePoPRegistration, _ *[]byte, _ *uint64, _ *[]byte) { r.Nonce++ },
				"validator_key": func(r *spec_crypto.SharePoPRegistration, _ *[]byte, _ *uint64, _ *[]byte) {
					r.ValidatorPubKey = otherKey
				},
				"operator_id": func(_ *spec_crypto.SharePoPRegistration, _ *[]byte, op *uint64, _ *[]byte) { *op ^= 1 << 32 },
				"ciphertext":  func(_ *spec_crypto.SharePoPRegistration, _ *[]byte, _ *uint64, e *[]byte) { (*e)[255] ^= 1 },
			}
			for name, mut := range cases {
				require.Error(t, other(mut), "changed %s", name)
			}
			// The nonce is reduced: a full nonce 2^16 higher names the same registration.
			require.NoError(t, other(func(r *spec_crypto.SharePoPRegistration, _ *[]byte, _ *uint64, _ *[]byte) { r.Nonce += 65536 }))
		})
	}
}

func indexOf(s []string, x string) int {
	for i, y := range s {
		if y == x {
			return i
		}
	}
	return -1
}

func TestSharePoPWrongCiphersuite(t *testing.T) {
	vs, _ := loadPoPVectors(t)
	spec_crypto.InitBLS()
	v := vs.Vectors[0]
	require.Equal(t, vs.WrongCiphersuite.Base, v.Name)
	reg := vectorRegistration(t, v)
	sharePK := mustHex(t, v.SharePublicKey)
	enc := mustHex(t, v.EncryptedKey)
	share := blsSecret(t, v.ShareSecretKey)

	sha := sha3.Sum256(mustHex(t, v.Preimage))
	require.Equal(t, mustHex(t, vs.WrongCiphersuite.SHA3Digest), sha[:])
	// The NUL suite is reproduced by signing with its domain tag, so the committee cases below can
	// build wrong-suite proofs for any key.
	require.Equal(t, mustHex(t, vs.WrongCiphersuite.BasicCiphersuiteSignature), signWithDST(t, share, mustHex(t, v.Digest), nulDST))

	for name, sigHex := range map[string]string{
		"basic_ciphersuite_signature": vs.WrongCiphersuite.BasicCiphersuiteSignature,
		"sha3_digest_signature":       vs.WrongCiphersuite.SHA3DigestSignature,
		"unhashed_preimage_signature": vs.WrongCiphersuite.UnhashedPreimageSignature,
	} {
		sigHex := sigHex
		t.Run(name, func(t *testing.T) {
			sig := mustHex(t, sigHex)
			// A valid group element: only the message or suite is wrong.
			require.NoError(t, spec_crypto.CheckBLSSignatureEncoding(sig))
			require.NoError(t, spec_crypto.VerifySharePoP(sharePK, reg, v.OperatorID, enc, mustHex(t, v.Signature)), "control before")
			require.Error(t, spec_crypto.VerifySharePoP(sharePK, reg, v.OperatorID, enc, sig))
			require.NoError(t, spec_crypto.VerifySharePoP(sharePK, reg, v.OperatorID, enc, mustHex(t, v.Signature)), "control after")
		})
	}
}

func TestSharePoPEncodings(t *testing.T) {
	vs, _ := loadPoPVectors(t)
	spec_crypto.InitBLS()
	rng := rand.New(rand.NewSource(sharePoPSeed))
	c := seededCommittee(t, rng, 4)
	valid := c.payload(t)
	validBytes := valid.bytes()
	require.NoError(t, spec_crypto.VerifySharePoPSharesData(validBytes, c.ids, c.reg))

	// The field modulus used to build noncanonical encodings matches the vector's x_re + p case.
	re := vs.Encodings["g2_x_re_plus_p"]
	diff := new(big.Int).Sub(new(big.Int).SetBytes(mustHex(t, re.Encoding)[48:]), new(big.Int).SetBytes(mustHex(t, re.Canonical)[48:]))
	p, _ := new(big.Int).SetString(blsFieldModulusHex, 16)
	require.Equal(t, 0, diff.Cmp(p))

	all := map[string]popEncoding{}
	for name, e := range vs.Encodings {
		all[name] = e
	}
	all["g1_identity"] = popEncoding{Encoding: g1IdentityEncoding}
	all["g2_identity"] = popEncoding{Encoding: g2IdentityEncoding}

	for _, name := range append(append([]string{}, encodingNames...), "g1_identity", "g2_identity") {
		e := all[name]
		t.Run(name, func(t *testing.T) {
			enc := mustHex(t, e.Encoding)
			if e.Canonical != "" {
				canon := mustHex(t, e.Canonical)
				if len(canon) == 48 {
					require.NoError(t, spec_crypto.CheckBLSPublicKeyEncoding(canon), "control")
				} else {
					require.NoError(t, spec_crypto.CheckBLSSignatureEncoding(canon), "control")
				}
			}
			switch len(enc) {
			case 48:
				if name == "g1_sign_bit_flipped" {
					// The negated key is a different, valid key: the encoding step accepts it and
					// the later steps reject it in place of a real key.
					require.NoError(t, spec_crypto.CheckBLSPublicKeyEncoding(enc))
					require.NotEqual(t, mustHex(t, e.Canonical), enc)
					alt := valid.clone()
					reg := c.reg
					reg.ValidatorPubKey = enc
					requireRejected(t, c, validBytes, alt.bytes(), c.ids, reg, spec_crypto.SharePoPStepRegistrationSignature, noOperator())
					for k := range c.ids {
						alt := valid.clone()
						alt.pks[k] = enc
						requireSharePoPStepAny(t, spec_crypto.VerifySharePoPSharesData(alt.bytes(), c.ids, c.reg), spec_crypto.SharePoPStepReconstruction)
						require.NoError(t, spec_crypto.VerifySharePoPSharesData(validBytes, c.ids, c.reg), "control after")
					}
					return
				}
				require.Error(t, spec_crypto.CheckBLSPublicKeyEncoding(enc))
				reg := c.reg
				reg.ValidatorPubKey = enc
				requireRejected(t, c, validBytes, valid.bytes(), c.ids, reg, spec_crypto.SharePoPStepEncoding, noOperator())
				for k, id := range c.ids {
					alt := valid.clone()
					alt.pks[k] = enc
					requireRejected(t, c, validBytes, alt.bytes(), c.ids, c.reg, spec_crypto.SharePoPStepEncoding, operator(id))
				}
			case 96:
				require.Error(t, spec_crypto.CheckBLSSignatureEncoding(enc))
				alt := valid.clone()
				alt.sig = enc
				requireRejected(t, c, validBytes, alt.bytes(), c.ids, c.reg, spec_crypto.SharePoPStepEncoding, noOperator())
				for k, id := range c.ids {
					alt := valid.clone()
					alt.proofs[k] = enc
					requireRejected(t, c, validBytes, alt.bytes(), c.ids, c.reg, spec_crypto.SharePoPStepEncoding, operator(id))
				}
			default:
				t.Fatalf("unexpected encoding length %d", len(enc))
			}
			if name == "g1_identity" || name == "g2_identity" {
				// The library underneath accepts the identity, so the rejection above comes from an
				// explicit check.
				if len(enc) == 48 {
					var pk bls.PublicKey
					require.NoError(t, pk.Deserialize(enc))
					require.True(t, pk.IsZero())
				} else {
					var sig bls.Sign
					require.NoError(t, sig.Deserialize(enc))
					require.True(t, sig.IsZero())
				}
			}
		})
	}
}

// requireSharePoPStepAny checks the step and ignores the operator.
func requireSharePoPStepAny(t *testing.T, err error, step spec_crypto.SharePoPStep) {
	t.Helper()
	var pe *spec_crypto.SharePoPError
	require.ErrorAs(t, err, &pe)
	require.Equal(t, step, pe.Step, "wrong step in %q", err)
}

func TestSharePoPSharesDataLayout(t *testing.T) {
	spec_crypto.InitBLS()
	rng := rand.New(rand.NewSource(sharePoPSeed))
	for _, c := range []struct{ n, pop, legacy int }{
		{4, 1696, 1312}, {7, 2896, 2224}, {10, 4096, 3136}, {13, 5296, 4048},
	} {
		require.Equal(t, c.pop, spec_crypto.SharePoPSharesDataLength(c.n))
		require.Equal(t, 96+400*c.n, spec_crypto.SharePoPSharesDataLength(c.n))
		require.Equal(t, c.legacy, spec_crypto.LegacySharesDataLength(c.n))
		require.Equal(t, 96+304*c.n, spec_crypto.LegacySharesDataLength(c.n))

		com := seededCommittee(t, rng, c.n)
		p := com.payload(t)
		raw := p.bytes()
		require.Len(t, raw, c.pop)
		sd, err := spec_crypto.ParseSharePoPSharesData(raw, c.n)
		require.NoError(t, err)
		require.Equal(t, p.sig, sd.Signature)
		require.Len(t, sd.SharePubKeys, c.n)
		require.Len(t, sd.EncryptedShares, c.n)
		require.Len(t, sd.Proofs, c.n)
		for i := 0; i < c.n; i++ {
			require.Equal(t, p.pks[i], sd.SharePubKeys[i])
			require.Len(t, sd.EncryptedShares[i], 256)
			require.Equal(t, p.encs[i], sd.EncryptedShares[i])
			require.Equal(t, p.proofs[i], sd.Proofs[i])
		}
		out, err := sd.Bytes()
		require.NoError(t, err)
		require.Equal(t, raw, out)

		for _, l := range []int{0, c.legacy, c.pop - 1, c.pop + 1, c.pop - 96, c.pop + 96, spec_crypto.SharePoPSharesDataLength(c.n + 1)} {
			_, err := spec_crypto.ParseSharePoPSharesData(make([]byte, l), c.n)
			require.Error(t, err, "length %d", l)
		}
		for _, n := range []int{0, -1} {
			_, err := spec_crypto.ParseSharePoPSharesData(raw, n)
			require.Error(t, err, "n %d", n)
		}

		// Serializing refuses any part that is not its fixed width, and mismatched counts.
		bad := func(mut func(sd *spec_crypto.SharePoPSharesData)) error {
			cp, err := spec_crypto.ParseSharePoPSharesData(append([]byte{}, raw...), c.n)
			require.NoError(t, err)
			mut(cp)
			_, err = cp.Bytes()
			return err
		}
		require.Error(t, bad(func(sd *spec_crypto.SharePoPSharesData) { sd.EncryptedShares[0] = make([]byte, 255) }))
		require.Error(t, bad(func(sd *spec_crypto.SharePoPSharesData) { sd.EncryptedShares[0] = make([]byte, 257) }))
		require.Error(t, bad(func(sd *spec_crypto.SharePoPSharesData) { sd.SharePubKeys[0] = make([]byte, 47) }))
		require.Error(t, bad(func(sd *spec_crypto.SharePoPSharesData) { sd.SharePubKeys[0] = make([]byte, 49) }))
		require.Error(t, bad(func(sd *spec_crypto.SharePoPSharesData) { sd.Proofs[0] = make([]byte, 95) }))
		require.Error(t, bad(func(sd *spec_crypto.SharePoPSharesData) { sd.Proofs[0] = make([]byte, 97) }))
		require.Error(t, bad(func(sd *spec_crypto.SharePoPSharesData) { sd.Signature = make([]byte, 95) }))
		require.Error(t, bad(func(sd *spec_crypto.SharePoPSharesData) { sd.Proofs = sd.Proofs[1:] }))
		require.Error(t, bad(func(sd *spec_crypto.SharePoPSharesData) { sd.EncryptedShares = sd.EncryptedShares[1:] }))
		require.Error(t, bad(func(sd *spec_crypto.SharePoPSharesData) { sd.SharePubKeys = sd.SharePubKeys[1:] }))
	}
}

func TestSharePoPFixedWidthInputs(t *testing.T) {
	vs, _ := loadPoPVectors(t)
	spec_crypto.InitBLS()
	v := vs.Vectors[0]
	reg := vectorRegistration(t, v)
	sharePK := mustHex(t, v.SharePublicKey)
	enc := mustHex(t, v.EncryptedKey)
	share := blsSecret(t, v.ShareSecretKey)
	sig := mustHex(t, v.Signature)

	for _, l := range []int{0, 255, 257, 512} {
		e := make([]byte, l)
		copy(e, enc)
		_, err := spec_crypto.SharePoPPreimage(reg, sharePK, v.OperatorID, e)
		require.Error(t, err, "ciphertext length %d", l)
		_, err = spec_crypto.SharePoPMessage(reg, sharePK, v.OperatorID, e)
		require.Error(t, err, "ciphertext length %d", l)
		_, err = spec_crypto.SignSharePoP(share, reg, v.OperatorID, e)
		require.Error(t, err, "ciphertext length %d", l)
		require.Error(t, spec_crypto.VerifySharePoP(sharePK, reg, v.OperatorID, e, sig), "ciphertext length %d", l)
	}
	for _, l := range []int{0, 47, 49} {
		k := make([]byte, l)
		copy(k, sharePK)
		_, err := spec_crypto.SharePoPPreimage(reg, k, v.OperatorID, enc)
		require.Error(t, err, "share key length %d", l)
		require.Error(t, spec_crypto.VerifySharePoP(k, reg, v.OperatorID, enc, sig), "share key length %d", l)
		r := reg
		r.ValidatorPubKey = k
		_, err = spec_crypto.SharePoPPreimage(r, sharePK, v.OperatorID, enc)
		require.Error(t, err, "validator key length %d", l)
		_, err = spec_crypto.SignSharePoP(share, r, v.OperatorID, enc)
		require.Error(t, err, "validator key length %d", l)
	}
	for _, l := range []int{0, 95, 97} {
		s := make([]byte, l)
		copy(s, sig)
		require.Error(t, spec_crypto.VerifySharePoP(sharePK, reg, v.OperatorID, enc, s), "proof length %d", l)
	}
	// The signer takes the share key from the secret it holds.
	_, err := spec_crypto.SignSharePoP(nil, reg, v.OperatorID, enc)
	require.Error(t, err)
	_, err = spec_crypto.SignSharePoP(&bls.SecretKey{}, reg, v.OperatorID, enc)
	require.Error(t, err, "zero secret")
	require.NoError(t, spec_crypto.VerifySharePoP(sharePK, reg, v.OperatorID, enc, sig), "control")
}

// committeeCases lists the committee cases by name; the verify script expects each one for every
// committee.
var committeeCases = []string{
	"valid",
	"length_one_proof_missing",
	"length_legacy_layout",
	"length_extra_byte",
	"length_empty",
	"operators_duplicate_id",
	"operators_missing_id",
	"operators_permuted",
	"ciphertext_changed",
	"proof_wrong_ciphersuite",
	"proof_wrong_transcript",
	"proofs_swapped",
	"proof_noncanonical",
	"signature_noncanonical",
	"share_key_noncanonical",
	"identity_points",
	"share_key_off_polynomial_outside_base",
	"share_key_off_polynomial_in_base",
	"share_keys_other_polynomial",
	"registration_chain_id",
	"registration_contract",
	"registration_owner",
	"registration_nonce",
	"registration_nonce_plus_65536",
	"registration_validator_key",
	"simultaneous_defects",
}

func committeeSeededOnlyCases() []string { return []string{"polynomial_degree_below_threshold"} }

func TestSharePoPCommittee(t *testing.T) {
	vs, _ := loadPoPVectors(t)
	spec_crypto.InitBLS()
	// One seeded stream for committees and perturbations, consumed in the fixed subtest order, so no
	// perturbation repeats a committee's own secrets.
	rng := rand.New(rand.NewSource(sharePoPSeed))
	var committees []*popCommittee
	for _, n := range []int{4, 7, 10, 13} {
		committees = append(committees, fixtureCommittee(t, n))
	}
	for _, n := range []int{4, 7, 10, 13} {
		committees = append(committees, seededCommittee(t, rng, n))
	}
	g1XPlusP := mustHex(t, vs.Encodings["g1_x_plus_p"].Encoding)

	for _, c := range committees {
		c := c
		t.Run(c.name, func(t *testing.T) {
			valid := c.payload(t)
			validBytes := valid.bytes()
			last := c.n - 1
			reject := func(t *testing.T, alt *popPayload, step spec_crypto.SharePoPStep, op *uint64) {
				t.Helper()
				requireRejected(t, c, validBytes, alt.bytes(), c.ids, c.reg, step, op)
			}
			rejectRaw := func(t *testing.T, raw []byte, ids []uint64, reg spec_crypto.SharePoPRegistration, step spec_crypto.SharePoPStep, op *uint64) {
				t.Helper()
				requireRejected(t, c, validBytes, raw, ids, reg, step, op)
			}

			t.Run("valid", func(t *testing.T) {
				require.Len(t, validBytes, 96+400*c.n)
				require.NoError(t, spec_crypto.VerifySharePoPSharesData(validBytes, c.ids, c.reg))
				// Every proof also verifies on its own, from the 256 ciphertext bytes in the payload.
				for i, id := range c.ids {
					require.NoError(t, spec_crypto.VerifySharePoP(valid.pks[i], c.reg, id, valid.encs[i], valid.proofs[i]))
					sig, err := spec_crypto.SignSharePoP(c.shares[i], c.reg, id, valid.encs[i])
					require.NoError(t, err)
					require.Equal(t, valid.proofs[i], sig)
				}
			})
			t.Run("length_one_proof_missing", func(t *testing.T) {
				rejectRaw(t, validBytes[:len(validBytes)-96], c.ids, c.reg, spec_crypto.SharePoPStepLength, noOperator())
			})
			t.Run("length_legacy_layout", func(t *testing.T) {
				rejectRaw(t, validBytes[:96+304*c.n], c.ids, c.reg, spec_crypto.SharePoPStepLength, noOperator())
			})
			t.Run("length_extra_byte", func(t *testing.T) {
				rejectRaw(t, append(append([]byte{}, validBytes...), 0), c.ids, c.reg, spec_crypto.SharePoPStepLength, noOperator())
			})
			t.Run("length_empty", func(t *testing.T) {
				rejectRaw(t, nil, c.ids, c.reg, spec_crypto.SharePoPStepLength, noOperator())
			})
			t.Run("operators_duplicate_id", func(t *testing.T) {
				ids := append([]uint64{}, c.ids...)
				ids[1] = ids[0]
				rejectRaw(t, validBytes, ids, c.reg, spec_crypto.SharePoPStepOperators, noOperator())
			})
			t.Run("operators_missing_id", func(t *testing.T) {
				rejectRaw(t, validBytes, c.ids[:last], c.reg, spec_crypto.SharePoPStepOperators, noOperator())
				rejectRaw(t, validBytes, nil, c.reg, spec_crypto.SharePoPStepOperators, noOperator())
			})
			t.Run("operators_permuted", func(t *testing.T) {
				prng := rng
				for round := 0; round < 8; round++ {
					ids := append([]uint64{}, c.ids...)
					prng.Shuffle(len(ids), func(i, j int) { ids[i], ids[j] = ids[j], ids[i] })
					if equalIDs(ids, c.ids) {
						continue
					}
					// Keys evaluated at other IDs no longer lie on one polynomial.
					requireSharePoPStepAny(t, spec_crypto.VerifySharePoPSharesData(validBytes, ids, c.reg), spec_crypto.SharePoPStepReconstruction)
					require.NoError(t, spec_crypto.VerifySharePoPSharesData(validBytes, c.ids, c.reg), "control after")
				}
				// The same committee with its own order still verifies.
				sorted := append([]uint64{}, c.ids...)
				sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
				require.NoError(t, spec_crypto.VerifySharePoPSharesData(validBytes, sorted, c.reg))
			})
			t.Run("ciphertext_changed", func(t *testing.T) {
				prng := rng
				for k, id := range c.ids {
					alt := valid.clone()
					alt.encs[k][prng.Intn(256)] ^= byte(1 + prng.Intn(255))
					reject(t, alt, spec_crypto.SharePoPStepProof, operator(id))
				}
			})
			t.Run("proof_wrong_ciphersuite", func(t *testing.T) {
				for k, id := range c.ids {
					alt := valid.clone()
					alt.proofs[k] = signWithDST(t, c.shares[k], testDigest(c.reg, valid.pks[k], id, valid.encs[k]), nulDST)
					require.NoError(t, spec_crypto.CheckBLSSignatureEncoding(alt.proofs[k]))
					reject(t, alt, spec_crypto.SharePoPStepProof, operator(id))
				}
			})
			t.Run("proof_wrong_transcript", func(t *testing.T) {
				for k, id := range c.ids {
					pre := testPreimage(c.reg.ChainID, c.reg.Contract, c.reg.Owner, c.reg.Nonce, c.reg.ValidatorPubKey, valid.pks[k], id, valid.encs[k])
					sha := sha3.Sum256(pre)
					// The full nonce in 8 bytes instead of the reduced nonce in 2.
					wide := append(append([]byte{}, pre[:64]...), binary.BigEndian.AppendUint64(nil, c.reg.Nonce)...)
					wide = append(wide, pre[66:]...)
					// SHA3 instead of Keccak, no hash, the wide nonce, and no ciphertext hash.
					for _, msg := range [][]byte{sha[:], pre, eth_crypto.Keccak256(wide), eth_crypto.Keccak256(pre[:170])} {
						alt := valid.clone()
						alt.proofs[k] = c.shares[k].SignByte(msg).Serialize()
						reject(t, alt, spec_crypto.SharePoPStepProof, operator(id))
					}
				}
			})
			t.Run("proofs_swapped", func(t *testing.T) {
				prng := rng
				a := prng.Intn(c.n)
				b := (a + 1 + prng.Intn(c.n-1)) % c.n
				alt := valid.clone()
				alt.proofs[a], alt.proofs[b] = alt.proofs[b], alt.proofs[a]
				first := a
				if b < a {
					first = b
				}
				reject(t, alt, spec_crypto.SharePoPStepProof, operator(c.ids[first]))
			})
			t.Run("proof_noncanonical", func(t *testing.T) {
				for k, id := range c.ids {
					alt := valid.clone()
					alt.proofs[k] = noncanonicalG2(t, valid.proofs[k])
					reject(t, alt, spec_crypto.SharePoPStepEncoding, operator(id))
				}
			})
			t.Run("signature_noncanonical", func(t *testing.T) {
				alt := valid.clone()
				alt.sig = noncanonicalG2(t, valid.sig)
				reject(t, alt, spec_crypto.SharePoPStepEncoding, noOperator())
			})
			t.Run("share_key_noncanonical", func(t *testing.T) {
				for k, id := range c.ids {
					alt := valid.clone()
					alt.pks[k] = g1XPlusP
					reject(t, alt, spec_crypto.SharePoPStepEncoding, operator(id))
				}
			})
			t.Run("identity_points", func(t *testing.T) {
				g1 := mustHex(t, g1IdentityEncoding)
				g2 := mustHex(t, g2IdentityEncoding)
				reg := c.reg
				reg.ValidatorPubKey = g1
				rejectRaw(t, validBytes, c.ids, reg, spec_crypto.SharePoPStepEncoding, noOperator())
				alt := valid.clone()
				alt.sig = g2
				reject(t, alt, spec_crypto.SharePoPStepEncoding, noOperator())
				for k, id := range c.ids {
					alt := valid.clone()
					alt.pks[k] = g1
					reject(t, alt, spec_crypto.SharePoPStepEncoding, operator(id))
					alt = valid.clone()
					alt.proofs[k] = g2
					reject(t, alt, spec_crypto.SharePoPStepEncoding, operator(id))
				}
			})
			t.Run("share_key_off_polynomial_outside_base", func(t *testing.T) {
				prng := rng
				for j := c.threshold - 1; j < c.n; j++ {
					alt := valid.clone()
					alt.resignShare(c, j, randomSecret(t, prng))
					reject(t, alt, spec_crypto.SharePoPStepReconstruction, operator(c.ids[j]))
				}
			})
			t.Run("share_key_off_polynomial_in_base", func(t *testing.T) {
				prng := rng
				for j := 0; j < c.threshold-1; j++ {
					alt := valid.clone()
					alt.resignShare(c, j, randomSecret(t, prng))
					requireSharePoPStepAny(t, spec_crypto.VerifySharePoPSharesData(alt.bytes(), c.ids, c.reg), spec_crypto.SharePoPStepReconstruction)
					require.NoError(t, spec_crypto.VerifySharePoPSharesData(validBytes, c.ids, c.reg))
				}
			})
			t.Run("share_keys_other_polynomial", func(t *testing.T) {
				// Every share key from another polynomial with valid proofs; σ is still the
				// validator's, so only the value at 0 differs.
				prng := rng
				coeffs := make([]bls.SecretKey, c.threshold)
				for i := range coeffs {
					coeffs[i] = *randomSecret(t, prng)
				}
				alt := valid.clone()
				for k, id := range c.ids {
					sk := &bls.SecretKey{}
					require.NoError(t, sk.Set(coeffs, blsID(t, id)))
					alt.resignShare(c, k, sk)
				}
				requireSharePoPStepAny(t, spec_crypto.VerifySharePoPSharesData(alt.bytes(), c.ids, c.reg), spec_crypto.SharePoPStepReconstruction)
				require.NoError(t, spec_crypto.VerifySharePoPSharesData(validBytes, c.ids, c.reg))
			})
			t.Run("registration_chain_id", func(t *testing.T) {
				for _, chain := range []uint64{1, c.reg.ChainID + 1, c.reg.ChainID ^ 1<<63} {
					reg := c.reg
					reg.ChainID = chain
					rejectRaw(t, validBytes, c.ids, reg, spec_crypto.SharePoPStepProof, operator(c.ids[0]))
				}
			})
			t.Run("registration_contract", func(t *testing.T) {
				for _, contract := range []string{hoodiContract, hoodiStageContract, "0xDD9BC35aE942eF0cFa76930954a156B3fF30a4E1"} {
					reg := c.reg
					reg.Contract = common.HexToAddress(contract)
					if reg.Contract == c.reg.Contract {
						continue
					}
					rejectRaw(t, validBytes, c.ids, reg, spec_crypto.SharePoPStepProof, operator(c.ids[0]))
				}
			})
			t.Run("registration_owner", func(t *testing.T) {
				reg := c.reg
				reg.Owner[19] ^= 1
				rejectRaw(t, validBytes, c.ids, reg, spec_crypto.SharePoPStepRegistrationSignature, noOperator())
			})
			t.Run("registration_nonce", func(t *testing.T) {
				for _, nonce := range []uint64{c.reg.Nonce + 1, c.reg.Nonce + 65535, c.reg.Nonce - 1} {
					reg := c.reg
					reg.Nonce = nonce
					rejectRaw(t, validBytes, c.ids, reg, spec_crypto.SharePoPStepRegistrationSignature, noOperator())
				}
			})
			t.Run("registration_nonce_plus_65536", func(t *testing.T) {
				// σ and every proof carry the nonce mod 2^16, so a nonce 2^16 higher names the same
				// registration.
				reg := c.reg
				reg.Nonce += 65536
				require.NoError(t, spec_crypto.VerifySharePoPSharesData(validBytes, c.ids, reg))
			})
			t.Run("registration_validator_key", func(t *testing.T) {
				prng := rng
				reg := c.reg
				reg.ValidatorPubKey = randomSecret(t, prng).GetPublicKey().Serialize()
				rejectRaw(t, validBytes, c.ids, reg, spec_crypto.SharePoPStepRegistrationSignature, noOperator())
			})
			t.Run("simultaneous_defects", func(t *testing.T) {
				prng := rng
				offPoly := func(alt *popPayload, j int) { alt.resignShare(c, j, randomSecret(t, prng)) }
				badSig := func(alt *popPayload) {
					alt.sig = c.validatorSK.SignByte(testRegistrationRoot(c.reg.Owner, c.reg.Nonce+1)).Serialize()
				}

				// Length first: a payload one proof short with every other defect.
				alt := valid.clone()
				alt.proofs[0] = mustHex(t, g2IdentityEncoding)
				badSig(alt)
				offPoly(alt, last)
				alt.encs[0][0] ^= 1
				raw := alt.bytes()
				reject := func(raw []byte, step spec_crypto.SharePoPStep, op *uint64) {
					requireRejected(t, c, validBytes, raw, c.ids, c.reg, step, op)
				}
				reject(raw[:len(raw)-96], spec_crypto.SharePoPStepLength, noOperator())

				// Encodings before σ, reconstruction and proofs: the bad last proof is named.
				alt = valid.clone()
				badSig(alt)
				offPoly(alt, last)
				alt.encs[0][0] ^= 1
				alt.proofs[last] = noncanonicalG2(t, valid.proofs[last])
				reject(alt.bytes(), spec_crypto.SharePoPStepEncoding, operator(c.ids[last]))

				// σ before reconstruction and proofs.
				alt = valid.clone()
				badSig(alt)
				offPoly(alt, last)
				alt.encs[0][0] ^= 1
				reject(alt.bytes(), spec_crypto.SharePoPStepRegistrationSignature, noOperator())

				// Reconstruction before proofs, even when an earlier operator's proof fails.
				alt = valid.clone()
				offPoly(alt, last)
				alt.encs[0][0] ^= 1
				reject(alt.bytes(), spec_crypto.SharePoPStepReconstruction, operator(c.ids[last]))

				// Proofs in order: the first failing operator is named.
				alt = valid.clone()
				alt.encs[last][0] ^= 1
				alt.encs[1][0] ^= 1
				reject(alt.bytes(), spec_crypto.SharePoPStepProof, operator(c.ids[1]))

				// Operators before length.
				ids := append([]uint64{}, c.ids...)
				ids[last] = ids[0]
				requireRejected(t, c, validBytes, raw[:len(raw)-96], ids, c.reg, spec_crypto.SharePoPStepOperators, noOperator())
			})
			if c.coefficients != nil {
				t.Run("polynomial_degree_below_threshold", func(t *testing.T) {
					// Shares of a polynomial of degree threshold-2 with the same free coefficient:
					// σ and every proof are valid, and fewer than threshold shares reconstruct.
					low := c.coefficients[:c.threshold-1]
					alt := valid.clone()
					for k, id := range c.ids {
						sk := &bls.SecretKey{}
						require.NoError(t, sk.Set(low, blsID(t, id)))
						alt.resignShare(c, k, sk)
					}
					requireSharePoPStepAny(t, spec_crypto.VerifySharePoPSharesData(alt.bytes(), c.ids, c.reg), spec_crypto.SharePoPStepReconstruction)
					require.NoError(t, spec_crypto.VerifySharePoPSharesData(validBytes, c.ids, c.reg))
				})
			}
		})
	}
}

func equalIDs(a, b []uint64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// TestSharePoPErrorsCarryNoSecrets checks that verification errors name public values only.
func TestSharePoPErrorsCarryNoSecrets(t *testing.T) {
	spec_crypto.InitBLS()
	rng := rand.New(rand.NewSource(sharePoPSeed))
	c := seededCommittee(t, rng, 4)
	valid := c.payload(t)
	alt := valid.clone()
	alt.encs[2][0] ^= 1
	err := spec_crypto.VerifySharePoPSharesData(alt.bytes(), c.ids, c.reg)
	requireSharePoPStep(t, err, spec_crypto.SharePoPStepProof, operator(c.ids[2]))
	msg := err.Error()
	require.Contains(t, msg, itoa(c.ids[2]))
	for _, sk := range append([]*bls.SecretKey{c.validatorSK}, c.shares...) {
		require.NotContains(t, msg, sk.SerializeToHexStr())
		require.False(t, bytes.Contains([]byte(msg), sk.Serialize()))
	}
}
