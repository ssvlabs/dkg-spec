package testing

// Wire checks for the request and result containers that carry the chain ID, the SSV contract
// address and the share proof of possession. The expected bytes and roots come from the
// independent encoder and hasher in wire_helpers_test.go and from values recorded with the
// v1.2.0 code (the release before these fields were added); none of them is produced by the
// generated code under test.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"math/rand"
	"os"
	"strings"
	"testing"

	eth_crypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/ssvlabs/eth2-key-manager/core"
	"github.com/stretchr/testify/require"

	spec "github.com/ssvlabs/dkg-spec"
	"github.com/ssvlabs/dkg-spec/crypto"
	"github.com/ssvlabs/dkg-spec/testing/stubs"
)

const wireSeed = 65537

// legacyProofGoldens were recorded with dkg-spec v1.2.0 for the 34 RSA-signed fixture proofs:
// SHA-256 of the Proof SSZ, the Proof root (the RSA-signed message), SHA-256 of the SignedProof
// SSZ and the SignedProof root.
var legacyProofGoldens = []struct {
	name, proofSSZ, proofRoot, signedProofSSZ, signedProofRoot string
}{
	{"n4_operator1", "911b366a7ee5e253d0c91052fdcef40816e3cf89755c220a6356ec2c6e8f60fd", "34d237376fd4ce9de84f00b3fbfbf40584af3cab0f1003397889dbc4351fe7b0", "3023cd7a23fbe3e136bceb2695051966d355f8b03233a48438e303fd46ef49b6", "e553679b54abf07c7292de8ee355964b7a7e5c30dc25fd3bde7b312c4cedce67"},
	{"n4_operator2", "fb012496c82a64b1149430cc56814fc717c27b86800375ca8a77f1f3bebef84a", "98d6aa2b40944e6053b72eadf3f8a67837f2f05a6cf175b925884ecc8edf6e40", "f3087313abfe37069b9253efdde133d3e78ea729fbd726a815e58335c2e072a8", "d7267ea9cbc8bce67fbef7626940258f319b2c9b6039bba84b80dbf8be454229"},
	{"n4_operator3", "1142b392320c108f1e75d77d585db16fbebcc1be3383bd5950619338c798951f", "556625dc07691cbbefe56c229898d077739bedf1616fc53af3d8bf2888293772", "ddb8edfaf360ce596641295e54269f7de38abca8700a4afc861823e10c2a816b", "ba014834488de5490a2d566501f4f49c17e7a9b0dd7579037d7407af2c74b9d9"},
	{"n4_operator4", "6633a76d2e8402db72052b3c3d3a85bd384a26a76faa89155140c1fa1896d3b4", "061d8fa49889cba820fe0b35cc58481a3f1e48aeb080341bd22dd7a960f7a37f", "09a6f1bf7913075de776345f88e6d692a2163294606aa7560b21f119ae5d7cd0", "fe0d4083be2d80f31b5a8893b60f1cf22273214a8aa17a0dc6ebb96c22bac2e8"},
	{"n7_operator1", "5778c9cd5c64522c65ef4c94546b0de509f80c3cb46f4ffbaaeba6dd5e9a89b6", "90c46a5f0d2b16c0d76fd75d7f28042ae628d8f66792105b491d426b66756f51", "6d0b185e87353dbb101b4650bafaa240e3fcd87aed59a4a7d11e80f045f22743", "2a22919b67f7a47725572c125e42e4a40652c1e10cd1457594ae050912fb3b6f"},
	{"n7_operator2", "04721f35143c2f84eca23301f6d41f303a44ef96e01c1e251e467fc9d11af9e6", "fdbd807a54bee6d0a46ef7be8790d564faa040acf6a840e47b4ddeb90836d5a4", "2d219be9eafea747359e21c125f153126e540e192d898c28d1d0d5098bb17479", "862fe1e893df4d116b75d6189eea89c62bf87eb731d29da1b9b2b5d8b64c1529"},
	{"n7_operator3", "62919c298e5433eec5fa7e14ec5b871c59f780836fcae0a4c6e897b9ed3320be", "c36594e019e07337f9ceaf5a6285dcfc52cc123a8238a45797f5f71b712386f1", "785e542cb1d84f101b668e2222a4df0f8683b779c383dc72badb27ac4620b562", "47249a5c7f7b3704ddf5b26a36fa38912183fa466d3a7172c50da12dafa16287"},
	{"n7_operator4", "3d7a2367fa819cf2dad6ff1ba3ef1fcb84afa84ab076e6772531dfb10851c5f1", "9e58edb200c775076d10f5c09a77a0cb24598594cedbf44245994b3a54365c69", "715cd9ba1dc72c018714434f530a7b0b9e7d14d5af35aa9277c0d4c6f26f321b", "fd7ad734c29a82b1c038014bf75188c20e22f2924afbf51b31b38877e8e00af2"},
	{"n7_operator5", "fbe7dee6b914bb61a0b3eaaa9ef98144bff08a653ba251092e060ebc904898f6", "96898ac4a0d195242354ec1ab252c703c4d6c9a4bef000dfd38b705116a4c843", "7b9b3f7b80108d8729dd315f7f5f4843484cdee9bea4fc89fa09fbd439e4e437", "0740e6a895e7fc6f2b4131ce7d93e72288acae17b800ed5249a3068ada388f95"},
	{"n7_operator6", "8d88d453bd53de5ea048b8174e080e450b0cb508c13f48c748d48aabbc4ef9f9", "512ee5de1c66f160296aea4067003c3280c3a3b6b828022cfc4ee785d1e1da84", "156ae0a7ba77f4dab5477c6c40ed4ccb146db6c46edfb3148c9af36bf29c2b52", "587ca1a32caa38fea48d499eaccb1106b54f56e02395cbd53dc3cdedc169b0ff"},
	{"n7_operator7", "38a55f7f05d1dcf9326daf4f059ef6c45d6d1a88504633b10262fd7c6cc0a69a", "0cfc9a33cf11fe0a3f3d28a036e0b26ec742acfe3e0ac135a5493325a0368236", "c5cad640251f84dde51d1698e7138cfa3547b24da26fc5d24da1df03ddf77c54", "176f205e90d8bb57d533e228d31abbaf471452498fff1203cf18a7aeaf136fa6"},
	{"n10_operator1", "484d098052341742af5ac142c8c24176aac726933710f600e75431a3d115de91", "ae04599038bd036447a0e2273405385833c63ea8736b9430e111e9a759e65580", "cf107a719ef286aae2d4aa4b2739bc7a141bf4614e3aaf8686355c06f99ce11d", "148928c92ad527017917344a5d114eae79c92bcb175e7203973d84f916222f59"},
	{"n10_operator2", "52d66b9d397f8432c5f99d6d32d0fb9f64e270cc450222792b661af0ecc042dc", "a80318714097b4486050b44d3910f81bdea322efab91b002e67f9e027d08ef7f", "83a7eb9ad4d7ca775184d2178c0f350453b20549a7556005c6af56efa7025901", "cfd1d36363fd030f026024021718efcba545407bfa422a310cc6deabfce70bfe"},
	{"n10_operator3", "d4ece6d6b457d69035f00bf7aa8bc37aecd7518f02a60f9f2d788a303645cdfe", "6192697c95a68b1ee44cec5f7fd3b6355b4f14c5094e432706e47a1bebd94876", "7f735423dd7f0b20f5cc753a0707dfcf68ef1797cb91c98ed49de678a802ed0b", "4f11890325f1ac790e512a0c72bf1f0e8dac22b1a29e8343bc83e78756891658"},
	{"n10_operator4", "e2f92fc05f5220a41a0bf9af2b78a9e884cf6cf6fae7c430cd353a2665f08e1e", "b93c53c4070dfe326db0fdd854173dbeacd23e8f9b19217ae9f337d99eafb1bb", "f40d889259a394bd162f4c35f32d8fb27a92f07a82052334cf68cc8ae3e7433e", "3e73fa7ea21b2efb7d738765f510542e9edc2bce797d3dc1e43ea02db2011bc8"},
	{"n10_operator5", "8fd55584f99de468c31885b8fea9459612dab052a18909d608446043a979c5e4", "c1755d8734e1597505ae07dfa10112c19c2d67fc931cf867712ab616afa43cef", "e24154393be620bf2849b95205c70396240125d584c4b40c62717bb166eb2f24", "e6141bc7da9b647b471c8decf7c2dceb35803d0422c3cb6a0d2d92b12817eb46"},
	{"n10_operator6", "a83d011183a1986a4fdb33e9a185cd9319366461fa5ff6b0cfb9a77013705daf", "a77bb35c99dc6138e828c308f1979aba69a21992e177ceab5c8d187119a3d46d", "64364752bcc97cd29ba863eab62b6013447bba89b1ff113ddc889d70a659738f", "bb6041f129417d8dbda55268d1a45832b13051c86f75f1afdc5b92f08f770f6a"},
	{"n10_operator7", "374f1b4f9ddbbb91e27b390e845901ca35d0358a7e1719739a8412302389f867", "e44387a40b39c41cde383a0299dee63c585b5a4706dfe60525ae1a52a3b5c723", "6088d7eb593898f206b4498a0be6a61ff552676a5542497792091d9c08e71531", "a96140969533eb16b063d39fa367b2a8c49c96119d640d18c8c6b41b2c17558a"},
	{"n10_operator8", "cf48be678238fd139f66c8991620fab9689cdb54f4ead2b0c28fb5b9608b4466", "e525aaa1af5fd9f7a4ab52856ebd18e28e27b602825d19f6e8e7e89ab7bfbf3f", "7d1498be5437e45892bcc6844b3efba5be10d9c32ca6ea1749cff5ed67732255", "b9e4e08b98cfd747cd64c4c243a21f6766aa91d4510600e3d609bd72525ba487"},
	{"n10_operator9", "1bcb08f5a929a6f7f4130781bd8feedcb8121c06b169a48fac4640eb1550168f", "1b4e9176d93142130bac6b0972d6f8c32d4b9235689f8a210a693d51bcda9dfd", "ecd3da2ef0ab5af29f6898e3f338cfba66a25eb7f530ff622ba6c7f19bab1377", "aa9c506ffdf201fc630217dc256ff93f90b342e770b6712f784f2285658534d3"},
	{"n10_operator10", "d1bc99da8a70b222112b5df662fe0f36a07d91f69fd5364ef06e9c983bcb7ac5", "723639d8c11b0c0b88b926b65f311bbf8340d10e16e7ab81d42824a89385d251", "0b03dd17e8811ef1624b4a3d09f502f45c2cff33e54a83792375550995c6a493", "7a172f2a296edc83079313957b9f49cb1cbd380abdbce936d7530b955fcc2141"},
	{"n13_operator1", "9f400c49c625c55f4d63f54fd10404480101f77eee5d0ca4e28befb665e3a799", "c68869cb6f00263008823ed1e65964b25ad187e26505f8e205e0261287ce2192", "64138fb290ed9323e0c97760000f01745d7f07a29533c87739cca7ff262716eb", "7deb870681a49ce81bf963e3363cb1eb78d0743a8a34115384ccc9b10ef8af1e"},
	{"n13_operator2", "24c5fa6f81b1875a90fc6e2ae6bdc7a5931addab7858eb200b024dc169d08a51", "82dccef332ec11f255950719a51380f2bcef1f972a8921f8ee2d317e0d91f2cf", "fa0b5243b0d4938a7b0fd0fc3658e104e7d76f0c9d53d868725c89c2811e3dac", "1fa0cf24304234a7f9baedbca12d9b557745f209db9f8c51d34ac5d7470e4d27"},
	{"n13_operator3", "023efe2fa6466b4d17ddcf15909db84884f8c7975422d0fe2a93dc6ce58618ef", "77bb1365fba1b67b7911503abe5b94ba312060d5fdd40334074ace1a75e96f7c", "276664bf31555472e1ec909b1829d25b980251920342c50031c448e317e112a3", "84cde1027162c39b4946358a1571a61b035e12609ce331fbe8db2b7959d34355"},
	{"n13_operator4", "028b6813cd2989e5fe145eba437503767f1e3c4fb75f540b69449ccd14b26a43", "dd03624ba9fe8cefbaec4d5296bbab01574fd104da6b8542f71bfab2781f7f00", "267263bf655b3d8f04ba0a82341e3756dbe578d1390a58aa3890b03648b5c4d7", "7c2e188f8e3db1af9eb67f18be352bc3f259df7eb2e262612c659a62024da3d5"},
	{"n13_operator5", "3d0561904a5c669062c16055be356f9d65232305764116d346107ed499762a44", "646be319e8cf07ba36cfb343c4b624353f5cb95fe6c2aa320a149eff4262a522", "f8cbc956c8ae8ab2a8d44f1fa97ceda1605e39f465d7528388fe759f0f69dd89", "869ee81f0af9153e380e7c6dd623955ee8962f84f2721ce41d448169397f1db4"},
	{"n13_operator6", "7b2a89a1ca277b5e60ec25f2700c3e456b26c09c6fd8ca84e075d7da7ec8a6cc", "6ec35221e1b7cc2520d6e017838c87615560f88985c4ec6f41573808cc227a05", "583ba7ce7c26671615cbfb79bba85715994151df8433c8d34bb91e8da91d2caa", "6e7bc40d7619298c7ffa03cc24a0b6bd529f58e827c140fcd554ad9cc3576def"},
	{"n13_operator7", "60722b9c2445ce57ab9c270f5b0a1a898c642a4cbc7e18336c4f7d1b5ad07265", "d09cea0dc8e3c23672ed98c7542b942ebedc56fcf0cb97b207cac98b5b6568fe", "bf9ac69fb3d854f9af7ad4593c2869b9d53f045e7cc0b9ced2d3b95752e67526", "97a9ebc178e824e4c50673f7c5622c216e43785a672418707fa4a546cbbb1447"},
	{"n13_operator8", "d87d02395dc670fade5e156bba503eb6325b0349ed0f9470adb390bbb54eb473", "11bec1a805264c6a201310ef79efce12760b4d4af235d4d4424c39ccce8e725f", "f4d0ad90eaac2ecd30be39c2d5ba191e802f0a44040747d1a0e0a5eb6dca4218", "7d4b6b6a64b6ec0fb8c8f160fae4dbff8378ec93900238fabd4320f9baa66862"},
	{"n13_operator9", "179d93ecb97700e2e483111a4892078b7d2cf0fb95c9f522c37b8841e7739bea", "201878967b2fbf6f738f4150fbbad1fe3626d90539faf3ad9546aea94b704b5a", "fc70871345e07aa4f9bda9dc4264180f8f68e899db31abaafc0bc3a60526c73c", "2fadd4ac411b08d181d3ef922f03d015ecfa7e96eb84202ed9f189df598d7e09"},
	{"n13_operator10", "df12e48c4314dbb911728f70c7e8d0e21d20a6c6519652b011bd839887eec9c3", "62f1b9ab87a17bffb7f722241abfcff1aa94622bfecb949a24af726127e4242a", "3a7a4c6b0e36055bb89fbd30ad6ef37f1c64575bcdaacf203848dbd29ae62cdf", "cffa1cb183d71f9a1fced75f113e3a60b92b69e717228f039a6d3b95e1e2d77e"},
	{"n13_operator11", "069bd6efb9e4235d5ea3101590538b335b42ed1fccc2f70e27a059668221d9e5", "2becff977d296808915fd6ea033faeeee7fcb203c5f61956930693e601a66ecc", "46aa6f0dcd0ad34cba267a4cbdf19986ac6ec5185707f5ca964b5f19a768aa45", "8c95a9ea11112d6d808f9ae1c2fa319a1fd75241c986e70831929a70c741bb3a"},
	{"n13_operator12", "63b276d7d6fec48a24c4f3fab3c61fb8db7988f75206df54a5904489ea493dd7", "d6a16bc491ea848fcf1ad0cc56f046bb7c431a76416c5769ed88b60f922752b7", "a4949edbcf67ecbc7f5c521d097bc022784fcd3bc2e2eb2e3722051cf6e30810", "46307a9199321780459c26a567e142a19983d38c14e4c38dc548c8164588f3ae"},
	{"n13_operator13", "480371b09036e496a3dff15adc02b7d17cc16b808a2dda5d96df059c7993d302", "310ad6487d3192e39bdabaa45e3cfc7bb666a5de31bae38522a8e50dd48314ed", "b9753eb08edf04b4f6394942ae96e19655c81573af0b7bc237324baa02736135", "7c8b51db5ecc98e002d2b327087aaf128e933fd20f0412502353414c5a632915"},
}

// legacyOwnerFixtures were produced with dkg-spec v1.2.0: the example messages without the chain
// ID and contract fields, SHA-256 of their concatenated SSZ, the printed hash, its EIP-191 digest
// and the test owner's signature over that digest.
var legacyOwnerFixtures = map[string]struct {
	sszSHA256, printed, digest, signature string
}{
	"resign_single": {
		"f6ee3ab60b3080b50cb20291eccc48134705533f2b61d4e10e7ae480ad65d608",
		"f32714e021257102f7deab5610efec437c04ff62d392a9a3a9eca947b76148d1",
		"242feea9615b85646fdc551fe45b03b1c424878607548bd8f2e22d20ab325ce8",
		"57889ace416eb1093e976211b00bd236103f01f9eb2f89e85464327331f11ca82095f5a6e1dee967d1cbe84da90b25133aec48932fde17da91d96f025cdb52c201",
	},
	"resign_bulk": {
		"17d968154e4a4371560fff54a026726f1d71ba743e24609ca89f0d5461a4ce7f",
		"312c9c0b159b0659f46f4ef6ab54dc99051fe5aeb1349680aa8cb47a5f61e01e",
		"5786ca499be82c237b748f9d35d63082895a31ad34d138f4913a8c75e956f9af",
		"9530e970ab9bd2b538fcf1751e0dda19dd5998099b73f3dfc05187dec7a4bb32774df2fcb7c3e6a8c70dee3a64802ccb386c36bc46c5984229ff8cf2ee730eaf00",
	},
	"reshare_single": {
		"4afa8fa7031f32c405b2bb581696e2b0fe4598211ba09cf91022d20034f857a4",
		"cd23b088a4704ea10322e84f0ec57b444acc7fbca20b8ce4540f270d0738f334",
		"866b5c5c93fdb52f9dc4ef62f7ffbd9a077edcaa125c7ab300f31ed215ea8973",
		"91870ec9609bfb41ca7b1778a9dd1d0493bef0bcce65f5d482f67ddaa6d3766c1bd6a62e8366a3701ce610aed820017485b11d30c0a2cb70df158b7d65fb349f00",
	},
	"reshare_bulk": {
		"62b408ccaf29d577d19408f30bf89671a01ca0367f0fdea415425f403e422068",
		"163ac9f88cb882fd1a11b930b933805f4eb27423975aa3aee32e9305c24937af",
		"468c825e23f7d1f7977c043bc46008008c69023e388c51c5cbec8715b2c01d7d",
		"dcf207c9a3c723030e632751f36272aabe5aeef844215cf3989bb30932e811245f42a0305553e07a120f0c1e3a47c1d7f9b891180afdf204daed95a90bcfe80301",
	},
}

// ownerHashGoldens are the printed hash and EIP-191 digest of the examples on Hoodi, computed
// with the independent encoder. README.md quotes them.
var ownerHashGoldens = map[string]struct{ printed, digest string }{
	"resign_single":  {"31de07a919e1a4dfed4891ebcf570e73e991df7cdeb8c235d669b3ded8aef139", "8ff346e5f43e71c31b5396c138b2213d084775876cf1144a848c0d02a101bafd"},
	"resign_bulk":    {"a8f8eb915ce12815c3acf527613b221a89617cfa3115ace8cb63eeabbe59f07b", "a66f86bce669927337dc52d96a261c88a5c80a8d56c2a5de07cf277b52e013fd"},
	"reshare_single": {"d6ab4b69df2eff479d6d36a23647669a81b22cdf8cb3d226d8d187f67027c0c4", "8dd36ef650b9dd7c16de72b0cf4d55b86bd0f43a87d2dad88666bde6520a5d8d"},
	"reshare_bulk":   {"7dba76d722a67cc2ab8a76d82b6bc06119130ee386d965a4b3f32bb7e8b66c0d", "60a2f1c682acdde9e3ef0277ce27eb9e154df145d4f9b5f9ff559c6c043211c6"},
}

// resignExampleHex is the SSZ of the Resign container of the resign_single example on Hoodi.
const resignExampleHex = "98c17341aa2f38da6895429bf1cd5b15bcdc9d621fb66632de81062b33b18d4f38941218d01d50580bde0329c7b30f0e" +
	"10000910" + "78000000" + "9732188a963470668c5c2da5f889f44394a2ad95" + "0100000000000000" + "0040597307000000" +
	"b08b080000000000" + "80b1d93d1b27d0c2f6bf11f8a29337537de575d2" +
	"0100000000000000000000009732188a963470668c5c2da5f889f44394a2ad95"

const exampleOwnerHex = "0x9732188A963470668C5c2DA5F889F44394a2Ad95"

// Other table entries used as perturbations: mainnet and the Hoodi staging contract.
var (
	wireMainnetDomain = wireDomain{
		ChainID:         1,
		ContractAddress: [20]byte(mustDecodeHex("dd9bc35ae942ef0cfa76930954a156b3ff30a4e1")),
	}
	wireHoodiStageContract = [20]byte(mustDecodeHex("a1563c18f5d95e82c5ba0512416722ea8243ae27"))
)

// ---- conversions to the generated types ----

func specInit(w wireInit, d wireDomain) *spec.Init {
	return &spec.Init{
		Operators:             w.Operators,
		T:                     w.T,
		WithdrawalCredentials: w.WithdrawalCredentials,
		Fork:                  w.Fork,
		Owner:                 w.Owner,
		Nonce:                 w.Nonce,
		Amount:                w.Amount,
		ChainID:               d.ChainID,
		ContractAddress:       d.ContractAddress,
	}
}

func specResign(w wireResign, d wireDomain) *spec.Resign {
	return &spec.Resign{
		ValidatorPubKey:       w.ValidatorPubKey,
		Fork:                  w.Fork,
		WithdrawalCredentials: w.WithdrawalCredentials,
		Owner:                 w.Owner,
		Nonce:                 w.Nonce,
		Amount:                w.Amount,
		ChainID:               d.ChainID,
		ContractAddress:       d.ContractAddress,
	}
}

func specReshare(w wireReshare, d wireDomain) *spec.Reshare {
	return &spec.Reshare{
		ValidatorPubKey:       w.ValidatorPubKey,
		OldOperators:          w.OldOperators,
		NewOperators:          w.NewOperators,
		OldT:                  w.OldT,
		NewT:                  w.NewT,
		Fork:                  w.Fork,
		WithdrawalCredentials: w.WithdrawalCredentials,
		Owner:                 w.Owner,
		Nonce:                 w.Nonce,
		Amount:                w.Amount,
		ChainID:               d.ChainID,
		ContractAddress:       d.ContractAddress,
	}
}

func specResult(w wireResult, sharePoP [96]byte) *spec.Result {
	return &spec.Result{
		OperatorID:                 w.OperatorID,
		RequestID:                  w.RequestID,
		DepositPartialSignature:    w.DepositPartialSignature,
		OwnerNoncePartialSignature: w.OwnerNoncePartialSignature,
		SignedProof:                *w.SignedProof,
		SharePoP:                   sharePoP,
	}
}

// specMessages builds the example's messages with the generated types; message i gets domains[i].
func (e ownerHashExample) specMessages(domains []wireDomain) []spec.SSZMarshaller {
	out := []spec.SSZMarshaller{}
	i := 0
	for _, m := range e.resigns {
		out = append(out, &spec.ResignMessage{Operators: m.operators, Resign: specResign(m.resign, domains[i]), Proofs: m.proofs})
		i++
	}
	for _, m := range e.reshares {
		out = append(out, &spec.ReshareMessage{Reshare: specReshare(m.reshare, domains[i]), Proofs: m.proofs})
		i++
	}
	return out
}

func (e ownerHashExample) size() int { return len(e.resigns) + len(e.reshares) }

func sameDomain(d wireDomain, n int) []wireDomain {
	out := make([]wireDomain, n)
	for i := range out {
		out[i] = d
	}
	return out
}

func exampleByName(t *testing.T, name string) ownerHashExample {
	for _, e := range ownerHashExamples() {
		if e.name == name {
			return e
		}
	}
	t.Fatalf("no example %s", name)
	return ownerHashExample{}
}

func marshalAll(t *testing.T, msgs []spec.SSZMarshaller) [][]byte {
	out := make([][]byte, len(msgs))
	for i, m := range msgs {
		b, err := m.MarshalSSZ()
		require.NoError(t, err)
		out[i] = b
	}
	return out
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func randBytes(rng *rand.Rand, n int) []byte {
	b := make([]byte, n)
	rng.Read(b)
	return b
}

func randDomain(rng *rand.Rand) wireDomain {
	return wireDomain{ChainID: rng.Uint64(), ContractAddress: [20]byte(randBytes(rng, 20))}
}

// verifyOwner runs the owner-signature check on a copy of the signature (the check rewrites v).
func verifyOwner(owner [20]byte, digest [32]byte, sig []byte) error {
	return crypto.VerifySignedMessageByOwner(&stubs.Client{}, owner, digest, append([]byte{}, sig...))
}

// ---- layout ----

// wireLayoutField is one entry of a container's fixed part: its position, name, SSZ type and
// byte range. A variable-size field is a 4-byte offset in the fixed part.
type wireLayoutField struct {
	name, sszType string
	start, end    int
}

var wireLayouts = map[string][]wireLayoutField{
	"Init": {
		{"Operators", "List[Operator, 13], offset", 0, 4},
		{"T", "uint64", 4, 12},
		{"WithdrawalCredentials", "List[byte, 32], offset", 12, 16},
		{"Fork", "Vector[byte, 4]", 16, 20},
		{"Owner", "Vector[byte, 20]", 20, 40},
		{"Nonce", "uint64", 40, 48},
		{"Amount", "uint64", 48, 56},
		{"ChainID", "uint64", 56, 64},
		{"ContractAddress", "Vector[byte, 20]", 64, 84},
	},
	"Resign": {
		{"ValidatorPubKey", "Vector[byte, 48]", 0, 48},
		{"Fork", "Vector[byte, 4]", 48, 52},
		{"WithdrawalCredentials", "List[byte, 32], offset", 52, 56},
		{"Owner", "Vector[byte, 20]", 56, 76},
		{"Nonce", "uint64", 76, 84},
		{"Amount", "uint64", 84, 92},
		{"ChainID", "uint64", 92, 100},
		{"ContractAddress", "Vector[byte, 20]", 100, 120},
	},
	"Reshare": {
		{"ValidatorPubKey", "Vector[byte, 48]", 0, 48},
		{"OldOperators", "List[Operator, 13], offset", 48, 52},
		{"NewOperators", "List[Operator, 13], offset", 52, 56},
		{"OldT", "uint64", 56, 64},
		{"NewT", "uint64", 64, 72},
		{"Fork", "Vector[byte, 4]", 72, 76},
		{"WithdrawalCredentials", "List[byte, 32], offset", 76, 80},
		{"Owner", "Vector[byte, 20]", 80, 100},
		{"Nonce", "uint64", 100, 108},
		{"Amount", "uint64", 108, 116},
		{"ChainID", "uint64", 116, 124},
		{"ContractAddress", "Vector[byte, 20]", 124, 144},
	},
	"Result": {
		{"OperatorID", "uint64", 0, 8},
		{"RequestID", "Vector[byte, 24]", 8, 32},
		{"DepositPartialSignature", "Vector[byte, 96]", 32, 128},
		{"OwnerNoncePartialSignature", "Vector[byte, 96]", 128, 224},
		{"SignedProof", "SignedProof, offset", 224, 228},
		{"SharePoP", "Vector[byte, 96]", 228, 324},
	},
}

func (f wireLayoutField) readmeRow(i int) string {
	return fmt.Sprintf("| %d | `%s` | %s | %d | %d |", i, f.name, f.sszType, f.start, f.end)
}

// checkLayout compares each fixed-part range of an encoding with the expected bytes.
func checkLayout(t *testing.T, container string, enc []byte, want map[string][]byte) {
	t.Helper()
	fields := wireLayouts[container]
	require.Len(t, want, len(fields), "every field has an expectation")
	prevEnd := 0
	for _, f := range fields {
		require.Equal(t, prevEnd, f.start, "%s.%s follows the previous field", container, f.name)
		prevEnd = f.end
		exp, ok := want[f.name]
		require.True(t, ok, "%s.%s", container, f.name)
		require.Equal(t, hex.EncodeToString(exp), hex.EncodeToString(enc[f.start:f.end]), "%s.%s bytes [%d, %d)", container, f.name, f.start, f.end)
	}
}

func TestWireLayout(t *testing.T) {
	crypto.InitBLS()
	// Chain ID 0x0102030405060708 is written little-endian, as every SSZ integer.
	d := wireDomain{ChainID: 0x0102030405060708, ContractAddress: [20]byte(bytes.Repeat([]byte{0xc5}, 20))}
	chainLE := []byte{8, 7, 6, 5, 4, 3, 2, 1}
	owner := [20]byte(bytes.Repeat([]byte{0xa1}, 20))
	wc := exampleWithdrawalCredentials([20]byte(bytes.Repeat([]byte{0xb2}, 20)))
	fork := [4]byte{0x10, 0x00, 0x09, 0x10}

	t.Run("init", func(t *testing.T) {
		ops := committeeOperators(4)
		w := wireInit{Operators: ops, T: 3, WithdrawalCredentials: wc, Fork: fork, Owner: owner, Nonce: 65537, Amount: 32000000000}
		enc, err := specInit(w, d).MarshalSSZ()
		require.NoError(t, err)
		opsEnc := encOperators(ops)
		checkLayout(t, "Init", enc, map[string][]byte{
			"Operators":             le32(84),
			"T":                     le64(3),
			"WithdrawalCredentials": le32(uint32(84 + len(opsEnc))),
			"Fork":                  fork[:],
			"Owner":                 owner[:],
			"Nonce":                 le64(65537),
			"Amount":                le64(32000000000),
			"ChainID":               chainLE,
			"ContractAddress":       d.ContractAddress[:],
		})
		require.Equal(t, opsEnc, enc[84:84+len(opsEnc)])
		require.Equal(t, wc, enc[84+len(opsEnc):])
	})

	t.Run("resign", func(t *testing.T) {
		vpk := committeeProofs(4)[0].Proof.ValidatorPubKey
		w := wireResign{ValidatorPubKey: vpk, Fork: fork, WithdrawalCredentials: wc, Owner: owner, Nonce: 65537, Amount: 32000000000}
		enc, err := specResign(w, d).MarshalSSZ()
		require.NoError(t, err)
		checkLayout(t, "Resign", enc, map[string][]byte{
			"ValidatorPubKey":       vpk,
			"Fork":                  fork[:],
			"WithdrawalCredentials": le32(120),
			"Owner":                 owner[:],
			"Nonce":                 le64(65537),
			"Amount":                le64(32000000000),
			"ChainID":               chainLE,
			"ContractAddress":       d.ContractAddress[:],
		})
		require.Equal(t, wc, enc[120:])
		require.Len(t, enc, 152)
	})

	t.Run("reshare", func(t *testing.T) {
		vpk := committeeProofs(4)[0].Proof.ValidatorPubKey
		oldOps, newOps := committeeOperators(4), committeeOperators(10)[4:8]
		w := wireReshare{ValidatorPubKey: vpk, OldOperators: oldOps, NewOperators: newOps, OldT: 3, NewT: 3, Fork: fork, WithdrawalCredentials: wc, Owner: owner, Nonce: 65537, Amount: 32000000000}
		enc, err := specReshare(w, d).MarshalSSZ()
		require.NoError(t, err)
		oldEnc, newEnc := encOperators(oldOps), encOperators(newOps)
		checkLayout(t, "Reshare", enc, map[string][]byte{
			"ValidatorPubKey":       vpk,
			"OldOperators":          le32(144),
			"NewOperators":          le32(uint32(144 + len(oldEnc))),
			"OldT":                  le64(3),
			"NewT":                  le64(3),
			"Fork":                  fork[:],
			"WithdrawalCredentials": le32(uint32(144 + len(oldEnc) + len(newEnc))),
			"Owner":                 owner[:],
			"Nonce":                 le64(65537),
			"Amount":                le64(32000000000),
			"ChainID":               chainLE,
			"ContractAddress":       d.ContractAddress[:],
		})
		require.Equal(t, oldEnc, enc[144:144+len(oldEnc)])
		require.Equal(t, newEnc, enc[144+len(oldEnc):144+len(oldEnc)+len(newEnc)])
		require.Equal(t, wc, enc[144+len(oldEnc)+len(newEnc):])
	})

	t.Run("result", func(t *testing.T) {
		sp := committeeProofs(4)[2]
		pop := [96]byte(bytes.Repeat([]byte{0xd7}, 96))
		w := wireResult{
			OperatorID:                 3,
			RequestID:                  [24]byte(bytes.Repeat([]byte{0xe3}, 24)),
			DepositPartialSignature:    bytes.Repeat([]byte{0xf4}, 96),
			OwnerNoncePartialSignature: bytes.Repeat([]byte{0x95}, 96),
			SignedProof:                sp,
		}
		enc, err := specResult(w, pop).MarshalSSZ()
		require.NoError(t, err)
		checkLayout(t, "Result", enc, map[string][]byte{
			"OperatorID":                 le64(3),
			"RequestID":                  w.RequestID[:],
			"DepositPartialSignature":    w.DepositPartialSignature,
			"OwnerNoncePartialSignature": w.OwnerNoncePartialSignature,
			"SignedProof":                le32(324),
			"SharePoP":                   pop[:],
		})
		spEnc, err := sp.MarshalSSZ()
		require.NoError(t, err)
		require.Equal(t, spEnc, enc[324:])
	})
}

// ---- round trip, roots and the seeded sweep ----

type wireCase struct {
	name     string
	n        int
	domain   wireDomain
	sharePoP [96]byte
	rng      *rand.Rand
}

func wireCases() []wireCase {
	rng := rand.New(rand.NewSource(wireSeed))
	cases := []wireCase{}
	for _, n := range []int{4, 7, 10, 13} {
		cases = append(cases, wireCase{name: fmt.Sprintf("n%d", n), n: n, domain: randDomain(rng), sharePoP: [96]byte(randBytes(rng, 96)), rng: rand.New(rand.NewSource(rng.Int63()))})
	}
	cases = append(cases,
		wireCase{name: "zero_domain", n: 4, rng: rand.New(rand.NewSource(rng.Int63()))},
		wireCase{name: "max_domain", n: 13, domain: wireDomain{ChainID: math.MaxUint64, ContractAddress: [20]byte(bytes.Repeat([]byte{0xff}, 20))}, sharePoP: [96]byte(bytes.Repeat([]byte{0xff}, 96)), rng: rand.New(rand.NewSource(rng.Int63()))},
	)
	return cases
}

func (c wireCase) init() wireInit {
	return wireInit{
		Operators:             committeeOperators(c.n),
		T:                     uint64(thresholdFor(c.n)),
		WithdrawalCredentials: exampleWithdrawalCredentials([20]byte(randBytes(c.rng, 20))),
		Fork:                  [4]byte(randBytes(c.rng, 4)),
		Owner:                 [20]byte(randBytes(c.rng, 20)),
		Nonce:                 c.rng.Uint64(),
		Amount:                c.rng.Uint64(),
	}
}

func (c wireCase) resign() wireResign {
	return wireResign{
		ValidatorPubKey:       committeeProofs(c.n)[0].Proof.ValidatorPubKey,
		Fork:                  [4]byte(randBytes(c.rng, 4)),
		WithdrawalCredentials: exampleWithdrawalCredentials([20]byte(randBytes(c.rng, 20))),
		Owner:                 [20]byte(randBytes(c.rng, 20)),
		Nonce:                 c.rng.Uint64(),
		Amount:                c.rng.Uint64(),
	}
}

func (c wireCase) reshare() wireReshare {
	all := committeeOperators(13)
	perm := c.rng.Perm(13)[:c.n]
	sortInts(perm)
	newOps := make([]*spec.Operator, c.n)
	for i, p := range perm {
		newOps[i] = all[p]
	}
	return wireReshare{
		ValidatorPubKey:       committeeProofs(c.n)[0].Proof.ValidatorPubKey,
		OldOperators:          committeeOperators(c.n),
		NewOperators:          newOps,
		OldT:                  uint64(thresholdFor(c.n)),
		NewT:                  uint64(thresholdFor(c.n)),
		Fork:                  [4]byte(randBytes(c.rng, 4)),
		WithdrawalCredentials: exampleWithdrawalCredentials([20]byte(randBytes(c.rng, 20))),
		Owner:                 [20]byte(randBytes(c.rng, 20)),
		Nonce:                 c.rng.Uint64(),
		Amount:                c.rng.Uint64(),
	}
}

func (c wireCase) result() wireResult {
	return wireResult{
		OperatorID:                 uint64(c.rng.Intn(c.n) + 1),
		RequestID:                  [24]byte(randBytes(c.rng, 24)),
		DepositPartialSignature:    randBytes(c.rng, 96),
		OwnerNoncePartialSignature: randBytes(c.rng, 96),
		SignedProof:                committeeProofs(c.n)[c.rng.Intn(c.n)],
	}
}

func sortInts(s []int) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

type sszObject interface {
	spec.SSZMarshaller
	SizeSSZ() int
	HashTreeRoot() ([32]byte, error)
}

// checkRoundTrip compares the generated encoding and root with the expected ones, decodes the
// encoding into a fresh value and requires the same value, encoding and root back.
func checkRoundTrip(t *testing.T, v sszObject, fresh sszObject, wantEnc []byte, wantRoot [32]byte) {
	t.Helper()
	enc, err := v.MarshalSSZ()
	require.NoError(t, err)
	require.Equal(t, hex.EncodeToString(wantEnc), hex.EncodeToString(enc))
	require.Equal(t, len(enc), v.SizeSSZ())
	root, err := v.HashTreeRoot()
	require.NoError(t, err)
	require.Equal(t, hex.EncodeToString(wantRoot[:]), hex.EncodeToString(root[:]))

	require.NoError(t, fresh.UnmarshalSSZ(enc))
	require.Equal(t, v, fresh)
	again, err := fresh.MarshalSSZ()
	require.NoError(t, err)
	require.Equal(t, enc, again)
	root2, err := fresh.HashTreeRoot()
	require.NoError(t, err)
	require.Equal(t, root, root2)
}

func TestWireRoundTrip(t *testing.T) {
	crypto.InitBLS()
	cases := wireCases()
	t.Run("init", func(t *testing.T) {
		for _, c := range cases {
			w := c.init()
			t.Run(c.name, func(t *testing.T) {
				v := specInit(w, c.domain)
				checkRoundTrip(t, v, &spec.Init{}, encInit(w, &c.domain), htrInit(w, c.domain))
			})
		}
	})
	t.Run("resign", func(t *testing.T) {
		for _, c := range cases {
			w := c.resign()
			t.Run(c.name, func(t *testing.T) {
				v := specResign(w, c.domain)
				checkRoundTrip(t, v, &spec.Resign{}, encResign(w, &c.domain), htrResign(w, c.domain))
			})
		}
	})
	t.Run("reshare", func(t *testing.T) {
		for _, c := range cases {
			w := c.reshare()
			t.Run(c.name, func(t *testing.T) {
				v := specReshare(w, c.domain)
				checkRoundTrip(t, v, &spec.Reshare{}, encReshare(w, &c.domain), htrReshare(w, c.domain))
			})
		}
	})
	t.Run("result", func(t *testing.T) {
		for _, c := range cases {
			w := c.result()
			t.Run(c.name, func(t *testing.T) {
				v := specResult(w, c.sharePoP)
				pop := c.sharePoP
				checkRoundTrip(t, v, &spec.Result{}, encResult(w, &pop), htrResult(w, c.sharePoP))
			})
		}
	})
}

// An encoding in the layout from before the extension must not decode as the new containers.
func TestWireRejectsLegacyEncoding(t *testing.T) {
	crypto.InitBLS()
	cases := wireCases()
	t.Run("init", func(t *testing.T) {
		for _, c := range cases {
			require.Error(t, (&spec.Init{}).UnmarshalSSZ(encInit(c.init(), nil)), c.name)
		}
	})
	t.Run("resign", func(t *testing.T) {
		for _, c := range cases {
			require.Error(t, (&spec.Resign{}).UnmarshalSSZ(encResign(c.resign(), nil)), c.name)
		}
	})
	t.Run("reshare", func(t *testing.T) {
		for _, c := range cases {
			require.Error(t, (&spec.Reshare{}).UnmarshalSSZ(encReshare(c.reshare(), nil)), c.name)
		}
	})
	t.Run("result", func(t *testing.T) {
		for _, c := range cases {
			require.Error(t, (&spec.Result{}).UnmarshalSSZ(encResult(c.result(), nil)), c.name)
		}
	})
}

// ---- legacy proofs ----

func TestWireLegacyProofs(t *testing.T) {
	crypto.InitBLS()
	require.Len(t, legacyProofGoldens, 34)
	i := 0
	for _, n := range []int{4, 7, 10, 13} {
		ops := committeeOperators(n)
		for j, sp := range committeeProofs(n) {
			g := legacyProofGoldens[i]
			i++
			require.Equal(t, fmt.Sprintf("n%d_operator%d", n, j+1), g.name)
			op := ops[j]
			t.Run(g.name, func(t *testing.T) {
				proofEnc, err := sp.Proof.MarshalSSZ()
				require.NoError(t, err)
				require.Equal(t, encProof(sp.Proof), proofEnc)
				require.Equal(t, g.proofSSZ, sha256Hex(proofEnc))
				root, err := sp.Proof.HashTreeRoot()
				require.NoError(t, err)
				require.Equal(t, g.proofRoot, hex.EncodeToString(root[:]))
				independentRoot := htrProof(sp.Proof)
				require.Equal(t, g.proofRoot, hex.EncodeToString(independentRoot[:]))

				signedEnc, err := sp.MarshalSSZ()
				require.NoError(t, err)
				require.Equal(t, encSignedProof(sp), signedEnc)
				require.Equal(t, g.signedProofSSZ, sha256Hex(signedEnc))
				signedRoot, err := sp.HashTreeRoot()
				require.NoError(t, err)
				require.Equal(t, g.signedProofRoot, hex.EncodeToString(signedRoot[:]))
				independentSignedRoot := htrSignedProof(sp)
				require.Equal(t, g.signedProofRoot, hex.EncodeToString(independentSignedRoot[:]))

				decoded := &spec.SignedProof{}
				require.NoError(t, decoded.UnmarshalSSZ(signedEnc))
				require.Equal(t, sp, decoded)

				// The operator's RSA signature verifies over the recorded root, and only over it.
				pk, err := crypto.ParseRSAPublicKey(op.PubKey)
				require.NoError(t, err)
				require.NoError(t, crypto.VerifyRSA(pk, mustDecodeHex(g.proofRoot), sp.Signature))
				require.NoError(t, spec.ValidateCeremonyProof(sp.Proof.ValidatorPubKey, op, *sp))
				other := mustDecodeHex(g.proofRoot)
				other[31] ^= 0x01
				require.Error(t, crypto.VerifyRSA(pk, other, sp.Signature))

				// A Result carries the signed proof bytes unchanged after its fixed part.
				res := specResult(wireResult{
					OperatorID:                 op.ID,
					DepositPartialSignature:    make([]byte, 96),
					OwnerNoncePartialSignature: make([]byte, 96),
					SignedProof:                sp,
				}, [96]byte{})
				resEnc, err := res.MarshalSSZ()
				require.NoError(t, err)
				require.Equal(t, signedEnc, resEnc[324:])
			})
		}
	}
}

// ---- owner hash ----

func TestWireOwnerHashExamples(t *testing.T) {
	crypto.InitBLS()
	require.Equal(t, [4]byte(core.HoodiNetwork.GenesisForkVersion()), wireHoodiFork)
	require.Equal(t, exampleOwnerHex, eth_crypto.PubkeyToAddress(wireTestOwnerKey().PublicKey).Hex())
	for _, e := range ownerHashExamples() {
		t.Run(e.name, func(t *testing.T) {
			g, ok := ownerHashGoldens[e.name]
			require.True(t, ok)
			msgs := e.specMessages(sameDomain(wireHoodiDomain, e.size()))
			generated := marshalAll(t, msgs)
			hand := e.handBytes(&wireHoodiDomain)
			require.Equal(t, len(hand), len(generated))
			for i := range hand {
				require.Equal(t, hex.EncodeToString(hand[i]), hex.EncodeToString(generated[i]), "message %d", i)
			}
			printed := ownerHashHex(generated)
			require.Equal(t, g.printed, printed)
			require.Equal(t, g.printed, ownerHashHex(hand))
			digest := ownerDigest(printed)
			require.Equal(t, g.digest, hex.EncodeToString(digest[:]))
			bulk, err := spec.GetBulkMessageHash(msgs)
			require.NoError(t, err)
			require.Equal(t, g.printed, hex.EncodeToString(bulk[:]))

			// Message i of a bulk request carries the first nonce plus i.
			for i, m := range e.resigns {
				require.Equal(t, e.resigns[0].resign.Nonce+uint64(i), m.resign.Nonce)
			}
			for i, m := range e.reshares {
				require.Equal(t, e.reshares[0].reshare.Nonce+uint64(i), m.reshare.Nonce)
			}
		})
	}
}

// Changing the chain ID or the contract of any message changes the owner hash, so a signature
// over the original hash no longer authorizes the request; so does reordering bulk messages.
func TestWireOwnerHashBindsDomain(t *testing.T) {
	crypto.InitBLS()
	key := wireTestOwnerKey()
	owner := exampleOwner()
	for _, kind := range []string{"resign", "reshare"} {
		e := exampleByName(t, kind+"_bulk")
		n := e.size()
		base := sameDomain(wireHoodiDomain, n)
		baseBytes := marshalAll(t, e.specMessages(base))
		printed := ownerHashHex(baseBytes)
		require.Equal(t, ownerHashGoldens[e.name].printed, printed)
		digest := ownerDigest(printed)
		sig, err := eth_crypto.Sign(digest[:], key)
		require.NoError(t, err)
		require.NoError(t, verifyOwner(owner, digest, sig), "control: the original signature verifies")

		hashWith := func(t *testing.T, domains []wireDomain) string {
			msgs := e.specMessages(domains)
			b := marshalAll(t, msgs)
			bulk, err := spec.GetBulkMessageHash(msgs)
			require.NoError(t, err)
			h := ownerHashHex(b)
			require.Equal(t, h, hex.EncodeToString(bulk[:]))
			return h
		}
		rejects := func(t *testing.T, domains []wireDomain, what string) {
			h := hashWith(t, domains)
			require.NotEqual(t, printed, h, what)
			require.Error(t, verifyOwner(owner, ownerDigest(h), sig), what)
		}

		t.Run(kind, func(t *testing.T) {
			t.Run("chain_id", func(t *testing.T) {
				for m := 0; m < n; m++ {
					for bit := 0; bit < 64; bit++ {
						d := append([]wireDomain{}, base...)
						d[m].ChainID ^= 1 << bit
						require.NotEqual(t, printed, hashWith(t, d), "message %d bit %d", m, bit)
					}
					d := append([]wireDomain{}, base...)
					d[m].ChainID = wireMainnetDomain.ChainID
					rejects(t, d, fmt.Sprintf("message %d mainnet chain ID", m))
				}
				rng := rand.New(rand.NewSource(wireSeed))
				for i := 0; i < 16; i++ {
					d := append([]wireDomain{}, base...)
					m := rng.Intn(n)
					d[m].ChainID = rng.Uint64()
					if d[m].ChainID == base[m].ChainID {
						continue
					}
					rejects(t, d, fmt.Sprintf("seeded %d message %d chain ID %d", i, m, d[m].ChainID))
				}
			})
			t.Run("contract", func(t *testing.T) {
				for m := 0; m < n; m++ {
					for bit := 0; bit < 160; bit++ {
						d := append([]wireDomain{}, base...)
						d[m].ContractAddress[bit/8] ^= 1 << (bit % 8)
						require.NotEqual(t, printed, hashWith(t, d), "message %d bit %d", m, bit)
					}
					d := append([]wireDomain{}, base...)
					d[m].ContractAddress = wireHoodiStageContract
					rejects(t, d, fmt.Sprintf("message %d staging contract on the same chain", m))
				}
				rng := rand.New(rand.NewSource(wireSeed))
				for i := 0; i < 16; i++ {
					d := append([]wireDomain{}, base...)
					m := rng.Intn(n)
					d[m].ContractAddress = [20]byte(randBytes(rng, 20))
					if d[m].ContractAddress == base[m].ContractAddress {
						continue
					}
					rejects(t, d, fmt.Sprintf("seeded %d message %d contract", i, m))
				}
			})
			t.Run("message_order", func(t *testing.T) {
				rng := rand.New(rand.NewSource(wireSeed))
				perm := rng.Perm(n)
				for isIdentity(perm) {
					perm = rng.Perm(n)
				}
				reordered := make([][]byte, n)
				for i, p := range perm {
					reordered[i] = baseBytes[p]
				}
				h := ownerHashHex(reordered)
				require.NotEqual(t, printed, h)
				require.Error(t, verifyOwner(owner, ownerDigest(h), sig))
			})
		})
	}
}

func isIdentity(p []int) bool {
	for i, v := range p {
		if i != v {
			return false
		}
	}
	return true
}

// A signature made for the messages without chain ID and contract (the v1.2.0 wire layout) does
// not authorize the same request in the new layout, whatever the domain values.
func TestWireLegacySignedFixtureRejected(t *testing.T) {
	crypto.InitBLS()
	owner := exampleOwner()
	for _, e := range ownerHashExamples() {
		t.Run(e.name, func(t *testing.T) {
			f, ok := legacyOwnerFixtures[e.name]
			require.True(t, ok)
			sig := mustDecodeHex(f.signature)

			// The fixture is what the old layout gives for these messages.
			legacy := e.handBytes(nil)
			require.Equal(t, f.sszSHA256, sha256Hex(bytes.Join(legacy, nil)))
			require.Equal(t, f.printed, ownerHashHex(legacy))
			legacyDigest := ownerDigest(f.printed)
			require.Equal(t, f.digest, hex.EncodeToString(legacyDigest[:]))
			require.NoError(t, verifyOwner(owner, legacyDigest, sig), "control: the fixture verifies over the old hash")

			for _, dc := range []struct {
				name string
				d    wireDomain
			}{
				{"zero_domain", wireDomain{}},
				{"hoodi", wireHoodiDomain},
				{"mainnet", wireMainnetDomain},
			} {
				t.Run(dc.name, func(t *testing.T) {
					msgs := e.specMessages(sameDomain(dc.d, e.size()))
					h := ownerHashHex(marshalAll(t, msgs))
					require.NotEqual(t, f.printed, h)
					bulk, err := spec.GetBulkMessageHash(msgs)
					require.NoError(t, err)
					require.NotEqual(t, f.printed, hex.EncodeToString(bulk[:]))
					require.Error(t, verifyOwner(owner, ownerDigest(h), sig))
				})
			}
		})
	}
}

// ---- reader documentation ----

func TestWireReadme(t *testing.T) {
	raw, err := os.ReadFile("../README.md")
	require.NoError(t, err)
	readme := string(raw)
	t.Run("layout_tables", func(t *testing.T) {
		for _, name := range []string{"Init", "Resign", "Reshare", "Result"} {
			for i, f := range wireLayouts[name] {
				require.True(t, strings.Contains(readme, f.readmeRow(i)), "README row for %s: %s", name, f.readmeRow(i))
			}
		}
	})
	t.Run("resign_example_bytes", func(t *testing.T) {
		require.Equal(t, resignExampleHex, hex.EncodeToString(encResign(exampleByName(t, "resign_single").resigns[0].resign, &wireHoodiDomain)))
		enc, err := specResign(exampleByName(t, "resign_single").resigns[0].resign, wireHoodiDomain).MarshalSSZ()
		require.NoError(t, err)
		require.Equal(t, resignExampleHex, hex.EncodeToString(enc))
		require.True(t, strings.Contains(strings.Join(strings.Fields(readme), ""), resignExampleHex), "README quotes the Resign example bytes")
		require.True(t, strings.Contains(readme, exampleOwnerHex))
	})
	t.Run("owner_hash_examples", func(t *testing.T) {
		for _, e := range ownerHashExamples() {
			g := ownerHashGoldens[e.name]
			require.True(t, strings.Contains(readme, g.printed), "README quotes the %s printed hash", e.name)
			require.True(t, strings.Contains(readme, g.digest), "README quotes the %s digest", e.name)
		}
	})
}
