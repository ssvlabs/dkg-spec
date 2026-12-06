package fixtures

import (
	"github.com/ethereum/go-ethereum/common"
	spec "github.com/ssvlabs/dkg-spec"
)

// The fixture results are for this registration: the Hoodi chain and SSV contract, with the
// fixture owner and nonce.
var (
	TestChainID         = uint64(560048)
	TestContractAddress = [20]byte(common.HexToAddress("0x58410Bef803ECd7E63B23664C586A6DB72DAf59c"))
)

func Results4Operators() []*spec.Result {
	return []*spec.Result{
		{
			OperatorID:                 1,
			RequestID:                  TestRequestID,
			DepositPartialSignature:    DecodeHexNoError(TestOperator1DepositSignature4Operators),
			OwnerNoncePartialSignature: DecodeHexNoError(TestOperator1NonceSignature4Operators),
			SignedProof:                TestOperator1Proof4Operators,
			SharePoP:                   [96]byte(DecodeHexNoError(TestOperator1SharePoP4Operators)),
		},
		{
			OperatorID:                 2,
			RequestID:                  TestRequestID,
			DepositPartialSignature:    DecodeHexNoError(TestOperator2DepositSignature4Operators),
			OwnerNoncePartialSignature: DecodeHexNoError(TestOperator2NonceSignature4Operators),
			SignedProof:                TestOperator2Proof4Operators,
			SharePoP:                   [96]byte(DecodeHexNoError(TestOperator2SharePoP4Operators)),
		},
		{
			OperatorID:                 3,
			RequestID:                  TestRequestID,
			DepositPartialSignature:    DecodeHexNoError(TestOperator3DepositSignature4Operators),
			OwnerNoncePartialSignature: DecodeHexNoError(TestOperator3NonceSignature4Operators),
			SignedProof:                TestOperator3Proof4Operators,
			SharePoP:                   [96]byte(DecodeHexNoError(TestOperator3SharePoP4Operators)),
		},
		{
			OperatorID:                 4,
			RequestID:                  TestRequestID,
			DepositPartialSignature:    DecodeHexNoError(TestOperator4DepositSignature4Operators),
			OwnerNoncePartialSignature: DecodeHexNoError(TestOperator4NonceSignature4Operators),
			SignedProof:                TestOperator4Proof4Operators,
			SharePoP:                   [96]byte(DecodeHexNoError(TestOperator4SharePoP4Operators)),
		},
	}
}

func Results7Operators() []*spec.Result {
	return []*spec.Result{
		{
			OperatorID:                 1,
			RequestID:                  TestRequestID,
			DepositPartialSignature:    DecodeHexNoError(TestOperator1DepositSignature7Operators),
			OwnerNoncePartialSignature: DecodeHexNoError(TestOperator1NonceSignature7Operators),
			SignedProof:                TestOperator1Proof7Operators,
			SharePoP:                   [96]byte(DecodeHexNoError(TestOperator1SharePoP7Operators)),
		},
		{
			OperatorID:                 2,
			RequestID:                  TestRequestID,
			DepositPartialSignature:    DecodeHexNoError(TestOperator2DepositSignature7Operators),
			OwnerNoncePartialSignature: DecodeHexNoError(TestOperator2NonceSignature7Operators),
			SignedProof:                TestOperator2Proof7Operators,
			SharePoP:                   [96]byte(DecodeHexNoError(TestOperator2SharePoP7Operators)),
		},
		{
			OperatorID:                 3,
			RequestID:                  TestRequestID,
			DepositPartialSignature:    DecodeHexNoError(TestOperator3DepositSignature7Operators),
			OwnerNoncePartialSignature: DecodeHexNoError(TestOperator3NonceSignature7Operators),
			SignedProof:                TestOperator3Proof7Operators,
			SharePoP:                   [96]byte(DecodeHexNoError(TestOperator3SharePoP7Operators)),
		},
		{
			OperatorID:                 4,
			RequestID:                  TestRequestID,
			DepositPartialSignature:    DecodeHexNoError(TestOperator4DepositSignature7Operators),
			OwnerNoncePartialSignature: DecodeHexNoError(TestOperator4NonceSignature7Operators),
			SignedProof:                TestOperator4Proof7Operators,
			SharePoP:                   [96]byte(DecodeHexNoError(TestOperator4SharePoP7Operators)),
		},
		{
			OperatorID:                 5,
			RequestID:                  TestRequestID,
			DepositPartialSignature:    DecodeHexNoError(TestOperator5DepositSignature7Operators),
			OwnerNoncePartialSignature: DecodeHexNoError(TestOperator5NonceSignature7Operators),
			SignedProof:                TestOperator5Proof7Operators,
			SharePoP:                   [96]byte(DecodeHexNoError(TestOperator5SharePoP7Operators)),
		},
		{
			OperatorID:                 6,
			RequestID:                  TestRequestID,
			DepositPartialSignature:    DecodeHexNoError(TestOperator6DepositSignature7Operators),
			OwnerNoncePartialSignature: DecodeHexNoError(TestOperator6NonceSignature7Operators),
			SignedProof:                TestOperator6Proof7Operators,
			SharePoP:                   [96]byte(DecodeHexNoError(TestOperator6SharePoP7Operators)),
		},
		{
			OperatorID:                 7,
			RequestID:                  TestRequestID,
			DepositPartialSignature:    DecodeHexNoError(TestOperator7DepositSignature7Operators),
			OwnerNoncePartialSignature: DecodeHexNoError(TestOperator7NonceSignature7Operators),
			SignedProof:                TestOperator7Proof7Operators,
			SharePoP:                   [96]byte(DecodeHexNoError(TestOperator7SharePoP7Operators)),
		},
	}
}

func Results10Operators() []*spec.Result {
	return []*spec.Result{
		{
			OperatorID:                 1,
			RequestID:                  TestRequestID,
			DepositPartialSignature:    DecodeHexNoError(TestOperator1DepositSignature10Operators),
			OwnerNoncePartialSignature: DecodeHexNoError(TestOperator1NonceSignature10Operators),
			SignedProof:                TestOperator1Proof10Operators,
			SharePoP:                   [96]byte(DecodeHexNoError(TestOperator1SharePoP10Operators)),
		},
		{
			OperatorID:                 2,
			RequestID:                  TestRequestID,
			DepositPartialSignature:    DecodeHexNoError(TestOperator2DepositSignature10Operators),
			OwnerNoncePartialSignature: DecodeHexNoError(TestOperator2NonceSignature10Operators),
			SignedProof:                TestOperator2Proof10Operators,
			SharePoP:                   [96]byte(DecodeHexNoError(TestOperator2SharePoP10Operators)),
		},
		{
			OperatorID:                 3,
			RequestID:                  TestRequestID,
			DepositPartialSignature:    DecodeHexNoError(TestOperator3DepositSignature10Operators),
			OwnerNoncePartialSignature: DecodeHexNoError(TestOperator3NonceSignature10Operators),
			SignedProof:                TestOperator3Proof10Operators,
			SharePoP:                   [96]byte(DecodeHexNoError(TestOperator3SharePoP10Operators)),
		},
		{
			OperatorID:                 4,
			RequestID:                  TestRequestID,
			DepositPartialSignature:    DecodeHexNoError(TestOperator4DepositSignature10Operators),
			OwnerNoncePartialSignature: DecodeHexNoError(TestOperator4NonceSignature10Operators),
			SignedProof:                TestOperator4Proof10Operators,
			SharePoP:                   [96]byte(DecodeHexNoError(TestOperator4SharePoP10Operators)),
		},
		{
			OperatorID:                 5,
			RequestID:                  TestRequestID,
			DepositPartialSignature:    DecodeHexNoError(TestOperator5DepositSignature10Operators),
			OwnerNoncePartialSignature: DecodeHexNoError(TestOperator5NonceSignature10Operators),
			SignedProof:                TestOperator5Proof10Operators,
			SharePoP:                   [96]byte(DecodeHexNoError(TestOperator5SharePoP10Operators)),
		},
		{
			OperatorID:                 6,
			RequestID:                  TestRequestID,
			DepositPartialSignature:    DecodeHexNoError(TestOperator6DepositSignature10Operators),
			OwnerNoncePartialSignature: DecodeHexNoError(TestOperator6NonceSignature10Operators),
			SignedProof:                TestOperator6Proof10Operators,
			SharePoP:                   [96]byte(DecodeHexNoError(TestOperator6SharePoP10Operators)),
		},
		{
			OperatorID:                 7,
			RequestID:                  TestRequestID,
			DepositPartialSignature:    DecodeHexNoError(TestOperator7DepositSignature10Operators),
			OwnerNoncePartialSignature: DecodeHexNoError(TestOperator7NonceSignature10Operators),
			SignedProof:                TestOperator7Proof10Operators,
			SharePoP:                   [96]byte(DecodeHexNoError(TestOperator7SharePoP10Operators)),
		},
		{
			OperatorID:                 8,
			RequestID:                  TestRequestID,
			DepositPartialSignature:    DecodeHexNoError(TestOperator8DepositSignature10Operators),
			OwnerNoncePartialSignature: DecodeHexNoError(TestOperator8NonceSignature10Operators),
			SignedProof:                TestOperator8Proof10Operators,
			SharePoP:                   [96]byte(DecodeHexNoError(TestOperator8SharePoP10Operators)),
		},
		{
			OperatorID:                 9,
			RequestID:                  TestRequestID,
			DepositPartialSignature:    DecodeHexNoError(TestOperator9DepositSignature10Operators),
			OwnerNoncePartialSignature: DecodeHexNoError(TestOperator9NonceSignature10Operators),
			SignedProof:                TestOperator9Proof10Operators,
			SharePoP:                   [96]byte(DecodeHexNoError(TestOperator9SharePoP10Operators)),
		},
		{
			OperatorID:                 10,
			RequestID:                  TestRequestID,
			DepositPartialSignature:    DecodeHexNoError(TestOperator10DepositSignature10Operators),
			OwnerNoncePartialSignature: DecodeHexNoError(TestOperator10NonceSignature10Operators),
			SignedProof:                TestOperator10Proof10Operators,
			SharePoP:                   [96]byte(DecodeHexNoError(TestOperator10SharePoP10Operators)),
		},
	}
}

func Results13Operators() []*spec.Result {
	return []*spec.Result{
		{
			OperatorID:                 1,
			RequestID:                  TestRequestID,
			DepositPartialSignature:    DecodeHexNoError(TestOperator1DepositSignature13Operators),
			OwnerNoncePartialSignature: DecodeHexNoError(TestOperator1NonceSignature13Operators),
			SignedProof:                TestOperator1Proof13Operators,
			SharePoP:                   [96]byte(DecodeHexNoError(TestOperator1SharePoP13Operators)),
		},
		{
			OperatorID:                 2,
			RequestID:                  TestRequestID,
			DepositPartialSignature:    DecodeHexNoError(TestOperator2DepositSignature13Operators),
			OwnerNoncePartialSignature: DecodeHexNoError(TestOperator2NonceSignature13Operators),
			SignedProof:                TestOperator2Proof13Operators,
			SharePoP:                   [96]byte(DecodeHexNoError(TestOperator2SharePoP13Operators)),
		},
		{
			OperatorID:                 3,
			RequestID:                  TestRequestID,
			DepositPartialSignature:    DecodeHexNoError(TestOperator3DepositSignature13Operators),
			OwnerNoncePartialSignature: DecodeHexNoError(TestOperator3NonceSignature13Operators),
			SignedProof:                TestOperator3Proof13Operators,
			SharePoP:                   [96]byte(DecodeHexNoError(TestOperator3SharePoP13Operators)),
		},
		{
			OperatorID:                 4,
			RequestID:                  TestRequestID,
			DepositPartialSignature:    DecodeHexNoError(TestOperator4DepositSignature13Operators),
			OwnerNoncePartialSignature: DecodeHexNoError(TestOperator4NonceSignature13Operators),
			SignedProof:                TestOperator4Proof13Operators,
			SharePoP:                   [96]byte(DecodeHexNoError(TestOperator4SharePoP13Operators)),
		},
		{
			OperatorID:                 5,
			RequestID:                  TestRequestID,
			DepositPartialSignature:    DecodeHexNoError(TestOperator5DepositSignature13Operators),
			OwnerNoncePartialSignature: DecodeHexNoError(TestOperator5NonceSignature13Operators),
			SignedProof:                TestOperator5Proof13Operators,
			SharePoP:                   [96]byte(DecodeHexNoError(TestOperator5SharePoP13Operators)),
		},
		{
			OperatorID:                 6,
			RequestID:                  TestRequestID,
			DepositPartialSignature:    DecodeHexNoError(TestOperator6DepositSignature13Operators),
			OwnerNoncePartialSignature: DecodeHexNoError(TestOperator6NonceSignature13Operators),
			SignedProof:                TestOperator6Proof13Operators,
			SharePoP:                   [96]byte(DecodeHexNoError(TestOperator6SharePoP13Operators)),
		},
		{
			OperatorID:                 7,
			RequestID:                  TestRequestID,
			DepositPartialSignature:    DecodeHexNoError(TestOperator7DepositSignature13Operators),
			OwnerNoncePartialSignature: DecodeHexNoError(TestOperator7NonceSignature13Operators),
			SignedProof:                TestOperator7Proof13Operators,
			SharePoP:                   [96]byte(DecodeHexNoError(TestOperator7SharePoP13Operators)),
		},
		{
			OperatorID:                 8,
			RequestID:                  TestRequestID,
			DepositPartialSignature:    DecodeHexNoError(TestOperator8DepositSignature13Operators),
			OwnerNoncePartialSignature: DecodeHexNoError(TestOperator8NonceSignature13Operators),
			SignedProof:                TestOperator8Proof13Operators,
			SharePoP:                   [96]byte(DecodeHexNoError(TestOperator8SharePoP13Operators)),
		},
		{
			OperatorID:                 9,
			RequestID:                  TestRequestID,
			DepositPartialSignature:    DecodeHexNoError(TestOperator9DepositSignature13Operators),
			OwnerNoncePartialSignature: DecodeHexNoError(TestOperator9NonceSignature13Operators),
			SignedProof:                TestOperator9Proof13Operators,
			SharePoP:                   [96]byte(DecodeHexNoError(TestOperator9SharePoP13Operators)),
		},
		{
			OperatorID:                 10,
			RequestID:                  TestRequestID,
			DepositPartialSignature:    DecodeHexNoError(TestOperator10DepositSignature13Operators),
			OwnerNoncePartialSignature: DecodeHexNoError(TestOperator10NonceSignature13Operators),
			SignedProof:                TestOperator10Proof13Operators,
			SharePoP:                   [96]byte(DecodeHexNoError(TestOperator10SharePoP13Operators)),
		},
		{
			OperatorID:                 11,
			RequestID:                  TestRequestID,
			DepositPartialSignature:    DecodeHexNoError(TestOperator11DepositSignature13Operators),
			OwnerNoncePartialSignature: DecodeHexNoError(TestOperator11NonceSignature13Operators),
			SignedProof:                TestOperator11Proof13Operators,
			SharePoP:                   [96]byte(DecodeHexNoError(TestOperator11SharePoP13Operators)),
		},
		{
			OperatorID:                 12,
			RequestID:                  TestRequestID,
			DepositPartialSignature:    DecodeHexNoError(TestOperator12DepositSignature13Operators),
			OwnerNoncePartialSignature: DecodeHexNoError(TestOperator12NonceSignature13Operators),
			SignedProof:                TestOperator12Proof13Operators,
			SharePoP:                   [96]byte(DecodeHexNoError(TestOperator12SharePoP13Operators)),
		},
		{
			OperatorID:                 13,
			RequestID:                  TestRequestID,
			DepositPartialSignature:    DecodeHexNoError(TestOperator13DepositSignature13Operators),
			OwnerNoncePartialSignature: DecodeHexNoError(TestOperator13NonceSignature13Operators),
			SignedProof:                TestOperator13Proof13Operators,
			SharePoP:                   [96]byte(DecodeHexNoError(TestOperator13SharePoP13Operators)),
		},
	}
}

// Share proofs of possession of the fixture results, each signed by the operator's fixture share
// over the share proof message for its stored ceremony proof and the registration above.
var (
	TestOperator1SharePoP4Operators = "a0c03d8677b64a77394c14bf2b42c3441cb72423c0d7c4c6a9daaa90da14771952212a62ee3555e925dce2f902c8c6560958dd1367ea9935bac98562dc0ba50cee2b91f3feb4975e1df932ad06b3334775f4f23b223ed7bebb0755edd0499fd2"
	TestOperator2SharePoP4Operators = "a4639a425e383405cb325e2d50980e864a1f2e82b87e985da9f99b64ac26c2ed1b4d5acb7e1546c064a06dacc50732ca0b3e4fcbd4ce8715688f12355d2845e464f11b78a414ee36987ba19f14b301fcd47e01ef97ff2a013a6df355c60c62a6"
	TestOperator3SharePoP4Operators = "a8cf92ad22f73c87d1bb3e124cd0358d8dd8216bc88bc8d2af396681154e29b068d83a6c347b0eda6686922f82061fb10cc431b10035952c3d444a9a6598c352287abf06eaa6e26bc3811a9f00cab7c7ea37f96823d4f4e6ecc4c68a35405299"
	TestOperator4SharePoP4Operators = "b77738cceb5dfbc32794fce2dd6ec78079d070c0d2654ad02b1f3e2535e46c151cc1470e6fc3f886a3552ce09335c0d70913cc1ff49c16baa80742f9dc5e6bbd2cb683d3b111ce439c155c419cab194e092df3a93bbd8afc2929adb17ef2e33d"

	TestOperator1SharePoP7Operators = "b2cff117099143babb4d3ccb2d8913185d5cd03f59696fd939d3fac55df1f587b69130c909acb9ea0b13483d3beb0aab13fbda69f79b95fa6e1b33420c8c1e171c57dad58b13aabe888c7478401848a97463673dc7fbb03ad8517e798d40eb06"
	TestOperator2SharePoP7Operators = "b97f708ddb2b6a3b79b4f37bad2f4b61561ac4f2baba0a7b2f3e235d93c266a57a4ed57f9fa19ecb362d1cc7267643d30d36d2368ab86d6099d4566e16856b88cd8ea112dd49233d927ae883b2f3a4fc9d654568435310bdb7edd8616f11c39b"
	TestOperator3SharePoP7Operators = "a76f351fd4fd740041b90923ed9be85f259648dbbf4587f6ab7a4c2292d04dadc1e2f7d8473353f6a0d25c69b32fc154037e8a40aba29569e30248434a9bbe314232d68cd7b20546260e6096a00e4a3d9147a6023adaf883ca5ee2d0dd0931c6"
	TestOperator4SharePoP7Operators = "87f831c67fc41c10a8b454ea80f18cdd51e2a84eb1c6727e2499718f1203627a435833dad7c0cd7b85fcdf30dfde8c2506b83674b85b2b3e12c2a17b8b1b883f93d00ec86a4179250045c33416fc3812918a864f8746abbbc00c4cbc48eba8f0"
	TestOperator5SharePoP7Operators = "9099237bf8886e9608878fce4ac689d6a003e81d4b992162bccfc310d8dcab76a41bc438d04d9ee5bba0a3a8cc4834c908c4b7529e4eefc96a49ef13b5efe77d5f7d108388ba6bc53dc40dcd41cf5fe16d982d1fe8c95b401798a8a6f0192720"
	TestOperator6SharePoP7Operators = "94d85ed13e4d64cd3a4cd49e27e941f724b4326acb7a731ea2f62392961c0911bdb9e166357af4b0dbb81d197a453e8302019bb19db50ccff2b8cbab0ff0ae549cb56b7d1e1be00861fd61407a6b61cb8cbff525a077d2336497f666a73b86ed"
	TestOperator7SharePoP7Operators = "a77ac4abfeeb43dd70e4725c5ed8c490202999591972cbb2b4dae3e821c2a30b1e09761e48dfd9769c8412016d05e0d50a8efe227c93448a3dae0d55f0ce3a57f207c47f3297ac9f68ba9aeaff2ef41c7fb25dfe0714fb96e205d2a992d623a7"

	TestOperator1SharePoP10Operators  = "ae40d09df608fa4dc923ba29afac86629ba570011e92bb3ba8bff32fc0355a56760104385477b99b15d82daf22446dcc016a850afc2608c66fad105098405ba2bc557fd69f2ee7ee3c3dae44077dd2f1bd47b283b12c50ab9b1a0b98c04e8447"
	TestOperator2SharePoP10Operators  = "8794e4a0eb027e53aa28bb171e38dbcb7d310407d75db0c867848419d9cdffb6621e6fb5038770d1233194e169fa97910856ca0a1aeb67fd785cc6ba1427bc2a7c2f7a98dd113c960e6f407acdbf1fe09fb43276436a8e0b648ac7e055ddf9c1"
	TestOperator3SharePoP10Operators  = "839a5a86b60d5a9774322754289884fd9fdd1becd8cb4c13667439ac3e32fb287b4a84200b31f973d53028f5584b78cb0bbb9747838fce4dca34a0e260496ac70064b47fc67c2cd69c9741cc8cb591159d9a949dbce7bc8ba2c06f812ce68cc0"
	TestOperator4SharePoP10Operators  = "a5b9a4f3cf26496bb70bf61280c0a9e4118e4f7809b63bbe70cbeecebeaf5db85cab86519c5de5fc61f8185855339aa906dd6ba2e9d8b959c2c0571851b0b7cb1d085281336c9184dcf11bb5219d623452d4a0c79844853254dd4fd9bfa99af5"
	TestOperator5SharePoP10Operators  = "967e43be88537074921dc6b41afe10901700b0cd4a24d85257690de920cba0d8861ebec696ab870f0e4a475551e60be91212ab9445baf38867d340c645280f0ed361697bc5c8a68f63722e76152e75f21a99d115a95acf60a64703a60146f4c9"
	TestOperator6SharePoP10Operators  = "a4580f1c806a8289ce6de570d101b560b32e6cb8db228f76a7768e91a929c4ad7ef20b9c3f8681a07e6a805cfefa64d813c88d60a8d67a3b98b78cd9c21fa589e6267dcd7508ba19e621be18f8ef275ca6e0e8c12c8264d913d7fda627eb373d"
	TestOperator7SharePoP10Operators  = "9547240b280ae9fa6a762c39b8f9188e579cecc1c4f8e5b61dc48ca9b0fce48a9fbbff8ee048e86366e76c6c7abc9320090b14967bc6e9738bd0b1bf3574cd0e2d06b92c8d6e0a2a68cb8d1bea5f6f989dd832374c1bf0635302166a3d8af898"
	TestOperator8SharePoP10Operators  = "ab433b24a124e874e6638bab5ad4b33c939ee140f61233d856af8fad0e9bdf66a97dd6d2e8fe86214191a2fe26991e8f13459368afaa7a06c5644b4dac194b74a737866f5b7405827a2cb966c6df26b41451a43bfad346eb49e6dd4851d379a0"
	TestOperator9SharePoP10Operators  = "8ba8fd6b0015b86244b7244586c3c253fa082bb29d0a767242993c5ba14c20e846a36f39f743f70be22b620476464e970374900c8f366c8d62bf828afd32ef4d9dadfbab37e76416fe03dd4f5306e57c6ed9738dcbc4f9ecb4c93144b412d0a4"
	TestOperator10SharePoP10Operators = "a882ab525851e44d34a223724e906da25df3ae6bae145a216a3559edd648f82b373632b884e50b6c5e27a32b63dc543c0fe87a58ff09894d1211666a0c365495413fe56368cd5ff02e8e5367c5300e183baa916c514e1eb9d2ae1481bfb15b49"

	TestOperator1SharePoP13Operators  = "b55ab6886dc686336682059706100453d24ccd723a487ff3c4f88bfb6d591203db3b1281052fbdd17e73589acf64a872177eea9a8532ae0f5705b2dfcde9f940594f895a319b6e5746d3af740dd1a14711e2b8f74c8f5bdf11c992abc70971f7"
	TestOperator2SharePoP13Operators  = "8b39b938584e1c4eb88dc40f650d930714b447a4e792d6723a01ee795ccfbb0d301201ff41c9235e1f12717a8ef37c97091a42d821d82b4a04eae34ff4ffc707a6d2065da28f6a87528e7c456b411b6a8e0c7cb23e748a8521bfff9eb38a78fe"
	TestOperator3SharePoP13Operators  = "a023d47c30c14ee0c45a43876bc9eea4fafa9172037f27935d9845031e3c2431839e1fb1a32a5a89182ce2536c4f9c6c16189a3d567d10134692e642db1b8ec09cb34fae4da5f9a09c9ccede43ff13d7e4fe505e0702f2b4e0b8b8db6341be82"
	TestOperator4SharePoP13Operators  = "aded577cf5104b39e73720cddec6a228638b471409a9b8a346b20de0059937d9a39fc24463dbe9fd661d56789bbfb0b702f4b579f9e5161447ee108d7d0f7890f634867d7aa9d75e354fd3d3cfe6a45b641826d6f82c40cebcc1d9f60d459996"
	TestOperator5SharePoP13Operators  = "a64c5cc0ac6b04b08f90e0199bbe04bf04aeb044a2c773a551d81630f1af6ab0f58de96df780b45bf37b6cf1ebc09f9a12502b03c524b934f88d800006eafeb146bcfd4539d32c42e3874449433810c801f4eb72a5f3242f73bc321c50a08570"
	TestOperator6SharePoP13Operators  = "b817b0152ee65df71402d5d24ae218302e5574c32b3284a371bf713712296a17d60516d1aeb28600f2ab1d6be5c21b4b045c7149cff5b97f79eb29fde4e3ec3683b6a36629538cbfd0a8c2da756e3b8da701af0101e091505f02738a6789827a"
	TestOperator7SharePoP13Operators  = "88f9efc291aac1d47c78c472a13731e57f6b337e1315a5c1748277bad486f6ceae086624f2904b85b8e197c5087154c208d45524c81cf1257c507764b942fb24e684699be6780384fabfee2aa94103fa7dc2a44e711f6546f5ba0ff2b7d55e40"
	TestOperator8SharePoP13Operators  = "925ad12141c034bc427a7dd5d2eb35f59e0aa2b0fb4649a732e995cb5bac641de2a86c9746139e1159883bd57beb6a1d0beba982d22afde555df49627f9c2dcd3f310925370c9eeb0fb21340ed7f69c26895c15b313b965f349e67bfc5540091"
	TestOperator9SharePoP13Operators  = "939912895297b1868421dd1fe55ece7903176952ae2d37c9e0b4784912fe2d3e2a2ad93d0b46aadb576e802c7634a104113bec1c48fc2c73d120d10aa77d871e8474d5dcf46b31bfc21bd8beb6bce148cf7a21ce1be9bb6938307ef8b11a88fd"
	TestOperator10SharePoP13Operators = "b7490d91ebfc5abf44d1cb8aa387b41595a9b63d146207868f63e49dc98c2626bdad18391d600df0f7eb132201ee5b5913330b60d8b893c4e0135be64b8773a2ab5c23e84a024175f80bdc28c4afa5026021f2ae126e37a07a6a5e9db32a8eeb"
	TestOperator11SharePoP13Operators = "ab20b9270f35f6cad7158e965848ed1f27226580ebe28a38777674cba9ff7667d93ffe029c8f7943ec5aec1b83f2264b101fff8861a9b729f44c77199a8d651293d1a00f792fefb9c49f77a1752afb227dd2e5d9cc1ad09e9befa8fe1d513242"
	TestOperator12SharePoP13Operators = "b464a3c50017a81ec3e06100d1feadb48100839090d19fa7d02917f3bccd0be17409bb638f7be33e878efebe9301f830017cee5bae6c174a70226a761b087520548c306f6f5b4968fc5dbffaddd956475f68782721c1e5fb7278e8b630d3a385"
	TestOperator13SharePoP13Operators = "a6e5d588562d2a25525b914f8f48d4deeef88f31eadd39e0edae1062127fc01fe1a711c7de99f8be3dab9ed1b19949f51640453d93c05b4bb7719157eddec411329328fab1cd6b513a8ca8e2aaf59de7e1990be40c16f46028185a01cb2f6466"
)
