package fixtures

import (
	"github.com/ethereum/go-ethereum/common"
	spec "github.com/ssvlabs/dkg-spec"
)

// The fixture results are for this registration: the Hoodi chain and SSV contract, with the
// fixture owner and nonce.
var (
	TestChainID         = uint64(560048)
	TestContractAddress = [20]byte(common.HexToAddress("0x80b1D93D1b27d0C2f6Bf11F8A29337537De575d2"))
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
	TestOperator1SharePoP4Operators = "87a0cb3d3d20200628feb2727797da2886a33a887b48a54f17759550c45d74191a9268eb1f4b009762cd1f1480e1140d16bb3c706bf4328384f00913431ed5808635fd3ceb0221a971f9a3ee8ab66b5e75739efea78c5987267e6fdf8c6f7ebe"
	TestOperator2SharePoP4Operators = "927984bdfb8bf46d443ffbf500e10b5114e128d0e3fe1e208c126ca25330c2befc8bb4eb11cd010f478d7cb381b268320cb9b28fb9b760ba9d1965c7b678f3d3e3380f296db7bf32ad6c487257f5f5df5e44fc80ee40eca6d82dd7f8aae32ea8"
	TestOperator3SharePoP4Operators = "8985e321db9952256dece32d4da90a61b177f7fefdaa33ab95f8bbe969bdafedd393e8f5b9048b39844fba58b65d112e171ed9a1fa119787ad20abefdd84672542446326495aa97421009fd98d6f77572832bf13cb71d13065a9467ca0ca64fb"
	TestOperator4SharePoP4Operators = "91b5f83e71672e130f912c167243a6751e6999361806af211b8f2cf9fb864b6f7cb12c495207748ad59ec5f53950b70b09b0278dbc45eb58f4b95fd99a6201f77bd886b27fde117ae640fabb69a12ce916622ab9b0f324d5cdc2172b83e3d0a1"

	TestOperator1SharePoP7Operators = "97e876d291dbab3d0d80bc2d0a5d6d7803eb3a5684020318da8933b6022be1116d45c34b984fea7f9222c3c4213595c11688f06df830eeb82e2c48b958880f7d35a874cb325e99f09ac56838388790c11b35cf3a3021852684b7fd348319a9f3"
	TestOperator2SharePoP7Operators = "a6d0ffc11c710c9081d888cfb7444128f30759dc89006c2149bfa3ec5ac01e82e2525e98063740753e49a01857aae77407534a9209313d0a944a137a5487ddb1e035f3fda5f25c843e353dc3183a74dc2c2e2f4166ee0645d60e501771748d17"
	TestOperator3SharePoP7Operators = "b9e3bedfb0f86497a6651e55dce09014fe0aef1f13132042a2a2a8b5f178f094ba8149501d6575954135ad6d280cef66190871383adf2d4ce61265c0a8aebf2c46219b4445bc9745953931e2e4104140e6838cad4a29950b5656d4fdc55ad583"
	TestOperator4SharePoP7Operators = "b1863292cbe0ff90f24d303728e0348d5d95a396544a0860ba88de68614daf810245863aeaa87f01458baa60928682270e07dca470cca17cd099376b9492ae77db4b306524463dcac01486a844407473564979895ddec910d94606bb5b985727"
	TestOperator5SharePoP7Operators = "9738f6214b3240ba80cd76e0f187e79c8c6f312d739e8e7b018731a64f20a124003bd6a9720273ba6d6357d0deed54c80fa34009d3c701476a69c17ba6fc8e6207f4344fed9c42564608305f8d125e3b344bc8e93136acda0b77263954a0f268"
	TestOperator6SharePoP7Operators = "8e6f05e6bff0359d8b4d5438f9b5c79fe50535ad1e2b37e3b734cec09606b969f37c8414c665f8e3851e4e7b541b06b1045a304fcc0926e8ed259f8d6f3765da6cd73759da23d81425f27763b5cdd49c95f67d81d0d5ff64e413611b78fff1e9"
	TestOperator7SharePoP7Operators = "996e216b90aebd7feb424141493af71391901c8862ebb08b365226252ab39161fddbb3e0db2173e7e75cf10fe85bded80ef863ec4a3c198273f28316f8b18134066c1c1a2eba30373a267f298380288c90060448873ec6c592b6c192b348ebaf"

	TestOperator1SharePoP10Operators  = "aaa36e75bdf4f3a61a8dc939bd77437029940a73994c6ffeb8a651d1b1874f84da35c4b249086f6439b6fcd8097f0ae8183c84f06a30ebdb9c6bae40369a728a3819581814e458403963698d7ef54897d845cf61e0b2cd94294e2edfa970e412"
	TestOperator2SharePoP10Operators  = "b70f68876de2b8d9af51dd1006ec63b900568e688a52d6e1db5172a1baa8426fba7e645b7108c538d81a0ed79e19f92903a0d7d6809a48111dcc0b2aaeebd4d78fbf418ae26c70dbe5c533306ef7417aa4aaaec04a33ffb808ee31f814906aa9"
	TestOperator3SharePoP10Operators  = "8d4301acb80381e53d521a416d2d89f243df7f0353326a9010fa02aea565fb8e279c0f68c19706649a1082842a65a6410fced3ecdc6ee0a33d5df1bc9742a8b7ae7d8cbc289f4e7555dd96f791e0344796b1a631453a384b57ff3c7d1fc34974"
	TestOperator4SharePoP10Operators  = "b8393368b183faf9fbd06279db60c1313bcbba7a190ae698cb57ae7b60bd000bd984a36c8866b9dc5b6fc72b0547babc1551bf09523776fbcf8ea689e84a2a43836d96e9c64b9b4137348b2ceaa3bec0363621020b53888f8a8aba9db86c342e"
	TestOperator5SharePoP10Operators  = "90f2df91c083d2d16bd989fdf0969d24855cf14c8b3ca618ba6903d69362a0a2a048ae561d3f5e4b5fed0bd35857cb8b19f6b0be1ae58157b48bc2b453ae698b6df39dc3cc28c2e75127c16dfe2a4ec59d8f0dab66ddabe8803ffc8230559c6f"
	TestOperator6SharePoP10Operators  = "8102cbdc0fc4d0f475c7bb29099b3b67dccb2a9afb8cbc9e9dbdc85403dcdfd57e32ee1100204b309cb5ca21489c8a2812efa7193d8d979feb3a6f65397bdef893ccee2ff0482076473a85db73e3c393e929286f0aabac286f73451fa4fe0051"
	TestOperator7SharePoP10Operators  = "94d29dda4722c0187597582b73f297fe87e66c351d817e97ed76e7199fa3599985c904d39b662003f1615f8a26a0ba8903f4410ea1ff51bf6d6e2395eb58eb1a584c2b5854ed735df93aea2d9570294103e7c058b1afbed6a5b111d7acd1e3b5"
	TestOperator8SharePoP10Operators  = "8fae544a102f8b11868faedea7f4846a91bdd4de703b4a0cb9079543e9714ef0dab64a4dc73cfe92afd0401e74f0558a116e3aec5baac58ba74136696bcca4a9e8dbd6b28c1971748e32bf352fa9dd38b850854fc6e4d2b396e221ce11476622"
	TestOperator9SharePoP10Operators  = "8b66b2041e0aa1b8ee9bc8dcfe4bdb65be1ea5a61e00408af5f5c51785407343fcb16f2c5a9883682adef3a750f79f450ef42ef1e710e58358a98a992c4a90c65a90d987e00cf3d470c250e090c7f6d7984c84517b5fff57f7a35e667d98e338"
	TestOperator10SharePoP10Operators = "8fdffefed710efa79fdb4b72ebc94d843ddb4448af843bb886a2674bd8b316d291bee6e7507fe21e95372925f44b929e157eb680d7e5dbf683f0f49885f158d119b0e0314b8f02000871cf41c0fb2ad0dd56452e5543e74dccab01b010f598e8"

	TestOperator1SharePoP13Operators  = "a8504fe874738211d6ce8631e757e486464aebe35cf6c2acc72b89f66c46bcd84ae7586649be09324a248bdf35725c55113b5049b0cd50762b796fe8290ebd70478db39d7d677157df0d417741214596e903095a8d6ba3125e4e5d33b51e8003"
	TestOperator2SharePoP13Operators  = "a642ef1e780d905c7d4366da35a261ccde9c41f111503f2b948c2e48006c784362b93105174acc492860c9380348e49018b665637aaf37c374a5edab520c364933965fa4d8329a03ae33853c96e14d072b3773ffd48b1109c5ea038118c196ca"
	TestOperator3SharePoP13Operators  = "850a5dd81bffb85f12522837b9df8bd99332f14a49cb8d8569ae4094f6f7a560d7687c41b81bf2688549315461509d6617e2ee62564bbfa9342c8910dc71bad44da527799a6f75c324b234d1006023c9983db6916070892a58bfef313260c055"
	TestOperator4SharePoP13Operators  = "89525ea565f9b86a92bb7501b2432223a658a8784a932165bfb100b5f472575007f9e60b80a0ea0b1692d2faa2d737c708f4647ec9806fea9289ad6c179acc469b132741110f60793fe6acb189d44cabe1029043690702be4620c3637683265e"
	TestOperator5SharePoP13Operators  = "96dc4208a749dc5298c4c520fa20f172bd04719fbcedf68d2945a647a365caa1129d559793e3afdb98adad5d8d3cadd50686d6046eeb8c0f193fbaa44f46fd516f1ec514b4c599648e4fd611052a7d590b1f949a4b8e617a008280ae3cd26c57"
	TestOperator6SharePoP13Operators  = "b95bbb7cedfb0b0aaec91fb3569f2705c7aa46e73248ab23fe6b83238d60809c6675f4df4b3ce7b600d6469337ab70550cee21199cb325ae5bc65b94ae978c54423c547a0cda60021cc280db7f4d5c5b17e7c4a82c560bac87afed91f3c2da78"
	TestOperator7SharePoP13Operators  = "b02af423f295fa890c375be479c78c67d6ecf0dfcfba7eb8155fc5f51f231d2ecb5a03b3557b161e5c51ca3f77880775110a619208373af492ac7a2bc3d49c7f43372f129c0cb2cd29621a8725c932a5b2adcbc0712f9372fef4081f94405854"
	TestOperator8SharePoP13Operators  = "947176820a7a2275c785b658e2360d52a02fb889a52b3aa07ed0e68c5545ce7c688617c85a15ed7939273394292de7350e30030bd0a99bcf6c9776de330155f6b0d5561a98bce12d07dd41eafa148a4e8a100807bcbf55c7b4fbb227ed22c697"
	TestOperator9SharePoP13Operators  = "b7e53c6eca77351f684ca3a227229f05f84fc1016581921a7e1d80128be699c92c2568fd28415776636d1bd1574aac0d10b3a7084ce2739826f789de4892527a0cf0ff58c501df577a9ba545317a11e0e81df01687569bdf0d3ef8d79b9f64cc"
	TestOperator10SharePoP13Operators = "a78e54d6fbc795616b0bcb8da91eed46a2ba71d29db4cb7ceca5e4d0f9c057d5cb7dbab5932703eba15f50dd832ef667023be239540c3c4bdbaab9530513358dffc53dd317329947201ec1ab3a10d042f9ffc78584b5e91ba237a554a123e316"
	TestOperator11SharePoP13Operators = "97291fcf06df9919f38507eac228b9a8a1eb1794ee95bd545206d5cf3a8d1fad2e1885960617d684fa1fd1df400c4db30f7f3d6b62b7661c48049f65de67dc01a82658d9431631a8cd324b75f22a7acfad3d8ce91b8dabe5aa7c6852049336ad"
	TestOperator12SharePoP13Operators = "88f0cae2b4ac36d84219d6d6d8f55b779360a4bd9c9e230b3fe6e0f1f59ccd5314a9d87d297cc254bf894e5f916f394e06f37fe93fe0a306fbf7019dc4f4892cdd1b5f5102c098185cdf5d9c22108c8edd35c06ef37cc847efa9b6472835ccf6"
	TestOperator13SharePoP13Operators = "846fd41ae7af57f1c75e627b9b7e5462d1314efff1fa7f1c4a0722d20a810094e35db239e64f2cac0ae05f5a4908244a06994ed9bb5025afe1ce230912ce90740b5e5535c648ead954fbe78d87654422b2e29379aebd3419cd6286552cabc553"
)
