package ergo.royalties

import org.ergoplatform.ErgoBox.{R4, R5, R6, TokenId}
import org.ergoplatform._
import org.ergoplatform.validation.ValidationRules
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers
import scorex.crypto.hash.Blake2b256
import scorex.util.{ModifierId, bytesToId}
import sigma.Extensions.ArrayOps
import sigma.{Colls, Header, VersionContext}
import sigma.ast._
import sigma.crypto.CryptoConstants
import sigma.data.{AvlTreeData, CGroupElement, Digest32Coll, SigmaLeaf}
import sigma.interpreter.{ContextExtension, ProverResult}
import sigmastate.crypto.DLogProtocol.DLogProverInput
import sigmastate.crypto.SigmaProtocolPrivateInput
import sigmastate.eval.CPreHeader

import java.nio.{ByteBuffer, ByteOrder}
import scala.util.{Failure, Success, Try}

class CreatorRoyaltiesSpec extends AnyFlatSpec with Matchers {

  private val CostLimit: Long       = 1_000_000L
  private val OneErg: Long          = 1_000_000_000L
  private val DummyTxId: ModifierId = bytesToId(Blake2b256.hash("ROYALTY_DUMMY_TX".getBytes("UTF-8")))
  private val ArtworkNft: Array[Byte] = Blake2b256.hash("ERGO_GENESIS_ARTWORK_NFT_001".getBytes("UTF-8"))

  private def tok(id: Array[Byte]): (TokenId, Long) = (Digest32Coll @@ id.toColl, 1L)
  private def be64(v: Long): Array[Byte] = ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).putLong(v).array()

  private def preHeader(h: Int): CPreHeader =
    CPreHeader(
      version = 3.toByte,
      parentId = Blake2b256.hash(be64(h.toLong)).toColl,
      timestamp = 1764900000000L + h.toLong * 120_000L,
      nBits = 19857408L,
      height = h,
      minerPk = CGroupElement(CryptoConstants.dlogGroup.generator),
      votes = Array[Byte](0, 0, 0).toColl
    )

  private def p2pkTree(dlog: DLogProverInput): ErgoTree =
    ErgoTree.fromProposition(
      ErgoTree.defaultHeaderWithVersion(VersionContext.V6SoftForkVersion),
      dlog.publicImage
    )

  private def verifySpend(
      inputBox: ErgoBox,
      outputs: IndexedSeq[ErgoBoxCandidate],
      height: Int,
      ext: ContextExtension = ContextExtension.empty,
      secrets: Seq[SigmaProtocolPrivateInput[_ <: SigmaLeaf]] = Seq.empty
  ): Try[(Boolean, Long, Int)] = Try {
    VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
      val utx = new UnsignedErgoLikeTransaction(
        IndexedSeq(new UnsignedInput(inputBox.id, ext)),
        IndexedSeq.empty,
        outputs
      )
      def ctxFor(tx: ErgoLikeTransactionTemplate[_ <: UnsignedInput]) =
        new ErgoLikeContext(
          AvlTreeData.dummy,
          Colls.emptyColl[Header],
          preHeader(height),
          IndexedSeq.empty,
          IndexedSeq(inputBox),
          tx,
          0,
          ext,
          ValidationRules.currentSettings,
          CostLimit,
          0L,
          VersionContext.V6SoftForkVersion
        )
      val prover     = new SigmaPropProver(secrets)
      val verifier   = new SigmaPropVerifier() { override type CTX = ErgoLikeContext }
      val pres       = prover.prove(inputBox.ergoTree, ctxFor(utx), utx.messageToSign).get
      val pr         = ProverResult(pres.proof, ext)
      val stx        = utx.toSigned(IndexedSeq(pr))
      val (ok, cost) = verifier.verify(inputBox.ergoTree, ctxFor(stx), pr, stx.messageToSign).get
      (ok, cost, pres.proof.length)
    }
  }

  private def assertRejected(res: Try[(Boolean, Long, Int)], label: String): Unit = res match {
    case Success((true, cost, _)) => fail(s"SECURITY FAILURE [$label]: unexpectedly verified true (cost=$cost)")
    case Success((false, _, _))   => ()
    case Failure(_)               => ()
  }

  // =================================================================================================
  // SUITE 1: EnforcedRoyaltyEscrow — Self-Propagating Unbypassable NFT Royalty Covenant
  // =================================================================================================
  "EnforcedRoyaltyEscrow (Unbypassable NFT Royalty Covenant)" should
    "list NFT, settle permissionless sale paying 5% royalty to creator, block zero-royalty bypass & covenant escape, and enforce floor royalty on P2P transfer" in {
      println("\n=== 1. ENFORCED ROYALTY ESCROW (Self-Propagating 5% NFT Royalty Covenant) ===")
      val creatorSec  = DLogProverInput.random()
      val creatorTree = p2pkTree(creatorSec)
      val creatorHash = Blake2b256.hash(creatorTree.bytes)
      val sellerSec   = DLogProverInput.random()
      val sellerTree  = p2pkTree(sellerSec)
      val sellerHash  = Blake2b256.hash(sellerTree.bytes)
      val buyerSec    = DLogProverInput.random()
      val buyerTree   = p2pkTree(buyerSec)
      val buyerHash   = Blake2b256.hash(buyerTree.bytes)

      val royaltyBps  = 500L // 5.00%
      val floorRoy    = 100_000_000L // 0.1 ERG anti-wash-transfer floor
      val (tree, bytes) = CreatorRoyaltyContracts.compileV6(
        CreatorRoyaltyContracts.EnforcedRoyaltyEscrowScript,
        CreatorRoyaltyContracts.royaltyEnv(creatorHash, royaltyBps, floorRoy)
      )
      bytes.length should be < 4096

      val h0         = 3_000_000
      val carrierErg = 1_000_000L
      val nftBox0 = new ErgoBox(
        carrierErg, tree, Colls.fromItems(tok(ArtworkNft)),
        Map(
          R4 -> GroupElementConstant(sellerSec.publicImage.value),
          R5 -> LongArrayConstant(Array(0L, 0L, 0L)),
          R6 -> ByteArrayConstant(sellerHash)
        ),
        DummyTxId, 0.toShort, h0
      )

      // 1) Seller lists NFT for 40 ERG (mode == 0L)
      val listPrice = 40L * OneErg
      val listedCand = new ErgoBoxCandidate(
        carrierErg, tree, h0 + 1, Colls.fromItems(tok(ArtworkNft)),
        Map(R4 -> GroupElementConstant(sellerSec.publicImage.value), R5 -> LongArrayConstant(Array(listPrice, 0L, 0L)), R6 -> ByteArrayConstant(sellerHash))
      )
      val (okList, costList, _) = verifySpend(nftBox0, IndexedSeq(listedCand), h0 + 1, ContextExtension(Map(0.toByte -> LongConstant(0L))), Seq(sellerSec)).get
      okList shouldBe true
      println(f"[RoyaltyEscrow Owner List 40 ERG]   ErgoTree=${bytes.length}%4d B | BlockCost=$costList%4d (${costList / 10000.0}%.2f%% of 1M)")

      val listedBox = listedCand.toBox(DummyTxId, 0.toShort)

      // 2) Buyer buys listed NFT permissionlessly (mode == 1L, 0 seller sig!) -> 2 ERG (5%) to Creator + 38 ERG to Seller!
      val royaltyDue = 2L * OneErg
      val sellerDue  = 38L * OneErg
      val nextNftCand = new ErgoBoxCandidate(
        carrierErg, tree, h0 + 2, Colls.fromItems(tok(ArtworkNft)),
        Map(R4 -> GroupElementConstant(buyerSec.publicImage.value), R5 -> LongArrayConstant(Array(0L, 1L, royaltyDue)), R6 -> ByteArrayConstant(buyerHash))
      )
      val creatorOut = new ErgoBoxCandidate(royaltyDue, creatorTree, h0 + 2, Colls.emptyColl, Map(R4 -> ByteArrayConstant(listedBox.id)))
      val sellerOut  = new ErgoBoxCandidate(sellerDue, sellerTree, h0 + 2, Colls.emptyColl, Map(R4 -> ByteArrayConstant(listedBox.id)))
      val extBuy = ContextExtension(Map(0.toByte -> LongConstant(1L), 1.toByte -> GroupElementConstant(buyerSec.publicImage.value)))

      val (okBuy, costBuy, pfBuy) = verifySpend(listedBox, IndexedSeq(nextNftCand, creatorOut, sellerOut), h0 + 2, extBuy).get
      okBuy shouldBe true
      pfBuy shouldBe 0
      println(f"[RoyaltyEscrow 0-Sig Sale + 5%% Fee] Proof=${pfBuy}%2d B | BlockCost=$costBuy%4d (${costBuy / 10000.0}%.2f%% of 1M)")

      // NEGATIVE 1: Rogue zero-royalty marketplace tries to strip the NFT out of the covenant to buyer's P2PK -> REJECTED!
      val escapedNft = new ErgoBoxCandidate(carrierErg, buyerTree, h0 + 2, Colls.fromItems(tok(ArtworkNft)))
      assertRejected(verifySpend(listedBox, IndexedSeq(escapedNft, creatorOut, sellerOut), h0 + 2, extBuy), "NFT covenant escape")

      // NEGATIVE 2: Buyer skims 1 nanoERG from creator's 5% royalty -> REJECTED!
      val shortCreator = new ErgoBoxCandidate(royaltyDue - 1L, creatorTree, h0 + 2, Colls.emptyColl, Map(R4 -> ByteArrayConstant(listedBox.id)))
      assertRejected(verifySpend(listedBox, IndexedSeq(nextNftCand, shortCreator, sellerOut), h0 + 2, extBuy), "1-nanoERG creator royalty skim")

      // 3) Buyer (new owner!) does a direct P2P transfer (mode == 2L) -> MUST pay minTransferRoyalty (0.1 ERG) floor!
      val soldBox   = nextNftCand.toBox(DummyTxId, 0.toShort)
      val friendSec = DLogProverInput.random()
      val friendH   = Blake2b256.hash(p2pkTree(friendSec).bytes)
      val p2pNext = new ErgoBoxCandidate(
        carrierErg, tree, h0 + 5, Colls.fromItems(tok(ArtworkNft)),
        Map(R4 -> GroupElementConstant(friendSec.publicImage.value), R5 -> LongArrayConstant(Array(0L, 2L, royaltyDue + floorRoy)), R6 -> ByteArrayConstant(friendH))
      )
      val floorOut = new ErgoBoxCandidate(floorRoy, creatorTree, h0 + 5, Colls.emptyColl, Map(R4 -> ByteArrayConstant(soldBox.id)))
      val extP2P   = ContextExtension(Map(0.toByte -> LongConstant(2L), 1.toByte -> GroupElementConstant(friendSec.publicImage.value)))
      val (okP2P, costP2P, _) = verifySpend(soldBox, IndexedSeq(p2pNext, floorOut), h0 + 5, extP2P, Seq(buyerSec)).get
      okP2P shouldBe true
      println(f"[RoyaltyEscrow P2P Floor Transfer]  Floor=0.1 ERG | BlockCost=$costP2P%4d (${costP2P / 10000.0}%.2f%% of 1M)")

      // NEGATIVE 3: Wash-transfer attempting 0 royalty -> REJECTED!
      val zeroRoyOut = new ErgoBoxCandidate(floorRoy - 1L, creatorTree, h0 + 5, Colls.emptyColl, Map(R4 -> ByteArrayConstant(soldBox.id)))
      assertRejected(verifySpend(soldBox, IndexedSeq(p2pNext, zeroRoyOut), h0 + 5, extP2P, Seq(buyerSec)), "0-royalty wash transfer")
    }

  // =================================================================================================
  // SUITE 2: RecurringSubscriptionVault — Safe Pull-Based Recurring Billing (Zero Unlimited Approvals)
  // =================================================================================================
  "RecurringSubscriptionVault (Safe Pull-Based Recurring SaaS Billing)" should
    "let merchant pull strictly 1 period on schedule with 0 subscriber sigs, block early/double pulls, allow instant subscriber cancel, and close cleanly on final month" in {
      println("\n=== 2. RECURRING SUBSCRIPTION VAULT (Safe Pull-Based SaaS Billing) ===")
      val (tree, bytes) = CreatorRoyaltyContracts.compileV6(CreatorRoyaltyContracts.RecurringSubscriptionVaultScript)
      bytes.length should be < 4096

      val subSec       = DLogProverInput.random()
      val subTree      = p2pkTree(subSec)
      val merchSec     = DLogProverInput.random()
      val merchTree    = p2pkTree(merchSec)
      val merchHash    = Blake2b256.hash(merchTree.bytes)

      val h0           = 3_100_000
      val periodBlocks = 21_600L // ~30 days on Ergo
      val charge       = 2L * OneErg // 2 ERG / month
      val maxPeriods   = 3L
      val minCarrier   = 1_000_000L
      val maxPullFee   = 2_000_000L

      // Subscriber deposits 3 months (6 ERG) + 0.001 ERG carrier
      val subBox0 = new ErgoBox(
        6L * OneErg + minCarrier, tree, Colls.emptyColl,
        Map(
          R4 -> GroupElementConstant(subSec.publicImage.value),
          R5 -> ByteArrayConstant(merchHash),
          R6 -> LongArrayConstant(Array(periodBlocks, charge, h0.toLong, 0L, maxPeriods, minCarrier, maxPullFee))
        ),
        DummyTxId, 0.toShort, h0
      )

      // 1) Month #1 Merchant Pull (0 context vars, 0 subscriber signatures!)
      val succM1 = new ErgoBoxCandidate(
        subBox0.value - charge, tree, h0, Colls.emptyColl,
        Map(
          R4 -> GroupElementConstant(subSec.publicImage.value),
          R5 -> ByteArrayConstant(merchHash),
          R6 -> LongArrayConstant(Array(periodBlocks, charge, h0 + periodBlocks, 1L, maxPeriods, minCarrier, maxPullFee))
        )
      )
      val payM1 = new ErgoBoxCandidate(charge - maxPullFee, merchTree, h0, Colls.emptyColl, Map(R4 -> ByteArrayConstant(subBox0.id)))
      val (okM1, costM1, pfM1) = verifySpend(subBox0, IndexedSeq(succM1, payM1), h0).get
      okM1 shouldBe true
      pfM1 shouldBe 0
      println(f"[SubscriptionVault Month #1 Pull]   ErgoTree=${bytes.length}%4d B | Proof=${pfM1}%2d B (0-sig!) | BlockCost=$costM1%4d (${costM1 / 10000.0}%.2f%% of 1M)")

      val subBox1 = succM1.toBox(DummyTxId, 0.toShort)

      // NEGATIVE 1: Greedy merchant tries to pull Month #2 ONE BLOCK EARLY -> REJECTED!
      val earlySucc = new ErgoBoxCandidate(
        subBox1.value - charge, tree, (h0 + periodBlocks - 1L).toInt, Colls.emptyColl,
        Map(R4 -> GroupElementConstant(subSec.publicImage.value), R5 -> ByteArrayConstant(merchHash), R6 -> LongArrayConstant(Array(periodBlocks, charge, h0 + 2L * periodBlocks, 2L, maxPeriods, minCarrier, maxPullFee)))
      )
      val earlyPay = new ErgoBoxCandidate(charge - maxPullFee, merchTree, (h0 + periodBlocks - 1L).toInt, Colls.emptyColl, Map(R4 -> ByteArrayConstant(subBox1.id)))
      assertRejected(verifySpend(subBox1, IndexedSeq(earlySucc, earlyPay), (h0 + periodBlocks - 1L).toInt), "Merchant pulls 1 block early")

      // NEGATIVE 2: Compromised merchant tries to drain 2 months (4 ERG) at once when Month #2 is due -> REJECTED!
      val drainSucc = new ErgoBoxCandidate(
        subBox1.value - 2L * charge, tree, (h0 + periodBlocks).toInt, Colls.emptyColl,
        Map(R4 -> GroupElementConstant(subSec.publicImage.value), R5 -> ByteArrayConstant(merchHash), R6 -> LongArrayConstant(Array(periodBlocks, charge, h0 + 2L * periodBlocks, 2L, maxPeriods, minCarrier, maxPullFee)))
      )
      val drainPay = new ErgoBoxCandidate(2L * charge - maxPullFee, merchTree, (h0 + periodBlocks).toInt, Colls.emptyColl, Map(R4 -> ByteArrayConstant(subBox1.id)))
      assertRejected(verifySpend(subBox1, IndexedSeq(drainSucc, drainPay), (h0 + periodBlocks).toInt), "Merchant over-drains 2 months at once")

      // 2) Instant Subscriber Cancel at ANY block -> recovers 100% of remaining 4.001 ERG!
      val cancelOut = new ErgoBoxCandidate(subBox1.value - 1_000_000L, subTree, h0 + 500)
      val (okCan, costCan, _) = verifySpend(subBox1, IndexedSeq(cancelOut), h0 + 500, ContextExtension(Map(0.toByte -> LongConstant(1L))), Seq(subSec)).get
      okCan shouldBe true
      println(f"[SubscriptionVault Instant Cancel]  Recovered=4.000 ERG | BlockCost=$costCan%4d (${costCan / 10000.0}%.2f%% of 1M)")

      // 3) Final Month #3 Clean Vault Closure (0 leftover dust!)
      val finalBox = new ErgoBox(
        charge, tree, Colls.emptyColl,
        Map(R4 -> GroupElementConstant(subSec.publicImage.value), R5 -> ByteArrayConstant(merchHash), R6 -> LongArrayConstant(Array(periodBlocks, charge, h0 + 2L * periodBlocks, 2L, maxPeriods, minCarrier, maxPullFee))),
        DummyTxId, 0.toShort, (h0 + 2L * periodBlocks).toInt
      )
      val finalPay = new ErgoBoxCandidate(charge - maxPullFee, merchTree, (h0 + 2L * periodBlocks).toInt, Colls.emptyColl, Map(R4 -> ByteArrayConstant(finalBox.id)))
      val (okFin, costFin, pfFin) = verifySpend(finalBox, IndexedSeq(finalPay), (h0 + 2L * periodBlocks).toInt).get
      okFin shouldBe true
      pfFin shouldBe 0
      println(f"[SubscriptionVault Final Close]     Proof=${pfFin}%2d B (0-sig!) | BlockCost=$costFin%4d (${costFin / 10000.0}%.2f%% of 1M)")
    }
}
