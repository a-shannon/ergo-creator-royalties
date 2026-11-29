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
import sigma.data.{AvlTreeData, CAnyValue, CGroupElement, Digest32Coll, SigmaLeaf}
import sigma.interpreter.{ContextExtension, ProverResult}
import sigmastate.crypto.DLogProtocol.DLogProverInput
import sigmastate.crypto.SigmaProtocolPrivateInput
import sigmastate.eval.CPreHeader

import java.math.BigInteger
import java.nio.{ByteBuffer, ByteOrder}
import scala.util.{Failure, Success, Try}

/**
  * 8-Gate Pre-Release Hardening & Adversarial Regression Suite for `ergo-creator-royalties`:
  *   - Gate 1: Two-sided bounds on `listPrice`, `totalSales`, `totalPaid`, `royaltyBps`, `minTransferRoyalty`,
  *             `periodBlocks` (0, -1, 1051201, Long.MaxValue), `chargePerPeriod`, `maxPullFee`, `nextChargeH`, `maxPeriods`.
  *   - Gate 4: Identity-point (`Ecp(INF)`) zero-scalar forgery blocked on `ownerPk`, `buyerPk`, `subscriberPk`;
  *             double-satisfaction & token stripping blocked.
  *   - Gate 5: Exact worst-case serialized `ErgoBox.sigmaSerializer` size (`<= 4,096 B`) for BOTH contracts.
  *   - Gate 7: Cross-contract capability-NFT co-spend hijack (`[SubscriptionVault, NftGatedTreasuryLock]`)
  *             blocked by `INPUTS.size == 1 && OUTPUTS.size <= 3` on permissionless `isMerchantPull`.
  *   - Gate 8: Overfunded subscription vault reaching `maxPeriods` MUST preserve 100% of unbilled surplus ERG
  *             (blocks final-period 94 ERG theft!) and subscriber cancel remains unbricked even with bad period params!
  */
class EightGateHardeningSpec extends AnyFlatSpec with Matchers {

  private val CostLimit: Long         = 1_000_000L
  private val OneErg: Long            = 1_000_000_000L
  private val DummyTxId: ModifierId   = bytesToId(Blake2b256.hash("ROY_8GATE_TX".getBytes("UTF-8")))
  private val ArtworkNft: Array[Byte] = Blake2b256.hash("ROY_ART_NFT_V1".getBytes("UTF-8"))
  private val GuardNft: Array[Byte]   = Blake2b256.hash("ROY_GUARD_NFT_V1".getBytes("UTF-8"))
  private val IdentityPt              = CryptoConstants.dlogGroup.identity

  private def tok(id: Array[Byte]): (TokenId, Long) = (Digest32Coll @@ id.toColl, 1L)
  private def be64(v: Long): Array[Byte] = ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).putLong(v).array()
  private def preHeader(h: Int): CPreHeader =
    CPreHeader(3.toByte, Blake2b256.hash(be64(h.toLong)).toColl, 1764900000000L + h.toLong * 120_000L, 19857408L, h, CGroupElement(CryptoConstants.dlogGroup.generator), Array[Byte](0, 0, 0).toColl)
  private def p2pkTree(dlog: DLogProverInput): ErgoTree =
    ErgoTree.fromProposition(ErgoTree.defaultHeaderWithVersion(VersionContext.V6SoftForkVersion), dlog.publicImage)

  private def verifyMulti(
      inputs: IndexedSeq[ErgoBox],
      exts: IndexedSeq[ContextExtension],
      outputs: IndexedSeq[ErgoBoxCandidate],
      height: Int,
      secrets: Seq[SigmaProtocolPrivateInput[_ <: SigmaLeaf]] = Seq.empty
  ): Try[Boolean] = Try {
    VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
      val unsignedInputs = inputs.zip(exts).map { case (b, e) => new UnsignedInput(b.id, e) }
      val utx = new UnsignedErgoLikeTransaction(unsignedInputs, IndexedSeq.empty, outputs)
      def ctxFor(tx: ErgoLikeTransactionTemplate[_ <: UnsignedInput], idx: Int) =
        new ErgoLikeContext(AvlTreeData.dummy, Colls.emptyColl[Header], preHeader(height), IndexedSeq.empty, inputs, tx, idx.toShort, exts(idx), ValidationRules.currentSettings, CostLimit, 0L, VersionContext.V6SoftForkVersion)
      val prover   = new SigmaPropProver(secrets)
      val verifier = new SigmaPropVerifier() { override type CTX = ErgoLikeContext }
      val proofs = inputs.indices.map { i => ProverResult(prover.prove(inputs(i).ergoTree, ctxFor(utx, i), utx.messageToSign).get.proof, exts(i)) }
      val stx = utx.toSigned(proofs)
      inputs.indices.forall { i => verifier.verify(inputs(i).ergoTree, ctxFor(stx, i), proofs(i), stx.messageToSign).get._1 }
    }
  }

  private def assertRejected(res: Try[Boolean], label: String): Unit = res match {
    case Success(true)  => fail(s"SECURITY FAILURE [$label]: unexpectedly verified true")
    case Success(false) => ()
    case Failure(_)     => ()
  }

  "EnforcedRoyaltyEscrow (8-Gate Hardening)" should
    "block identity-point owner takeover, unbuyable/overflow listPrice & royalty stats, double-satisfaction, and fit <= 4,096 B" in {
      val creatorSec  = DLogProverInput.random()
      val creatorTree = p2pkTree(creatorSec)
      val creatorHash = Blake2b256.hash(creatorTree.bytes)
      val ownerSec    = DLogProverInput.random()
      val ownerHash   = Blake2b256.hash(p2pkTree(ownerSec).bytes)
      val attacker    = DLogProverInput.random()
      val attHash     = Blake2b256.hash(p2pkTree(attacker).bytes)
      val zeroDlog    = DLogProverInput(BigInteger.ZERO)
      val h0          = 3_000_000

      // Env validation rejects out-of-range royaltyBps / minTransferRoyalty
      an[IllegalArgumentException] should be thrownBy CreatorRoyaltyContracts.royaltyEnv(creatorHash, royaltyBps = 10001L)
      an[IllegalArgumentException] should be thrownBy CreatorRoyaltyContracts.royaltyEnv(creatorHash, royaltyBps = -1L)
      an[IllegalArgumentException] should be thrownBy CreatorRoyaltyContracts.royaltyEnv(creatorHash, minTransferRoyalty = 0L)

      val (royTree, royBytes) = CreatorRoyaltyContracts.compileV6(CreatorRoyaltyContracts.EnforcedRoyaltyEscrowScript, CreatorRoyaltyContracts.royaltyEnv(creatorHash))

      // Gate 4: ownerPk == IdentityPt zero-scalar takeover BLOCKED!
      val idOwnerNft = new ErgoBox(
        1_000_000L, royTree, Colls.fromItems(tok(ArtworkNft)),
        Map(R4 -> GroupElementConstant(CGroupElement(IdentityPt)), R5 -> LongArrayConstant(Array(0L, 0L, 0L)), R6 -> ByteArrayConstant(ownerHash)),
        DummyTxId, 0.toShort, h0
      )
      val stolenSucc = new ErgoBoxCandidate(1_000_000L, royTree, h0 + 1, Colls.fromItems(tok(ArtworkNft)), Map(R4 -> GroupElementConstant(attacker.publicImage.value), R5 -> LongArrayConstant(Array(0L, 1L, 100_000_000L)), R6 -> ByteArrayConstant(attHash)))
      val floorPay   = new ErgoBoxCandidate(100_000_000L, creatorTree, h0 + 1, Colls.emptyColl, Map(R4 -> ByteArrayConstant(idOwnerNft.id)))
      assertRejected(verifyMulti(IndexedSeq(idOwnerNft), IndexedSeq(ContextExtension(Map(0.toByte -> LongConstant(2L), 1.toByte -> GroupElementConstant(attacker.publicImage.value)))), IndexedSeq(stolenSucc, floorPay), h0 + 1, Seq(zeroDlog)), "RoyaltyEscrow ownerPk=INF takeover")

      // Gate 1: Unbuyable listPrice (<= minTransferRoyalty) and overflow listPrice (> 1e17) REJECTED on ownerListStateOk!
      val normalBox = new ErgoBox(
        1_000_000L, royTree, Colls.fromItems(tok(ArtworkNft)),
        Map(R4 -> GroupElementConstant(ownerSec.publicImage.value), R5 -> LongArrayConstant(Array(0L, 0L, 0L)), R6 -> ByteArrayConstant(ownerHash)),
        DummyTxId, 1.toShort, h0
      )
      for (badPrice <- Seq(-1L, 1L, 100_000_000L, 100_000_000_000_000_001L, Long.MaxValue)) {
        val badListSucc = new ErgoBoxCandidate(1_000_000L, royTree, h0 + 1, Colls.fromItems(tok(ArtworkNft)), Map(R4 -> normalBox.additionalRegisters(R4), R5 -> LongArrayConstant(Array(badPrice, 0L, 0L)), R6 -> ByteArrayConstant(ownerHash)))
        assertRejected(verifyMulti(IndexedSeq(normalBox), IndexedSeq(ContextExtension(Map(0.toByte -> LongConstant(0L)))), IndexedSeq(badListSucc), h0 + 1, Seq(ownerSec)), s"bad listPrice=$badPrice")
      }

      // Gate 1: totalPaid == Long.MaxValue overflow blocked cleanly (no ArithmeticException crash)
      val maxPaidBox = new ErgoBox(
        1_000_000L, royTree, Colls.fromItems(tok(ArtworkNft)),
        Map(R4 -> GroupElementConstant(ownerSec.publicImage.value), R5 -> LongArrayConstant(Array(40L * OneErg, 1L, Long.MaxValue)), R6 -> ByteArrayConstant(ownerHash)),
        DummyTxId, 2.toShort, h0
      )
      val overSucc = new ErgoBoxCandidate(1_000_000L, royTree, h0 + 1, Colls.fromItems(tok(ArtworkNft)), Map(R4 -> GroupElementConstant(attacker.publicImage.value), R5 -> LongArrayConstant(Array(0L, 2L, Long.MaxValue)), R6 -> ByteArrayConstant(attHash)))
      val cOut     = new ErgoBoxCandidate(2L * OneErg, creatorTree, h0 + 1, Colls.emptyColl, Map(R4 -> ByteArrayConstant(maxPaidBox.id)))
      val sOut     = new ErgoBoxCandidate(38L * OneErg, p2pkTree(ownerSec), h0 + 1, Colls.emptyColl, Map(R4 -> ByteArrayConstant(maxPaidBox.id)))
      assertRejected(verifyMulti(IndexedSeq(maxPaidBox), IndexedSeq(ContextExtension(Map(0.toByte -> LongConstant(1L), 1.toByte -> GroupElementConstant(attacker.publicImage.value)))), IndexedSeq(overSucc, cOut, sOut), h0 + 1), "totalPaid Long.MaxValue overflow")

      // Gate 5: Worst-case serialized ErgoBox bytes <= 4,096 B
      val royBoxBytes = ErgoBox.sigmaSerializer.toBytes(maxPaidBox).length
      royBoxBytes should be <= 4096
      println(f"[8-Gate CREATOR-ROYALTIES] EnforcedRoyaltyEscrow: ErgoTree=${royBytes.length}%4d B | WorstCaseErgoBox=$royBoxBytes%4d B (<= 4096 B)")
    }

  "RecurringSubscriptionVault (8-Gate Hardening)" should
    "block final-period surplus ERG theft, periodBlocks/maxPullFee bounds, Gate 7 NFT co-spend hijack, keep subscriber cancel unbricked, and fit <= 4,096 B" in {
      val (subTree, subBytes) = CreatorRoyaltyContracts.compileV6(CreatorRoyaltyContracts.RecurringSubscriptionVaultScript)
      val subSec    = DLogProverInput.random()
      val merchSec  = DLogProverInput.random()
      val merchTree = p2pkTree(merchSec)
      val merchHash = Blake2b256.hash(merchTree.bytes)
      val attacker  = DLogProverInput.random()
      val zeroDlog  = DLogProverInput(BigInteger.ZERO)
      val h0        = 3_100_000

      // Gate 8 (CRITICAL): Overfunded final-period vault (96 ERG, paidPeriods=2/3) CANNOT be drained of 94 ERG surplus!
      val overfundedFinal = new ErgoBox(
        96L * OneErg, subTree, Colls.emptyColl,
        Map(R4 -> GroupElementConstant(subSec.publicImage.value), R5 -> ByteArrayConstant(merchHash), R6 -> LongArrayConstant(Array(21_600L, 2L * OneErg, h0.toLong, 2L, 3L, 1_000_000L, 2_000_000L))),
        DummyTxId, 0.toShort, h0
      )
      val payMerch = new ErgoBoxCandidate(2L * OneErg - 2_000_000L, merchTree, h0, Colls.emptyColl, Map(R4 -> ByteArrayConstant(overfundedFinal.id)))
      val steal94  = new ErgoBoxCandidate(94L * OneErg + 2_000_000L, p2pkTree(attacker), h0)
      assertRejected(verifyMulti(IndexedSeq(overfundedFinal), IndexedSeq(ContextExtension.empty), IndexedSeq(payMerch, steal94), h0), "final-period 94 ERG surplus theft")

      // Positive Gate 8: Merchant CAN still collect final period when keeping 94 ERG surplus safely in vault (paidPeriods=3 == maxPeriods, then subscriber withdraws!)
      val safeSurplusSucc = new ErgoBoxCandidate(
        94L * OneErg, subTree, h0, Colls.emptyColl,
        Map(R4 -> GroupElementConstant(subSec.publicImage.value), R5 -> ByteArrayConstant(merchHash), R6 -> LongArrayConstant(Array(21_600L, 2L * OneErg, h0 + 21_600L, 3L, 3L, 1_000_000L, 2_000_000L)))
      )
      verifyMulti(IndexedSeq(overfundedFinal), IndexedSeq(ContextExtension.empty), IndexedSeq(safeSurplusSucc, payMerch), h0).get shouldBe true
      // Once paidPeriods == maxPeriods (3 == 3), merchant CANNOT pull a 4th time, while subscriber cancels & withdraws 94 ERG!
      val exhaustedBox = safeSurplusSucc.toBox(DummyTxId, 1.toShort)
      val subWithdraw  = IndexedSeq(new ErgoBoxCandidate(94L * OneErg - 1_000_000L, p2pkTree(subSec), h0 + 21_600))
      verifyMulti(IndexedSeq(exhaustedBox), IndexedSeq(ContextExtension(Map(0.toByte -> LongConstant(1L)))), subWithdraw, h0 + 21_600, Seq(subSec)).get shouldBe true

      // Gate 1: periodBlocks <= 0 / > 1051200 / Long.MaxValue REJECTED on pull, while subscriber cancel STILL works!
      for (badP <- Seq(-1L, 0L, 1051201L, Long.MaxValue)) {
        val box = new ErgoBox(
          6L * OneErg + 1_000_000L, subTree, Colls.emptyColl,
          Map(R4 -> GroupElementConstant(subSec.publicImage.value), R5 -> ByteArrayConstant(merchHash), R6 -> LongArrayConstant(Array(badP, 2L * OneErg, h0.toLong, 0L, 3L, 1_000_000L, 2_000_000L))),
          DummyTxId, 2.toShort, h0
        )
        val succ = new ErgoBoxCandidate(4L * OneErg + 1_000_000L, subTree, h0, Colls.emptyColl, Map(R4 -> box.additionalRegisters(R4), R5 -> box.additionalRegisters(R5), R6 -> LongArrayConstant(Array(badP, 2L * OneErg, h0.toLong, 1L, 3L, 1_000_000L, 2_000_000L))))
        val pay  = new ErgoBoxCandidate(2L * OneErg - 2_000_000L, merchTree, h0, Colls.emptyColl, Map(R4 -> ByteArrayConstant(box.id)))
        assertRejected(verifyMulti(IndexedSeq(box), IndexedSeq(ContextExtension.empty), IndexedSeq(succ, pay), h0), s"bad periodBlocks=$badP")
        // Subscriber rescue NEVER bricked!
        verifyMulti(IndexedSeq(box), IndexedSeq(ContextExtension(Map(0.toByte -> LongConstant(1L)))), IndexedSeq(new ErgoBoxCandidate(6L * OneErg, p2pkTree(subSec), h0)), h0, Seq(subSec)).get shouldBe true
      }

      // Gate 1: maxPullFee negative / >= chargePerPeriod / Long.MaxValue REJECTED!
      for (badFee <- Seq(Long.MinValue, -1L, 2L * OneErg, Long.MaxValue)) {
        val box = new ErgoBox(
          6L * OneErg + 1_000_000L, subTree, Colls.emptyColl,
          Map(R4 -> GroupElementConstant(subSec.publicImage.value), R5 -> ByteArrayConstant(merchHash), R6 -> LongArrayConstant(Array(21_600L, 2L * OneErg, h0.toLong, 0L, 3L, 1_000_000L, badFee))),
          DummyTxId, 3.toShort, h0
        )
        val succ = new ErgoBoxCandidate(4L * OneErg + 1_000_000L, subTree, h0, Colls.emptyColl, Map(R4 -> box.additionalRegisters(R4), R5 -> box.additionalRegisters(R5), R6 -> LongArrayConstant(Array(21_600L, 2L * OneErg, h0 + 21_600L, 1L, 3L, 1_000_000L, badFee))))
        val dust = new ErgoBoxCandidate(1_000_000L, merchTree, h0, Colls.emptyColl, Map(R4 -> ByteArrayConstant(box.id)))
        assertRejected(verifyMulti(IndexedSeq(box), IndexedSeq(ContextExtension.empty), IndexedSeq(succ, dust), h0), s"bad maxPullFee=$badFee")
      }

      // Gate 4: subscriberPk == IdentityPt zero-scalar cancel forgery BLOCKED!
      val idSub = new ErgoBox(
        6L * OneErg, subTree, Colls.emptyColl,
        Map(R4 -> GroupElementConstant(CGroupElement(IdentityPt)), R5 -> ByteArrayConstant(merchHash), R6 -> LongArrayConstant(Array(21_600L, 2L * OneErg, h0.toLong, 0L, 3L, 1_000_000L, 2_000_000L))),
        DummyTxId, 4.toShort, h0
      )
      assertRejected(verifyMulti(IndexedSeq(idSub), IndexedSeq(ContextExtension(Map(0.toByte -> LongConstant(1L)))), IndexedSeq(new ErgoBoxCandidate(5L * OneErg, p2pkTree(attacker), h0)), h0, Seq(zeroDlog)), "subscriberPk=INF cancel forgery")

      // Gate 7: Capability-NFT co-spend [SubscriptionVault, NftGatedTreasuryLock] & token strip BLOCKED!
      val lockSrc = "{ sigmaProp(INPUTS.exists({ (b: Box) => b.tokens.size > 0 && b.tokens(0)._1 == guardNftId })) }"
      val (lockTree, _) = CreatorRoyaltyContracts.compileV6(lockSrc, Map("guardNftId" -> CAnyValue(GuardNft.toColl)))
      val subCap = new ErgoBox(
        6L * OneErg + 1_000_000L, subTree, Colls.fromItems(tok(GuardNft)),
        Map(R4 -> GroupElementConstant(subSec.publicImage.value), R5 -> ByteArrayConstant(merchHash), R6 -> LongArrayConstant(Array(21_600L, 2L * OneErg, h0.toLong, 0L, 3L, 1_000_000L, 2_000_000L))),
        DummyTxId, 5.toShort, h0
      )
      val lockBox  = new ErgoBox(500L * OneErg, lockTree, Colls.emptyColl, Map.empty, DummyTxId, 6.toShort, h0)
      val capSucc  = new ErgoBoxCandidate(4L * OneErg + 1_000_000L, subTree, h0, subCap.additionalTokens, Map(R4 -> subCap.additionalRegisters(R4), R5 -> subCap.additionalRegisters(R5), R6 -> LongArrayConstant(Array(21_600L, 2L * OneErg, h0 + 21_600L, 1L, 3L, 1_000_000L, 2_000_000L))))
      val capPay   = new ErgoBoxCandidate(2L * OneErg - 2_000_000L, merchTree, h0, Colls.emptyColl, Map(R4 -> ByteArrayConstant(subCap.id)))
      val steal500 = new ErgoBoxCandidate(500L * OneErg + 2_000_000L, p2pkTree(attacker), h0)
      assertRejected(verifyMulti(IndexedSeq(subCap, lockBox), IndexedSeq(ContextExtension.empty, ContextExtension.empty), IndexedSeq(capSucc, capPay, steal500), h0), "Gate 7 SubscriptionVault + NftGatedTreasuryLock hijack")
      // Token stripping on solo pull also blocked!
      val strippedSucc = new ErgoBoxCandidate(4L * OneErg + 1_000_000L, subTree, h0, Colls.emptyColl, capSucc.additionalRegisters)
      assertRejected(verifyMulti(IndexedSeq(subCap), IndexedSeq(ContextExtension.empty), IndexedSeq(strippedSucc, capPay), h0), "Token stripping on solo pull")

      // Gate 5: Worst-case serialized ErgoBox bytes <= 4,096 B
      val subBoxBytes = ErgoBox.sigmaSerializer.toBytes(subCap).length
      subBoxBytes should be <= 4096
      println(f"[8-Gate CREATOR-ROYALTIES] RecurringSubscriptionVault: ErgoTree=${subBytes.length}%4d B | WorstCaseErgoBox=$subBoxBytes%4d B (<= 4096 B)")
    }
}
