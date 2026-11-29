package ergo.royalties

import org.ergoplatform.ErgoAddressEncoder
import sigma.Extensions.ArrayOps
import sigma.VersionContext
import sigma.ast.ErgoTree
import sigma.ast.syntax._
import sigma.compiler.SigmaCompiler
import sigma.compiler.ir.CompiletimeIRContext
import sigma.data.CAnyValue
import sigma.serialization.ErgoTreeSerializer
import sigmastate.interpreter.Interpreter.ScriptEnv

/**
  * Unbypassable NFT Creator Royalties & Safe Pull-Based Recurring Subscriptions on Ergo Sigma v6 (`treeVersion = 3`).
  *
  * Two plain-purpose reference contracts:
  *   1. `EnforcedRoyaltyEscrowScript`:
  *        Self-propagating NFT royalty covenant. The NFT (`tokens(0)`) can NEVER escape the covenant script:
  *        - Owner can list, update price, or delist (`mode == 0L`, `proveDlog(ownerPk)`).
  *        - Any buyer or marketplace can fill a listed NFT (`mode == 1L`, 0 seller sig!) ONLY if the exact
  *          `max(listPrice * royaltyBps / 10000, minTransferRoyalty)` is paid to `creatorPayHash` (`OUTPUTS(1)`)
  *          and `listPrice - royaltyDue` is paid to `sellerPayHash` (`OUTPUTS(2)`), both bound to `SELF.id`!
  *        - Direct P2P transfers (`mode == 2L`) enforce `minTransferRoyalty`, neutralizing 0-price wash evasion!
  *   2. `RecurringSubscriptionVaultScript`:
  *        Safe pull-based Web3 SaaS / newsletter / API subscription vault with ZERO unlimited wallet approvals:
  *        - Subscriber isolates a fixed ERG budget inside the vault.
  *        - Once `HEIGHT >= nextChargeHeight`, merchant/keeper pulls strictly ONE period (`chargePerPeriod`)
  *          with 0 subscriber signatures and MUST advance `nextChargeHeight += periodBlocks`.
  *        - Subscriber can cancel instantaneously at any block (`proveDlog(subscriberPk)`) to recover 100% of
  *          unbilled funds!
  */
object CreatorRoyaltyContracts {

  def compileV6(source: String, env: ScriptEnv = Map.empty): (ErgoTree, Array[Byte]) = this.synchronized {
    VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
      implicit val IR: CompiletimeIRContext = new CompiletimeIRContext
      val compiler = SigmaCompiler(ErgoAddressEncoder.MainnetNetworkPrefix)
      val compiled = compiler.compile(env, source)
      val prop     = compiled.buildTree.asSigmaProp
      val header   = ErgoTree.headerWithVersion(ErgoTree.ConstantSegregationHeader, VersionContext.V6SoftForkVersion)
      val tree     = ErgoTree.fromProposition(header, prop)
      val bytes    = ErgoTreeSerializer.DefaultSerializer.serializeErgoTree(tree)
      (tree, bytes)
    }
  }

  def p2sAddress(tree: ErgoTree, mainnet: Boolean): String = {
    val prefix = if (mainnet) ErgoAddressEncoder.MainnetNetworkPrefix else ErgoAddressEncoder.TestnetNetworkPrefix
    ErgoAddressEncoder(prefix).fromProposition(tree).get.toString
  }

  // =================================================================================================
  // 1. ENFORCED ROYALTY ESCROW (Self-Propagating Unbypassable NFT Royalty Covenant)
  // =================================================================================================
  val EnforcedRoyaltyEscrowScript: String =
    """{
      |  // tokens(0): (nftId, 1L) — permanently bound inside this royalty covenant!
      |  // R4: GroupElement — current `ownerPk` (non-identity secp256k1 point)
      |  // R5: Coll(listPrice, totalSales, totalRoyaltiesPaid)  (listPrice == 0L means not listed)
      |  // R6: Coll[Byte] — `sellerPayHash` = blake2b256(ownerPropBytes)
      |  val hasNft        = SELF.tokens.size == 1 && SELF.tokens(0)._2 == 1L
      |  val ownerPk       = SELF.R4[GroupElement].get
      |  val st            = SELF.R5[Coll[Long]].get
      |  val sellerPayHash = SELF.R6[Coll[Byte]].get
      |  val identityPt    = groupGenerator.exp(0.toBigInt)
      |
      |  val stateOk =
      |    hasNft && st.size == 3 && sellerPayHash.size == 32 &&
      |    ownerPk != identityPt &&
      |    OUTPUTS.size >= 1
      |  val listPrice     = if (stateOk) st(0) else 0L
      |  val totalSales    = if (stateOk) st(1) else 0L
      |  val totalPaid     = if (stateOk) st(2) else 0L
      |  val statsOk       = totalSales >= 0L && totalSales < 9223372036854775807L && totalPaid >= 0L
      |  val paramsOk      = royaltyBps >= 0L && royaltyBps <= 10000L && minTransferRoyalty >= 1000000L && minTransferRoyalty <= 1000000000000000L
      |
      |  val succ          = OUTPUTS(0)
      |  val singleNftInTx = INPUTS.filter({ (b: Box) => b.propositionBytes == SELF.propositionBytes }).size == 1
      |  val covenantPreserved =
      |    stateOk && statsOk && paramsOk && singleNftInTx &&
      |    succ.propositionBytes == SELF.propositionBytes &&
      |    succ.tokens == SELF.tokens &&
      |    succ.value >= SELF.value &&
      |    succ.R4[GroupElement].isDefined &&
      |    succ.R5[Coll[Long]].isDefined &&
      |    succ.R6[Coll[Byte]].isDefined
      |
      |  val mode    = getVar[Long](0).getOrElse(0L)
      |  val buyerPk = getVar[GroupElement](1).getOrElse(identityPt)
      |
      |  // Branch 0: Owner lists, updates price, or delists (cannot alter sale counters, set unbuyable/overflow price, or escape covenant!)
      |  val ownerListStateOk = if (covenantPreserved && mode == 0L) {
      |    val nextSt = succ.R5[Coll[Long]].get
      |    val nextPh = succ.R6[Coll[Byte]].get
      |    succ.R4[GroupElement].get == ownerPk &&
      |    nextSt.size == 3 &&
      |    (nextSt(0) == 0L || (nextSt(0) > minTransferRoyalty && nextSt(0) <= 100000000000000000L)) &&
      |    nextSt(1) == totalSales &&
      |    nextSt(2) == totalPaid &&
      |    nextPh.size == 32
      |  } else false
      |
      |  // Branch 1: Permissionless Instant Buy of Listed NFT (0 seller sig! Enforces exact creator royalty + seller payout!)
      |  val isBuyListed = if (
      |    covenantPreserved && mode == 1L &&
      |    listPrice > minTransferRoyalty && listPrice <= 100000000000000000L &&
      |    buyerPk != identityPt && OUTPUTS.size >= 3
      |  ) {
      |    val rawRoyalty = (listPrice.toBigInt * royaltyBps.toBigInt / 10000.toBigInt).toLong
      |    val royaltyDue = if (rawRoyalty > minTransferRoyalty) rawRoyalty else minTransferRoyalty
      |    val sellerDue  = listPrice - royaltyDue
      |    val creatorOut = OUTPUTS(1)
      |    val sellerOut  = OUTPUTS(2)
      |    sellerDue > 0L &&
      |    totalPaid <= 9223372036854775807L - royaltyDue &&
      |    succ.R4[GroupElement].get == buyerPk &&
      |    succ.R5[Coll[Long]].get == Coll(0L, totalSales + 1L, totalPaid + royaltyDue) &&
      |    succ.R6[Coll[Byte]].get.size == 32 &&
      |    blake2b256(creatorOut.propositionBytes) == creatorPayHash &&
      |    creatorOut.value >= royaltyDue &&
      |    creatorOut.R4[Coll[Byte]].getOrElse(Coll[Byte]()) == SELF.id &&
      |    blake2b256(sellerOut.propositionBytes) == sellerPayHash &&
      |    sellerOut.value >= sellerDue &&
      |    sellerOut.R4[Coll[Byte]].getOrElse(Coll[Byte]()) == SELF.id
      |  } else false
      |
      |  // Branch 2: Owner Direct P2P Transfer (enforces minTransferRoyalty floor — defeats 0-price wash evasion!)
      |  val ownerTransferStateOk = if (
      |    covenantPreserved && mode == 2L &&
      |    buyerPk != identityPt && buyerPk != ownerPk &&
      |    totalPaid <= 9223372036854775807L - minTransferRoyalty &&
      |    OUTPUTS.size >= 2
      |  ) {
      |    val creatorOut = OUTPUTS(1)
      |    succ.R4[GroupElement].get == buyerPk &&
      |    succ.R5[Coll[Long]].get == Coll(0L, totalSales + 1L, totalPaid + minTransferRoyalty) &&
      |    succ.R6[Coll[Byte]].get.size == 32 &&
      |    blake2b256(creatorOut.propositionBytes) == creatorPayHash &&
      |    creatorOut.value >= minTransferRoyalty &&
      |    creatorOut.R4[Coll[Byte]].getOrElse(Coll[Byte]()) == SELF.id
      |  } else false
      |
      |  sigmaProp(isBuyListed) || (sigmaProp(ownerListStateOk || ownerTransferStateOk) && proveDlog(ownerPk))
      |}""".stripMargin

  // =================================================================================================
  // 2. RECURRING SUBSCRIPTION VAULT (Safe Pull-Based SaaS / API Billing — Zero Unlimited Approvals!)
  // =================================================================================================
  val RecurringSubscriptionVaultScript: String =
    """{
      |  // R4: GroupElement — `subscriberPk` (non-identity instant cancel or top-up authority at any height!)
      |  // R5: Coll[Byte] — `merchantPayHash` = blake2b256(merchantPropBytes)
      |  // R6: Coll(periodBlocks, chargePerPeriod, nextChargeHeight, paidPeriods, maxPeriods, minCarrierErg, maxPullFee)
      |  val subscriberPk    = SELF.R4[GroupElement].get
      |  val merchantPayHash = SELF.R5[Coll[Byte]].get
      |  val cfg             = SELF.R6[Coll[Long]].get
      |  val identityPt      = groupGenerator.exp(0.toBigInt)
      |
      |  val cfgOk           = merchantPayHash.size == 32 && cfg.size == 7 && OUTPUTS.size >= 1
      |  val periodBlocks    = if (cfgOk) cfg(0) else 0L
      |  val chargePerPeriod = if (cfgOk) cfg(1) else 0L
      |  val nextChargeH     = if (cfgOk) cfg(2) else 0L
      |  val paidPeriods     = if (cfgOk) cfg(3) else 0L
      |  val maxPeriods      = if (cfgOk) cfg(4) else 0L
      |  val minCarrierErg   = if (cfgOk) cfg(5) else 0L
      |  val maxPullFee      = if (cfgOk) cfg(6) else 0L
      |
      |  val mode = getVar[Long](0).getOrElse(0L)
      |
      |  // Branch 0: Permissionless Scheduled Merchant Pull (0 context vars, 0 subscriber sigs!)
      |  // Solo self-funded (INPUTS.size == 1 && OUTPUTS.size <= 3): blocks Gate 7 capability-NFT hijack!
      |  // Preserves ALL unbilled surplus ERG & tokens in the vault even after maxPeriods is reached (zero final-period drain!).
      |  val isMerchantPull = if (
      |    cfgOk && mode == 0L &&
      |    subscriberPk != identityPt &&
      |    periodBlocks >= 1L && periodBlocks <= 1051200L &&
      |    chargePerPeriod >= 1000000L && chargePerPeriod <= 1000000000000000L &&
      |    nextChargeH >= 0L && nextChargeH <= 2147483647L && HEIGHT.toLong >= nextChargeH &&
      |    paidPeriods >= 0L && maxPeriods >= 1L && maxPeriods <= 1000000L && paidPeriods < maxPeriods &&
      |    minCarrierErg >= 1000000L && minCarrierErg <= 1000000000000000L &&
      |    maxPullFee >= 0L && maxPullFee < chargePerPeriod &&
      |    SELF.value >= chargePerPeriod &&
      |    INPUTS.size == 1 && OUTPUTS.size <= 3
      |  ) {
      |    val remaining = SELF.value - chargePerPeriod
      |    val keepVault = remaining >= minCarrierErg || SELF.tokens.size > 0
      |    if (keepVault && OUTPUTS.size >= 2) {
      |      val succ   = OUTPUTS(0)
      |      val payOut = OUTPUTS(1)
      |      succ.propositionBytes == SELF.propositionBytes &&
      |      succ.value >= remaining &&
      |      succ.tokens == SELF.tokens &&
      |      succ.R4[GroupElement].isDefined && succ.R4[GroupElement].get == subscriberPk &&
      |      succ.R5[Coll[Byte]].isDefined && succ.R5[Coll[Byte]].get == merchantPayHash &&
      |      succ.R6[Coll[Long]].isDefined && succ.R6[Coll[Long]].get ==
      |        Coll(periodBlocks, chargePerPeriod, nextChargeH + periodBlocks, paidPeriods + 1L, maxPeriods, minCarrierErg, maxPullFee) &&
      |      blake2b256(payOut.propositionBytes) == merchantPayHash &&
      |      payOut.value >= chargePerPeriod - maxPullFee &&
      |      payOut.R4[Coll[Byte]].getOrElse(Coll[Byte]()) == SELF.id
      |    } else if (!keepVault && OUTPUTS.size <= 2) {
      |      // Final pre-funded period with < minCarrierErg residual and 0 tokens: closes vault cleanly and pays merchant
      |      val payOut = OUTPUTS(0)
      |      blake2b256(payOut.propositionBytes) == merchantPayHash &&
      |      payOut.value >= chargePerPeriod - maxPullFee &&
      |      payOut.R4[Coll[Byte]].getOrElse(Coll[Byte]()) == SELF.id
      |    } else false
      |  } else false
      |
      |  // Branch 1: Instant Subscriber Cancel (reclaim 100% unbilled ERG & tokens) or Top-Up
      |  // Independent of period/charge bounds so subscriber custody is never bricked!
      |  val isSubscriberControl = sigmaProp(cfgOk && subscriberPk != identityPt && mode == 1L) && proveDlog(subscriberPk)
      |
      |  sigmaProp(isMerchantPull) || isSubscriberControl
      |}""".stripMargin

  def royaltyEnv(creatorPayHash: Array[Byte], royaltyBps: Long = 500L, minTransferRoyalty: Long = 100_000_000L): ScriptEnv = {
    require(creatorPayHash.length == 32, s"creatorPayHash must be 32 bytes, got ${creatorPayHash.length}")
    require(royaltyBps >= 0L && royaltyBps <= 10000L, s"royaltyBps must be in [0, 10000], got $royaltyBps")
    require(minTransferRoyalty >= 1_000_000L && minTransferRoyalty <= 1_000_000_000_000_000L, s"minTransferRoyalty out of range: $minTransferRoyalty")
    Map(
      "creatorPayHash"     -> CAnyValue(creatorPayHash.toColl),
      "royaltyBps"         -> CAnyValue(royaltyBps),
      "minTransferRoyalty" -> CAnyValue(minTransferRoyalty)
    )
  }
}
