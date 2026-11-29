package ergo.royalties

import scorex.crypto.hash.Blake2b256
import scorex.util.encode.Base16

import java.net.URI
import java.net.http.{HttpClient, HttpRequest, HttpResponse}
import java.time.Duration

/**
  * CLI for `ergo-creator-royalties`:
  *   - `demo`: compiles both Sigma v6 contracts and prints sizes & mainnet P2S addresses.
  *   - `node-parity <nodeBaseUrl>`: verifies 2/2 byte-for-byte parity against an official Ergo v6 node.
  */
object CreatorRoyaltiesApp {

  def main(args: Array[String]): Unit = {
    args.headOption.getOrElse("demo").toLowerCase match {
      case "demo"        => runDemo()
      case "node-parity" => runNodeParity(args.drop(1))
      case other =>
        System.err.println(s"Unknown command: $other (expected demo | node-parity <url>)")
        sys.exit(1)
    }
  }

  private def runDemo(): Unit = {
    println("========================================================================================")
    println("  ERGO CREATOR ROYALTIES — NFT COVENANT & PULL SUBSCRIPTIONS (Sigma v6, treeVer=3)")
    println("========================================================================================")
    val creatorHash = Blake2b256.hash("ERGO_CREATOR_ROYALTY_ADDR_DEMO_V1".getBytes("UTF-8"))
    val specs = Seq(
      "EnforcedRoyaltyEscrow" -> CreatorRoyaltyContracts.compileV6(
        CreatorRoyaltyContracts.EnforcedRoyaltyEscrowScript,
        CreatorRoyaltyContracts.royaltyEnv(creatorHash)
      ),
      "RecurringSubscriptionVault" -> CreatorRoyaltyContracts.compileV6(
        CreatorRoyaltyContracts.RecurringSubscriptionVaultScript
      )
    )
    specs.foreach { case (name, (tree, bytes)) =>
      println(f"  [$name%-26s] ErgoTree = ${bytes.length}%4d B | Mainnet P2S: ${CreatorRoyaltyContracts.p2sAddress(tree, mainnet = true).take(28)}...")
      println(s"    ErgoTreeHex: ${Base16.encode(bytes)}")
    }
  }

  private def jsonString(s: String): String =
    "\"" + s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n").replace("\r", "") + "\""

  private def runNodeParity(args: Array[String]): Unit = {
    val nodeUrl    = args.headOption.getOrElse("http://127.0.0.1:9052").stripSuffix("/")
    val creatorHex = Base16.encode(Blake2b256.hash("ERGO_CREATOR_ROYALTY_ADDR_DEMO_V1".getBytes("UTF-8")))

    val royaltySrc =
      s"""{
         |  val creatorPayHash     = fromBase16("$creatorHex")
         |  val royaltyBps         = 500L
         |  val minTransferRoyalty = 100000000L
         |${CreatorRoyaltyContracts.EnforcedRoyaltyEscrowScript.stripPrefix("{")}""".stripMargin

    val subSrc = CreatorRoyaltyContracts.RecurringSubscriptionVaultScript

    val contracts = Seq(
      "EnforcedRoyaltyEscrow"      -> royaltySrc,
      "RecurringSubscriptionVault" -> subSrc
    )
    val client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build()
    contracts.foreach { case (name, src) =>
      val (localTree, localBytes) = CreatorRoyaltyContracts.compileV6(src)
      val localHex                = Base16.encode(localBytes)
      val localAddr               = CreatorRoyaltyContracts.p2sAddress(localTree, mainnet = false)

      val req1 = HttpRequest
        .newBuilder(URI.create(s"$nodeUrl/script/p2sAddress"))
        .timeout(Duration.ofSeconds(10))
        .header("Content-Type", "application/json")
        .POST(HttpRequest.BodyPublishers.ofString(s"""{"source": ${jsonString(src)}, "treeVersion": 3}"""))
        .build()
      val res1 = client.send(req1, HttpResponse.BodyHandlers.ofString())
      require(res1.statusCode() == 200, s"/script/p2sAddress HTTP ${res1.statusCode()}: ${res1.body()}")
      val nodeAddr = """"address"\s*:\s*"([^"]+)"""".r.findFirstMatchIn(res1.body()).get.group(1)

      val req2 = HttpRequest.newBuilder(URI.create(s"$nodeUrl/script/addressToTree/$nodeAddr")).GET().build()
      val res2 = client.send(req2, HttpResponse.BodyHandlers.ofString())
      require(res2.statusCode() == 200, s"/script/addressToTree HTTP ${res2.statusCode()}: ${res2.body()}")
      val nodeTreeHex = """"tree"\s*:\s*"([0-9a-fA-F]+)"""".r.findFirstMatchIn(res2.body()).get.group(1)

      val exact = nodeTreeHex.equalsIgnoreCase(localHex) && nodeAddr == localAddr
      println(f"  [$name%-26s] exactByteMatch=$exact%-5s | bytes=${localBytes.length}%4d | testnetP2S=${nodeAddr.take(24)}...")
      require(exact, s"Parity mismatch for $name!")
    }
    println("ALL 2/2 CREATOR ROYALTIES CONTRACTS VERIFIED 100% BYTE-FOR-BYTE AGAINST OFFICIAL ERGO v6 REFERENCE NODE!")
  }
}
