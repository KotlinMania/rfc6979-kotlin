// port-lint: tests tests/rfc6979.rs
package io.github.kotlinmania.rfc6979

import io.github.kotlinmania.sha2.Sha256
import io.github.kotlinmania.sha2.Sha384
import io.github.kotlinmania.sha2.Sha512
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals

private fun hexBytes(hex: String): ByteArray {
    val clean = hex.filter { !it.isWhitespace() }
    require(clean.length % 2 == 0)
    return ByteArray(clean.length / 2) { i ->
        clean.substring(i * 2, i * 2 + 2).toInt(16).toByte()
    }
}

public class Rfc6979VectorsTest {
    private val exampleMsg = "sample".encodeToByteArray()

    /** RFC 6979 Appendix A.1 (K-163 + SHA-256). */
    @Test
    public fun k163Sha256() {
        val q = hexBytes("000000000000000000000004000000000000000000020108A2E0CC0D99F8A5EF")
        val x = hexBytes("009A4D6792295A7F730FC3F2B49CBC0F62E862272F")
        val h = Sha256.digest(exampleMsg)
        val k = generateK(64, 32, "Sha256", Sha256::digest, x, q, h)
        assertContentEquals(hexBytes("023AF4074C90A02B3FE61D286D5C87F425E6BDD81B"), k)
    }

    /** RFC 6979 Appendix A.2.5 (NIST P-256 + SHA-256). */
    @Test
    public fun p256Sha256() {
        val q = hexBytes("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551")
        val x = hexBytes("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721")
        val h = Sha256.digest(exampleMsg)
        val k = generateK(64, 32, "Sha256", Sha256::digest, x, q, h)
        assertContentEquals(hexBytes("A6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60"), k)
    }

    /** RFC 6979 Appendix A.2.6 (NIST P-384 + SHA-384). */
    @Test
    public fun p384Sha384() {
        val q = hexBytes("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973")
        val x = hexBytes("6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D896D5724E4C70A825F872C9EA60D2EDF5")
        val h = Sha384.digest(exampleMsg)
        val k = generateK(128, 48, "Sha384", Sha384::digest, x, q, h)
        assertContentEquals(
            hexBytes("94ED910D1A099DAD3254E9242AE85ABDE4BA15168EAF0CA87A555FD56D10FBCA2907E3E83BA95368623B8C4686915CF9"),
            k,
        )
    }

    /** RFC 6979 Appendix A.2.7 (NIST P-521 + SHA-512). */
    @Test
    public fun p521Sha512() {
        val q =
            hexBytes(
                "00000000000001FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409",
            )
        val x =
            hexBytes(
                "00FAD06DAA62BA3B25D2FB40133DA757205DE67F5BB0018FEE8C86E1B68C7E75CAA896EB32F1F47C70855836A6D16FCC1466F6D8FBEC67DB89EC0C08B0E996B83538",
            )
        val h = Sha512.digest(exampleMsg)
        val k = generateK(128, 64, "Sha512", Sha512::digest, x, q, h)
        assertContentEquals(
            hexBytes(
                "01DAE2EA071F8110DC26882D4D5EAE0621A3256FC8847FB9022E2B7D28E6F10198B1574FDD03A9053C08A1854A168AA5A57470EC97DD5CE090124EF52A2F7ECBFFD3",
            ),
            k,
        )
    }

    /** Candidate retry advances DRBG state deterministically when fillNextK is called repeatedly. */
    @Test
    public fun multipleCandidatesDifferAndStayInRange() {
        val qBytes = hexBytes("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141")
        val q = bigUintFromBeBytes(qBytes)
        val x = hexBytes("0000000000000000000000000000000000000000000000000000000000000001")
        val h = Sha256.digest(exampleMsg)
        val kgen = KGenerator.new(64, 32, "Sha256", Sha256::digest, x, h, ByteArray(0), qBytes)
        val k1 = kgen.nextK()
        val k2 = kgen.nextK()
        assertEquals(32, k1.size)
        assertEquals(32, k2.size)
        val k1Val = bigUintFromBeBytes(k1)
        val k2Val = bigUintFromBeBytes(k2)
        assertEquals(true, !k1Val.isZero() && k1Val < q)
        assertEquals(true, !k2Val.isZero() && k2Val < q)
        assertEquals(false, k1.contentEquals(k2))
    }

    // Note: upstream `non_block_api` test uses `sha3::Sha3_256`; `sha3-kotlin` is not yet published
    // to Maven, so SHA-3 block/non-block parity is omitted here rather than stubbed.
}
