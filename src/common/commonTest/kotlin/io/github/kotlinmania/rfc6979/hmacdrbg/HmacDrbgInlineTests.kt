// port-lint: tests hmac_drbg.rs
package io.github.kotlinmania.rfc6979.hmacdrbg

import io.github.kotlinmania.sha2.Sha256
import kotlin.test.Test
import kotlin.test.assertContentEquals

private fun hexBytes(hex: String): ByteArray {
    val clean = hex.filter { !it.isWhitespace() }
    require(clean.length % 2 == 0)
    return ByteArray(clean.length / 2) { i ->
        clean.substring(i * 2, i * 2 + 2).toInt(16).toByte()
    }
}

public class HmacDrbgInlineTests {
    // ECDSA with K-163+SHA-256 (RFC 6979 Appendix A.1).
    @Test
    public fun rfc6979AppendixA1K163() {
        val x = hexBytes("009A4D6792295A7F730FC3F2B49CBC0F62E862272F")
        // NOTE: this input is `SHA256("sample")` with `bits2octets` applied in advance
        val h = hexBytes("01795EDF0D54DB760F156D0DAC04C0322B3A204224")
        val drbg =
            HmacDrbg.new(
                blockSize = 64,
                outputSize = 32,
                algName = "Sha256",
                digestFn = Sha256::digest,
                entropyInput = x,
                nonce = h,
            )
        val out = ByteArray(21)
        drbg.fillBytes(out)
        assertContentEquals(hexBytes("9305A46DE7FF8EB107194DEBD3FD48AA20D5E7656C"), out)
    }
}
