package io.github.kotlinmania.rfc6979

import io.github.kotlinmania.numbigint.BigUint
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals

private fun hexToBytes(hex: String): ByteArray {
    val clean = hex.filter { !it.isWhitespace() }
    require(clean.length % 2 == 0)
    return ByteArray(clean.length / 2) { i ->
        clean.substring(i * 2, i * 2 + 2).toInt(16).toByte()
    }
}

private fun bigUint64(v: ULong): BigUint = checkNotNull(BigUint.fromU64(v))

public class Rfc6979Bits2intInlineTests {
    @Test
    public fun leftPadsWhenBlenIsShorterThanQlen() {
        val q = bigUintFromBeBytes(hexToBytes("0800"))
        assertEquals(bigUint64(0x2auL), bits2int(byteArrayOf(0x2a.toByte()), q.bits().toInt()))
    }

    @Test
    public fun keepsExactQlenBits() {
        val q = bigUintFromBeBytes(hexToBytes("80"))
        assertEquals(bigUint64(0xabuL), bits2int(byteArrayOf(0xab.toByte()), q.bits().toInt()))
    }

    // K-163 inspired test case
    @Test
    public fun discardsTrailingBytesThenShiftsRemainingBits() {
        val qBytes = ByteArray(21).apply { this[0] = 0x04.toByte() }
        val q = bigUintFromBeBytes(qBytes)
        val b = ByteArray(32) { 0xff.toByte() }
        assertEquals(
            bigUintFromBeBytes(hexToBytes("000000000000000000000007FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF")),
            bits2int(b, q.bits().toInt()),
        )
    }

    @Test
    public fun truncatesLeftmostBitsOnByteBoundary() {
        val q = bigUintFromBeBytes(hexToBytes("80"))
        assertEquals(bigUint64(0xabuL), bits2int(byteArrayOf(0xab.toByte(), 0xcd.toByte()), q.bits().toInt()))
    }

    @Test
    public fun truncatesLeftmostBitsAcrossPartialByte() {
        val q = bigUintFromBeBytes(hexToBytes("0800"))
        assertEquals(bigUint64(0xabcuL), bits2int(byteArrayOf(0xab.toByte(), 0xcd.toByte()), q.bits().toInt()))
    }
}

public class Rfc6979Int2octetsInlineTests {
    @Test
    public fun encodesSingleOctet() {
        val qlen = bigUintFromBeBytes(hexToBytes("80")).bits().toInt()
        val x = bigUint64(0x2auL)
        assertContentEquals(byteArrayOf(0x2a.toByte()), int2octets(x, qlen))
    }

    @Test
    public fun leftPadsToQlenOctets() {
        val qlen = bigUintFromBeBytes(hexToBytes("0800")).bits().toInt()
        val x = bigUint64(0x2auL)
        assertContentEquals(byteArrayOf(0x00, 0x2a.toByte()), int2octets(x, qlen))
    }

    @Test
    public fun int2octetsPreservesFullWidthValue() {
        val qlen = bigUintFromBeBytes(hexToBytes("0800")).bits().toInt()
        val x = bigUint64(0x7ffuL)
        assertContentEquals(byteArrayOf(0x07.toByte(), 0xff.toByte()), int2octets(x, qlen))
    }
}

public class Rfc6979Bits2octetsInlineTests {
    private val exampleQ =
        bigUintFromBeBytes(hexToBytes("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551"))

    @Test
    public fun alreadyReduced() {
        val q = bigUintFromBeBytes(hexToBytes("80"))
        assertContentEquals(byteArrayOf(0x2a.toByte()), bits2octets(byteArrayOf(0x2a.toByte()), q, q.bits().toInt()))
    }

    @Test
    public fun needsReduction() {
        val q = bigUintFromBeBytes(hexToBytes("80"))
        assertContentEquals(byteArrayOf(0x7f.toByte()), bits2octets(byteArrayOf(0xff.toByte()), q, q.bits().toInt()))
    }

    @Test
    public fun leftPadsWhenBlenIsShorterThanQlen() {
        val h = ByteArray(20) { 0xab.toByte() }
        val expected = ByteArray(12) + h
        assertContentEquals(expected, bits2octets(h, exampleQ, exampleQ.bits().toInt()))
    }

    @Test
    public fun hash160BitWith256BitQ() {
        val q = bigUintFromBeBytes(hexToBytes("87A8E61DB4B6663CFFBBD19C6519599998CEEF608660DD0F25D2CE4EDDBF8A9B"))
        val h = hexToBytes("81532b5be021e9b6e987f3376631974ea31b7237")
        val actual = bits2octets(h, q, q.bits().toInt())
        assertContentEquals(ByteArray(12), actual.copyOfRange(0, 12))
        assertContentEquals(h, actual.copyOfRange(12, 32))
    }
}
