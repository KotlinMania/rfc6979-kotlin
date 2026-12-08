package io.github.kotlinmania.rfc6979

import io.github.kotlinmania.numbigint.BigUint
import io.github.kotlinmania.numbigint.minus
import io.github.kotlinmania.numbigint.shiftRight

internal fun bigUintFromBeBytes(bytes: ByteArray): BigUint {
    val ubytes = List(bytes.size) { i -> bytes[i].toUByte() }
    return BigUint.fromBytesBe(ubytes)
}

internal fun bigUintToBeBytes(x: BigUint): ByteArray {
    val ubytes = x.toBytesBe()
    return ByteArray(ubytes.size) { i -> ubytes[i].toByte() }
}

/**
 * `bits2int` transform as defined in RFC 6979 Section 2.3.2.
 */
internal fun bits2int(
    b: ByteArray,
    qlen: Int,
): BigUint {
    require(b.isNotEmpty()) { "Input bit string must not be empty" }
    require(qlen > 0) { "qlen must be positive" }
    val blen = b.size * 8
    val value = bigUintFromBeBytes(b)
    return if (blen > qlen) {
        value.shiftRight((blen - qlen).toULong())
    } else {
        value
    }
}

/**
 * `int2octets` transform as defined in RFC 6979 Section 2.3.3.
 */
internal fun int2octets(
    x: BigUint,
    qlen: Int,
): ByteArray {
    val rlen = (qlen + 7) / 8
    val out = ByteArray(rlen)
    int2octetsInto(x, qlen, out)
    return out
}

internal fun int2octetsInto(
    x: BigUint,
    qlen: Int,
    out: ByteArray,
) {
    val rlen = (qlen + 7) / 8
    require(out.size >= rlen) { "Output buffer too small: need $rlen, got ${out.size}" }
    out.fill(0, 0, rlen)
    val raw = bigUintToBeBytes(x)
    if (raw.size <= rlen) {
        raw.copyInto(out, destinationOffset = rlen - raw.size)
    } else {
        raw.copyInto(out, destinationOffset = 0, startIndex = raw.size - rlen, endIndex = raw.size)
    }
}

/**
 * `bits2octets` transform as defined in RFC 6979 Section 2.3.4.
 */
internal fun bits2octets(
    b: ByteArray,
    q: BigUint,
    qlen: Int,
): ByteArray {
    val z1 = bits2int(b, qlen)
    val z2 = if (z1 >= q) z1 - q else z1
    return int2octets(z2, qlen)
}

/**
 * `bits2int` returning normalized big-endian octets of length `ceil(qlen / 8)` for [qBytes].
 */
public fun bits2intBytes(
    b: ByteArray,
    qBytes: ByteArray,
): ByteArray {
    val q = bigUintFromBeBytes(qBytes)
    val qlen = q.bits().toInt()
    require(qlen > 0) { "Order modulus q must be positive" }
    return int2octets(bits2int(b, qlen), qlen)
}

/**
 * `bits2octets` transform operating on big-endian byte arrays.
 */
public fun bits2octetsBytes(
    b: ByteArray,
    qBytes: ByteArray,
): ByteArray {
    val q = bigUintFromBeBytes(qBytes)
    val qlen = q.bits().toInt()
    require(qlen > 0) { "Order modulus q must be positive" }
    return bits2octets(b, q, qlen)
}

/**
 * Convenience single-shot RFC 6979 deterministic nonce generation helper.
 */
public fun generateK(
    blockSize: Int,
    outputSize: Int,
    algName: String,
    digestFn: (ByteArray) -> ByteArray,
    x: ByteArray,
    qBytes: ByteArray,
    h: ByteArray,
    data: ByteArray = ByteArray(0),
): ByteArray = KGenerator.new(blockSize, outputSize, algName, digestFn, x, h, data, qBytes).nextK()
