package io.github.kotlinmania.rfc6979

import io.github.kotlinmania.numbigint.BigUint
import io.github.kotlinmania.rfc6979.hmacdrbg.HmacDrbg

/**
 * Deterministic generator for the ephemeral scalar `k` as used by (EC)DSA (RFC 6979).
 */
public class KGenerator internal constructor(
    private val drbg: HmacDrbg,
    private val q: BigUint,
    private val qlen: Int,
) {
    private val rlen: Int = (qlen + 7) / 8

    /**
     * Generate the next candidate `k` into [out] (which must have size `(qlen + 7) / 8`).
     *
     * May be called repeatedly if a particular `k` yields `r == 0` or `s == 0`.
     */
    public fun fillNextK(out: ByteArray) {
        require(out.size == rlen) { "Expected output length $rlen, got ${out.size}" }
        while (true) {
            drbg.fillBytes(out)
            val candidateK = bits2int(out, qlen)
            if (!candidateK.isZero() && candidateK < q) {
                int2octetsInto(candidateK, qlen, out)
                return
            }
        }
    }

    /**
     * Return the next candidate `k` as a freshly allocated big-endian octet array of length `rlen`.
     */
    public fun nextK(): ByteArray {
        val out = ByteArray(rlen)
        fillNextK(out)
        return out
    }

    override fun toString(): String = "KGenerator(..)"

    public companion object {
        /**
         * Initialize a [KGenerator] for secret key [x], raw hash digest [h], additional entropy
         * [data], and group order modulus [qBytes] (big-endian).
         */
        public fun new(
            blockSize: Int,
            outputSize: Int,
            algName: String,
            digestFn: (ByteArray) -> ByteArray,
            x: ByteArray,
            h: ByteArray,
            data: ByteArray = ByteArray(0),
            qBytes: ByteArray,
        ): KGenerator {
            val q = bigUintFromBeBytes(qBytes)
            val qlen = q.bits().toInt()
            require(qlen > 0) { "Order modulus q must be positive" }
            val rlen = (qlen + 7) / 8
            val normalizedX =
                when {
                    x.size == rlen -> x
                    x.size < rlen -> ByteArray(rlen - x.size) + x
                    else -> x.copyOfRange(x.size - rlen, x.size)
                }
            val hOctets = bits2octets(h, q, qlen)
            val drbg = HmacDrbg.new(blockSize, outputSize, algName, digestFn, normalizedX, hOctets, data)
            return KGenerator(drbg = drbg, q = q, qlen = qlen)
        }
    }
}
