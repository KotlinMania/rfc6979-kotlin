// port-lint: source hmac_drbg.rs
package io.github.kotlinmania.rfc6979.hmacdrbg

import io.github.kotlinmania.hmac.Hmac

/**
 * Implementation of [NIST SP 800-90A]'s `HMAC_DRBG` HMAC-based deterministic random bit generator.
 *
 * Parameterized by hash block size, output size, name, and single-shot digest function so it works
 * uniformly across SHA-1, SHA-2, SHA-3, and arbitrary Digest implementations via `hmac-kotlin`.
 */
public class HmacDrbg private constructor(
    private val blockSize: Int,
    private val outputSize: Int,
    private val algName: String,
    private val digestFn: (ByteArray) -> ByteArray,
) {
    /** HMAC key `K` (RFC 6979 Section 3.2.c). */
    internal var k: ByteArray = ByteArray(outputSize)
        private set

    /** Chaining value `V` (RFC 6979 Section 3.2.c). */
    internal var v: ByteArray = ByteArray(outputSize) { 0x01.toByte() }
        private set

    /**
     * Write the next `HMAC_DRBG` output into [out].
     */
    public fun fillBytes(out: ByteArray) {
        var offset = 0
        while (offset < out.size) {
            updateV()
            val toCopy = minOf(v.size, out.size - offset)
            v.copyInto(out, destinationOffset = offset, startIndex = 0, endIndex = toCopy)
            offset += toCopy
        }
        update(emptyList())
    }

    /**
     * Allocate and return [len] bytes of `HMAC_DRBG` output.
     */
    public fun nextBytes(len: Int): ByteArray {
        val out = ByteArray(len)
        fillBytes(out)
        return out
    }

    /** Update `K` and `V` using [inputs] (RFC 6979 Section 3.2.d-g). */
    internal fun update(inputs: List<ByteArray>) {
        val mac0 = hmacK()
        mac0.update(v)
        mac0.update(byteArrayOf(0x00.toByte()))
        for (input in inputs) {
            mac0.update(input)
        }
        k = mac0.finalizeFixed()
        updateV()

        if (inputs.isNotEmpty()) {
            val mac1 = hmacK()
            mac1.update(v)
            mac1.update(byteArrayOf(0x01.toByte()))
            for (input in inputs) {
                mac1.update(input)
            }
            k = mac1.finalizeFixed()
            updateV()
        }
    }

    /** Update `V = HMAC(K, V)`. */
    private fun updateV() {
        val mac = hmacK()
        mac.update(v)
        v = mac.finalizeFixed()
    }

    /** Initialize HMAC using current `K`. */
    private fun hmacK() = Hmac.fromDigest(blockSize, outputSize, algName, k, digestFn)

    override fun toString(): String = "HmacDrbg(..)"

    public companion object {
        /**
         * Initialize `HMAC_DRBG` with [entropyInput], [nonce], and optional [personalizationString].
         */
        public fun new(
            blockSize: Int,
            outputSize: Int,
            algName: String,
            digestFn: (ByteArray) -> ByteArray,
            entropyInput: ByteArray,
            nonce: ByteArray,
            personalizationString: ByteArray = ByteArray(0),
        ): HmacDrbg {
            val drbg = HmacDrbg(blockSize, outputSize, algName, digestFn)
            drbg.update(listOf(entropyInput, nonce, personalizationString))
            return drbg
        }
    }
}
