package com.mirkocaserta.bruce;

/**
 * Type-safe enumeration of standard JCA digital-signature algorithm names.
 *
 * <p>Use these constants with {@link SignerBuilder#algorithm(SignatureAlgorithm)}
 * and {@link VerifierBuilder#algorithm(SignatureAlgorithm)} instead of raw
 * strings to get compile-time safety and IDE auto-completion:
 *
 * <pre>{@code
 * Signer signer = Bruce.signerBuilder()
 *     .key(privateKey)
 *     .algorithm(SignatureAlgorithm.SHA256_WITH_RSA)
 *     .build();
 *
 * Verifier verifier = Bruce.verifierBuilder()
 *     .key(publicKey)
 *     .algorithm(SignatureAlgorithm.SHA256_WITH_RSA)
 *     .build();
 * }</pre>
 *
 * <p>All algorithm names are defined by the
 * <a href="https://docs.oracle.com/en/java/docs/specs/security/standard-names.html#signature-algorithms">
 * JCA Standard Algorithm Names</a> specification.
 *
 * @author Mirko Caserta (info@mirkocaserta.com)
 * @see SignerBuilder#algorithm(SignatureAlgorithm)
 * @see VerifierBuilder#algorithm(SignatureAlgorithm)
 */
public enum SignatureAlgorithm implements AlgorithmId {

    // ── RSA signatures ──────────────────────────────────────────────────────

    /**
     * MD5 with RSA (signatures can be forged via MD5 collisions).
     * Weak: kept for interoperability only; prefer {@link #SHA256_WITH_RSA} or {@link #RSASSA_PSS}.
     */
    MD5_WITH_RSA("MD5withRSA"),

    /**
     * SHA-1 with RSA (signatures can be forged via SHA-1 collisions).
     * Weak: kept for interoperability only; prefer {@link #SHA256_WITH_RSA} or {@link #RSASSA_PSS}.
     */
    SHA1_WITH_RSA("SHA1withRSA"),

    /** SHA-224 with RSA. */
    SHA224_WITH_RSA("SHA224withRSA"),

    /** SHA-256 with RSA. Recommended for general use. */
    SHA256_WITH_RSA("SHA256withRSA"),

    /** SHA-384 with RSA. */
    SHA384_WITH_RSA("SHA384withRSA"),

    /** SHA-512 with RSA. */
    SHA512_WITH_RSA("SHA512withRSA"),

    /** SHA-512/224 with RSA. */
    SHA512_224_WITH_RSA("SHA512/224withRSA"),

    /** SHA-512/256 with RSA. */
    SHA512_256_WITH_RSA("SHA512/256withRSA"),

    /** SHA3-256 with RSA. */
    SHA3_256_WITH_RSA("SHA3-256withRSA"),

    /** SHA3-384 with RSA. */
    SHA3_384_WITH_RSA("SHA3-384withRSA"),

    /** SHA3-512 with RSA. */
    SHA3_512_WITH_RSA("SHA3-512withRSA"),

    /** RSA Signature Scheme with Appendix - Probabilistic Signature Scheme (RSASSA-PSS). */
    RSASSA_PSS("RSASSA-PSS"),

    // ── DSA signatures ──────────────────────────────────────────────────────

    /**
     * SHA-1 with DSA (signatures can be forged via SHA-1 collisions).
     * Weak: kept for interoperability only; prefer {@link #SHA256_WITH_DSA}.
     */
    SHA1_WITH_DSA("SHA1withDSA"),

    /** SHA-224 with DSA. */
    SHA224_WITH_DSA("SHA224withDSA"),

    /** SHA-256 with DSA. */
    SHA256_WITH_DSA("SHA256withDSA"),

    /** SHA-384 with DSA. */
    SHA384_WITH_DSA("SHA384withDSA"),

    /** SHA-512 with DSA. */
    SHA512_WITH_DSA("SHA512withDSA"),

    /** SHA3-224 with DSA. */
    SHA3_224_WITH_DSA("SHA3-224withDSA"),

    /** SHA3-256 with DSA. */
    SHA3_256_WITH_DSA("SHA3-256withDSA"),

    /** SHA3-384 with DSA. */
    SHA3_384_WITH_DSA("SHA3-384withDSA"),

    /** SHA3-512 with DSA. */
    SHA3_512_WITH_DSA("SHA3-512withDSA"),

    // ── ECDSA signatures ────────────────────────────────────────────────────

    /**
     * SHA-1 with ECDSA (signatures can be forged via SHA-1 collisions).
     * Weak: kept for interoperability only; prefer {@link #SHA256_WITH_ECDSA}.
     */
    SHA1_WITH_ECDSA("SHA1withECDSA"),

    /** SHA-224 with ECDSA. */
    SHA224_WITH_ECDSA("SHA224withECDSA"),

    /** SHA-256 with ECDSA. Recommended for general use with EC keys. */
    SHA256_WITH_ECDSA("SHA256withECDSA"),

    /** SHA-384 with ECDSA. */
    SHA384_WITH_ECDSA("SHA384withECDSA"),

    /** SHA-512 with ECDSA. */
    SHA512_WITH_ECDSA("SHA512withECDSA"),

    /** SHA3-224 with ECDSA. */
    SHA3_224_WITH_ECDSA("SHA3-224withECDSA"),

    /** SHA3-256 with ECDSA. */
    SHA3_256_WITH_ECDSA("SHA3-256withECDSA"),

    /** SHA3-384 with ECDSA. */
    SHA3_384_WITH_ECDSA("SHA3-384withECDSA"),

    /** SHA3-512 with ECDSA. */
    SHA3_512_WITH_ECDSA("SHA3-512withECDSA"),

    // ── Post-quantum signatures ─────────────────────────────────────────────

    /**
     * ML-DSA (FIPS 204), lattice-based. The parameter set (44, 65 or 87) comes
     * from the key; see {@link PostQuantumKeyAlgorithm}. Implemented by the JDK
     * from version 24; on Java 21 use Bouncy Castle.
     */
    ML_DSA("ML-DSA"),

    /**
     * SLH-DSA (FIPS 205), stateless hash-based. The parameter set comes from
     * the key; see {@link PostQuantumKeyAlgorithm}. Requires a provider that
     * implements it, such as Bouncy Castle.
     */
    SLH_DSA("SLH-DSA");

    private final String algorithmName;

    SignatureAlgorithm(String algorithmName) {
        this.algorithmName = algorithmName;
    }

    /**
     * Returns the JCA algorithm name for this signature algorithm.
     *
     * @return JCA algorithm name (e.g., {@code "SHA256withRSA"})
     */
    @Override
    public String algorithmName() {
        return algorithmName;
    }
}
