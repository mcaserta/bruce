package com.mirkocaserta.bruce;

/**
 * Type-safe enumeration of post-quantum key-pair parameter sets (FIPS 203,
 * FIPS 204 and FIPS 205).
 *
 * <p>Post-quantum key pairs have no key size: the parameter set fixes the
 * security level, so these constants go to the key-size-free
 * {@link Keystores#keyPair(PostQuantumKeyAlgorithm)} overloads:
 *
 * <pre>{@code
 * KeyPair signing  = Keystores.keyPair(PostQuantumKeyAlgorithm.ML_DSA_65, Bruce.Provider.BOUNCY_CASTLE);
 * KeyPair exchange = Keystores.keyPair(PostQuantumKeyAlgorithm.ML_KEM_768, Bruce.Provider.BOUNCY_CASTLE);
 * }</pre>
 *
 * <p>Availability depends on the provider. On Java 21 the JDK implements
 * none of them, so use Bouncy Castle (1.79 or later). JDK 24 and later
 * implement ML-KEM and ML-DSA natively.
 *
 * <p>Use ML-DSA keys with {@link SignatureAlgorithm#ML_DSA}, SLH-DSA keys
 * with {@link SignatureAlgorithm#SLH_DSA} and ML-KEM keys with
 * {@link KemAlgorithm}.
 *
 * @author Mirko Caserta (info@mirkocaserta.com)
 * @see Keystores#keyPair(PostQuantumKeyAlgorithm, Bruce.Provider)
 */
public enum PostQuantumKeyAlgorithm implements AlgorithmId {

    // ── ML-KEM (FIPS 203), key encapsulation ────────────────────────────────

    /** ML-KEM-512, NIST security category 1. */
    ML_KEM_512("ML-KEM-512"),

    /** ML-KEM-768, NIST security category 3. Recommended default for key exchange. */
    ML_KEM_768("ML-KEM-768"),

    /** ML-KEM-1024, NIST security category 5. */
    ML_KEM_1024("ML-KEM-1024"),

    // ── ML-DSA (FIPS 204), signatures ───────────────────────────────────────

    /** ML-DSA-44, NIST security category 2. */
    ML_DSA_44("ML-DSA-44"),

    /** ML-DSA-65, NIST security category 3. Recommended default for signatures. */
    ML_DSA_65("ML-DSA-65"),

    /** ML-DSA-87, NIST security category 5. */
    ML_DSA_87("ML-DSA-87"),

    // ── SLH-DSA (FIPS 205), stateless hash-based signatures ─────────────────
    // "S" sets give smaller signatures and slower signing, "F" sets the opposite.

    /** SLH-DSA-SHA2-128s, category 1, small signatures. */
    SLH_DSA_SHA2_128S("SLH-DSA-SHA2-128S"),

    /** SLH-DSA-SHA2-128f, category 1, fast signing. */
    SLH_DSA_SHA2_128F("SLH-DSA-SHA2-128F"),

    /** SLH-DSA-SHA2-192s, category 3, small signatures. */
    SLH_DSA_SHA2_192S("SLH-DSA-SHA2-192S"),

    /** SLH-DSA-SHA2-192f, category 3, fast signing. */
    SLH_DSA_SHA2_192F("SLH-DSA-SHA2-192F"),

    /** SLH-DSA-SHA2-256s, category 5, small signatures. */
    SLH_DSA_SHA2_256S("SLH-DSA-SHA2-256S"),

    /** SLH-DSA-SHA2-256f, category 5, fast signing. */
    SLH_DSA_SHA2_256F("SLH-DSA-SHA2-256F"),

    /** SLH-DSA-SHAKE-128s, category 1, small signatures. */
    SLH_DSA_SHAKE_128S("SLH-DSA-SHAKE-128S"),

    /** SLH-DSA-SHAKE-128f, category 1, fast signing. */
    SLH_DSA_SHAKE_128F("SLH-DSA-SHAKE-128F"),

    /** SLH-DSA-SHAKE-192s, category 3, small signatures. */
    SLH_DSA_SHAKE_192S("SLH-DSA-SHAKE-192S"),

    /** SLH-DSA-SHAKE-192f, category 3, fast signing. */
    SLH_DSA_SHAKE_192F("SLH-DSA-SHAKE-192F"),

    /** SLH-DSA-SHAKE-256s, category 5, small signatures. */
    SLH_DSA_SHAKE_256S("SLH-DSA-SHAKE-256S"),

    /** SLH-DSA-SHAKE-256f, category 5, fast signing. */
    SLH_DSA_SHAKE_256F("SLH-DSA-SHAKE-256F");

    private final String algorithmName;

    PostQuantumKeyAlgorithm(String algorithmName) {
        this.algorithmName = algorithmName;
    }

    /**
     * Returns the parameter-set name, used as the key-pair generator algorithm.
     *
     * @return parameter-set name (e.g., {@code "ML-DSA-65"})
     */
    @Override
    public String algorithmName() {
        return algorithmName;
    }
}
