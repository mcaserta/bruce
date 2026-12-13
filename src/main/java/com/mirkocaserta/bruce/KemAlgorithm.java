package com.mirkocaserta.bruce;

/**
 * Type-safe enumeration of key encapsulation mechanism (KEM) algorithm names,
 * for use with {@link KemBuilder#algorithm(KemAlgorithm)}.
 *
 * <pre>{@code
 * Encapsulator encapsulator = Bruce.kemBuilder()
 *     .key(recipientPublicKey)
 *     .algorithm(KemAlgorithm.ML_KEM)
 *     .provider(Bruce.Provider.BOUNCY_CASTLE)
 *     .buildEncapsulator();
 * }</pre>
 *
 * <p>On Java 21 the JDK has the {@code javax.crypto.KEM} API but no ML-KEM
 * implementation, so use Bouncy Castle (1.79 or later). JDK 24 and later
 * implement ML-KEM natively.
 *
 * @author Mirko Caserta (info@mirkocaserta.com)
 * @see KemBuilder
 */
public enum KemAlgorithm implements AlgorithmId {

    /** ML-KEM (FIPS 203) with the parameter set taken from the key. Recommended. */
    ML_KEM("ML-KEM"),

    /** ML-KEM restricted to ML-KEM-512 keys. */
    ML_KEM_512("ML-KEM-512"),

    /** ML-KEM restricted to ML-KEM-768 keys. */
    ML_KEM_768("ML-KEM-768"),

    /** ML-KEM restricted to ML-KEM-1024 keys. */
    ML_KEM_1024("ML-KEM-1024");

    private final String algorithmName;

    KemAlgorithm(String algorithmName) {
        this.algorithmName = algorithmName;
    }

    /**
     * Returns the JCA algorithm name for this KEM.
     *
     * @return JCA algorithm name (e.g., {@code "ML-KEM"})
     */
    @Override
    public String algorithmName() {
        return algorithmName;
    }
}
