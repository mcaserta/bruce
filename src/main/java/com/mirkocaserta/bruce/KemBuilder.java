package com.mirkocaserta.bruce;

import com.mirkocaserta.bruce.impl.kem.KemOperations;
import com.mirkocaserta.bruce.impl.util.Preconditions;
import com.mirkocaserta.bruce.kem.Decapsulator;
import com.mirkocaserta.bruce.kem.Encapsulator;

import java.security.PrivateKey;
import java.security.PublicKey;

/**
 * Builder for key encapsulation mechanism (KEM) operations such as ML-KEM.
 *
 * <p>The sender encapsulates against the recipient's public key and gets a
 * shared secret plus an encapsulation to send; the recipient decapsulates
 * with the private key and gets the same secret:
 *
 * <pre>{@code
 * KeyPair keyPair = Keystores.keyPair(PostQuantumKeyAlgorithm.ML_KEM_768, Bruce.Provider.BOUNCY_CASTLE);
 *
 * Encapsulated sent = Bruce.kemBuilder()
 *     .key(keyPair.getPublic())
 *     .algorithm(KemAlgorithm.ML_KEM)
 *     .provider(Bruce.Provider.BOUNCY_CASTLE)
 *     .buildEncapsulator()
 *     .encapsulate();
 *
 * Bytes secret = Bruce.kemBuilder()
 *     .key(keyPair.getPrivate())
 *     .algorithm(KemAlgorithm.ML_KEM)
 *     .provider(Bruce.Provider.BOUNCY_CASTLE)
 *     .buildDecapsulator()
 *     .decapsulate(sent.encapsulation());
 * }</pre>
 *
 * @author Mirko Caserta (info@mirkocaserta.com)
 */
public class KemBuilder {

    private static final String ALGORITHM_PARAM = "algorithm";

    private PublicKey publicKey;
    private PrivateKey privateKey;
    private String algorithm;
    private String provider = "";

    KemBuilder() {}

    /**
     * Sets the recipient's public key, used by {@link #buildEncapsulator()}.
     *
     * @param publicKey recipient public key
     * @return this builder
     */
    public KemBuilder key(PublicKey publicKey) {
        this.publicKey = publicKey;
        return this;
    }

    /**
     * Sets the recipient's private key, used by {@link #buildDecapsulator()}.
     *
     * @param privateKey recipient private key
     * @return this builder
     */
    public KemBuilder key(PrivateKey privateKey) {
        this.privateKey = privateKey;
        return this;
    }

    /**
     * Sets the KEM algorithm (e.g., {@code "ML-KEM"}).
     *
     * @param algorithm KEM algorithm
     * @return this builder
     */
    public KemBuilder algorithm(String algorithm) {
        this.algorithm = algorithm;
        return this;
    }

    /**
     * Sets the KEM algorithm using the type-safe {@link KemAlgorithm} enum.
     *
     * @param algorithm KEM algorithm constant; must not be {@code null}
     * @return this builder
     */
    public KemBuilder algorithm(KemAlgorithm algorithm) {
        Preconditions.requireNonNull(algorithm, ALGORITHM_PARAM);
        this.algorithm = algorithm.algorithmName();
        return this;
    }

    /**
     * Sets the cryptographic provider (e.g., {@code "BC"} for Bouncy Castle).
     *
     * @param provider provider name, or {@code null} / empty for JVM default
     * @return this builder
     */
    public KemBuilder provider(String provider) {
        this.provider = provider == null ? "" : provider;
        return this;
    }

    /**
     * Sets the cryptographic provider from the built-in provider enum.
     *
     * @param provider provider selection, or {@code null} for JVM default
     * @return this builder
     */
    public KemBuilder provider(Bruce.Provider provider) {
        this.provider = provider == null ? "" : provider.providerName();
        return this;
    }

    /**
     * Builds the sender side, bound to the configured public key.
     *
     * @return configured {@link Encapsulator}
     */
    public Encapsulator buildEncapsulator() {
        Preconditions.requireNonNull(publicKey, "publicKey");
        Preconditions.requireNonBlank(algorithm, ALGORITHM_PARAM);
        return KemOperations.createEncapsulator(publicKey, algorithm, provider);
    }

    /**
     * Builds the recipient side, bound to the configured private key.
     *
     * @return configured {@link Decapsulator}
     */
    public Decapsulator buildDecapsulator() {
        Preconditions.requireNonNull(privateKey, "privateKey");
        Preconditions.requireNonBlank(algorithm, ALGORITHM_PARAM);
        return KemOperations.createDecapsulator(privateKey, algorithm, provider);
    }
}
