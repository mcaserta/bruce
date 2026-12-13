package com.mirkocaserta.bruce.impl.kem;

import com.mirkocaserta.bruce.BruceException;
import com.mirkocaserta.bruce.Bytes;
import com.mirkocaserta.bruce.impl.util.Providers;
import com.mirkocaserta.bruce.kem.Decapsulator;
import com.mirkocaserta.bruce.kem.Encapsulated;
import com.mirkocaserta.bruce.kem.Encapsulator;

import javax.crypto.DecapsulateException;
import javax.crypto.KEM;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;

/**
 * Implementation class for key encapsulation operations, built on
 * {@link KEM}.
 *
 * @author Mirko Caserta (info@mirkocaserta.com)
 */
public final class KemOperations {

    private KemOperations() {}

    /**
     * Creates an encapsulator bound to a public key.
     *
     * @param publicKey recipient public key
     * @param algorithm KEM algorithm
     * @param provider provider name, or empty for JVM default
     * @return configured encapsulator
     */
    public static Encapsulator createEncapsulator(PublicKey publicKey, String algorithm, String provider) {
        Provider resolvedProvider = Providers.resolve(provider);
        var kem = getKem(algorithm, resolvedProvider);
        final KEM.Encapsulator encapsulator;
        try {
            encapsulator = kem.newEncapsulator(publicKey);
        } catch (InvalidKeyException e) {
            throw new BruceException(String.format("invalid key for KEM: algorithm=%s, provider=%s", algorithm, providerName(resolvedProvider)), e);
        }
        return () -> {
            var result = encapsulator.encapsulate();
            return new Encapsulated(Bytes.from(result.key().getEncoded()), Bytes.from(result.encapsulation()));
        };
    }

    /**
     * Creates a decapsulator bound to a private key.
     *
     * @param privateKey recipient private key
     * @param algorithm KEM algorithm
     * @param provider provider name, or empty for JVM default
     * @return configured decapsulator
     */
    public static Decapsulator createDecapsulator(PrivateKey privateKey, String algorithm, String provider) {
        Provider resolvedProvider = Providers.resolve(provider);
        var kem = getKem(algorithm, resolvedProvider);
        final KEM.Decapsulator decapsulator;
        try {
            decapsulator = kem.newDecapsulator(privateKey);
        } catch (InvalidKeyException e) {
            throw new BruceException(String.format("invalid key for KEM: algorithm=%s, provider=%s", algorithm, providerName(resolvedProvider)), e);
        }
        return encapsulation -> {
            if (encapsulation == null) {
                throw new BruceException("encapsulation must not be null");
            }
            try {
                return Bytes.from(decapsulator.decapsulate(encapsulation.asBytes()).getEncoded());
            } catch (DecapsulateException | IllegalArgumentException e) {
                throw new BruceException(String.format("error decapsulating: algorithm=%s, provider=%s", algorithm, providerName(resolvedProvider)), e);
            }
        };
    }

    private static KEM getKem(String algorithm, Provider provider) {
        try {
            return provider == null ? KEM.getInstance(algorithm) : KEM.getInstance(algorithm, provider);
        } catch (NoSuchAlgorithmException e) {
            throw new BruceException(String.format("no such KEM algorithm: algorithm=%s, provider=%s", algorithm, providerName(provider)), e);
        }
    }

    private static String providerName(Provider provider) {
        return provider == null ? "" : provider.getName();
    }
}
