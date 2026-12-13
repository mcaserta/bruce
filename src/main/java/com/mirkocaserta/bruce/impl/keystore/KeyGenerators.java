package com.mirkocaserta.bruce.impl.keystore;

import com.mirkocaserta.bruce.BruceException;
import com.mirkocaserta.bruce.Bruce;
import com.mirkocaserta.bruce.impl.util.EncodingUtils;
import com.mirkocaserta.bruce.impl.util.Providers;

import javax.crypto.KeyGenerator;
import java.security.*;
import java.security.spec.AlgorithmParameterSpec;

/**
 * Implementation class for key generation operations.
 * This class is package-private and should only be accessed through the Bruce facade.
 * 
 * @author Mirko Caserta (info@mirkocaserta.com)
 */
public final class KeyGenerators {
    
    private KeyGenerators() {
        // utility class
    }
    
    /**
     * Generates a key pair using the default provider.
     *
     * @param algorithm the key algorithm (e.g., RSA)
     * @param keySize the key size in bits
     * @return the generated key pair
     */
    public static KeyPair generateKeyPair(String algorithm, int keySize) {
        return generateKeyPair(algorithm, null, keySize, null);
    }
    
    /**
     * Generates a key pair using a specific provider.
     *
     * @param algorithm the key algorithm
     * @param provider the JCA provider name
     * @param keySize the key size in bits
     * @return the generated key pair
     */
    public static KeyPair generateKeyPair(String algorithm, String provider, int keySize) {
        return generateKeyPair(algorithm, provider, keySize, null);
    }
    
    /**
     * Generates a key pair using a specific random source.
     *
     * @param algorithm the key algorithm
     * @param keySize the key size in bits
     * @param random the secure random source
     * @return the generated key pair
     */
    public static KeyPair generateKeyPair(String algorithm, int keySize, SecureRandom random) {
        return generateKeyPair(algorithm, null, keySize, random);
    }
    
    /**
     * Generates a key pair using a specific provider and random source.
     *
     * @param algorithm the key algorithm
     * @param provider the JCA provider name
     * @param keySize the key size in bits
     * @param random the secure random source
     * @return the generated key pair
     */
    public static KeyPair generateKeyPair(String algorithm, String provider, int keySize, SecureRandom random) {
        Provider resolvedProvider = Providers.resolve(provider);
        try {
            var keyGen = resolvedProvider == null ?
                    KeyPairGenerator.getInstance(algorithm) :
                    KeyPairGenerator.getInstance(algorithm, resolvedProvider);

            if (random == null) {
                keyGen.initialize(keySize);
            } else {
                keyGen.initialize(keySize, random);
            }
            return keyGen.generateKeyPair();
        } catch (NoSuchAlgorithmException e) {
            throw new BruceException(String.format("no such algorithm: %s", algorithm), e);
        } catch (InvalidParameterException e) {
            throw new BruceException(String.format(
                    "invalid key size: algorithm=%s, keySize=%d (post-quantum algorithms take no key size: "
                            + "use a parameter-set name or an AlgorithmParameterSpec instead)",
                    algorithm, keySize), e);
        } catch (RuntimeException e) {
            throw new BruceException(String.format("generic error: algorithm=%s, keySize=%d", algorithm, keySize), e);
        }
    }
    
    /**
     * Generates a key pair without a key size, for algorithms whose name
     * already fixes the parameters (e.g., {@code ML-DSA-65}, {@code ML-KEM-768})
     * or that are configured by an {@link AlgorithmParameterSpec}.
     *
     * @param algorithm the key algorithm or parameter-set name
     * @param provider the JCA provider name, or {@code null} / empty for the default chain
     * @param spec the generator parameters, or {@code null} for the provider defaults
     * @param random the secure random source, or {@code null} for the provider default;
     *               only used together with {@code spec}
     * @return the generated key pair
     */
    public static KeyPair generateKeyPair(String algorithm, String provider, AlgorithmParameterSpec spec, SecureRandom random) {
        if (algorithm == null || algorithm.isBlank()) {
            throw new BruceException("algorithm must not be blank");
        }
        Provider resolvedProvider = Providers.resolve(provider);
        try {
            var keyGen = resolvedProvider == null ?
                    KeyPairGenerator.getInstance(algorithm) :
                    KeyPairGenerator.getInstance(algorithm, resolvedProvider);

            if (spec != null) {
                if (random == null) {
                    keyGen.initialize(spec);
                } else {
                    keyGen.initialize(spec, random);
                }
            }
            return keyGen.generateKeyPair();
        } catch (NoSuchAlgorithmException e) {
            throw new BruceException(String.format("no such algorithm: %s", algorithm), e);
        } catch (InvalidAlgorithmParameterException e) {
            throw new BruceException(String.format("invalid parameters for algorithm %s: %s", algorithm, spec), e);
        } catch (RuntimeException e) {
            throw new BruceException(String.format("generic error: algorithm=%s", algorithm), e);
        }
    }

    /**
     * Generates a random symmetric key and returns the raw bytes.
     *
     * @param algorithm the key algorithm (e.g., AES)
     * @return the generated key bytes
     */
    public static byte[] generateSymmetricKey(String algorithm) {
        return generateSymmetricKey(algorithm, "");
    }
    
    /**
     * Generates a random symmetric key using a specific provider and returns the raw bytes.
     *
     * @param algorithm the key algorithm
     * @param provider the JCA provider name
     * @return the generated key bytes
     */
    public static byte[] generateSymmetricKey(String algorithm, String provider) {
        Provider resolvedProvider = Providers.resolve(provider);
        try {
            var generator = resolvedProvider == null
                    ? KeyGenerator.getInstance(algorithm)
                    : KeyGenerator.getInstance(algorithm, resolvedProvider);
            generator.init(new SecureRandom());
            return generator.generateKey().getEncoded();
        } catch (NoSuchAlgorithmException e) {
            throw new BruceException(String.format("cannot generate key: algorithm=%s, provider=%s", algorithm, provider), e);
        }
    }
    
    /**
     * Generates a random symmetric key and returns it encoded.
     *
     * @param algorithm the key algorithm
     * @param encoding the output encoding
     * @return the encoded key
     */
    public static String generateEncodedSymmetricKey(String algorithm, Bruce.Encoding encoding) {
        return generateEncodedSymmetricKey(algorithm, "", encoding);
    }
    
    /**
     * Generates a random symmetric key using a specific provider and returns it encoded.
     *
     * @param algorithm the key algorithm
     * @param provider the JCA provider name
     * @param encoding the output encoding
     * @return the encoded key
     */
    public static String generateEncodedSymmetricKey(String algorithm, String provider, Bruce.Encoding encoding) {
        return EncodingUtils.encode(encoding, generateSymmetricKey(algorithm, provider));
    }
}
