package com.mirkocaserta.bruce;

import com.mirkocaserta.bruce.kem.Decapsulator;
import com.mirkocaserta.bruce.kem.Encapsulated;
import com.mirkocaserta.bruce.kem.Encapsulator;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.security.KeyPair;
import java.security.SecureRandom;
import java.security.spec.NamedParameterSpec;
import java.security.spec.RSAKeyGenParameterSpec;

import static com.mirkocaserta.bruce.Bruce.Provider.BOUNCY_CASTLE;
import static org.junit.jupiter.api.Assertions.*;

/**
 * Post-quantum algorithms (ML-KEM, ML-DSA, SLH-DSA). The JDK 21 baseline has
 * no implementation of these, so every test runs against Bouncy Castle.
 */
class PostQuantumTest {

    private static final String BC = BOUNCY_CASTLE.providerName();

    @BeforeAll
    static void installProviders() {
        ProviderTestSupport.installProviders();
    }

    // ── key generation ──────────────────────────────────────────────────────

    @ParameterizedTest
    @EnumSource(PostQuantumKeyAlgorithm.class)
    void generatesKeyPairForEveryParameterSet(PostQuantumKeyAlgorithm algorithm) {
        if (algorithm.name().startsWith("SLH_DSA") && algorithm.name().endsWith("S")
                && !algorithm.name().endsWith("128S")) {
            return; // the large "small" SLH-DSA sets are slow and add nothing
        }
        KeyPair keyPair = Keystores.keyPair(algorithm, BOUNCY_CASTLE);
        assertEquals(algorithm.algorithmName(), keyPair.getPublic().getAlgorithm());
        assertEquals(algorithm.algorithmName(), keyPair.getPrivate().getAlgorithm());
    }

    @Test
    void generatesKeyPairFromParameterSetNameAndStringProvider() {
        assertEquals("ML-KEM-768", Keystores.keyPair("ML-KEM-768", BC).getPublic().getAlgorithm());
        assertEquals("ML-DSA-44", Keystores.keyPair(PostQuantumKeyAlgorithm.ML_DSA_44, BC).getPublic().getAlgorithm());
    }

    @Test
    void generatesKeyPairFromDefaultProviderChain() {
        // On JDK 24+ the JDK's own provider wins the default chain and names
        // keys by family ("ML-DSA"), so check the parameter set by key size.
        assertParameterSet(PostQuantumKeyAlgorithm.ML_DSA_65, Keystores.keyPair("ML-DSA-65"));
        assertParameterSet(PostQuantumKeyAlgorithm.ML_KEM_512, Keystores.keyPair(PostQuantumKeyAlgorithm.ML_KEM_512));
    }

    @Test
    void generatesKeyPairFromParameterSpec() {
        var spec = new NamedParameterSpec("ML-DSA-87");
        assertEquals("ML-DSA-87", Keystores.keyPair("ML-DSA", spec, BOUNCY_CASTLE).getPublic().getAlgorithm());
        assertEquals("ML-DSA-87", Keystores.keyPair("ML-DSA", spec, BC).getPublic().getAlgorithm());
        assertParameterSet(PostQuantumKeyAlgorithm.ML_DSA_87, Keystores.keyPair("ML-DSA", spec));
        assertEquals("ML-KEM-1024", Keystores.keyPair("ML-KEM", new NamedParameterSpec("ML-KEM-1024"), BC, new SecureRandom())
                .getPublic().getAlgorithm());
    }

    /** Parameter sets differ in public-key size, and SPKI encoding is the same across providers. */
    private static void assertParameterSet(PostQuantumKeyAlgorithm expected, KeyPair actual) {
        var reference = Keystores.keyPair(expected, BOUNCY_CASTLE);
        assertTrue(actual.getPublic().getAlgorithm().startsWith(expected.algorithmName().substring(0, 6)),
                actual.getPublic().getAlgorithm());
        assertEquals(reference.getPublic().getEncoded().length, actual.getPublic().getEncoded().length);
    }

    @Test
    void keyGenerationStillWorksForClassicAlgorithmsWithParameterSpec() {
        var spec = new RSAKeyGenParameterSpec(2048, RSAKeyGenParameterSpec.F4);
        assertEquals("RSA", Keystores.keyPair("RSA", spec).getPublic().getAlgorithm());
    }

    @Test
    void keyGenerationRejectsBadInput() {
        assertThrows(BruceException.class, () -> Keystores.keyPair("NOT-AN-ALGORITHM", BC));
        assertThrows(BruceException.class, () -> Keystores.keyPair("ML-DSA-65", "NO-SUCH-PROVIDER"));
        assertThrows(BruceException.class,
                () -> Keystores.keyPair("ML-DSA", new RSAKeyGenParameterSpec(2048, RSAKeyGenParameterSpec.F4), BC));
        assertThrows(BruceException.class, () -> Keystores.keyPair((String) null));
        assertThrows(BruceException.class, () -> Keystores.keyPair((PostQuantumKeyAlgorithm) null));
        assertThrows(BruceException.class, () -> Keystores.keyPair("ML-DSA", (NamedParameterSpec) null));
    }

    @Test
    void sizedKeyGenerationExplainsWhyItFailsForPostQuantumAlgorithms() {
        var e = assertThrows(BruceException.class, () -> Keystores.keyPair("ML-DSA-65", BC, 2048));
        assertTrue(e.getMessage().contains("ML-DSA-65"), e.getMessage());
    }

    // ── signatures ──────────────────────────────────────────────────────────

    @Test
    void mlDsaSignsAndVerifies() {
        assertSignatureRoundTrip(Keystores.keyPair(PostQuantumKeyAlgorithm.ML_DSA_65, BOUNCY_CASTLE), SignatureAlgorithm.ML_DSA);
    }

    @Test
    void slhDsaSignsAndVerifies() {
        assertSignatureRoundTrip(Keystores.keyPair(PostQuantumKeyAlgorithm.SLH_DSA_SHA2_128F, BOUNCY_CASTLE), SignatureAlgorithm.SLH_DSA);
    }

    @Test
    void signatureEnumNamesMatchStandardNames() {
        assertEquals("ML-DSA", SignatureAlgorithm.ML_DSA.algorithmName());
        assertEquals("SLH-DSA", SignatureAlgorithm.SLH_DSA.algorithmName());
    }

    private static void assertSignatureRoundTrip(KeyPair keyPair, SignatureAlgorithm algorithm) {
        assertSignatureRoundTrip(keyPair, algorithm, BOUNCY_CASTLE);
    }

    private static void assertSignatureRoundTrip(KeyPair keyPair, SignatureAlgorithm algorithm, Bruce.Provider provider) {
        var signer = Bruce.signerBuilder().key(keyPair.getPrivate()).algorithm(algorithm).provider(provider).build();
        var verifier = Bruce.verifierBuilder().key(keyPair.getPublic()).algorithm(algorithm).provider(provider).build();

        Bytes message = Bytes.from("harvest now, decrypt later");
        Bytes signature = signer.sign(message);

        assertTrue(verifier.verify(message, signature));
        assertFalse(verifier.verify(Bytes.from("something else"), signature));
    }

    // ── KEM ─────────────────────────────────────────────────────────────────

    @ParameterizedTest
    @EnumSource(KemAlgorithm.class)
    void kemRoundTripAgreesOnSharedSecret(KemAlgorithm algorithm) {
        var keyAlgorithm = algorithm == KemAlgorithm.ML_KEM
                ? PostQuantumKeyAlgorithm.ML_KEM_768
                : PostQuantumKeyAlgorithm.valueOf(algorithm.name());
        var keyPair = Keystores.keyPair(keyAlgorithm, BOUNCY_CASTLE);

        Encapsulator encapsulator = Bruce.kemBuilder().key(keyPair.getPublic()).algorithm(algorithm).provider(BOUNCY_CASTLE).buildEncapsulator();
        Decapsulator decapsulator = Bruce.kemBuilder().key(keyPair.getPrivate()).algorithm(algorithm).provider(BOUNCY_CASTLE).buildDecapsulator();

        Encapsulated sent = encapsulator.encapsulate();
        Bytes received = decapsulator.decapsulate(sent.encapsulation());

        assertEquals(32, sent.secret().length());
        assertEquals(sent.secret(), received);
    }

    @Test
    void kemProducesFreshSecretEachTime() {
        var keyPair = Keystores.keyPair(PostQuantumKeyAlgorithm.ML_KEM_768, BOUNCY_CASTLE);
        var encapsulator = Bruce.kemBuilder().key(keyPair.getPublic()).algorithm("ML-KEM").provider(BC).buildEncapsulator();
        assertNotEquals(encapsulator.encapsulate().secret(), encapsulator.encapsulate().secret());
    }

    @Test
    void kemSharedSecretDrivesSymmetricCipher() {
        var keyPair = Keystores.keyPair(PostQuantumKeyAlgorithm.ML_KEM_768, BOUNCY_CASTLE);
        var sent = Bruce.kemBuilder().key(keyPair.getPublic()).algorithm(KemAlgorithm.ML_KEM).provider(BOUNCY_CASTLE)
                .buildEncapsulator().encapsulate();
        var received = Bruce.kemBuilder().key(keyPair.getPrivate()).algorithm(KemAlgorithm.ML_KEM).provider(BOUNCY_CASTLE)
                .buildDecapsulator().decapsulate(sent.encapsulation());

        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);
        var encryptor = Bruce.cipherBuilder().key(sent.secret()).keyAlgorithm("AES").algorithm("AES/GCM/NoPadding").buildSymmetricEncryptor();
        var decryptor = Bruce.cipherBuilder().key(received).keyAlgorithm("AES").algorithm("AES/GCM/NoPadding").buildSymmetricDecryptor();

        Bytes ciphertext = encryptor.encrypt(Bytes.from(iv), Bytes.from("attack at dawn"));
        assertEquals("attack at dawn", decryptor.decrypt(Bytes.from(iv), ciphertext).asString());
    }

    @Test
    void kemTamperedEncapsulationYieldsDifferentSecret() {
        // ML-KEM uses implicit rejection: a well-formed but altered ciphertext
        // decapsulates to an unrelated secret instead of throwing.
        var keyPair = Keystores.keyPair(PostQuantumKeyAlgorithm.ML_KEM_768, BOUNCY_CASTLE);
        var sent = Bruce.kemBuilder().key(keyPair.getPublic()).algorithm(KemAlgorithm.ML_KEM).provider(BOUNCY_CASTLE)
                .buildEncapsulator().encapsulate();
        byte[] tampered = sent.encapsulation().asBytes();
        tampered[0] ^= 1;

        var received = Bruce.kemBuilder().key(keyPair.getPrivate()).algorithm(KemAlgorithm.ML_KEM).provider(BOUNCY_CASTLE)
                .buildDecapsulator().decapsulate(Bytes.from(tampered));

        assertNotEquals(sent.secret(), received);
    }

    @Test
    void kemRejectsMalformedEncapsulation() {
        var keyPair = Keystores.keyPair(PostQuantumKeyAlgorithm.ML_KEM_768, BOUNCY_CASTLE);
        var decapsulator = Bruce.kemBuilder().key(keyPair.getPrivate()).algorithm(KemAlgorithm.ML_KEM).provider(BOUNCY_CASTLE)
                .buildDecapsulator();
        assertThrows(BruceException.class, () -> decapsulator.decapsulate(Bytes.from(new byte[5])));
        assertThrows(BruceException.class, () -> decapsulator.decapsulate(null));
    }

    @Test
    void kemBuilderFailsFastOnBadConfiguration() {
        var rsa = Keystores.keyPair("RSA", 2048);
        var mlKem = Keystores.keyPair(PostQuantumKeyAlgorithm.ML_KEM_768, BOUNCY_CASTLE);

        assertThrows(BruceException.class,
                () -> Bruce.kemBuilder().key(rsa.getPublic()).algorithm(KemAlgorithm.ML_KEM).provider(BOUNCY_CASTLE).buildEncapsulator());
        assertThrows(BruceException.class,
                () -> Bruce.kemBuilder().key(rsa.getPrivate()).algorithm(KemAlgorithm.ML_KEM).provider(BOUNCY_CASTLE).buildDecapsulator());
        assertThrows(BruceException.class,
                () -> Bruce.kemBuilder().key(mlKem.getPublic()).algorithm("NO-SUCH-KEM").provider(BC).buildEncapsulator());
        assertThrows(BruceException.class,
                () -> Bruce.kemBuilder().key(mlKem.getPrivate()).algorithm("NO-SUCH-KEM").provider(BC).buildDecapsulator());
        assertThrows(BruceException.class,
                () -> Bruce.kemBuilder().algorithm(KemAlgorithm.ML_KEM).buildEncapsulator());
        assertThrows(BruceException.class,
                () -> Bruce.kemBuilder().algorithm(KemAlgorithm.ML_KEM).buildDecapsulator());
        assertThrows(BruceException.class,
                () -> Bruce.kemBuilder().key(mlKem.getPublic()).buildEncapsulator());
        assertThrows(BruceException.class,
                () -> Bruce.kemBuilder().key(mlKem.getPublic()).algorithm((KemAlgorithm) null));
        assertThrows(BruceException.class,
                () -> Bruce.kemBuilder().key(mlKem.getPublic()).algorithm("ML-KEM").provider("NO-SUCH-PROVIDER").buildEncapsulator());
    }

    @Test
    void kemBuilderUsesDefaultProviderChainWhenProviderIsCleared() {
        var keyPair = Keystores.keyPair(PostQuantumKeyAlgorithm.ML_KEM_512, BOUNCY_CASTLE);
        var sent = Bruce.kemBuilder().key(keyPair.getPublic()).algorithm("ML-KEM").provider((String) null)
                .buildEncapsulator().encapsulate();
        var received = Bruce.kemBuilder().key(keyPair.getPrivate()).algorithm("ML-KEM").provider((Bruce.Provider) null)
                .buildDecapsulator().decapsulate(sent.encapsulation());
        assertEquals(sent.secret(), received);
    }

    @Test
    void kemAlgorithmNamesMatchStandardNames() {
        assertEquals("ML-KEM", KemAlgorithm.ML_KEM.algorithmName());
        assertEquals("ML-KEM-512", KemAlgorithm.ML_KEM_512.algorithmName());
        assertEquals("ML-KEM-768", KemAlgorithm.ML_KEM_768.algorithmName());
        assertEquals("ML-KEM-1024", KemAlgorithm.ML_KEM_1024.algorithmName());
    }

    // ── PEM / DER ───────────────────────────────────────────────────────────

    @Test
    void postQuantumKeysRoundTripThroughPem() {
        var keyPair = Keystores.keyPair(PostQuantumKeyAlgorithm.ML_DSA_65, BOUNCY_CASTLE);

        String privatePem = Keystores.keyToPem(keyPair.getPrivate());
        String publicPem = Keystores.keyToPem(keyPair.getPublic());

        for (String algorithm : new String[]{"ML-DSA", keyPair.getPublic().getAlgorithm()}) {
            assertArrayEquals(keyPair.getPrivate().getEncoded(), Keystores.privateKeyFromPem(privatePem, algorithm).getEncoded());
            assertArrayEquals(keyPair.getPublic().getEncoded(), Keystores.publicKeyFromPem(publicPem, algorithm).getEncoded());
        }
    }

    @Test
    void pemLoadersHonourExplicitProvider() {
        // Pinning the provider keeps PEM-loaded keys usable with a Bouncy
        // Castle signer even on JDK 24+, where the JDK would otherwise load them.
        var keyPair = Keystores.keyPair(PostQuantumKeyAlgorithm.ML_DSA_44, BOUNCY_CASTLE);
        var reloaded = new KeyPair(
                Keystores.publicKeyFromPem(Keystores.keyToPem(keyPair.getPublic()), "ML-DSA", BC),
                Keystores.privateKeyFromPem(Keystores.keyToPem(keyPair.getPrivate()), "ML-DSA", BOUNCY_CASTLE));

        assertLoadedBy("org.bouncycastle.", reloaded);
        assertSignatureRoundTrip(reloaded, SignatureAlgorithm.ML_DSA, BOUNCY_CASTLE);
    }

    @Test
    void derLoadersHonourExplicitProvider() {
        var keyPair = Keystores.keyPair(PostQuantumKeyAlgorithm.ML_DSA_44, BOUNCY_CASTLE);
        var reloaded = new KeyPair(
                Keystores.publicKeyFromDer(Keystores.keyToDer(keyPair.getPublic()), "ML-DSA", BC),
                Keystores.privateKeyFromDer(Keystores.keyToDer(keyPair.getPrivate()), "ML-DSA", BOUNCY_CASTLE));

        assertLoadedBy("org.bouncycastle.", reloaded);
        assertSignatureRoundTrip(reloaded, SignatureAlgorithm.ML_DSA, BOUNCY_CASTLE);
    }

    @Test
    void keyLoadersPinClassicKeysToTheRequestedProvider() {
        var keyPair = Keystores.keyPair("RSA", 2048);
        String privatePem = Keystores.keyToPem(keyPair.getPrivate());
        String publicPem = Keystores.keyToPem(keyPair.getPublic());

        assertLoadedBy("org.bouncycastle.", new KeyPair(
                Keystores.publicKeyFromPem(publicPem, "RSA", BOUNCY_CASTLE),
                Keystores.privateKeyFromPem(privatePem, "RSA", BOUNCY_CASTLE)));
        assertLoadedBy("sun.security.", new KeyPair(
                Keystores.publicKeyFromPem(publicPem, "RSA", "SunRsaSign"),
                Keystores.privateKeyFromPem(privatePem, "RSA", "SunRsaSign")));
    }

    @Test
    void keyLoadersFallBackToDefaultChainWithoutProvider() {
        var keyPair = Keystores.keyPair("RSA", 2048);
        byte[] privateDer = Keystores.keyToDer(keyPair.getPrivate());
        byte[] publicDer = Keystores.keyToDer(keyPair.getPublic());

        assertArrayEquals(privateDer, Keystores.privateKeyFromDer(privateDer, "RSA", (String) null).getEncoded());
        assertArrayEquals(publicDer, Keystores.publicKeyFromDer(publicDer, "RSA", Bruce.Provider.JCA).getEncoded());
        assertArrayEquals(privateDer, Keystores.privateKeyFromPem(Keystores.keyToPem(keyPair.getPrivate()), "RSA", (Bruce.Provider) null).getEncoded());
        assertArrayEquals(publicDer, Keystores.publicKeyFromPem(Keystores.keyToPem(keyPair.getPublic()), "RSA", Bruce.Provider.JCA).getEncoded());
    }

    @Test
    void keyLoadersRejectUnknownProviderOrAlgorithm() {
        var keyPair = Keystores.keyPair("RSA", 2048);
        String pem = Keystores.keyToPem(keyPair.getPrivate());
        byte[] der = Keystores.keyToDer(keyPair.getPublic());

        assertThrows(BruceException.class, () -> Keystores.privateKeyFromPem(pem, "RSA", "NO-SUCH-PROVIDER"));
        assertThrows(BruceException.class, () -> Keystores.publicKeyFromDer(der, "RSA", "NO-SUCH-PROVIDER"));
        assertThrows(BruceException.class, () -> Keystores.privateKeyFromPem(pem, "ML-DSA", "SunRsaSign"));
        assertThrows(BruceException.class, () -> Keystores.publicKeyFromDer(der, "NO-SUCH-ALG", BOUNCY_CASTLE));
        assertThrows(BruceException.class, () -> Keystores.privateKeyFromDer(new byte[]{1, 2, 3}, "RSA", BOUNCY_CASTLE));
        assertThrows(BruceException.class, () -> Keystores.publicKeyFromPem(pem, "RSA", BC));
    }

    private static void assertLoadedBy(String packagePrefix, KeyPair keyPair) {
        assertTrue(keyPair.getPublic().getClass().getName().startsWith(packagePrefix), keyPair.getPublic().getClass().getName());
        assertTrue(keyPair.getPrivate().getClass().getName().startsWith(packagePrefix), keyPair.getPrivate().getClass().getName());
    }

    @Test
    void postQuantumKeysLoadedFromPemStillSign() {
        // The PEM helpers use the default provider chain, so on JDK 24+ they
        // return JDK keys that Bouncy Castle will not sign with. Sign with the
        // default chain too, which picks the provider that loaded the key.
        var keyPair = Keystores.keyPair(PostQuantumKeyAlgorithm.ML_DSA_44, BOUNCY_CASTLE);
        var reloaded = new KeyPair(
                Keystores.publicKeyFromPem(Keystores.keyToPem(keyPair.getPublic()), "ML-DSA"),
                Keystores.privateKeyFromPem(Keystores.keyToPem(keyPair.getPrivate()), "ML-DSA"));
        assertSignatureRoundTrip(reloaded, SignatureAlgorithm.ML_DSA, null);
    }
}
