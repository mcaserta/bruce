# Post-Quantum Cryptography

Bruce wraps the NIST post-quantum standards:

| Standard | Algorithm | Use                                | Bruce API                      |
| -------- | --------- | ---------------------------------- | ------------------------------ |
| FIPS 203 | ML-KEM    | key encapsulation (key exchange)   | `kemBuilder()`, `KemAlgorithm` |
| FIPS 204 | ML-DSA    | signatures                         | `SignatureAlgorithm.ML_DSA`    |
| FIPS 205 | SLH-DSA   | signatures (stateless, hash-based) | `SignatureAlgorithm.SLH_DSA`   |

## Providers

Bruce targets Java 21, which has the `javax.crypto.KEM` API but no
implementation of any of these algorithms. On Java 21 add
[Bouncy Castle](https://www.bouncycastle.org/) 1.79 or later and pass it as the
provider. JDK 24 and later implement ML-KEM and ML-DSA natively, so there you
can leave the provider out. SLH-DSA still needs a provider that implements it.

```java
Security.addProvider(new BouncyCastleProvider());
```

## Key pairs

Post-quantum keys have no key size: the parameter set fixes the security level.
Use the key-size-free `keyPair` overloads.

```java
import static com.mirkocaserta.bruce.Bruce.Provider.BOUNCY_CASTLE;

KeyPair signing  = keyPair(PostQuantumKeyAlgorithm.ML_DSA_65, BOUNCY_CASTLE);
KeyPair exchange = keyPair(PostQuantumKeyAlgorithm.ML_KEM_768, BOUNCY_CASTLE);
KeyPair hashSig  = keyPair(PostQuantumKeyAlgorithm.SLH_DSA_SHA2_128F, BOUNCY_CASTLE);

// parameter-set name as a string
KeyPair other = keyPair("ML-DSA-87", "BC");

// or an AlgorithmParameterSpec, optionally with your own SecureRandom
KeyPair spec = keyPair("ML-DSA", new NamedParameterSpec("ML-DSA-87"), "BC", new SecureRandom());
```

The sized overloads (`keyPair("RSA", 2048)`) reject post-quantum algorithms with
an error that points here.

Defaults if you have no reason to pick otherwise: `ML_KEM_768` and `ML_DSA_65`
(NIST category 3). SLH-DSA comes in `S` sets (smaller signatures, slow signing)
and `F` sets (fast signing, bigger signatures).

## Signatures

The signature algorithm takes its parameter set from the key, so `ML_DSA` works
with ML-DSA-44, -65 and -87 keys alike.

```java
Signer signer = signerBuilder()
    .key(signing.getPrivate())
    .algorithm(SignatureAlgorithm.ML_DSA)
    .provider(BOUNCY_CASTLE)
    .build();

Verifier verifier = verifierBuilder()
    .key(signing.getPublic())
    .algorithm(SignatureAlgorithm.ML_DSA)
    .provider(BOUNCY_CASTLE)
    .build();

Bytes signature = signer.sign(Bytes.from("Hello Bob"));
boolean ok = verifier.verify(Bytes.from("Hello Bob"), signature);
```

## Key encapsulation (ML-KEM)

A KEM is not a cipher. The sender encapsulates against the recipient's public
key and gets two things: a shared secret to keep and an encapsulation to send.
The recipient decapsulates with the private key and gets the same secret, which
both sides then use as a symmetric key.

```java
// sender
Encapsulated sent = kemBuilder()
    .key(exchange.getPublic())
    .algorithm(KemAlgorithm.ML_KEM)
    .provider(BOUNCY_CASTLE)
    .buildEncapsulator()
    .encapsulate();

send(sent.encapsulation());   // the secret itself never leaves

// recipient
Bytes secret = kemBuilder()
    .key(exchange.getPrivate())
    .algorithm(KemAlgorithm.ML_KEM)
    .provider(BOUNCY_CASTLE)
    .buildDecapsulator()
    .decapsulate(sent.encapsulation());

// both sides now hold the same 32-byte secret: use it as an AES-256 key
SymmetricEncryptor encryptor = cipherBuilder()
    .key(sent.secret())
    .keyAlgorithm("AES")
    .algorithm("AES/GCM/NoPadding")
    .buildSymmetricEncryptor();
```

ML-KEM uses implicit rejection: an encapsulation tampered with in transit does
not throw, it decapsulates to an unrelated secret. Encrypt with an authenticated
mode such as AES-GCM so the mismatch is caught when decrypting. An encapsulation
of the wrong length does throw a `BruceException`.

## PEM and DER

Post-quantum keys use the standard `PRIVATE KEY` (PKCS#8) and `PUBLIC KEY`
(X.509 SubjectPublicKeyInfo) encodings, so the existing helpers work. Pass the
family name or the parameter-set name as the algorithm, and the provider you
will use the key with.

```java
String pem = keyToPem(signing.getPrivate());
PrivateKey reloaded = privateKeyFromPem(pem, "ML-DSA", BOUNCY_CASTLE);
```

`privateKeyFromPem`, `publicKeyFromPem`, `privateKeyFromDer` and
`publicKeyFromDer` all take an optional provider (a name or a `Bruce.Provider`).
Without one they use the default provider chain, and that matters for
post-quantum keys: on JDK 24 and later the JDK's own provider wins the chain for
ML-DSA and ML-KEM, so the key you get back is a JDK key, and Bouncy Castle
refuses to sign or decapsulate with it. Load the key with the same provider you
pass to the builder, or leave the provider out of both.

The provider also decides what `getAlgorithm()` returns: JDK keys report the
family name (`ML-DSA`), Bouncy Castle keys the parameter set (`ML-DSA-65`).
