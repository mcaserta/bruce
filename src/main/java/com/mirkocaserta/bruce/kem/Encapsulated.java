package com.mirkocaserta.bruce.kem;

import com.mirkocaserta.bruce.Bytes;

/**
 * Result of a key encapsulation: the shared secret to keep and the
 * encapsulation to send to the holder of the private key.
 *
 * <p>The secret is raw key material (32 bytes for ML-KEM). Use it directly as
 * an AES-256 key or feed it to a key derivation function; never send it.
 *
 * @param secret the shared secret, known only to the two parties
 * @param encapsulation the ciphertext to transmit to the recipient
 * @author Mirko Caserta (info@mirkocaserta.com)
 */
public record Encapsulated(Bytes secret, Bytes encapsulation) {
}
