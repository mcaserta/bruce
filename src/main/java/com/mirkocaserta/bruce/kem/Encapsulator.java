package com.mirkocaserta.bruce.kem;

/**
 * Sender side of a key encapsulation mechanism (KEM), bound to the
 * recipient's public key.
 *
 * <p>Usage example:</p>
 * <pre>{@code
 * Encapsulated sent = encapsulator.encapsulate();
 * send(sent.encapsulation());            // to the recipient
 * Bytes aesKey = sent.secret();          // keep it
 * }</pre>
 *
 * @author Mirko Caserta (info@mirkocaserta.com)
 */
@FunctionalInterface
public interface Encapsulator {

    /**
     * Generates a fresh shared secret and its encapsulation.
     *
     * @return the shared secret and the encapsulation to send
     */
    Encapsulated encapsulate();

}
