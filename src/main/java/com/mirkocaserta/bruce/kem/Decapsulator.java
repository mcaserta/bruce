package com.mirkocaserta.bruce.kem;

import com.mirkocaserta.bruce.Bytes;

/**
 * Recipient side of a key encapsulation mechanism (KEM), bound to the
 * recipient's private key.
 *
 * <p>ML-KEM uses implicit rejection: a well-formed encapsulation that was
 * altered in transit does not raise an error, it yields an unrelated secret.
 * Authenticate whatever you encrypt with the secret (AES-GCM does this) so a
 * mismatch is caught there.
 *
 * <p>Usage example:</p>
 * <pre>{@code
 * Bytes aesKey = decapsulator.decapsulate(receivedEncapsulation);
 * }</pre>
 *
 * @author Mirko Caserta (info@mirkocaserta.com)
 */
@FunctionalInterface
public interface Decapsulator {

    /**
     * Recovers the shared secret from an encapsulation.
     *
     * @param encapsulation the encapsulation received from the sender
     * @return the shared secret
     */
    Bytes decapsulate(Bytes encapsulation);

}
