package io.rootl.core.exceptions;

/** Thrown when cryptographic authentication fails (wrong password or tampered ciphertext/AAD). */
public class AuthenticationFailedException extends RootlException {
    public AuthenticationFailedException(String message) {
        super(message);
    }

    public AuthenticationFailedException(String message, Throwable cause) {
        super(message, cause);
    }
}
