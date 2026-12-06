package io.rootl.core.exceptions;

/** Thrown when declared KDF parameters, lengths, or counts exceed defensive parser limits. */
public class SecurityLimitExceededException extends RootlException {
    public SecurityLimitExceededException(String message) {
        super(message);
    }
}
