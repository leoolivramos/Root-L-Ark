package io.rootl.core.exceptions;

/** Base unchecked exception for all RootL Ark domain and processing errors. */
public class RootlException extends RuntimeException {
    public RootlException(String message) {
        super(message);
    }

    public RootlException(String message, Throwable cause) {
        super(message, cause);
    }
}
