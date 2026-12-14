package io.rootl.core.exceptions;

/** Exceção base não checada para falhas de domínio, formato e processamento no RootL Ark. */
public class RootlException extends RuntimeException {
    public RootlException(String message) {
        super(message);
    }

    public RootlException(String message, Throwable cause) {
        super(message, cause);
    }
}
