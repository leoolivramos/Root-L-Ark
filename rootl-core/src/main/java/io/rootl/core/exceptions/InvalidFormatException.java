package io.rootl.core.exceptions;

/** Thrown when a .rootl stream violates the binary specification. */
public class InvalidFormatException extends RootlException {
    public InvalidFormatException(String message) {
        super(message);
    }
}
