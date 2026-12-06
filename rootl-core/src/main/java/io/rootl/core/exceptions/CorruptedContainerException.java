package io.rootl.core.exceptions;

/** Thrown when container structural integrity or Merkle verification fails. */
public class CorruptedContainerException extends RootlException {
    public CorruptedContainerException(String message) {
        super(message);
    }
}
