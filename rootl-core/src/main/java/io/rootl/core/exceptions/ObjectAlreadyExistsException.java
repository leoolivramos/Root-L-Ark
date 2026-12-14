package io.rootl.core.exceptions;

/** Thrown when adding an object whose normalized relative path already exists without replace mode. */
public class ObjectAlreadyExistsException extends RootlException {
    public ObjectAlreadyExistsException(String message) {
        super(message);
    }
}
